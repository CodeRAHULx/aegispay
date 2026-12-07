package ratelimit

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Result captures the outcome of a sliding-window rate-limit check.
type Result struct {
	Allowed   bool
	Limit     int
	Remaining int
	ResetAt   time.Time
}

// Limiter checks whether an incoming key is allowed within a sliding time window.
type Limiter interface {
	Allow(ctx context.Context, key string) (Result, error)
}

// slidingWindowLua atomically prunes expired timestamps, checks capacity, and
// inserts the current request timestamp if within limit.
var slidingWindowLua = redis.NewScript(`
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call("ZREMRANGEBYSCORE", key, 0, now_ms - window_ms)
local count = redis.call("ZCARD", key)

if count >= limit then
	local oldest = redis.call("ZRANGE", key, 0, 0, "WITHSCORES")
	local reset_ms = now_ms + window_ms
	if #oldest >= 2 then
		reset_ms = tonumber(oldest[2]) + window_ms
	end
	return {0, 0, reset_ms}
end

redis.call("ZADD", key, now_ms, member)
redis.call("PEXPIRE", key, window_ms)
local remaining = limit - count - 1
return {1, remaining, now_ms + window_ms}
`)

// RedisLimiter enforces distributed sliding-window rate limits via an atomic Lua script.
type RedisLimiter struct {
	client *redis.Client
	limit  int
	window time.Duration
	seq    uint64
	mu     sync.Mutex
}

// NewRedisLimiter creates a Redis-backed distributed sliding-window limiter.
func NewRedisLimiter(client *redis.Client, limit int, window time.Duration) *RedisLimiter {
	return &RedisLimiter{
		client: client,
		limit:  limit,
		window: window,
	}
}

func (r *RedisLimiter) Allow(ctx context.Context, key string) (Result, error) {
	now := time.Now().UTC()
	nowMs := now.UnixMilli()
	windowMs := r.window.Milliseconds()

	r.mu.Lock()
	r.seq++
	seq := r.seq
	r.mu.Unlock()

	member := strconv.FormatInt(nowMs, 10) + ":" + strconv.FormatUint(seq, 10)
	res, err := slidingWindowLua.Run(ctx, r.client, []string{"aegis:rl:" + key}, nowMs, windowMs, r.limit, member).Int64Slice()
	if err != nil {
		return Result{}, fmt.Errorf("redis rate limit script: %w", err)
	}
	if len(res) != 3 {
		return Result{}, fmt.Errorf("unexpected lua response length: %d", len(res))
	}
	return Result{
		Allowed:   res[0] == 1,
		Limit:     r.limit,
		Remaining: int(res[1]),
		ResetAt:   time.UnixMilli(res[2]).UTC(),
	}, nil
}

// MemoryLimiter provides a thread-safe in-memory sliding-window limiter for single-node/demo mode.
type MemoryLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string][]time.Time
}

// NewMemoryLimiter constructs an in-memory sliding-window rate limiter.
func NewMemoryLimiter(limit int, window time.Duration) *MemoryLimiter {
	return &MemoryLimiter{
		limit:   limit,
		window:  window,
		buckets: make(map[string][]time.Time),
	}
}

func (m *MemoryLimiter) Allow(_ context.Context, key string) (Result, error) {
	now := time.Now().UTC()
	cutoff := now.Add(-m.window)

	m.mu.Lock()
	defer m.mu.Unlock()

	entries := m.buckets[key]
	// Timestamps are appended in monotonic order; advance past expired entries in O(expired).
	idx := 0
	for idx < len(entries) && !entries[idx].After(cutoff) {
		idx++
	}
	if idx > 0 {
		copy(entries, entries[idx:])
		entries = entries[:len(entries)-idx]
	}

	if len(entries) >= m.limit {
		m.buckets[key] = entries
		resetAt := entries[0].Add(m.window)
		return Result{
			Allowed:   false,
			Limit:     m.limit,
			Remaining: 0,
			ResetAt:   resetAt,
		}, nil
	}

	entries = append(entries, now)
	m.buckets[key] = entries
	return Result{
		Allowed:   true,
		Limit:     m.limit,
		Remaining: m.limit - len(entries),
		ResetAt:   now.Add(m.window),
	}, nil
}
