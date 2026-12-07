package fraud

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CodeRAHULx/aegispay/internal/domain"
	"github.com/redis/go-redis/v9"
)

// VelocityTracker tracks recent payment attempts per card token and client IP.
type VelocityTracker interface {
	RecordAndCount(ctx context.Context, cardToken, clientIP string) (cardCount int, ipCount int, err error)
}

var velocityLua = redis.NewScript(`
local card_key = KEYS[1]
local ip_key = KEYS[2]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local member = ARGV[3]

redis.call("ZREMRANGEBYSCORE", card_key, 0, now_ms - window_ms)
redis.call("ZADD", card_key, now_ms, member)
redis.call("PEXPIRE", card_key, window_ms)
local card_cnt = redis.call("ZCARD", card_key)

redis.call("ZREMRANGEBYSCORE", ip_key, 0, now_ms - window_ms)
redis.call("ZADD", ip_key, now_ms, member)
redis.call("PEXPIRE", ip_key, window_ms)
local ip_cnt = redis.call("ZCARD", ip_key)

return {card_cnt, ip_cnt}
`)

// RedisVelocityTracker tracks velocity atomically across replicas using Redis Lua.
type RedisVelocityTracker struct {
	client *redis.Client
	window time.Duration
	mu     sync.Mutex
	seq    uint64
}

func NewRedisVelocityTracker(client *redis.Client, window time.Duration) *RedisVelocityTracker {
	return &RedisVelocityTracker{client: client, window: window}
}

func (t *RedisVelocityTracker) RecordAndCount(ctx context.Context, cardToken, clientIP string) (int, int, error) {
	nowMs := time.Now().UTC().UnixMilli()
	t.mu.Lock()
	t.seq++
	seq := t.seq
	t.mu.Unlock()

	member := strconv.FormatInt(nowMs, 10) + ":" + strconv.FormatUint(seq, 10)
	res, err := velocityLua.Run(
		ctx,
		t.client,
		[]string{"aegis:vel:card:" + cardToken, "aegis:vel:ip:" + clientIP},
		nowMs,
		t.window.Milliseconds(),
		member,
	).Int64Slice()
	if err != nil {
		return 0, 0, fmt.Errorf("redis velocity script: %w", err)
	}
	if len(res) != 2 {
		return 0, 0, fmt.Errorf("unexpected velocity result len: %d", len(res))
	}
	return int(res[0]), int(res[1]), nil
}

// MemoryVelocityTracker tracks card & IP attempt velocity in memory.
type MemoryVelocityTracker struct {
	mu      sync.Mutex
	window  time.Duration
	cardLog map[string][]time.Time
	ipLog   map[string][]time.Time
}

func NewMemoryVelocityTracker(window time.Duration) *MemoryVelocityTracker {
	return &MemoryVelocityTracker{
		window:  window,
		cardLog: make(map[string][]time.Time),
		ipLog:   make(map[string][]time.Time),
	}
}

func (m *MemoryVelocityTracker) RecordAndCount(_ context.Context, cardToken, clientIP string) (int, int, error) {
	now := time.Now().UTC()
	cutoff := now.Add(-m.window)

	m.mu.Lock()
	defer m.mu.Unlock()

	cCount := appendAndPrune(m.cardLog, cardToken, now, cutoff)
	iCount := appendAndPrune(m.ipLog, clientIP, now, cutoff)
	return cCount, iCount, nil
}

func appendAndPrune(store map[string][]time.Time, key string, now, cutoff time.Time) int {
	list := store[key]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	store[key] = kept
	return len(kept)
}

// Input contains normalized signals used by the fraud evaluation engine.
type Input struct {
	MerchantID  string
	AmountCents int64
	Currency    string
	CardToken   string
	CardCountry string
	IPCountry   string
	ClientIP    string
}

// Evaluation holds the computed fraud risk score, decision, and triggered rules.
type Evaluation struct {
	Score    int
	Decision domain.Decision
	Signals  []domain.FraudSignal
}

// Engine evaluates payment attempts against velocity, geo, and amount heuristics.
type Engine struct {
	tracker VelocityTracker
}

func NewEngine(tracker VelocityTracker) *Engine {
	return &Engine{tracker: tracker}
}

func (e *Engine) Evaluate(ctx context.Context, in Input) (Evaluation, error) {
	cardCount, ipCount, err := e.tracker.RecordAndCount(ctx, in.CardToken, in.ClientIP)
	if err != nil {
		return Evaluation{}, err
	}

	score := 5 // baseline transaction risk
	var signals []domain.FraudSignal

	if cardCount >= 5 {
		score += 55
		signals = append(signals, domain.FraudSignal{
			Rule:   "CARD_VELOCITY_SPIKE",
			Score:  55,
			Reason: fmt.Sprintf("card token seen %d times in active velocity window", cardCount),
		})
	} else if cardCount >= 3 {
		score += 25
		signals = append(signals, domain.FraudSignal{
			Rule:   "CARD_VELOCITY_ELEVATED",
			Score:  25,
			Reason: fmt.Sprintf("card token seen %d times in active velocity window", cardCount),
		})
	}

	if ipCount >= 10 {
		score += 30
		signals = append(signals, domain.FraudSignal{
			Rule:   "IP_BURST_ANOMALY",
			Score:  30,
			Reason: fmt.Sprintf("client IP %s initiated %d attempts in window", in.ClientIP, ipCount),
		})
	}

	if in.AmountCents >= 500_000 {
		score += 35
		signals = append(signals, domain.FraudSignal{
			Rule:   "HIGH_VALUE_TRANSACTION",
			Score:  35,
			Reason: fmt.Sprintf("amount %d cents exceeds high-value threshold (500000)", in.AmountCents),
		})
	} else if in.AmountCents >= 150_000 {
		score += 15
		signals = append(signals, domain.FraudSignal{
			Rule:   "ELEVATED_AMOUNT",
			Score:  15,
			Reason: fmt.Sprintf("amount %d cents exceeds elevated threshold (150000)", in.AmountCents),
		})
	}

	cardCountry := strings.ToUpper(strings.TrimSpace(in.CardCountry))
	ipCountry := strings.ToUpper(strings.TrimSpace(in.IPCountry))
	if cardCountry != "" && ipCountry != "" && cardCountry != ipCountry {
		score += 25
		signals = append(signals, domain.FraudSignal{
			Rule:   "GEO_MISMATCH",
			Score:  25,
			Reason: fmt.Sprintf("card issuer country (%s) differs from IP country (%s)", cardCountry, ipCountry),
		})
	}

	if score > 100 {
		score = 100
	}

	decision := domain.DecisionAllow
	switch {
	case score >= 70:
		decision = domain.DecisionBlock
	case score >= 40:
		decision = domain.DecisionChallenge
	}

	return Evaluation{
		Score:    score,
		Decision: decision,
		Signals:  signals,
	}, nil
}
