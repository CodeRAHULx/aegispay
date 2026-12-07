package idempotency

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

var (
	ErrConflict   = errors.New("idempotency key reused with a different request payload")
	ErrInProgress = errors.New("request with this idempotency key is currently in progress")
)

type state string

const (
	stateProcessing state = "processing"
	stateCompleted  state = "completed"
)

// Record represents a cached idempotency entry.
type Record struct {
	State       state     `json:"state"`
	RequestHash string    `json:"request_hash"`
	StatusCode  int       `json:"status_code,omitempty"`
	Body        []byte    `json:"body,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
	expiresAt   time.Time
}

// AcquireResult tells the caller whether it owns the lock or should replay a cached response.
type AcquireResult struct {
	Acquired   bool
	StatusCode int
	Body       []byte
}

// Store provides distributed idempotency locking and response replay.
type Store interface {
	Acquire(ctx context.Context, key, reqHash string) (AcquireResult, error)
	Complete(ctx context.Context, key, reqHash string, statusCode int, body []byte) error
	Release(ctx context.Context, key string) error
}

// RedisStore implements distributed idempotency using Redis SET NX and JSON records.
type RedisStore struct {
	client *redis.Client
	ttl    time.Duration
}

// NewRedisStore creates a Redis-backed idempotency store.
func NewRedisStore(client *redis.Client, ttl time.Duration) *RedisStore {
	return &RedisStore{client: client, ttl: ttl}
}

func (s *RedisStore) Acquire(ctx context.Context, key, reqHash string) (AcquireResult, error) {
	rKey := "aegis:idem:" + key
	rec := Record{
		State:       stateProcessing,
		RequestHash: reqHash,
		UpdatedAt:   time.Now().UTC(),
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return AcquireResult{}, err
	}

	ok, err := s.client.SetNX(ctx, rKey, raw, 30*time.Second).Result()
	if err != nil {
		return AcquireResult{}, fmt.Errorf("redis idempotency setnx: %w", err)
	}
	if ok {
		return AcquireResult{Acquired: true}, nil
	}

	existingRaw, err := s.client.Get(ctx, rKey).Bytes()
	if errors.Is(err, redis.Nil) {
		// Key expired between SetNX and Get; retry once.
		ok, err = s.client.SetNX(ctx, rKey, raw, 30*time.Second).Result()
		if err != nil {
			return AcquireResult{}, err
		}
		if ok {
			return AcquireResult{Acquired: true}, nil
		}
		return AcquireResult{}, ErrInProgress
	}
	if err != nil {
		return AcquireResult{}, fmt.Errorf("redis idempotency get: %w", err)
	}

	var existing Record
	if err := json.Unmarshal(existingRaw, &existing); err != nil {
		return AcquireResult{}, fmt.Errorf("corrupt idempotency record: %w", err)
	}
	if existing.RequestHash != reqHash {
		return AcquireResult{}, ErrConflict
	}
	if existing.State != stateCompleted {
		return AcquireResult{}, ErrInProgress
	}
	return AcquireResult{
		Acquired:   false,
		StatusCode: existing.StatusCode,
		Body:       existing.Body,
	}, nil
}

func (s *RedisStore) Complete(ctx context.Context, key, reqHash string, statusCode int, body []byte) error {
	rec := Record{
		State:       stateCompleted,
		RequestHash: reqHash,
		StatusCode:  statusCode,
		Body:        body,
		UpdatedAt:   time.Now().UTC(),
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.client.Set(ctx, "aegis:idem:"+key, raw, s.ttl).Err()
}

func (s *RedisStore) Release(ctx context.Context, key string) error {
	return s.client.Del(ctx, "aegis:idem:"+key).Err()
}

// MemoryStore is an in-memory idempotency store for single-instance/demo mode.
type MemoryStore struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]Record
}

// NewMemoryStore creates an in-memory idempotency store.
func NewMemoryStore(ttl time.Duration) *MemoryStore {
	return &MemoryStore{
		ttl:     ttl,
		entries: make(map[string]Record),
	}
}

func (m *MemoryStore) Acquire(_ context.Context, key, reqHash string) (AcquireResult, error) {
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()

	if rec, exists := m.entries[key]; exists && now.Before(rec.expiresAt) {
		if rec.RequestHash != reqHash {
			return AcquireResult{}, ErrConflict
		}
		if rec.State != stateCompleted {
			return AcquireResult{}, ErrInProgress
		}
		return AcquireResult{
			Acquired:   false,
			StatusCode: rec.StatusCode,
			Body:       append([]byte(nil), rec.Body...),
		}, nil
	}

	m.entries[key] = Record{
		State:       stateProcessing,
		RequestHash: reqHash,
		UpdatedAt:   now,
		expiresAt:   now.Add(30 * time.Second),
	}
	return AcquireResult{Acquired: true}, nil
}

func (m *MemoryStore) Complete(_ context.Context, key, reqHash string, statusCode int, body []byte) error {
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()

	m.entries[key] = Record{
		State:       stateCompleted,
		RequestHash: reqHash,
		StatusCode:  statusCode,
		Body:        append([]byte(nil), body...),
		UpdatedAt:   now,
		expiresAt:   now.Add(m.ttl),
	}
	return nil
}

func (m *MemoryStore) Release(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
	return nil
}
