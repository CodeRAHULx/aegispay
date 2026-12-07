package idempotency

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestRedisIdempotencyLifecycle(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	store := NewRedisStore(client, time.Hour)
	runLifecycleTest(t, store)
}

func TestMemoryIdempotencyLifecycle(t *testing.T) {
	store := NewMemoryStore(time.Hour)
	runLifecycleTest(t, store)
}

func runLifecycleTest(t *testing.T, store Store) {
	t.Helper()
	ctx := context.Background()
	key := "merch_1:idem-123"
	hashA := "sha256-a"
	hashB := "sha256-b"

	acq, err := store.Acquire(ctx, key, hashA)
	if err != nil || !acq.Acquired {
		t.Fatalf("expected lock acquired, got acq=%+v err=%v", acq, err)
	}

	// Second concurrent attempt while processing -> ErrInProgress
	if _, err := store.Acquire(ctx, key, hashA); !errors.Is(err, ErrInProgress) {
		t.Fatalf("expected ErrInProgress, got %v", err)
	}

	if err := store.Complete(ctx, key, hashA, 200, []byte(`{"status":"authorized"}`)); err != nil {
		t.Fatalf("complete failed: %v", err)
	}

	// Replay with same hash -> cached response
	replay, err := store.Acquire(ctx, key, hashA)
	if err != nil || replay.Acquired || replay.StatusCode != 200 || string(replay.Body) != `{"status":"authorized"}` {
		t.Fatalf("expected cached replay, got %+v err=%v", replay, err)
	}

	// Different payload hash -> ErrConflict
	if _, err := store.Acquire(ctx, key, hashB); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
}
