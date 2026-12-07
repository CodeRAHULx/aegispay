package webhook

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CodeRAHULx/aegispay/internal/security"
	"github.com/CodeRAHULx/aegispay/internal/telemetry"
)

func TestDispatcherSignsAndDelivers(t *testing.T) {
	var verified atomic.Bool
	done := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		err := security.VerifyPayload(
			"whsec_test_123",
			r.Header.Get("X-Aegis-Timestamp"),
			r.Header.Get("X-Aegis-Signature"),
			body,
			time.Now().UTC(),
			time.Minute,
		)
		if err == nil {
			verified.Store(true)
			w.WriteHeader(http.StatusOK)
			close(done)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	disp := NewDispatcher("whsec_test_123", 2, 16, 2*time.Second, nil, telemetry.New(), logger)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disp.Start(ctx)

	ok := disp.Enqueue(ctx, Event{
		ID:            "evt_1",
		Type:          "payment.security.allow",
		TargetURL:     srv.URL,
		TransactionID: "tx_1",
		Decision:      "ALLOW",
		RiskScore:     5,
		CreatedAt:     time.Now().UTC(),
	})
	if !ok {
		t.Fatal("expected event to enqueue")
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for webhook delivery")
	}
	if !verified.Load() {
		t.Fatal("webhook signature was not verified")
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shutCancel()
	if err := disp.Shutdown(shutCtx); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
}

func TestCircuitBreakerTransitions(t *testing.T) {
	cb := NewCircuitBreaker(2, 50*time.Millisecond)
	now := time.Now()
	if !cb.Allow(now) {
		t.Fatal("expected closed breaker to allow")
	}
	cb.RecordFailure(now)
	cb.RecordFailure(now)
	if cb.State() != StateOpen || cb.Allow(now) {
		t.Fatal("expected open breaker to reject immediately")
	}
	if !cb.Allow(now.Add(60 * time.Millisecond)) {
		t.Fatal("expected half-open after cooldown")
	}
	cb.RecordSuccess()
	if cb.State() != StateClosed {
		t.Fatal("expected closed after success")
	}
}
