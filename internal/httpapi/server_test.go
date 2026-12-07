package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/CodeRAHULx/aegispay/internal/config"
	"github.com/CodeRAHULx/aegispay/internal/domain"
	"github.com/CodeRAHULx/aegispay/internal/fraud"
	"github.com/CodeRAHULx/aegispay/internal/idempotency"
	"github.com/CodeRAHULx/aegispay/internal/ratelimit"
	"github.com/CodeRAHULx/aegispay/internal/telemetry"
	"github.com/CodeRAHULx/aegispay/internal/webhook"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func setupTestServer(t *testing.T, rateLimit int) (*httptest.Server, *webhook.Dispatcher) {
	t.Helper()
	mr := miniredis.RunT(t)
	rc := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rc.Close() })

	cfg := config.Config{
		Port:              "8080",
		Env:               "test",
		DemoMode:          true,
		APIKey:            "test_api_key_123456",
		WebhookSecret:     "test_whsec_123456",
		TokenSecret:       "test_toksec_123456",
		HMACSkew:          5 * time.Minute,
		RateLimitRequests: rateLimit,
		RateLimitWindow:   time.Minute,
		IdempotencyTTL:    time.Hour,
		WorkerCount:       2,
		WebhookQueueSize:  32,
		WebhookTimeout:    2 * time.Second,
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	metrics := telemetry.New()
	disp := webhook.NewDispatcher(cfg.WebhookSecret, cfg.WorkerCount, cfg.WebhookQueueSize, cfg.WebhookTimeout, rc, metrics, logger)

	ctx, cancel := context.WithCancel(context.Background())
	disp.Start(ctx)

	h := NewHandler(
		cfg,
		ratelimit.NewRedisLimiter(rc, cfg.RateLimitRequests, cfg.RateLimitWindow),
		idempotency.NewRedisStore(rc, cfg.IdempotencyTTL),
		fraud.NewEngine(fraud.NewRedisVelocityTracker(rc, 5*time.Minute)),
		disp,
		metrics,
		rc,
		logger,
	)
	ts := httptest.NewServer(NewRouter(cfg, h, metrics, logger))
	h.cfg.PublicBaseURL = ts.URL

	t.Cleanup(func() {
		ts.Close()
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = disp.Shutdown(shutCtx)
	})
	return ts, disp
}

func TestEndToEndSecurityPipeline(t *testing.T) {
	ts, _ := setupTestServer(t, 10)

	// 1. Unauthorized without API key
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/payments/authorize", bytes.NewBufferString(`{}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without API key, got %d", resp.StatusCode)
	}

	// 2. Valid payment authorization + idempotency key
	payload := []byte(`{"merchant_id":"m1","amount_cents":4990,"currency":"USD","card_number":"4242424242424242","card_country":"US","ip_country":"US"}`)
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/payments/authorize", bytes.NewReader(payload))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-API-Key", "test_api_key_123456")
	req2.Header.Set("Idempotency-Key", "idem-e2e-1")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	var authResp domain.AuthorizeResponse
	_ = json.NewDecoder(resp2.Body).Decode(&authResp)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || authResp.Decision != domain.DecisionAllow {
		t.Fatalf("expected 200 ALLOW, got %d (%+v)", resp2.StatusCode, authResp)
	}
	if authResp.MaskedPAN != "424242******4242" {
		t.Fatalf("unexpected masked PAN: %s", authResp.MaskedPAN)
	}

	// 3. Replay same Idempotency-Key -> X-Idempotency-Replay: true
	req3, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/payments/authorize", bytes.NewReader(payload))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("X-API-Key", "test_api_key_123456")
	req3.Header.Set("Idempotency-Key", "idem-e2e-1")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.Header.Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected idempotency replay header, got %q", resp3.Header.Get("X-Idempotency-Replay"))
	}

	// 4. Tampered payload with same Idempotency-Key -> 409 Conflict
	tampered := []byte(`{"merchant_id":"m1","amount_cents":9999,"currency":"USD","card_number":"4242424242424242"}`)
	req4, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/payments/authorize", bytes.NewReader(tampered))
	req4.Header.Set("Content-Type", "application/json")
	req4.Header.Set("X-API-Key", "test_api_key_123456")
	req4.Header.Set("Idempotency-Key", "idem-e2e-1")
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp4.Body.Close()
	if resp4.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 conflict on tampered idempotency reuse, got %d", resp4.StatusCode)
	}

	// 5. Readiness & Prometheus metrics
	rResp, err := http.Get(ts.URL + "/readyz")
	if err != nil || rResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /readyz 200, got err=%v status=%v", err, rResp)
	}
	_ = rResp.Body.Close()

	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /metrics 200, got err=%v status=%v", err, mResp)
	}
	_ = mResp.Body.Close()
}
