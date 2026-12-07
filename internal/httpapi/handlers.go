package httpapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CodeRAHULx/aegispay/internal/config"
	"github.com/CodeRAHULx/aegispay/internal/domain"
	"github.com/CodeRAHULx/aegispay/internal/fraud"
	"github.com/CodeRAHULx/aegispay/internal/idempotency"
	"github.com/CodeRAHULx/aegispay/internal/ratelimit"
	"github.com/CodeRAHULx/aegispay/internal/security"
	"github.com/CodeRAHULx/aegispay/internal/telemetry"
	"github.com/CodeRAHULx/aegispay/internal/webhook"
	"github.com/redis/go-redis/v9"
)

// SinkEvent captures an incoming webhook delivery at /demo/webhook-sink for live verification.
type SinkEvent struct {
	EventID           string         `json:"event_id"`
	Timestamp         string         `json:"timestamp"`
	Signature         string         `json:"signature"`
	SignatureVerified bool           `json:"signature_verified"`
	VerifyError       string         `json:"verify_error,omitempty"`
	Payload           map[string]any `json:"payload"`
	ReceivedAt        time.Time      `json:"received_at"`
}

// Handler bundles dependencies for all AegisPay HTTP endpoints.
type Handler struct {
	cfg         config.Config
	limiter     ratelimit.Limiter
	idem        idempotency.Store
	fraudEngine *fraud.Engine
	dispatcher  *webhook.Dispatcher
	metrics     *telemetry.Metrics
	redisClient *redis.Client
	logger      *slog.Logger

	mu       sync.RWMutex
	payments []domain.PaymentRecord
	sinkLogs []SinkEvent
}

func NewHandler(
	cfg config.Config,
	limiter ratelimit.Limiter,
	idem idempotency.Store,
	fraudEngine *fraud.Engine,
	dispatcher *webhook.Dispatcher,
	metrics *telemetry.Metrics,
	redisClient *redis.Client,
	logger *slog.Logger,
) *Handler {
	return &Handler{
		cfg:         cfg,
		limiter:     limiter,
		idem:        idem,
		fraudEngine: fraudEngine,
		dispatcher:  dispatcher,
		metrics:     metrics,
		redisClient: redisClient,
		logger:      logger,
	}
}

func (h *Handler) Healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "aegispay",
		"time":    time.Now().UTC(),
	})
}

func (h *Handler) Readyz(w http.ResponseWriter, r *http.Request) {
	storeMode := "memory"
	if h.redisClient != nil {
		storeMode = "redis"
		if err := h.redisClient.Ping(r.Context()).Err(); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "degraded",
				"store":  storeMode,
				"error":  err.Error(),
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ready",
		"store":  storeMode,
		"demo":   h.cfg.DemoMode,
	})
}

func (h *Handler) AuthorizePayment(w http.ResponseWriter, r *http.Request) {
	reqStart := time.Now()
	layers := []domain.SecurityLayerTrace{
		{
			Layer:      "1_transport_auth",
			Status:     "PASS",
			Detail:     AuthTraceFromContext(r.Context()),
			DurationMs: 0,
		},
	}

	// Layer 2: Distributed sliding-window rate limiting
	rlStart := time.Now()
	rlKey := clientIP(r)
	if rl, err := h.limiter.Allow(r.Context(), rlKey); err == nil {
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(rl.Limit))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(rl.Remaining))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(rl.ResetAt.Unix(), 10))
		if !rl.Allowed {
			h.metrics.IncRateLimited()
			retryAfter := int(time.Until(rl.ResetAt).Seconds())
			if retryAfter < 1 {
				retryAfter = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeJSONError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "sliding-window rate limit exceeded; retry shortly")
			return
		}
		layers = append(layers, domain.SecurityLayerTrace{
			Layer:      "2_rate_limit",
			Status:     "PASS",
			Detail:     fmt.Sprintf("%d/%d remaining in %s window", rl.Remaining, rl.Limit, h.cfg.RateLimitWindow),
			DurationMs: time.Since(rlStart).Milliseconds(),
		})
	} else {
		h.logger.Warn("rate limiter error, failing open", "error", err)
		layers = append(layers, domain.SecurityLayerTrace{
			Layer:      "2_rate_limit",
			Status:     "DEGRADED",
			Detail:     "limiter unavailable; failed open",
			DurationMs: time.Since(rlStart).Milliseconds(),
		})
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}

	var req domain.AuthorizeRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json", "malformed JSON payload")
		return
	}
	if err := req.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "validation_error", err.Error())
		return
	}

	// Layer 3: Distributed Idempotency lock & replay protection
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	reqHash := security.HashBody(rawBody)
	idemStart := time.Now()
	lockHeld := false
	scopedIdemKey := ""

	if idemKey != "" {
		scopedIdemKey = req.MerchantID + ":" + idemKey
		acq, err := h.idem.Acquire(r.Context(), scopedIdemKey, reqHash)
		if err != nil {
			switch {
			case errors.Is(err, idempotency.ErrConflict):
				writeJSONError(w, http.StatusConflict, "idempotency_conflict", err.Error())
			case errors.Is(err, idempotency.ErrInProgress):
				writeJSONError(w, http.StatusConflict, "idempotency_in_progress", err.Error())
			default:
				writeJSONError(w, http.StatusInternalServerError, "idempotency_error", err.Error())
			}
			return
		}
		if !acq.Acquired {
			h.metrics.IncIdempotencyHit()
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-Idempotency-Replay", "true")
			w.WriteHeader(acq.StatusCode)
			_, _ = w.Write(acq.Body)
			return
		}
		lockHeld = true
		defer func() {
			if lockHeld {
				_ = h.idem.Release(r.Context(), scopedIdemKey)
			}
		}()
		layers = append(layers, domain.SecurityLayerTrace{
			Layer:      "3_idempotency",
			Status:     "PASS",
			Detail:     "lock acquired; SHA-256 payload digest bound",
			DurationMs: time.Since(idemStart).Milliseconds(),
		})
	} else {
		layers = append(layers, domain.SecurityLayerTrace{
			Layer:      "3_idempotency",
			Status:     "SKIPPED",
			Detail:     "no Idempotency-Key header provided",
			DurationMs: 0,
		})
	}

	// Layer 4: Card PAN Luhn check + HMAC tokenization
	tokStart := time.Now()
	card, err := security.TokenizePAN(req.CardNumber, h.cfg.TokenSecret)
	if err != nil {
		writeJSONError(w, http.StatusUnprocessableEntity, "invalid_card", err.Error())
		return
	}
	layers = append(layers, domain.SecurityLayerTrace{
		Layer:      "4_pan_tokenization",
		Status:     "PASS",
		Detail:     fmt.Sprintf("Luhn valid (%s); PAN replaced with %s", card.Brand, card.Token),
		DurationMs: time.Since(tokStart).Milliseconds(),
	})

	// Layer 5: Multi-signal velocity & anomaly fraud scoring
	fraudStart := time.Now()
	eval, err := h.fraudEngine.Evaluate(r.Context(), fraud.Input{
		MerchantID:  req.MerchantID,
		AmountCents: req.AmountCents,
		Currency:    req.Currency,
		CardToken:   card.Token,
		CardCountry: req.CardCountry,
		IPCountry:   req.IPCountry,
		ClientIP:    clientIP(r),
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "fraud_engine_error", err.Error())
		return
	}
	h.metrics.ObserveFraudDecision(string(eval.Decision))

	fraudStatus := "PASS"
	if eval.Decision == domain.DecisionBlock {
		fraudStatus = "BLOCKED"
	} else if eval.Decision == domain.DecisionChallenge {
		fraudStatus = "CHALLENGE"
	}
	layers = append(layers, domain.SecurityLayerTrace{
		Layer:      "5_fraud_guard",
		Status:     fraudStatus,
		Detail:     fmt.Sprintf("decision=%s risk_score=%d/100 signals=%d", eval.Decision, eval.Score, len(eval.Signals)),
		DurationMs: time.Since(fraudStart).Milliseconds(),
	})

	txID := newID("tx")
	evtID := newID("evt")

	// Layer 6: Async HMAC-SHA256 webhook dispatch via bounded Go worker pool
	whTarget := strings.TrimSpace(req.WebhookURL)
	if whTarget == "" && h.cfg.DemoMode {
		whTarget = h.defaultSinkURL(r)
	}
	whQueued := false
	if whTarget != "" {
		whQueued = h.dispatcher.Enqueue(r.Context(), webhook.Event{
			ID:            evtID,
			Type:          "payment.security." + strings.ToLower(string(eval.Decision)),
			TargetURL:     whTarget,
			TransactionID: txID,
			Decision:      string(eval.Decision),
			RiskScore:     eval.Score,
			Payload: map[string]any{
				"transaction_id": txID,
				"merchant_id":    req.MerchantID,
				"amount_cents":   req.AmountCents,
				"currency":       strings.ToUpper(req.Currency),
				"card_token":     card.Token,
				"masked_pan":     card.MaskedPAN,
				"decision":       eval.Decision,
				"risk_score":     eval.Score,
			},
			CreatedAt: time.Now().UTC(),
		})
	}
	layers = append(layers, domain.SecurityLayerTrace{
		Layer:      "6_webhook_dispatch",
		Status:     boolStatus(whQueued, "QUEUED", "SKIPPED"),
		Detail:     boolStatus(whQueued, "signed HMAC-SHA256 event queued to worker pool", "no webhook target configured"),
		DurationMs: 0,
	})

	httpStatus := http.StatusOK
	txStatus := "authorized"
	switch eval.Decision {
	case domain.DecisionChallenge:
		txStatus = "challenge_required"
	case domain.DecisionBlock:
		txStatus = "blocked"
		httpStatus = http.StatusForbidden
	}

	resp := domain.AuthorizeResponse{
		TransactionID:   txID,
		Status:          txStatus,
		Decision:        eval.Decision,
		RiskScore:       eval.Score,
		Signals:         eval.Signals,
		AmountCents:     req.AmountCents,
		Currency:        strings.ToUpper(req.Currency),
		CardToken:       card.Token,
		MaskedPAN:       card.MaskedPAN,
		CardBrand:       card.Brand,
		IdempotencyKey:  idemKey,
		WebhookQueued:   whQueued,
		WebhookEventID:  boolStatus(whQueued, evtID, ""),
		SecurityLayers:  layers,
		ProcessedAt:     time.Now().UTC(),
		ProcessingTimeM: time.Since(reqStart).Milliseconds(),
	}

	encoded, err := json.Marshal(resp)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encode_error", err.Error())
		return
	}

	if scopedIdemKey != "" {
		if err := h.idem.Complete(r.Context(), scopedIdemKey, reqHash, httpStatus, encoded); err != nil {
			h.logger.Warn("failed to persist idempotency result", "error", err)
		}
		lockHeld = false
	}

	h.recordPayment(domain.PaymentRecord{
		TransactionID: txID,
		MerchantID:    req.MerchantID,
		AmountCents:   req.AmountCents,
		Currency:      strings.ToUpper(req.Currency),
		CardToken:     card.Token,
		MaskedPAN:     card.MaskedPAN,
		Decision:      eval.Decision,
		RiskScore:     eval.Score,
		CreatedAt:     resp.ProcessedAt,
	})

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Idempotency-Replay", "false")
	w.WriteHeader(httpStatus)
	_, _ = w.Write(encoded)
}

func (h *Handler) Stats(w http.ResponseWriter, _ *http.Request) {
	storeMode := "memory"
	if h.redisClient != nil {
		storeMode = "redis"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service":    "aegispay",
		"store_mode": storeMode,
		"demo_mode":  h.cfg.DemoMode,
		"metrics":    h.metrics.Snapshot(),
	})
}

func (h *Handler) ListPayments(w http.ResponseWriter, _ *http.Request) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]domain.PaymentRecord, len(h.payments))
	copy(out, h.payments)
	writeJSON(w, http.StatusOK, map[string]any{"payments": out})
}

func (h *Handler) ListWebhookDeliveries(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"deliveries": h.dispatcher.RecentDeliveries(),
		"dlq":        h.dispatcher.DLQ(),
	})
}

func (h *Handler) DemoWebhookSinkPost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_body", "unable to read body")
		return
	}

	ts := r.Header.Get("X-Aegis-Timestamp")
	sig := r.Header.Get("X-Aegis-Signature")
	evtID := r.Header.Get("X-Aegis-Event-ID")

	verifyErr := security.VerifyPayload(h.cfg.WebhookSecret, ts, sig, body, time.Now().UTC(), h.cfg.HMACSkew)
	var payload map[string]any
	_ = json.Unmarshal(body, &payload)

	entry := SinkEvent{
		EventID:           evtID,
		Timestamp:         ts,
		Signature:         sig,
		SignatureVerified: verifyErr == nil,
		Payload:           payload,
		ReceivedAt:        time.Now().UTC(),
	}
	if verifyErr != nil {
		entry.VerifyError = verifyErr.Error()
	}

	h.mu.Lock()
	h.sinkLogs = append([]SinkEvent{entry}, h.sinkLogs...)
	if len(h.sinkLogs) > 30 {
		h.sinkLogs = h.sinkLogs[:30]
	}
	h.mu.Unlock()

	if verifyErr != nil {
		writeJSONError(w, http.StatusUnauthorized, "invalid_signature", verifyErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"received": true,
		"verified": true,
		"event_id": evtID,
	})
}

func (h *Handler) DemoWebhookSinkList(w http.ResponseWriter, _ *http.Request) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]SinkEvent, len(h.sinkLogs))
	copy(out, h.sinkLogs)
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}

func (h *Handler) recordPayment(rec domain.PaymentRecord) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.payments = append([]domain.PaymentRecord{rec}, h.payments...)
	if len(h.payments) > 50 {
		h.payments = h.payments[:50]
	}
}

func (h *Handler) defaultSinkURL(r *http.Request) string {
	if h.cfg.PublicBaseURL != "" {
		return h.cfg.PublicBaseURL + "/demo/webhook-sink"
	}
	return fmt.Sprintf("http://127.0.0.1:%s/demo/webhook-sink", h.cfg.Port)
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func boolStatus(cond bool, t, f string) string {
	if cond {
		return t
	}
	return f
}
