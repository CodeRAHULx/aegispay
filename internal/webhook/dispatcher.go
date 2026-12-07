package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/CodeRAHULx/aegispay/internal/security"
	"github.com/CodeRAHULx/aegispay/internal/telemetry"
	"github.com/redis/go-redis/v9"
)

// Event represents a signed payment security webhook payload.
type Event struct {
	ID            string         `json:"id"`
	Type          string         `json:"type"`
	TargetURL     string         `json:"target_url"`
	TransactionID string         `json:"transaction_id"`
	Decision      string         `json:"decision"`
	RiskScore     int            `json:"risk_score"`
	Payload       map[string]any `json:"payload"`
	CreatedAt     time.Time      `json:"created_at"`
}

// DeliveryRecord tracks delivered or dead-lettered webhook attempts for live inspection.
type DeliveryRecord struct {
	EventID       string    `json:"event_id"`
	TransactionID string    `json:"transaction_id"`
	TargetURL     string    `json:"target_url"`
	Status        string    `json:"status"`
	HTTPStatus    int       `json:"http_status,omitempty"`
	Attempts      int       `json:"attempts"`
	Signature     string    `json:"signature"`
	Timestamp     string    `json:"timestamp"`
	LastError     string    `json:"last_error,omitempty"`
	DeliveredAt   time.Time `json:"delivered_at"`
}

// Dispatcher runs a bounded Go worker pool to sign and deliver webhooks asynchronously
// with exponential backoff, circuit breaking, and Dead Letter Queue (DLQ) persistence.
type Dispatcher struct {
	secret      string
	workerCount int
	queue       chan Event
	httpClient  *http.Client
	redisClient *redis.Client
	metrics     *telemetry.Metrics
	logger      *slog.Logger

	breakersMu sync.Mutex
	breakers   map[string]*CircuitBreaker

	historyMu sync.RWMutex
	delivered []DeliveryRecord
	dlq       []DeliveryRecord

	wg     sync.WaitGroup
	stopCh chan struct{}
	once   sync.Once
}

// NewDispatcher initializes an async webhook dispatcher.
func NewDispatcher(
	secret string,
	workerCount int,
	queueSize int,
	timeout time.Duration,
	redisClient *redis.Client,
	metrics *telemetry.Metrics,
	logger *slog.Logger,
) *Dispatcher {
	return &Dispatcher{
		secret:      secret,
		workerCount: workerCount,
		queue:       make(chan Event, queueSize),
		httpClient:  &http.Client{Timeout: timeout},
		redisClient: redisClient,
		metrics:     metrics,
		logger:      logger,
		breakers:    make(map[string]*CircuitBreaker),
		stopCh:      make(chan struct{}),
	}
}

// Start launches the bounded worker pool.
func (d *Dispatcher) Start(ctx context.Context) {
	for i := 0; i < d.workerCount; i++ {
		d.wg.Add(1)
		go d.worker(ctx, i+1)
	}
}

// Enqueue submits an event without blocking past queue capacity.
func (d *Dispatcher) Enqueue(ctx context.Context, evt Event) bool {
	if d.redisClient != nil {
		if raw, err := json.Marshal(evt); err == nil {
			_ = d.redisClient.XAdd(ctx, &redis.XAddArgs{
				Stream: "aegis:webhook:stream",
				MaxLen: 1000,
				Approx: true,
				Values: map[string]any{"event": string(raw)},
			}).Err()
		}
	}

	select {
	case <-d.stopCh:
		return false
	case d.queue <- evt:
		return true
	default:
		d.metrics.ObserveWebhook("dropped")
		d.logger.Warn("webhook queue full, moving event to dlq", "event_id", evt.ID)
		d.recordDLQ(DeliveryRecord{
			EventID:       evt.ID,
			TransactionID: evt.TransactionID,
			TargetURL:     evt.TargetURL,
			Status:        "dlq",
			Attempts:      0,
			LastError:     "queue capacity exhausted",
			DeliveredAt:   time.Now().UTC(),
		})
		return false
	}
}

// Shutdown drains queued events and waits for workers to exit cleanly.
func (d *Dispatcher) Shutdown(ctx context.Context) error {
	d.once.Do(func() {
		close(d.stopCh)
		close(d.queue)
	})

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RecentDeliveries returns the latest webhook delivery outcomes.
func (d *Dispatcher) RecentDeliveries() []DeliveryRecord {
	d.historyMu.RLock()
	defer d.historyMu.RUnlock()
	out := make([]DeliveryRecord, len(d.delivered))
	copy(out, d.delivered)
	return out
}

// DLQ returns dead-lettered webhook deliveries.
func (d *Dispatcher) DLQ() []DeliveryRecord {
	d.historyMu.RLock()
	defer d.historyMu.RUnlock()
	out := make([]DeliveryRecord, len(d.dlq))
	copy(out, d.dlq)
	return out
}

func (d *Dispatcher) worker(ctx context.Context, workerID int) {
	defer d.wg.Done()
	for evt := range d.queue {
		d.deliverWithRetry(ctx, workerID, evt)
	}
}

func (d *Dispatcher) deliverWithRetry(ctx context.Context, workerID int, evt Event) {
	body, err := json.Marshal(evt)
	if err != nil {
		return
	}

	const maxAttempts = 3
	breaker := d.getBreaker(evt.TargetURL)

	var lastErr string
	var lastStatus int
	var lastTS, lastSig string

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if !breaker.Allow(time.Now().UTC()) {
			lastErr = "circuit breaker open for target host"
			d.metrics.ObserveWebhook("circuit_open")
			break
		}

		ts, sig := security.SignPayload(d.secret, time.Now().UTC(), body)
		lastTS, lastSig = ts, sig

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, evt.TargetURL, bytes.NewReader(body))
		if err != nil {
			lastErr = err.Error()
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "AegisPay-Webhook/1.0")
		req.Header.Set("X-Aegis-Event-ID", evt.ID)
		req.Header.Set("X-Aegis-Timestamp", ts)
		req.Header.Set("X-Aegis-Signature", sig)

		resp, err := d.httpClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			lastStatus = resp.StatusCode
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				breaker.RecordSuccess()
				d.metrics.ObserveWebhook("delivered")
				d.recordDelivered(DeliveryRecord{
					EventID:       evt.ID,
					TransactionID: evt.TransactionID,
					TargetURL:     evt.TargetURL,
					Status:        "delivered",
					HTTPStatus:    resp.StatusCode,
					Attempts:      attempt,
					Signature:     sig,
					Timestamp:     ts,
					DeliveredAt:   time.Now().UTC(),
				})
				d.logger.Info("webhook delivered", "worker", workerID, "event_id", evt.ID, "status", resp.StatusCode, "attempt", attempt)
				return
			}
			lastErr = fmt.Sprintf("http status %d", resp.StatusCode)
		} else {
			lastErr = err.Error()
		}

		breaker.RecordFailure(time.Now().UTC())
		d.metrics.ObserveWebhook("retry")

		if attempt < maxAttempts {
			backoff := time.Duration(100*(1<<(attempt-1)))*time.Millisecond + time.Duration(rand.IntN(75))*time.Millisecond
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				lastErr = ctx.Err().Error()
				attempt = maxAttempts
			case <-timer.C:
			}
		}
	}

	d.metrics.ObserveWebhook("dlq")
	rec := DeliveryRecord{
		EventID:       evt.ID,
		TransactionID: evt.TransactionID,
		TargetURL:     evt.TargetURL,
		Status:        "dlq",
		HTTPStatus:    lastStatus,
		Attempts:      maxAttempts,
		Signature:     lastSig,
		Timestamp:     lastTS,
		LastError:     lastErr,
		DeliveredAt:   time.Now().UTC(),
	}
	d.recordDLQ(rec)
	if d.redisClient != nil {
		if raw, err := json.Marshal(rec); err == nil {
			_ = d.redisClient.LPush(context.Background(), "aegis:webhook:dlq", raw).Err()
			_ = d.redisClient.LTrim(context.Background(), "aegis:webhook:dlq", 0, 99).Err()
		}
	}
	d.logger.Warn("webhook moved to dlq", "event_id", evt.ID, "target", evt.TargetURL, "error", lastErr)
}

func (d *Dispatcher) getBreaker(targetURL string) *CircuitBreaker {
	host := targetURL
	if u, err := url.Parse(targetURL); err == nil && u.Host != "" {
		host = u.Host
	}
	d.breakersMu.Lock()
	defer d.breakersMu.Unlock()
	cb, ok := d.breakers[host]
	if !ok {
		cb = NewCircuitBreaker(3, 15*time.Second)
		d.breakers[host] = cb
	}
	return cb
}

func (d *Dispatcher) recordDelivered(rec DeliveryRecord) {
	d.historyMu.Lock()
	defer d.historyMu.Unlock()
	d.delivered = append([]DeliveryRecord{rec}, d.delivered...)
	if len(d.delivered) > 50 {
		d.delivered = d.delivered[:50]
	}
}

func (d *Dispatcher) recordDLQ(rec DeliveryRecord) {
	d.historyMu.Lock()
	defer d.historyMu.Unlock()
	d.dlq = append([]DeliveryRecord{rec}, d.dlq...)
	if len(d.dlq) > 50 {
		d.dlq = d.dlq[:50]
	}
}
