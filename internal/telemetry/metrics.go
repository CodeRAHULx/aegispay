package telemetry

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Metrics holds Prometheus collectors and atomic counters exposed via /metrics and /v1/stats.
type Metrics struct {
	Registry *prometheus.Registry

	HTTPRequests      *prometheus.CounterVec
	HTTPDuration      *prometheus.HistogramVec
	RateLimited       prometheus.Counter
	IdempotencyHits   prometheus.Counter
	FraudDecisions    *prometheus.CounterVec
	WebhookDeliveries *prometheus.CounterVec

	totalRequests     atomic.Int64
	totalBlocked      atomic.Int64
	totalRateLimited  atomic.Int64
	totalIdempReplays atomic.Int64
	totalWebhooksOK   atomic.Int64
	totalWebhooksFail atomic.Int64
}

// Snapshot is a JSON-friendly summary of gateway runtime counters.
type Snapshot struct {
	RequestsTotal      int64 `json:"requests_total"`
	BlockedTotal       int64 `json:"blocked_total"`
	RateLimitedTotal   int64 `json:"rate_limited_total"`
	IdempotencyReplays int64 `json:"idempotency_replays_total"`
	WebhooksDelivered  int64 `json:"webhooks_delivered_total"`
	WebhooksFailed     int64 `json:"webhooks_failed_total"`
}

// New creates an isolated Prometheus registry and initializes AegisPay metrics.
func New() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	m := &Metrics{
		Registry: reg,
		HTTPRequests: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "aegispay",
				Name:      "http_requests_total",
				Help:      "Total HTTP requests processed by path, method, and status.",
			},
			[]string{"method", "path", "status"},
		),
		HTTPDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Namespace: "aegispay",
				Name:      "http_request_duration_seconds",
				Help:      "HTTP request latency distribution in seconds.",
				Buckets:   []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0},
			},
			[]string{"method", "path"},
		),
		RateLimited: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "aegispay",
			Name:      "rate_limited_requests_total",
			Help:      "Total requests rejected by the distributed rate limiter.",
		}),
		IdempotencyHits: prometheus.NewCounter(prometheus.CounterOpts{
			Namespace: "aegispay",
			Name:      "idempotency_replays_total",
			Help:      "Total payment authorization requests served from the idempotency cache.",
		}),
		FraudDecisions: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "aegispay",
				Name:      "fraud_decisions_total",
				Help:      "Total fraud engine evaluations grouped by decision.",
			},
			[]string{"decision"},
		),
		WebhookDeliveries: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "aegispay",
				Name:      "webhook_deliveries_total",
				Help:      "Total async webhook delivery attempts grouped by outcome.",
			},
			[]string{"outcome"},
		),
	}

	reg.MustRegister(
		m.HTTPRequests,
		m.HTTPDuration,
		m.RateLimited,
		m.IdempotencyHits,
		m.FraudDecisions,
		m.WebhookDeliveries,
	)
	return m
}

func (m *Metrics) IncRequest(method, path, status string, durationSec float64) {
	m.totalRequests.Add(1)
	m.HTTPRequests.WithLabelValues(method, path, status).Inc()
	m.HTTPDuration.WithLabelValues(method, path).Observe(durationSec)
}

func (m *Metrics) IncRateLimited() {
	m.totalRateLimited.Add(1)
	m.RateLimited.Inc()
}

func (m *Metrics) IncIdempotencyHit() {
	m.totalIdempReplays.Add(1)
	m.IdempotencyHits.Inc()
}

func (m *Metrics) ObserveFraudDecision(decision string) {
	if decision == "BLOCK" {
		m.totalBlocked.Add(1)
	}
	m.FraudDecisions.WithLabelValues(decision).Inc()
}

func (m *Metrics) ObserveWebhook(outcome string) {
	if outcome == "delivered" {
		m.totalWebhooksOK.Add(1)
	} else if outcome == "dlq" || outcome == "failed" {
		m.totalWebhooksFail.Add(1)
	}
	m.WebhookDeliveries.WithLabelValues(outcome).Inc()
}

func (m *Metrics) Snapshot() Snapshot {
	return Snapshot{
		RequestsTotal:      m.totalRequests.Load(),
		BlockedTotal:       m.totalBlocked.Load(),
		RateLimitedTotal:   m.totalRateLimited.Load(),
		IdempotencyReplays: m.totalIdempReplays.Load(),
		WebhooksDelivered:  m.totalWebhooksOK.Load(),
		WebhooksFailed:     m.totalWebhooksFail.Load(),
	}
}
