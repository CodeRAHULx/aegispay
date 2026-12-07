package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/CodeRAHULx/aegispay/internal/config"
	"github.com/CodeRAHULx/aegispay/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// NewRouter builds the complete Go 1.22+ ServeMux with middleware chains.
func NewRouter(cfg config.Config, h *Handler, metrics *telemetry.Metrics, logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()

	// Public observability & interactive UI endpoints
	mux.HandleFunc("GET /{$}", h.ServePlayground)
	mux.HandleFunc("GET /docs", h.ServeDocs)
	mux.HandleFunc("GET /openapi.json", h.ServeOpenAPI)
	mux.HandleFunc("GET /healthz", h.Healthz)
	mux.HandleFunc("GET /readyz", h.Readyz)
	mux.Handle("GET /metrics", promhttp.HandlerFor(metrics.Registry, promhttp.HandlerOpts{}))

	// Built-in signed webhook sink for live end-to-end verification
	mux.HandleFunc("POST /demo/webhook-sink", h.DemoWebhookSinkPost)
	mux.HandleFunc("GET /demo/webhook-sink", h.DemoWebhookSinkList)

	// Authenticated API endpoints
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("POST /v1/payments/authorize", h.AuthorizePayment)
	apiMux.HandleFunc("GET /v1/payments", h.ListPayments)
	apiMux.HandleFunc("GET /v1/webhooks/deliveries", h.ListWebhookDeliveries)
	apiMux.HandleFunc("GET /v1/stats", h.Stats)

	mux.Handle("/v1/", withAPIAuth(cfg, apiMux))

	return withRequestID(withRecovery(logger, withObservability(logger, metrics, mux)))
}
