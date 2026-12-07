package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/CodeRAHULx/aegispay/internal/config"
	"github.com/CodeRAHULx/aegispay/internal/security"
	"github.com/CodeRAHULx/aegispay/internal/telemetry"
)

type ctxKey string

const (
	ctxRequestIDKey ctxKey = "request_id"
	ctxAuthTraceKey ctxKey = "auth_trace"
)

func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxRequestIDKey).(string); ok {
		return v
	}
	return ""
}

func AuthTraceFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxAuthTraceKey).(string); ok {
		return v
	}
	return "api_key"
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += n
	return n, err
}

func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if reqID == "" {
			var b [8]byte
			_, _ = rand.Read(b[:])
			reqID = "req_" + hex.EncodeToString(b[:])
		}
		w.Header().Set("X-Request-ID", reqID)
		ctx := context.WithValue(r.Context(), ctxRequestIDKey, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func withRecovery(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("http handler panic recovered",
					"panic", rec,
					"request_id", RequestIDFromContext(r.Context()),
					"path", r.URL.Path,
				)
				writeJSONError(w, http.StatusInternalServerError, "internal_error", "unexpected server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func withObservability(logger *slog.Logger, metrics *telemetry.Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		dur := time.Since(start)
		metrics.IncRequest(r.Method, r.URL.Path, strconv.Itoa(rec.status), dur.Seconds())

		logger.Info("http_request",
			"request_id", RequestIDFromContext(r.Context()),
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", dur.Milliseconds(),
			"bytes", rec.bytes,
			"remote_ip", clientIP(r),
		)
	})
}

func withAPIAuth(cfg config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided := strings.TrimSpace(r.Header.Get("X-API-Key"))
		if provided == "" {
			authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
				provided = strings.TrimSpace(authHeader[7:])
			}
		}

		if len(provided) != len(cfg.APIKey) || subtle.ConstantTimeCompare([]byte(provided), []byte(cfg.APIKey)) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing API key (provide X-API-Key header)")
			return
		}

		authTrace := "api_key_verified"
		sig := strings.TrimSpace(r.Header.Get("X-Aegis-Signature"))
		ts := strings.TrimSpace(r.Header.Get("X-Aegis-Timestamp"))

		if cfg.RequireHMAC || sig != "" || ts != "" {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid_body", "unable to read request body")
				return
			}
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(body))

			if err := security.VerifyPayload(cfg.WebhookSecret, ts, sig, body, time.Now().UTC(), cfg.HMACSkew); err != nil {
				writeJSONError(w, http.StatusUnauthorized, "invalid_signature", err.Error())
				return
			}
			authTrace = "api_key_and_hmac_sha256_verified"
		}

		ctx := context.WithValue(r.Context(), ctxAuthTraceKey, authTrace)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
			return strings.TrimSpace(parts[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
	})
}
