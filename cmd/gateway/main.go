package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/CodeRAHULx/aegispay/internal/config"
	"github.com/CodeRAHULx/aegispay/internal/fraud"
	"github.com/CodeRAHULx/aegispay/internal/httpapi"
	"github.com/CodeRAHULx/aegispay/internal/idempotency"
	"github.com/CodeRAHULx/aegispay/internal/ratelimit"
	"github.com/CodeRAHULx/aegispay/internal/telemetry"
	"github.com/CodeRAHULx/aegispay/internal/webhook"
	"github.com/redis/go-redis/v9"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var (
		redisClient     *redis.Client
		limiter         ratelimit.Limiter
		idemStore       idempotency.Store
		velocityTracker fraud.VelocityTracker
	)

	if cfg.RedisURL != "" {
		opts, err := redis.ParseURL(cfg.RedisURL)
		if err != nil {
			logger.Error("invalid REDIS_URL", "error", err)
			os.Exit(1)
		}
		redisClient = redis.NewClient(opts)
		pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := redisClient.Ping(pingCtx).Err(); err != nil {
			cancel()
			logger.Error("failed to connect to Redis", "error", err)
			os.Exit(1)
		}
		cancel()

		limiter = ratelimit.NewRedisLimiter(redisClient, cfg.RateLimitRequests, cfg.RateLimitWindow)
		idemStore = idempotency.NewRedisStore(redisClient, cfg.IdempotencyTTL)
		velocityTracker = fraud.NewRedisVelocityTracker(redisClient, 5*time.Minute)
		logger.Info("connected to Redis distributed backend")
	} else {
		limiter = ratelimit.NewMemoryLimiter(cfg.RateLimitRequests, cfg.RateLimitWindow)
		idemStore = idempotency.NewMemoryStore(cfg.IdempotencyTTL)
		velocityTracker = fraud.NewMemoryVelocityTracker(5 * time.Minute)
		logger.Warn("REDIS_URL not set; running with in-memory stores (configure REDIS_URL for multi-replica mode)")
	}

	metrics := telemetry.New()
	fraudEngine := fraud.NewEngine(velocityTracker)

	dispatcher := webhook.NewDispatcher(
		cfg.WebhookSecret,
		cfg.WorkerCount,
		cfg.WebhookQueueSize,
		cfg.WebhookTimeout,
		redisClient,
		metrics,
		logger,
	)
	dispatcher.Start(ctx)

	handler := httpapi.NewHandler(cfg, limiter, idemStore, fraudEngine, dispatcher, metrics, redisClient, logger)
	router := httpapi.NewRouter(cfg, handler, metrics, logger)

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("aegispay gateway listening", "addr", srv.Addr, "demo_mode", cfg.DemoMode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining connections and webhook workers")
	case err := <-errCh:
		if err != nil {
			logger.Error("http server failed", "error", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("http server forced shutdown", "error", err)
	}
	if err := dispatcher.Shutdown(shutdownCtx); err != nil {
		logger.Error("webhook worker pool shutdown timed out", "error", err)
	}
	if redisClient != nil {
		_ = redisClient.Close()
	}
	logger.Info("aegispay shutdown complete")
}
