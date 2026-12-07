package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime configuration for the AegisPay gateway.
type Config struct {
	Port              string
	Env               string
	DemoMode          bool
	RedisURL          string
	APIKey            string
	WebhookSecret     string
	TokenSecret       string
	RequireHMAC       bool
	HMACSkew          time.Duration
	RateLimitRequests int
	RateLimitWindow   time.Duration
	IdempotencyTTL    time.Duration
	WorkerCount       int
	WebhookQueueSize  int
	WebhookTimeout    time.Duration
	ShutdownTimeout   time.Duration
	PublicBaseURL     string
}

// Load reads configuration from environment variables with safe defaults.
func Load() (Config, error) {
	cfg := Config{
		Port:              getEnv("PORT", getEnv("AEGIS_PORT", "8080")),
		Env:               getEnv("AEGIS_ENV", "development"),
		DemoMode:          getBoolEnv("AEGIS_DEMO_MODE", true),
		RedisURL:          strings.TrimSpace(os.Getenv("REDIS_URL")),
		APIKey:            getEnv("AEGIS_API_KEY", "aegis_demo_key_2026"),
		WebhookSecret:     getEnv("AEGIS_WEBHOOK_SECRET", "whsec_demo_aegispay_secret_key"),
		TokenSecret:       getEnv("AEGIS_TOKEN_SECRET", "toksec_demo_aegispay_hmac_key"),
		RequireHMAC:       getBoolEnv("AEGIS_REQUIRE_HMAC", false),
		HMACSkew:          getDurationEnv("AEGIS_HMAC_SKEW", 5*time.Minute),
		RateLimitRequests: getIntEnv("AEGIS_RATE_LIMIT_REQUESTS", 30),
		RateLimitWindow:   getDurationEnv("AEGIS_RATE_LIMIT_WINDOW", time.Minute),
		IdempotencyTTL:    getDurationEnv("AEGIS_IDEMPOTENCY_TTL", 24*time.Hour),
		WorkerCount:       getIntEnv("AEGIS_WORKER_COUNT", 8),
		WebhookQueueSize:  getIntEnv("AEGIS_WEBHOOK_QUEUE_SIZE", 256),
		WebhookTimeout:    getDurationEnv("AEGIS_WEBHOOK_TIMEOUT", 5*time.Second),
		ShutdownTimeout:   getDurationEnv("AEGIS_SHUTDOWN_TIMEOUT", 15*time.Second),
		PublicBaseURL:     strings.TrimRight(os.Getenv("AEGIS_PUBLIC_BASE_URL"), "/"),
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces invariants on runtime configuration.
func (c Config) Validate() error {
	if c.Port == "" {
		return fmt.Errorf("port must not be empty")
	}
	if c.RateLimitRequests <= 0 {
		return fmt.Errorf("rate limit requests must be positive, got %d", c.RateLimitRequests)
	}
	if c.RateLimitWindow <= 0 {
		return fmt.Errorf("rate limit window must be positive")
	}
	if c.IdempotencyTTL <= 0 {
		return fmt.Errorf("idempotency ttl must be positive")
	}
	if c.WorkerCount <= 0 {
		return fmt.Errorf("worker count must be positive, got %d", c.WorkerCount)
	}
	if c.WebhookQueueSize <= 0 {
		return fmt.Errorf("webhook queue size must be positive, got %d", c.WebhookQueueSize)
	}
	if !c.DemoMode {
		if c.APIKey == "aegis_demo_key_2026" || len(c.APIKey) < 16 {
			return fmt.Errorf("AEGIS_API_KEY must be set to a strong key (>=16 chars) when AEGIS_DEMO_MODE=false")
		}
		if c.WebhookSecret == "whsec_demo_aegispay_secret_key" || len(c.WebhookSecret) < 16 {
			return fmt.Errorf("AEGIS_WEBHOOK_SECRET must be set to a strong secret (>=16 chars) when AEGIS_DEMO_MODE=false")
		}
	}
	return nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getBoolEnv(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getIntEnv(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getDurationEnv(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}
