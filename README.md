# AegisPay — Cloud-Native Payment Security, Idempotency & Fraud-Guard Gateway

A production-oriented Go backend gateway implementing **6 layered payment security defenses** with **atomic Redis Lua scripts**, **bounded goroutine worker pools**, **HMAC-SHA256 webhook signing**, **Prometheus observability**, and **Kubernetes / AWS / Railway deployment manifests**.

## Security Layers Architecture

```mermaid
flowchart LR
    Client["Client / Merchant"] --> L1["1. API Key & HMAC-SHA256 Auth"]
    L1 --> L2["2. Redis Lua Sliding-Window Rate Limiter"]
    L2 --> L3["3. Distributed Idempotency Lock (SET NX + SHA-256)"]
    L3 --> L4["4. Luhn Check & HMAC PAN Tokenization"]
    L4 --> L5["5. Redis Velocity & Anomaly Fraud Scorer"]
    L5 --> L6["6. Bounded Worker Pool + Circuit Breaker Webhooks"]
    L6 --> Sink["Target Webhook / Built-in /demo/webhook-sink"]
    L6 -. "Retries Exhausted" .-> DLQ["Dead Letter Queue (DLQ)"]
```

## Key Engineering Highlights

- **Go Concurrency & Safety:** Pure Go 1.26 `net/http` `ServeMux`, composable middleware, `log/slog` structured JSON logging, bounded webhook worker pool, `signal.NotifyContext` graceful shutdown, and `-race` verified concurrency.
- **Atomic Distributed Redis Primitives:**
  - **Sliding-Window Rate Limiter** (`internal/ratelimit`): Single-roundtrip Redis Lua script (`ZREMRANGEBYSCORE` + `ZCARD` + `ZADD` + `PEXPIRE`) preventing multi-replica race conditions.
  - **Distributed Idempotency** (`internal/idempotency`): `SET NX` processing locks + SHA-256 request body digest (`409 Conflict` on mismatched payload reuse, `X-Idempotency-Replay: true` on safe retries).
  - **Velocity Fraud Guard** (`internal/fraud`): Atomic Redis Lua velocity tracking per tokenized card & client IP combined with amount and geo-mismatch heuristics (`ALLOW` / `CHALLENGE` / `BLOCK`).
- **Payment Cryptography & PII Protection** (`internal/security`):
  - Luhn mod-10 validation + deterministic HMAC-SHA256 PAN tokenization (`tok_...`); raw PANs are never logged or persisted.
  - Constant-time HMAC-SHA256 payload signing and verification (`crypto/subtle.ConstantTimeCompare`) with replay-window timestamp checks.
- **Resilient Async Webhook Engine** (`internal/webhook`):
  - Per-host Circuit Breaker (`closed` / `open` / `half_open`), exponential backoff with jitter, Redis Streams audit trail, and Dead Letter Queue (DLQ).
- **Zero-Frontend Live Verifier:**
  - Embedded interactive **Security Pipeline Playground** at `/`
  - Embedded **Swagger / OpenAPI UI** at `/docs` (`/openapi.json`)
  - Built-in signed **Webhook Sink** at `/demo/webhook-sink`
  - **Prometheus** `/metrics`, Kubernetes `/healthz` and `/readyz` probes

## Quick Start (Local)

```bash
# Run standalone (in-memory stores for instant local testing)
go run ./cmd/gateway

# Or run full stack with Redis + Prometheus
docker compose up --build
```

Open **http://localhost:8080/** for the interactive playground or **http://localhost:8080/docs** for Swagger UI.

## Verify Tests & Benchmarks

```bash
go vet ./...
go test -race ./...
go test -bench=. -benchmem ./internal/security ./internal/ratelimit
```

## Deployment

- **Railway / Render / Fly.io:** Configured out of the box via `Dockerfile` and `railway.toml` (`PORT` auto-detected). Add a Redis plugin and set `REDIS_URL`.
- **Kubernetes:** Production manifests in `deploy/k8s/` (`Deployment`, `Service`, `ConfigMap`, `Secret`, `HPA`, `PodDisruptionBudget`, `NetworkPolicy`, `Redis`):
  ```bash
  kubectl apply -k deploy/k8s
  ```
- **AWS (EC2 Free Tier / App Runner):** See [`deploy/aws/DEPLOY_AWS.md`](deploy/aws/DEPLOY_AWS.md).
