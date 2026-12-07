package httpapi

import (
	"fmt"
	"net/http"
)

func (h *Handler) ServeOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(openAPISpec))
}

func (h *Handler) ServeDocs(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(swaggerUIHTML))
}

func (h *Handler) ServePlayground(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	apiKeyHint := ""
	if h.cfg.DemoMode {
		apiKeyHint = h.cfg.APIKey
	}
	_, _ = fmt.Fprintf(w, playgroundHTML, apiKeyHint)
}

const openAPISpec = `{
  "openapi": "3.0.3",
  "info": {
    "title": "AegisPay — Cloud-Native Payment Security & Idempotency Gateway",
    "version": "1.0.0",
    "description": "Layered Go payment security gateway featuring Redis Lua sliding-window rate limiting, distributed idempotency locks, Luhn + HMAC-SHA256 PAN tokenization, velocity fraud scoring, and signed async webhook delivery."
  },
  "servers": [{ "url": "/" }],
  "components": {
    "securitySchemes": {
      "ApiKeyAuth": {
        "type": "apiKey",
        "in": "header",
        "name": "X-API-Key"
      }
    }
  },
  "paths": {
    "/v1/payments/authorize": {
      "post": {
        "summary": "Authorize payment through all 6 security layers",
        "security": [{ "ApiKeyAuth": [] }],
        "parameters": [
          { "name": "Idempotency-Key", "in": "header", "required": false, "schema": { "type": "string" } }
        ],
        "requestBody": {
          "required": true,
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "required": ["merchant_id", "amount_cents", "currency", "card_number"],
                "properties": {
                  "merchant_id": { "type": "string", "example": "merch_acme_01" },
                  "amount_cents": { "type": "integer", "example": 4990 },
                  "currency": { "type": "string", "example": "USD" },
                  "card_number": { "type": "string", "example": "4242424242424242" },
                  "card_country": { "type": "string", "example": "US" },
                  "ip_country": { "type": "string", "example": "US" }
                }
              }
            }
          }
        },
        "responses": {
          "200": { "description": "Authorized or Challenged payment with security layer trace" },
          "403": { "description": "Blocked by fraud guard" },
          "409": { "description": "Idempotency conflict or in-progress" },
          "429": { "description": "Distributed rate limit exceeded" }
        }
      }
    },
    "/v1/payments": {
      "get": {
        "summary": "List recent sanitized payment evaluations",
        "security": [{ "ApiKeyAuth": [] }],
        "responses": { "200": { "description": "Recent payments" } }
      }
    },
    "/v1/webhooks/deliveries": {
      "get": {
        "summary": "Inspect async webhook deliveries and Dead Letter Queue",
        "security": [{ "ApiKeyAuth": [] }],
        "responses": { "200": { "description": "Delivery and DLQ logs" } }
      }
    },
    "/v1/stats": {
      "get": {
        "summary": "Runtime gateway metrics snapshot",
        "security": [{ "ApiKeyAuth": [] }],
        "responses": { "200": { "description": "Gateway stats" } }
      }
    },
    "/healthz": { "get": { "summary": "Liveness probe", "responses": { "200": { "description": "OK" } } } },
    "/readyz": { "get": { "summary": "Readiness probe (pings Redis when enabled)", "responses": { "200": { "description": "Ready" } } } }
  }
}`

const swaggerUIHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>AegisPay API Docs</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css" />
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    SwaggerUIBundle({ url: '/openapi.json', dom_id: '#swagger-ui' });
  </script>
</body>
</html>`

const playgroundHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>AegisPay — Payment Security & Idempotency Gateway</title>
  <style>
    :root { color-scheme: dark; --bg: #0b1020; --card: #131a2e; --border: #253052; --accent: #38bdf8; --ok: #34d399; --warn: #fbbf24; --err: #f87171; --text: #e2e8f0; --muted: #94a3b8; }
    * { box-sizing: border-box; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); padding: 24px; line-height: 1.5; }
    .wrap { max-width: 1100px; margin: 0 auto; }
    h1 { margin: 0 0 6px; font-size: 1.65rem; }
    .sub { color: var(--muted); margin-bottom: 20px; }
    .links a { color: var(--accent); margin-right: 16px; text-decoration: none; font-weight: 600; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-top: 18px; }
    @media (max-width: 860px) { .grid { grid-template-columns: 1fr; } }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .btns { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }
    button { background: #1d4ed8; color: #fff; border: 0; border-radius: 7px; padding: 9px 13px; cursor: pointer; font-weight: 600; font-size: 0.88rem; }
    button.secondary { background: #1e293b; border: 1px solid var(--border); }
    button.danger { background: #b91c1c; }
    input, textarea { width: 100%%; background: #090d1a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-family: ui-monospace, monospace; font-size: 0.85rem; margin-bottom: 10px; }
    label { display: block; font-size: 0.8rem; color: var(--muted); margin-bottom: 4px; }
    pre { background: #090d1a; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow: auto; max-height: 360px; font-size: 0.8rem; margin: 0; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; background: #1e293b; color: var(--accent); }
  </style>
</head>
<body>
<div class="wrap">
  <h1>AegisPay <span class="badge">Go + Redis + K8s Security Gateway</span></h1>
  <div class="sub">Interactive live verifier for layered payment security: Auth, Redis Lua Rate Limiting, Distributed Idempotency, PAN Tokenization, Velocity Fraud Guard, and HMAC-SHA256 Signed Webhooks.</div>
  <div class="links">
    <a href="/docs" target="_blank">Swagger / OpenAPI Docs</a>
    <a href="/metrics" target="_blank">Prometheus /metrics</a>
    <a href="/healthz" target="_blank">/healthz</a>
    <a href="/readyz" target="_blank">/readyz</a>
  </div>

  <div class="grid">
    <div class="card">
      <h3>1. Test Security Pipeline</h3>
      <label>X-API-Key</label>
      <input id="apiKey" value="%s" placeholder="Enter X-API-Key" />
      <label>Idempotency-Key</label>
      <input id="idemKey" value="idem-demo-001" />
      <label>Request JSON</label>
      <textarea id="payload" rows="7">{
  "merchant_id": "merch_acme_01",
  "amount_cents": 4990,
  "currency": "USD",
  "card_number": "4242424242424242",
  "card_country": "US",
  "ip_country": "US"
}</textarea>
      <div class="btns">
        <button onclick="sendAuth()">Authorize Payment</button>
        <button class="secondary" onclick="testIdempotency()">Replay Same Key (2x)</button>
        <button class="secondary" onclick="testFraud()">Trigger Fraud Block</button>
        <button class="danger" onclick="testBurst()">Trigger 429 Rate Limit</button>
      </div>
      <div id="statusLine" class="sub" style="margin:6px 0 8px">Ready.</div>
      <pre id="respOut">{}</pre>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h3 style="margin:0 0 10px;">2. Live Signed Webhook Sink &amp; Stats</h3>
        <button class="secondary" onclick="refreshInspector()">Refresh</button>
      </div>
      <label>Gateway Runtime Counters (/v1/stats)</label>
      <pre id="statsOut" style="max-height:130px;margin-bottom:12px;">Loading...</pre>
      <label>Verified HMAC-SHA256 Webhook Events (/demo/webhook-sink)</label>
      <pre id="sinkOut" style="max-height:260px;">No webhooks received yet.</pre>
    </div>
  </div>
</div>
<script>
async function callAuthorize(idemKey, bodyText) {
  const apiKey = document.getElementById('apiKey').value.trim();
  const headers = { 'Content-Type': 'application/json', 'X-API-Key': apiKey };
  if (idemKey) headers['Idempotency-Key'] = idemKey;
  const res = await fetch('/v1/payments/authorize', { method: 'POST', headers, body: bodyText });
  const text = await res.text();
  let formatted = text;
  try { formatted = JSON.stringify(JSON.parse(text), null, 2); } catch {}
  document.getElementById('statusLine').textContent =
    'HTTP ' + res.status + ' | X-Idempotency-Replay=' + (res.headers.get('X-Idempotency-Replay') || 'n/a') +
    ' | X-RateLimit-Remaining=' + (res.headers.get('X-RateLimit-Remaining') || 'n/a');
  document.getElementById('respOut').textContent = formatted;
  setTimeout(refreshInspector, 350);
  return res;
}
function sendAuth() {
  callAuthorize(document.getElementById('idemKey').value.trim(), document.getElementById('payload').value);
}
async function testIdempotency() {
  const key = 'idem-replay-' + Date.now();
  document.getElementById('idemKey').value = key;
  await callAuthorize(key, document.getElementById('payload').value);
  await callAuthorize(key, document.getElementById('payload').value);
}
function testFraud() {
  const highRisk = JSON.stringify({
    merchant_id: "merch_acme_01",
    amount_cents: 950000,
    currency: "USD",
    card_number: "4242424242424242",
    card_country: "US",
    ip_country: "NG"
  }, null, 2);
  document.getElementById('payload').value = highRisk;
  const key = 'idem-fraud-' + Date.now();
  document.getElementById('idemKey').value = key;
  callAuthorize(key, highRisk);
}
async function testBurst() {
  for (let i = 0; i < 35; i++) {
    const res = await callAuthorize('burst-' + Date.now() + '-' + i, document.getElementById('payload').value);
    if (res.status === 429) break;
  }
}
async function refreshInspector() {
  const apiKey = document.getElementById('apiKey').value.trim();
  const [statsRes, sinkRes] = await Promise.all([
    fetch('/v1/stats', { headers: { 'X-API-Key': apiKey } }),
    fetch('/demo/webhook-sink')
  ]);
  if (statsRes.ok) {
    document.getElementById('statsOut').textContent = JSON.stringify(await statsRes.json(), null, 2);
  }
  if (sinkRes.ok) {
    document.getElementById('sinkOut').textContent = JSON.stringify(await sinkRes.json(), null, 2);
  }
}
refreshInspector();
</script>
</body>
</html>`
