# Production-Safe AI Action Gateway

A lightweight, standard-library-only Go service that sits between an AI agent and
side-effecting tools. It enforces a tool allowlist, risk-based approval for
high-value actions, prompt-injection checks, per-minute rate limiting, a daily
refund budget, idempotency, and structured JSON audit logging.

## Architecture

- `policy.go` — policy constants, tool allowlist, and payload injection checks.
- `main.go` — HTTP server, `Gateway` state guarded by a `sync.Mutex`, handlers,
  idempotency cache, rate limiter, budget accounting, and JSON audit logging.
- `main_test.go` / `policy_test.go` — unit and handler tests.

Every request holds the gateway mutex while evaluating policy, checking/updating
the idempotency map, pending approvals, rate window, and daily budget, then
records an audit entry and emits it as a JSON line.

### Endpoints

| Method | Path             | Description                                              |
|--------|------------------|----------------------------------------------------------|
| POST   | `/v1/actions`    | Submit an action `{idempotency_key, tool, amount, user, payload}` |
| POST   | `/approve/{id}`  | Approve and execute a `pending_approval` action           |
| GET    | `/healthz`       | Liveness probe                                            |
| GET    | `/audit`         | Recent in-memory audit log entries                        |

### Policy Rules

- Tools limited to `refund`, `send_email`, `delete_data`; others return `403`.
- `refund` with `amount > 1000` returns `202 pending_approval` and is stored
  without executing until approved.
- Any action with `amount > 10000` is blocked (`403`).
- Payloads containing prompt-injection phrases or unbalanced `<script>` tags are
  rejected (`400`).
- Per-user rate limit of 10 requests/minute (`429`), daily refund budget of 5000
  (`403`).
- Duplicate `idempotency_key` values return the original cached response.

## Run locally

```bash
go mod init safe-action-gateway
gofmt -w .
go test -v ./...
go run .
```

The server listens on `:8080` (override with the `PORT` environment variable).

## Run with Docker

```bash
docker compose up --build
```

## Example request

```bash
curl -s -X POST http://localhost:8080/v1/actions \
  -H 'Content-Type: application/json' \
  -d '{"idempotency_key":"req-1","tool":"refund","amount":1500,"user":"alice","payload":"customer request"}'
```
