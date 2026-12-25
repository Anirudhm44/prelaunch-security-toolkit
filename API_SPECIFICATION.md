# API Specification

## 1. Plantly reference application HTTP API

Base URL (local default): `http://127.0.0.1:8765`. All requests must use HTTPS in deployment; in local lab HTTP is permitted for testability while `Secure` cookies are still emitted when `PLANTLY_SECURE_COOKIE=1` (default on; test client can disable only in explicit local dev config). Error responses follow `{"error": {"code": "...", "message": "...", "request_id": "..."}}` with a generic message and no stack traces, paths or SQL (`FR-073`).

### Public endpoints

| Method & path | Request | Response | Protections |
|---|---|---|---|
| `GET /` | – | 200 minimal HTML page (escaped rendering demo) | Security headers, CSP |
| `GET /api/products` | – | `{"products": [{"id","sku","name","price_cents"}]}` | Headers, no secret data |
| `GET /api/health` | – | `{"status":"ok"}` (no versions/env/secrets) | FR-043, FR-072 |
| `POST /api/auth/signup` | `{"email","password"}` | 201 `{"user":{"id","email","role"}}` + session cookie | Strict validation, scrypt, generic errors, rate limit, CSRF Origin/token |
| `POST /api/auth/login` | `{"email","password"}` | 200 `{"user":...}` + session cookie + `X-CSRF-Token` | Generic errors, rate limit 5/min IP+email, session regeneration |
| `POST /api/auth/reset/request` | `{"email"}` | 200 identical message for all emails | 3/hr email + 10/hr IP, CSPRNG token hashed |
| `POST /api/auth/reset/confirm` | `{"token","new_password"}` | 200 or 400 | Single-use, 15-min expiry, supersede on new request, revoke sessions |
| `POST /api/auth/logout` | – | 200 | Server-side session destruction, CSRF |

### Authenticated user endpoints (`requireUser()`)

| Method & path | Request | Response | Protections |
|---|---|---|---|
| `GET /api/me` | – | `{"user":{"id","email","role"}}` | 401 signed out; no `password_hash` |
| `GET /api/plants` | – | `{"plants":[...]}` scoped to session user | 401; owner-scoped SQL |
| `POST /api/plants` | `{"name","species"}` | 201 `{"plant":...}` | Strict schema; `owner_id` from session; CSRF |
| `GET /api/plants/<id>` | – | `{"plant":...}` or 404 | IDOR: owner-scoped query (403/404 for other user's ID) |
| `PATCH /api/plants/<id>` | `{"name"?,"species"?}` | 200 | Strict schema; owner-scoped |
| `DELETE /api/plants/<id>` | – | 200 | Owner-scoped |
| `POST /api/uploads` | multipart or `{"filename","content_b64"}` | 201 `{"id","content_type"}` | Magic bytes, size cap, UUID name, no `../`, no HTML/SVG |
| `GET /api/uploads/<id>` | – | binary with `nosniff` | Owner-scoped |
| `POST /api/checkout` | `{"product_id","quantity","coupon"?}` | 201 `{"order":...}` | Server-computed price in cents; reject client `price`; atomic coupon; qty ≥1 |
| `GET /api/orders/<id>` | – | `{"order":...}` | Owner-scoped |
| `GET /api/checkout/success?order_id=...` | – | 200 `{"status":"pending_payment"}` | Never unlocks entitlement (FR-069) |

### Admin endpoints (`requireAdmin()`)

| Method & path | Protections |
|---|---|
| `GET /api/admin/users` | 401 signed out, 403 non-admin, role from DB, admin action logged |
| `GET /api/admin/security-events` | 401/403, redacted structured events |

### Webhook endpoint (CSRF-exempt, signature-verified)

| Method & path | Request | Protections |
|---|---|---|
| `POST /api/webhooks/payment` | Raw JSON body + `X-Payment-Signature: sha256=<hex>` + `X-Payment-Timestamp` | HMAC over `timestamp + "." + raw_body` using `PLANTLY_WEBHOOK_SECRET`, constant-time compare, replay window, raw body verified before JSON parse, `webhook_events` idempotency, amount/currency check, transactional entitlement (`FR-069`) |

### Global response headers

`Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store` on authenticated/personal responses, and exact-origin CORS allowlist only (no `Access-Control-Allow-Origin` for unknown origins). `X-Powered-By` absent.

## 2. Toolkit CLI interface (engineering recommendation)

| Command | Purpose |
|---|---|
| `prelaunch-security list [--area AREA] [--severity SEV]` | List checks with severity & area |
| `prelaunch-security priority` | Priority Eight + 10 red flags |
| `prelaunch-security show <id>` | Full check card (meaning, failure, self-check, done-when, watch-outs) |
| `prelaunch-security prompt <id>` | Plain-text prompt ready to paste with Project Context |
| `prelaunch-security prompts [--out SECURITY_PROMPTS.md]` | Export all 36 prompts |
| `prelaunch-security context [--out ...]` | Generate Project Context template |
| `prelaunch-security init [--dir .]` | Generate named templates (CHECKLIST, SECRETS, RUNBOOK, REVIEW, REPORT, RESTORE, CLAUDE.md.example) and init SQLite |
| `prelaunch-security map [--out SECURITY_MAP.md]` | Generate SECURITY_MAP.md skeleton |
| `prelaunch-security mark <id> <status> [--note TEXT]` | Persist checklist status in SQLite |
| `prelaunch-security audit [--path .] [--url URL] [--json]` | Run static + live probes; persist findings |
| `prelaunch-security report [--out SECURITY_REPORT.md]` | Generate evidence-backed report |
| `prelaunch-security check-exposed <domain>` | Wrapper for Check 23 path probe |
| `prelaunch-security serve-plantly [--port 8765] [--vulnerable]` | Launch reference Plantly app |
