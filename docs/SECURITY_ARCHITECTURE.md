# Security Architecture

This document maps the PDF's 27 checks + B1–B7 to concrete controls in this repository and to the manual actions only the operator can perform.

## Defense-in-depth layers

```mermaid
flowchart LR
    L1["1. Transport<br/>HTTPS/HSTS, CSP, headers, CORS"] --> L2["2. Edge/Request<br/>body size, strict JSON, CSRF Origin+token, rate limit"]
    L2 --> L3["3. Identity<br/>requireUser / requireAdmin, session verify, RBAC from DB"]
    L3 --> L4["4. Data<br/>parameterized SQL, owner scoping, atomic transactions, scrypt"]
    L4 --> L5["5. Output<br/>escaped text, safe headers, no sensitive columns"]
    L5 --> L6["6. Detect & respond<br/>redacted JSON events, alerts, runbook, tests, CI"]
```

## Control mapping

| Area | PDF checks | Repository control |
|---|---|---|
| Identity & access | 01, 05, 09, 15, 17 | `plantly/security.py`: `require_user`, `require_admin`, scrypt hashing, session store, cookie flags, single-use SHA-256 hashed reset tokens; `tests/test_plantly_auth.py` |
| Secrets & keys | 02, 11, 24, 25 | `scanners/secrets.py` (patterns from pp. 9, 53; public prefixes; `.gitignore`; env fallbacks; full Git history with masked output), `plantly/config.py` (fail-fast, no value printing), `templates.py` (`SECRETS.md` no values) |
| Data & inputs | 03, 06, 07, 10, 18, 19 | `plantly/db.py` (parameterized, owner-scoped), `plantly/security.py` (strict schema, magic-byte upload checks, HMAC webhook verification), `scanners/code.py`, `tests/test_plantly_data.py`, `tests/test_plantly_payments.py` |
| Network & browser | 04, 12, 13, 14, 16 | `plantly/app.py` (header set, exact-origin CORS, CSRF token + Origin check, rate limiting), `scanners/http_probe.py`, `tests/test_plantly_network.py` |
| Deployment & supply chain | 20, 21, 22, 23 | `plantly/app.py` generic errors, `scanners/deps.py`, `scanners/exposed.py`, `scripts/check-exposed.sh`, `.dockerignore`, `.github/workflows/ci.yml`, `.github/dependabot.yml` |
| Monitoring & response | 08, 26, 27 | `log_security_event` with redaction/newline stripping, `SECURITY_RUNBOOK.md` template, `report.py`, pytest suite |
| Bonus | B1–B7 | `scanners/code.py` (SSRF ranges & LLM sinks), `templates.py` (`RESTORE.md`), `docs/MAINTENANCE.md`, `SECURITY_PROMPTS.md` |

## Secret handling policy

- `.env.example` contains placeholders only. `.env`, `.env.*`, `*.db`, `toolkit_state.db` are gitignored.
- No API key, password, token or full secret value is ever logged, stored in the audit DB, or printed by any CLI command. Secret scanner findings mask values to the first 4 characters (PDF p. 53).
- Pre-commit and CI secret scanning are configured (`.pre-commit-config.yaml`, `.github/workflows/ci.yml`) with fallback pure-Python scanning when `gitleaks` is not installed.
- **Rotate first, rewrite history later** if needed (PDF p. 54).

## Manual-only actions (cannot be automated by this repository)

Tracked explicitly in generated `SECURITY_REPORT.md` so they are never falsely reported as passed:

1. Provider dashboard restrictions for publishable keys (allowed domains, scopes).
2. HTTPS redirect / HSTS / TLS configuration at the host, DNS and database provider.
3. SSL Labs and securityheaders.com grades for the live domain.
4. GitHub secret scanning & push protection, Dependabot alert triage.
5. Billing alerts, hard spending caps, per-key limits and SMS country restrictions (B5).
6. SPF, DKIM, DMARC DNS records (B7).
7. MFA/passkeys, team access review, OAuth app review, domain lock (B4).
8. Credential rotation in provider dashboards and confirming old keys return 401/403 (Check 25).
9. Restorable backup verification and `RESTORE.md` execution (B3).
10. Privacy/legal review for GDPR, DPDP Act, CCPA (B6) and breach notification (emergency card).

## Honesty constraints (NFR-001, FR-101)

Automated tests prove only what they test. Check 26 remains a human/AI-assisted review with the exact prompt and report schema supplied; the toolkit never claims a full penetration test was performed.
