# PDF Coverage Matrix

Maps every page / logical section of the supplied PDF (67 pages) to a concrete repository destination. Status values: `Completed`, `Implemented`, `Verified`, `Documented`, `Blocked`, `Not implemented (documented)`.

| PDF reference | Content identified | Repository destination | Status |
|---|---|---|---|
| Page 1 (Cover) | Toolkit identity, metrics, featured areas, prompt card preview | `README.md`, `docs/PROJECT_DEFINITION.md` | Completed |
| Page 2 (Contents) | 27-check index with severity, section navigation | `docs/CHECKS_REFERENCE.md`, `data/checks.json`, `SECURITY_PROMPTS.md` | Completed |
| Page 3 (Start here) | 4-step workflow, check card anatomy, prompting tips, honest note | `docs/USER_FLOWS.md`, `docs/PRD.md`, `docs/ARCHITECTURE.md` | Completed |
| Page 4 (First hour) | Priority Eight, 10 red flags, live-app caution | `docs/CHECKS_REFERENCE.md`, `src/prelaunch_security/cli.py` (`priority`), `docs/USER_FLOWS.md` | Implemented |
| Page 5 (Checklist) | Printable 27-check grouped checklist | `CHECKLIST.md`, `src/prelaunch_security/templates.py` | Implemented |
| Page 6 (Prompt 00) | Project Context block; `SECURITY_MAP.md` generation spec | `SECURITY_PROMPTS.md`, `docs/CHECKS_REFERENCE.md`, `src/prelaunch_security/templates.py`, `src/prelaunch_security/cli.py` (`map`) | Implemented |
| Page 7 (Check 01) | Server-side authentication, `requireUser()`, curl 401/403 verification | `SECURITY_PROMPTS.md`, `docs/CHECKS_REFERENCE.md`, `src/prelaunch_security/plantly/security.py`, `tests/test_plantly_auth.py` | Verified |
| Page 8 (Check 01) | Server-side authentication, `requireUser()`, curl 401/403 verification | `SECURITY_PROMPTS.md`, `docs/CHECKS_REFERENCE.md`, `src/prelaunch_security/plantly/security.py`, `tests/test_plantly_auth.py` | Verified |
| Page 9 (Check 02) | Secret key discovery, build scan, server-only proxy, publishable restrictions | `scanners/secrets.py`, `SECURITY_PROMPTS.md`, `tests/test_scanners.py` | Verified |
| Page 10 (Check 02) | Secret key discovery, build scan, server-only proxy, publishable restrictions | `scanners/secrets.py`, `SECURITY_PROMPTS.md`, `tests/test_scanners.py` | Verified |
| Page 11 (Check 03) | RLS/ownership/IDOR, DB least privilege, two-user isolation proof | `plantly/db.py`, `docs/DATABASE_DESIGN.md`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 12 (Check 03) | RLS/ownership/IDOR, DB least privilege, two-user isolation proof | `plantly/db.py`, `docs/DATABASE_DESIGN.md`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 13 (Check 04) | HTTPS redirect, HSTS, mixed content, TLS | `scanners/http_probe.py`, `plantly/app.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 14 (Check 04) | HTTPS redirect, HSTS, mixed content, TLS | `scanners/http_probe.py`, `plantly/app.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 15 (Check 05) | Argon2id/scrypt/bcrypt hashing, log redaction, hash migration, NIST policy | `plantly/security.py`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 16 (Check 05) | Argon2id/scrypt/bcrypt hashing, log redaction, hash migration, NIST policy | `plantly/security.py`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 17 (Check 06) | Strict server-side validation, mass-assignment defense | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 18 (Check 06) | Strict server-side validation, mass-assignment defense | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 19 (Check 07) | XSS sinks, output encoding, URL schemes, AI output sanitization | `scanners/code.py`, `plantly/app.py`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 20 (Check 07) | XSS sinks, output encoding, URL schemes, AI output sanitization | `scanners/code.py`, `plantly/app.py`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 21 (Check 08) | Structured security logging, redaction, alert thresholds, `SECURITY_RUNBOOK.md` | `plantly/security.py`, `templates.py`, `docs/SECURITY_ARCHITECTURE.md`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 22 (Check 08) | Structured security logging, redaction, alert thresholds, `SECURITY_RUNBOOK.md` | `plantly/security.py`, `templates.py`, `docs/SECURITY_ARCHITECTURE.md`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 23 (Check 09) | Server-side admin role checks, trusted role source, internal route protection | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 24 (Check 09) | Server-side admin role checks, trusted role source, internal route protection | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 25 (Check 10) | Parameterized queries, ORM raw escapes, allowlisted identifiers, NoSQL/command injection | `plantly/db.py`, `scanners/code.py`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 26 (Check 10) | Parameterized queries, ORM raw escapes, allowlisted identifiers, NoSQL/command injection | `plantly/db.py`, `scanners/code.py`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 27 (Check 11) | Env var inventory, public prefixes, `.gitignore`, fail-fast config, `SECRETS.md` | `scanners/secrets.py`, `plantly/config.py`, `.env.example`, `templates.py`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 28 (Check 11) | Env var inventory, public prefixes, `.gitignore`, fail-fast config, `SECRETS.md` | `scanners/secrets.py`, `plantly/config.py`, `.env.example`, `templates.py`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 29 (Check 12) | Rate limits table, shared store, 429 + Retry-After, spending caps | `plantly/security.py`, `plantly/app.py`, `scanners/http_probe.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 30 (Check 12) | Rate limits table, shared store, 429 + Retry-After, spending caps | `plantly/security.py`, `plantly/app.py`, `scanners/http_probe.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 31 (Check 13) | Exact-origin CORS allowlist, no wildcard/reflection | `plantly/app.py`, `scanners/http_probe.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 32 (Check 13) | Exact-origin CORS allowlist, no wildcard/reflection | `plantly/app.py`, `scanners/http_probe.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 33 (Check 14) | Security headers & CSP baseline, report-only rollout | `plantly/app.py`, `scanners/http_probe.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 34 (Check 14) | Security headers & CSP baseline, report-only rollout | `plantly/app.py`, `scanners/http_probe.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 35 (Check 15) | Cookie flags, session lifecycle, logout invalidation | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 36 (Check 15) | Cookie flags, session lifecycle, logout invalidation | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 37 (Check 16) | CSRF tokens + Origin checks, JSON content-type, re-auth | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 38 (Check 16) | CSRF tokens + Origin checks, JSON content-type, re-auth | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 39 (Check 17) | Reset token CSPRNG/hash/expiry/single-use, `APP_URL`, no enumeration | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 40 (Check 17) | Reset token CSPRNG/hash/expiry/single-use, `APP_URL`, no enumeration | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_auth.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 41 (Check 18) | Magic-byte + size upload checks, UUID names, serving headers, EXIF stripping | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 42 (Check 18) | Magic-byte + size upload checks, UUID names, serving headers, EXIF stripping | `plantly/security.py`, `plantly/app.py`, `tests/test_plantly_data.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 43 (Check 19) | Server-side pricing, webhook HMAC raw body + idempotency, atomic coupons | `plantly/app.py`, `plantly/security.py`, `plantly/db.py`, `tests/test_plantly_payments.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 44 (Check 19) | Server-side pricing, webhook HMAC raw body + idempotency, atomic coupons | `plantly/app.py`, `plantly/security.py`, `plantly/db.py`, `tests/test_plantly_payments.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 45 (Check 20) | Production debug off, generic errors + request ID, no source maps/docs | `plantly/app.py`, `scanners/code.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 46 (Check 20) | Production debug off, generic errors + request ID, no source maps/docs | `plantly/app.py`, `scanners/code.py`, `tests/test_plantly_network.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 47 (Check 21) | Dependency audit, slopsquatting check, lockfile, Dependabot | `scanners/deps.py`, `.github/dependabot.yml`, `.github/workflows/ci.yml`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 48 (Check 21) | Dependency audit, slopsquatting check, lockfile, Dependabot | `scanners/deps.py`, `.github/dependabot.yml`, `.github/workflows/ci.yml`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 49 (Check 22) | Unused dependencies & dead routes, dev/prod split | `scanners/deps.py`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 50 (Check 22) | Unused dependencies & dead routes, dev/prod split | `scanners/deps.py`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 51 (Check 23) | Exposed-file path list, `scripts/check-exposed.sh`, dockerignore | `scripts/check-exposed.sh`, `scanners/exposed.py`, `scanners/http_probe.py`, `.dockerignore`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 52 (Check 23) | Exposed-file path list, `scripts/check-exposed.sh`, dockerignore | `scripts/check-exposed.sh`, `scanners/exposed.py`, `scanners/http_probe.py`, `.dockerignore`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 53 (Check 24) | Full Git history secret scan, pre-commit & CI prevention, rotate-before-purge | `scanners/secrets.py`, `.pre-commit-config.yaml`, `.github/workflows/ci.yml`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 54 (Check 24) | Full Git history secret scan, pre-commit & CI prevention, rotate-before-purge | `scanners/secrets.py`, `.pre-commit-config.yaml`, `.github/workflows/ci.yml`, `tests/test_scanners.py`, `SECURITY_PROMPTS.md` | Verified |
| Page 55 (Check 25) | Credential inventory, blast-radius order, per-key rotation runbook, `SECRETS.md` | `templates.py`, `docs/SECURITY_ARCHITECTURE.md`, `docs/CHECKS_REFERENCE.md`, `SECURITY_PROMPTS.md` | Documented (live provider dashboards require operator action) |
| Page 56 (Check 25) | Credential inventory, blast-radius order, per-key rotation runbook, `SECRETS.md` | `templates.py`, `docs/SECURITY_ARCHITECTURE.md`, `docs/CHECKS_REFERENCE.md`, `SECURITY_PROMPTS.md` | Documented (live provider dashboards require operator action) |
| Page 57 (Check 26) | 11-area attack-surface review, `SECURITY_REVIEW.md` schema | `SECURITY_PROMPTS.md`, `templates.py`, `docs/CHECKS_REFERENCE.md`, `docs/SECURITY_ARCHITECTURE.md` | Implemented (template + prompt; human/AI review guidance) |
| Page 58 (Check 26) | 11-area attack-surface review, `SECURITY_REVIEW.md` schema | `SECURITY_PROMPTS.md`, `templates.py`, `docs/CHECKS_REFERENCE.md`, `docs/SECURITY_ARCHITECTURE.md` | Implemented (template + prompt; human/AI review guidance) |
| Page 59 (Check 27) | "Try to break it" test matrix, fix & re-test, `SECURITY_REPORT.md` schema | `src/prelaunch_security/report.py`, `tests/`, `.github/workflows/ci.yml`, `docs/ACCEPTANCE_CRITERIA.md`, `SECURITY_PROMPTS.md` | Verified |
| Page 60 (Check 27) | "Try to break it" test matrix, fix & re-test, `SECURITY_REPORT.md` schema | `src/prelaunch_security/report.py`, `tests/`, `.github/workflows/ci.yml`, `docs/ACCEPTANCE_CRITERIA.md`, `SECURITY_PROMPTS.md` | Verified |
| Page 61 (B1, B2) | AI feature security prompt; SSRF address ranges & redirect checks | `SECURITY_PROMPTS.md`, `docs/CHECKS_REFERENCE.md`, `scanners/code.py` | Implemented / Documented |
| Page 62 (B3–B5) | Backups/`RESTORE.md`, owner account MFA, spending caps & alarms | `templates.py`, `docs/MAINTENANCE.md`, `SECURITY_PROMPTS.md` | Implemented / Documented |
| Page 63 (B6, B7) | Privacy & data minimisation; SPF/DKIM/DMARC | `SECURITY_PROMPTS.md`, `docs/CHECKS_REFERENCE.md` | Documented |
| Page 64 (Emergency card) | 8-step incident response, leaked-key rule, incident prompt | `SECURITY_PROMPTS.md`, `docs/USER_FLOWS.md`, `docs/SECURITY_ARCHITECTURE.md` | Documented |
| Page 65 (After launch) | Feature→checks matrix, maintenance cadence, `CLAUDE.md` rules | `docs/MAINTENANCE.md`, `CLAUDE.md.example`, `.github/workflows/ci.yml`, `.pre-commit-config.yaml` | Implemented |
| Page 66 (Final report) | Illustrative report shape, report quality do/don't | `src/prelaunch_security/report.py`, `docs/ACCEPTANCE_CRITERIA.md`, `docs/CHECKS_REFERENCE.md` | Verified |
| Page 67 (Glossary) | 20 security terms in plain English | `docs/GLOSSARY.md` | Completed |

## Coverage notes

- All 36 copy-paste prompts (00, 01–27, B1–B7, incident response) are preserved in `SECURITY_PROMPTS.md` and machine-indexed in `data/checks.json`.
- Dashboard-only items (provider billing caps, DNS SPF/DKIM/DMARC, hosting HSTS/redirect config, GitHub secret scanning, MFA on owner accounts, key revocation in third-party dashboards) cannot be automated from this repository. They are preserved verbatim in intent inside `SECURITY_PROMPTS.md`, `docs/CHECKS_REFERENCE.md`, and `docs/MAINTENANCE.md`, and surfaced as explicit manual actions in generated `SECURITY_REPORT.md`.
- The source PDF is not included as a repository asset because redistribution authorization is not established.
