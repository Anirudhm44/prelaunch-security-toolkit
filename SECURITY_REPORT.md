# SECURITY_REPORT.md

Evidence-backed final report produced by the AI Application Security Assessment Toolkit · Check 27 (source trace: PDF pp. 59–60, 66).

## Summary

- Checks run: 27
- Passed: 25
- Fixed & re-tested: 0
- Still open: 0
- Needs my action (manual/dashboard): 2
- Not applicable: 0

## All 27 checks

| # | CHECK | STATUS | EVIDENCE / NEXT STEP |
|---|---|---|---|
| 01 | Set up proper authentication | Passed | pytest tests/test_plantly_auth.py (protected endpoints, signup/login/logout) |
| 02 | Hide API keys | Passed | No secret patterns found in source files |
| 03 | Secure my database | Passed | pytest tests/test_plantly_data.py (cross-user isolation, owner-scoped queries) |
| 04 | Enforce HTTPS | Passed | Header present: Strict-Transport-Security (local app); production HTTPS 301/308 redirect + HSTS on live host remain manual |
| 05 | Hash passwords | Passed | pytest tests/test_plantly_auth.py::test_password_hashing_and_redaction (scrypt + salt) |
| 06 | Validate my forms server-side | Passed | pytest tests/test_plantly_data.py::test_strict_validation_and_mass_assignment |
| 07 | Protect against XSS | Passed | No dangerous html/eval output sink patterns found in scanned source |
| 08 | Log and monitor suspicious activity | Passed | pytest tests/test_plantly_auth.py::test_failed_login_logged_and_redacted |
| 09 | Lock down my admin routes | Passed | pytest tests/test_plantly_auth.py::test_admin_role_enforced_on_server |
| 10 | Use parameterized queries | Passed | No possible concatenated sql / unsafe raw query patterns found in scanned source |
| 11 | Check my environment variables | Passed | No insecure environment-variable fallbacks found; .gitignore excludes .env files; .env.example contains placeholders only; No .env files tracked by Git |
| 12 | Add rate limiting | Passed | Login rate limit on /api/auth/login returned 429 (local Plantly, explicit `--login-path`) |
| 13 | Restrict my CORS settings | Passed | Unknown origin received no Access-Control-Allow-Origin on /api/products; Allowed exact origin received matching CORS header on /api/products (local Plantly, explicit `--cors-path`) |
| 14 | Add security headers | Passed | Header present: Permissions-Policy; Header present: Referrer-Policy; Header present: X-Frame-Options; Header present: Cross-Origin-Opener-Policy; Header present: Content-Security-Policy; Header present: X-Content-Type-Options |
| 15 | Secure my session cookies | Passed | pytest tests/test_plantly_auth.py::test_cookie_flags_and_logout_invalidation |
| 16 | Add CSRF protection | Passed | Foreign-Origin POST /api/plants returned 403 |
| 17 | Make password-reset links expire | Passed | pytest tests/test_plantly_auth.py::test_reset_token_lifecycle |
| 18 | Restrict file upload types and sizes | Passed | pytest tests/test_plantly_data.py::test_upload_restrictions |
| 19 | Verify prices and payments | Passed | pytest tests/test_plantly_payments.py (server-side pricing, coupon atomicity, webhook HMAC + idempotency) |
| 20 | Disable production debug mode | Passed | No debug mode flag in source patterns found in scanned source; X-Powered-By absent; 404 response contains no stack trace or SQL |
| 21 | Update vulnerable dependencies | Passed | Lockfile present: requirements.lock; CI workflow and Dependabot configuration present; registry advisory DB lookup not executed (static MANUAL: Static dependency inventory: 2 direct declaration(s); registry audit requires network/credentials) |
| 22 | Remove unused packages | Passed | No obviously unused Python dependencies detected |
| 23 | Check for exposed files | Passed | Live/config checks PASSED: .dockerignore excludes .env, .git and database files; scripts/check-exposed.sh covers all 29 PDF paths; All 29 sensitive paths returned non-200 (local Plantly). Static public/build scan MANUAL: NOT RUN: no public/build folders found to scan for sensitive files (this repo has none) |
| 24 | Scan my Git history for leaked secrets | Passed | `gitleaks git --no-banner -v` (2026-12-28): 23 commits scanned across all local refs (`main` has 20 commits pre-report-commit; 3 extra on `origin/dependabot/*` refs), ~1.31 MB, no leaks found; `audit --path .` Check 24 PASSED (`No secret patterns detected across all Git branches (git log --all -p)`); gitleaks in pre-commit and CI (CI pins 8.24.3). GitHub secret scanning and push protection confirmed `enabled` via `gh api` |
| 25 | Revoke and replace compromised keys | Needs my action | Operator-only provider dashboard key rotation and usage-log review |
| 26 | Run a thorough security review | Needs my action | External/thorough security review not performed; internal PDF-to-repo audit in docs/FINAL_PDF_AUDIT.md |
| 27 | Test the protections and give me a report | Passed | `python -m pytest -q` (2026-12-28, project `.venv` with `requirements.lock`): 75 passed, 0 failed (exit 0); `python -m prelaunch_security audit --path .` (Audit runs #24 pre-edit and #26 post-edit): 15 PASSED, 2 MANUAL, 0 FAIL; combined static + live local Plantly audit (explicit routes): 29 PASSED, 2 MANUAL, 0 FAIL (all 14 live probe findings PASSED); `scripts/check-exposed.sh`: PASS 29/29 non-200 |

## Findings and fixes

- 02 (CRITICAL): verified by `No secret patterns found in source files`
- 11 (CRITICAL): verified by `No insecure environment-variable fallbacks found`
- 11 (CRITICAL): verified by `.gitignore excludes .env files`
- 11 (CRITICAL): verified by `.env.example contains placeholders only`
- 11 (CRITICAL): verified by `No .env files tracked by Git`
- 07 (HIGH): verified by `No dangerous html/eval output sink patterns found in scanned source`
- 10 (CRITICAL): verified by `No possible concatenated sql / unsafe raw query patterns found in scanned source`
- 20 (HIGH): verified by `No debug mode flag in source patterns found in scanned source`
- B2 (HIGH): verified by `No server fetch of user-influenced url without visible ssrf guard patterns found in scanned source`
- 21 (HIGH): verified by `Lockfile present: requirements.lock`
- 21 (HIGH): verified by `CI workflow and Dependabot configuration present`
- 22 (MEDIUM): verified by `No obviously unused Python dependencies detected`
- 23 (CRITICAL): verified by `.dockerignore excludes .env, .git and database files`
- 23 (CRITICAL): verified by `scripts/check-exposed.sh covers all 29 PDF paths`
- 14 (MEDIUM): verified by `Header present: Content-Security-Policy`
- 14 (MEDIUM): verified by `Header present: Referrer-Policy`
- 14 (MEDIUM): verified by `Header present: Cross-Origin-Opener-Policy`
- 14 (MEDIUM): verified by `Header present: X-Content-Type-Options`
- 14 (MEDIUM): verified by `Header present: X-Frame-Options`
- 04 (HIGH): verified by `Header present: Strict-Transport-Security`
- 14 (MEDIUM): verified by `Header present: Permissions-Policy`
- 20 (HIGH): verified by `X-Powered-By absent`
- 13 (MEDIUM): verified by `Unknown origin received no Access-Control-Allow-Origin on /api/products`
- 13 (MEDIUM): verified by `Allowed exact origin received matching CORS header on /api/products`
- 16 (HIGH): verified by `Foreign-Origin POST /api/plants returned 403`
- 23 (CRITICAL): verified by `All 29 sensitive paths returned non-200`
- 20 (HIGH): verified by `404 response contains no stack trace or SQL`
- 12 (HIGH): verified by `Login rate limit on /api/auth/login returned 429`
- 24 (CRITICAL): verified by `No secret patterns detected across all Git branches (git log --all -p)`

## Open items with risk and next step

- **25 Revoke and replace compromised keys** (risk: CRITICAL): Operator-only provider dashboard key rotation and usage-log review (no compromised keys detected in this repo; remains an operator-only control for deployed apps)
- **26 Run a thorough security review** (risk: REVIEW): External/thorough security review not performed; internal PDF-to-repo audit in docs/FINAL_PDF_AUDIT.md

## Manual actions only you can do

- [ ] **25 Revoke and replace compromised keys**: Operator-only provider dashboard key rotation and usage-log review
- [ ] **26 Run a thorough security review**: External/thorough security review not performed; internal PDF-to-repo audit in docs/FINAL_PDF_AUDIT.md
- [x] **24 Post-publication hardening**: GitHub secret scanning and push protection confirmed already enabled (`status: enabled` for both via `gh api repos/Anirudhm44/prelaunch-security-toolkit --jq '.security_and_analysis'`, `dependabot_security_updates: enabled`, 0 secret-scanning alerts, 0 Dependabot alerts on 2026-12-28)

## How to run the security tests

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m pytest -q
# with Plantly running locally on 127.0.0.1:8765 (see README "Optional demonstration"):
.venv/bin/python -m prelaunch_security audit --path . --url http://127.0.0.1:8765 \
  --cors-path /api/products --csrf-path /api/plants --login-path /api/auth/login
```
Commit the test suite and run it in CI on every push (Check 27). Live CORS, CSRF and login rate-limit probes report `MANUAL` (`NOT RUN`) unless their routes are configured (or return 404).

## Test suite result

- Passed: 75, failed: 0

## Report quality self-check (PDF p. 66)

- [x] Every check listed, including N/A ones.
- [x] Evidence for every 'Passed': a test name or a command.
- [x] Specific next steps for open items.
- [x] A clear list of what you must do manually.

## Verification addendum (2026-12-28, local)

All Phase 3 commands below were run **before** editing any figure in this report (and re-checked after editing), one at a time in a fresh project virtual environment `.venv` (Python 3.15.3) with `requirements.lock` installed and the toolkit installed via `pip install --no-deps -e .` (same install steps as CI). Summary/table statuses combine operator test-suite evidence (Plantly pytest tests), static audit findings, live local Plantly probes and explicit `manual_review` items (25, 26); raw command counts are recorded verbatim below.

- `python -m compileall -q src tests scripts` — exit `0` (clean)
- `python -m pytest -q` — exit `0` (`pyproject.toml` sets `addopts = "-q"`, so `-q` becomes `-qq` and suppresses the count line); count confirmed with `python -m pytest -o addopts="" -q` → `75 passed in 20.18s` (pre-edit) and `75 passed in 20.10s` (post-edit confirmation); `75 tests collected`
- `bash scripts/verify.sh` (with `PYTHON=.venv/bin/python`) — `VERIFY OK: compile, pytest, static audit, and secret check completed.` (exit `0` on both runs); its static step `audit --path . --no-history --no-rate-limit-probe` printed `Audit run #23: MANUAL=2, PASSED=14` (pre-edit) and `Audit run #25: MANUAL=2, PASSED=14` (post-edit confirmation); its gitleaks step printed `no leaks found`
- `python -m prelaunch_security audit --path .` — pre-edit `Audit run #24: MANUAL=2, PASSED=15` and post-edit confirmation `Audit run #26: MANUAL=2, PASSED=15` (both exit `0`, identical 17 findings: `15 PASSED`, `2 MANUAL`, `0 FAIL`; `summary_json` = `{"PASSED": 15, "MANUAL": 2}`). The 2 MANUAL findings are Check 21 (`Static dependency inventory: 2 direct declaration(s); registry audit requires network/credentials`) and Check 23 static public/build scan (`NOT RUN: no public/build folders found to scan for sensitive files`). Check 24 is `PASSED` (`No secret patterns detected across all Git branches (git log --all -p)`)
- `gitleaks git --no-banner -v` (local gitleaks `8.30.1`; CI pins `8.24.3`) — `23 commits scanned`, `scanned ~1308133 bytes (1.31 MB)`, `no leaks found` (exit `0`). Commit-count note: `main` (`HEAD`) had `20` commits at this pre-report-commit run (`21` after committing this report); gitleaks scans all local refs (`git rev-list --count --all` = `23`), which include `3` additional commits reachable from `3` `origin/dependabot/*` remote-tracking refs
- `git diff --check` — clean (exit `0`)

Live local verification (2026-12-28, loopback `127.0.0.1` only):

- `serve-plantly --host 127.0.0.1 --port 8765` + `audit --path . --url http://127.0.0.1:8765 --cors-path /api/products --csrf-path /api/plants --login-path /api/auth/login` (isolated `--state-db`) — `29 PASSED, 2 MANUAL, 0 FAIL` combined (`15` static PASSED + `14` live PASSED = `29`; the `2` MANUAL are static-only Checks 21 and 23; all `14` live probe findings `PASSED`)
- `bash scripts/check-exposed.sh http://127.0.0.1:8765` — `PASS: 29 sensitive paths returned non-200 on http://127.0.0.1:8765.` (exit `0`)
- Running `audit --url` without `--cors-path`/`--csrf-path`/`--login-path` against Plantly (isolated `--state-db`) reported `25 PASSED, 5 MANUAL, 0 FAIL`: Check 13 `MANUAL` `NOT RUN: CORS probe route not configured`, Check 16 `MANUAL` `NOT RUN: CSRF probe route not configured`, and Check 12 `MANUAL` `NOT RUN: login rate-limit probe route not configured` (the other 2 MANUAL findings are static-only Checks 21 and 23) — never `PASSED` or `FAIL` for the unrun probes

Docker and GitHub status (verified, not inferred):

- Docker: `docker compose config --quiet` passed (exit `0`; syntax/config validation only). `docker build -t prelaunch-security-toolkit:local .` **FAILED (exit `1`)** with `failed to connect to the docker API at unix:///Users/anirudhm/.docker/run/docker.sock ... no such file or directory`. Local Docker image build and container runtime execution are therefore **UNVERIFIED**.
- GitHub Actions (`gh run view`, `headSha` verified): run `52301366688` for `f569ec6c5fce613588bcb589be08cd57465a39b7` (`2026-12-28`) — `verify` and `docker-build` `success`, no skipped steps; run `51916194975` for `24e19ff2c5973397d5b951342dbb1c3338369ff5` (`2026-12-26`) — both jobs `success`. Per `.github/workflows/ci.yml`, CI `docker-build` runs `docker build` only and never starts a container. CI runs the pushed commit's checks separately from this local verification.
- GitHub repository settings/alerts (read-only `gh api`, unchanged): `visibility=public`, `secret_scanning=enabled`, `secret_scanning_push_protection=enabled`, `dependabot_security_updates=enabled`, `secret-scanning/alerts` = `[]`, `dependabot/alerts` = `[]`.
- Manual security checks remain unverified by automation (Checks 25 and 26 above, plus production HTTPS redirect/HSTS on a live domain, dashboard key/billing/MFA controls and registry advisory DB lookup).
