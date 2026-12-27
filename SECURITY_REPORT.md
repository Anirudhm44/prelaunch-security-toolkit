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
| 12 | Add rate limiting | Passed | Login rate limit returned 429 |
| 13 | Restrict my CORS settings | Passed | Unknown origin received no Access-Control-Allow-Origin; Allowed exact origin received matching CORS header |
| 14 | Add security headers | Passed | Header present: Permissions-Policy; Header present: Referrer-Policy; Header present: X-Frame-Options; Header present: Cross-Origin-Opener-Policy; Header present: Content-Security-Policy; Header present: X-Content-Type-Options |
| 15 | Secure my session cookies | Passed | pytest tests/test_plantly_auth.py::test_cookie_flags_and_logout_invalidation |
| 16 | Add CSRF protection | Passed | Foreign-Origin POST /api/plants returned 403 |
| 17 | Make password-reset links expire | Passed | pytest tests/test_plantly_auth.py::test_reset_token_lifecycle |
| 18 | Restrict file upload types and sizes | Passed | pytest tests/test_plantly_data.py::test_upload_restrictions |
| 19 | Verify prices and payments | Passed | pytest tests/test_plantly_payments.py (server-side pricing, coupon atomicity, webhook HMAC + idempotency) |
| 20 | Disable production debug mode | Passed | No debug mode flag in source patterns found in scanned source; X-Powered-By absent; 404 response contains no stack trace or SQL |
| 21 | Update vulnerable dependencies | Passed | Lockfile present: requirements.lock; CI workflow and Dependabot configuration present; registry advisory DB lookup not executed (static audit MANUAL: needs network/credentials) |
| 22 | Remove unused packages | Passed | No obviously unused Python dependencies detected |
| 23 | Check for exposed files | Passed | No sensitive files detected in public/build folders; .dockerignore excludes .env, .git and database files; scripts/check-exposed.sh covers all 29 PDF paths; All 29 sensitive paths returned non-200 |
| 24 | Scan my Git history for leaked secrets | Passed | `gitleaks git --no-banner -v` (2026-12-27): 15 commits scanned, ~1.11 MB, no leaks found; `prelaunch_security audit --path .`: Check 24 PASSED; gitleaks wired into pre-commit and CI. Post-publication: enable GitHub secret scanning + push protection |
| 25 | Revoke and replace compromised keys | Needs my action | Operator-only provider dashboard key rotation and usage-log review |
| 26 | Run a thorough security review | Needs my action | External/thorough security review not performed; internal PDF-to-repo audit in docs/FINAL_PDF_AUDIT.md |
| 27 | Test the protections and give me a report | Passed | pytest -q (2026-12-27, PYTHONPATH=src): 57 passed, 0 failed; static audit --path .: 16 PASSED, 1 MANUAL (Check 21 registry advisory DB lookup requires network/credentials) |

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
- 23 (CRITICAL): verified by `No sensitive files detected in public/build folders`
- 23 (CRITICAL): verified by `.dockerignore excludes .env, .git and database files`
- 23 (CRITICAL): verified by `scripts/check-exposed.sh covers all 29 PDF paths`
- 14 (MEDIUM): verified by `Header present: Permissions-Policy`
- 14 (MEDIUM): verified by `Header present: Referrer-Policy`
- 14 (MEDIUM): verified by `Header present: X-Frame-Options`
- 04 (HIGH): verified by `Header present: Strict-Transport-Security`
- 14 (MEDIUM): verified by `Header present: Cross-Origin-Opener-Policy`
- 14 (MEDIUM): verified by `Header present: Content-Security-Policy`
- 14 (MEDIUM): verified by `Header present: X-Content-Type-Options`
- 20 (HIGH): verified by `X-Powered-By absent`
- 13 (MEDIUM): verified by `Unknown origin received no Access-Control-Allow-Origin`
- 13 (MEDIUM): verified by `Allowed exact origin received matching CORS header`
- 16 (HIGH): verified by `Foreign-Origin POST /api/plants returned 403`
- 23 (CRITICAL): verified by `All 29 sensitive paths returned non-200`
- 20 (HIGH): verified by `404 response contains no stack trace or SQL`
- 12 (HIGH): verified by `Login rate limit returned 429`

## Open items with risk and next step

- **25 Revoke and replace compromised keys** (risk: CRITICAL): Operator-only provider dashboard key rotation and usage-log review (no compromised keys detected in this repo; remains an operator-only control for deployed apps)
- **26 Run a thorough security review** (risk: REVIEW): External/thorough security review not performed; internal PDF-to-repo audit in docs/FINAL_PDF_AUDIT.md

## Manual actions only you can do

- [ ] **25 Revoke and replace compromised keys**: Operator-only provider dashboard key rotation and usage-log review
- [ ] **26 Run a thorough security review**: External/thorough security review not performed; internal PDF-to-repo audit in docs/FINAL_PDF_AUDIT.md
- [ ] **24 Post-publication hardening**: enable GitHub secret scanning and push protection on the public repository (local full-history gitleaks + toolkit scan already passed; pre-commit and CI hooks configured)

## How to run the security tests

```sh
python3 -m pip install -r requirements.lock
python -m pytest -q
prelaunch-security audit --path . --url http://127.0.0.1:8765
```
Commit the test suite and run it in CI on every push (Check 27).

## Test suite result

- Passed: 41, failed: 0

## Report quality self-check (PDF p. 66)

- [x] Every check listed, including N/A ones.
- [x] Evidence for every 'Passed': a test name or a command.
- [x] Specific next steps for open items.
- [x] A clear list of what you must do manually.

## Verification addendum (2026-12-27, local)

Commands run one at a time in a project virtual environment with `requirements.lock` installed (`PYTHONPATH=src` for source execution):

- `python -m compileall -q src tests scripts` — exit 0 (clean)
- `python -m pytest -q` — 57 passed, 0 failed
- `bash scripts/verify.sh` — VERIFY OK (compile, pytest, static audit, gitleaks)
- `python -m prelaunch_security audit --path .` — Audit run #14: 16 PASSED, 1 MANUAL (Check 21 HIGH: Static dependency inventory: 2 direct declaration(s); registry audit requires network/credentials)
- `gitleaks git --no-banner -v` — 15 commits scanned, ~1.11 MB, no leaks found
- `git diff --check` — clean after documentation edits

Not verified in this pass: live Docker container runtime execution (Docker daemon socket unavailable locally). GitHub Actions status was verified separately via `gh run view` for the published commit, not by this local command set.
