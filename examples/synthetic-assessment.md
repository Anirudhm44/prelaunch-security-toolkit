# Security Assessment Report

**Product:** AI Application Security Assessment Toolkit · **Created and developed by Anirudh M.**
**Assessment:** #1 Example: Demo App staging assessment (SYNTHETIC) · status: completed
**Generated at:** 2026-12-26T07:08:56+00:00

## Author and maintainer
- Project: AI Application Security Assessment Toolkit
- Created by: [Anirudh M.](https://github.com/Anirudhm44)
- Maintained by: [Anirudh M.](https://github.com/Anirudhm44)
- GitHub: [https://github.com/Anirudhm44](https://github.com/Anirudhm44)
- LinkedIn: [https://www.linkedin.com/in/anirudhm4](https://www.linkedin.com/in/anirudhm4)

## 1. Product and assessment information
- Product: AI Application Security Assessment Toolkit v1.1.0 (Anirudh M.)
- Assessment ID/name: 1 / Example: Demo App staging assessment (SYNTHETIC)
- Assessment status: completed

## 2. Application details
- Application: ExamplePlant (SYNTHETIC)
- Environment: staging

## 3. Assessment scope
- Declared scope: SYNTHETIC EXAMPLE ONLY — https://demo-plant.example.invalid (reserved .invalid domain, no real target)
- Authorization: confirmed by operator
- Operator confirmed authorization for the declared scope.

## 4. Assessment date
- Created: 2026-12-26T07:08:55+00:00
- Last updated: 2026-12-26T07:08:56+00:00

## 5. Security checks performed
- Selected checks: 18
| Check | Title | Severity | Status | Evidence / note |
|---|---|---|---|---|
| B1 | Secure your AI features | HIGH | not_run | - |
| 01 | Set up proper authentication | CRITICAL | passed | SYNTHETIC: example verification log for check 01 |
| 02 | Hide API keys | CRITICAL | passed | SYNTHETIC: example verification log for check 02 |
| 03 | Secure my database | CRITICAL | passed | SYNTHETIC: example verification log for check 03 |
| 07 | Protect against XSS | HIGH | passed | SYNTHETIC: example verification log for check 07 |
| 09 | Lock down my admin routes | CRITICAL | passed | SYNTHETIC: example verification log for check 09 |
| 10 | Use parameterized queries | CRITICAL | passed | SYNTHETIC: example verification log for check 10 |
| 11 | Check my environment variables | CRITICAL | passed | SYNTHETIC: example verification log for check 11 |
| 13 | Restrict my CORS settings | MEDIUM | passed | SYNTHETIC: fixed wildcard CORS to exact allowlist and re-tested |
| 14 | Add security headers | MEDIUM | passed | SYNTHETIC: example verification log for check 14 |
| 19 | Verify prices and payments | CRITICAL | passed | SYNTHETIC: example verification log for check 19 |
| 24 | Scan my Git history for leaked secrets | CRITICAL | passed | SYNTHETIC: example verification log for check 24 |
| 27 | Test the protections and give me a report | VERIFY | passed | SYNTHETIC: example verification log for check 27 |
| 12 | Add rate limiting | HIGH | failed | SYNTHETIC: 20 rapid login requests returned 200 instead of 429 |
| 21 | Update vulnerable dependencies | HIGH | blocked | SYNTHETIC: registry advisory DB lookup requires network/credentials |
| 04 | Enforce HTTPS | HIGH | manual_review | SYNTHETIC: production HTTPS 301/308 redirect and HSTS to be verified on live host |
| 25 | Revoke and replace compromised keys | CRITICAL | manual_review | SYNTHETIC: rotate and restrict provider key in dashboard |
| 26 | Run a thorough security review | REVIEW | manual_review | SYNTHETIC: independent security review not yet performed |

## 6. Passed checks

- 01 Set up proper authentication: SYNTHETIC: example verification log for check 01
- 02 Hide API keys: SYNTHETIC: example verification log for check 02
- 03 Secure my database: SYNTHETIC: example verification log for check 03
- 07 Protect against XSS: SYNTHETIC: example verification log for check 07
- 09 Lock down my admin routes: SYNTHETIC: example verification log for check 09
- 10 Use parameterized queries: SYNTHETIC: example verification log for check 10
- 11 Check my environment variables: SYNTHETIC: example verification log for check 11
- 13 Restrict my CORS settings: SYNTHETIC: fixed wildcard CORS to exact allowlist and re-tested
- 14 Add security headers: SYNTHETIC: example verification log for check 14
- 19 Verify prices and payments: SYNTHETIC: example verification log for check 19
- 24 Scan my Git history for leaked secrets: SYNTHETIC: example verification log for check 24
- 27 Test the protections and give me a report: SYNTHETIC: example verification log for check 27

## 7. Failed checks

- 12 Add rate limiting: SYNTHETIC: 20 rapid login requests returned 200 instead of 429

## 8. Blocked and skipped checks

- 21 Update vulnerable dependencies: SYNTHETIC: registry advisory DB lookup requires network/credentials
- B1 Secure your AI features: not_run

## 9. Manual review items

- 04 Enforce HTTPS: SYNTHETIC: production HTTPS 301/308 redirect and HSTS to be verified on live host
- 25 Revoke and replace compromised keys: SYNTHETIC: rotate and restrict provider key in dashboard
- 26 Run a thorough security review: SYNTHETIC: independent security review not yet performed

## 10. Findings and severity

| ID | Check | Title | Severity | Status | Evidence |
|---|---|---|---|---|---|
| 1 | 12 | SYNTHETIC: Login endpoint lacks per-IP rate limiting | HIGH | open | SYNTHETIC probe: 20 rapid login attempts all accepted |
| 2 | 13 | SYNTHETIC: Wildcard CORS origin on /api/plants | MEDIUM | fixed | SYNTHETIC: Origin https://untrusted.example.invalid previously reflected |
| 3 | 25 | SYNTHETIC: Provider key rotation not confirmed | HIGH | in_progress | SYNTHETIC placeholder: [SYNTHETIC-KEY-NOT-REAL] |

## 11. Evidence references

- E1 [12] SYNTHETIC login rate-limit probe — SYNTHETIC: 20 POST /login requests in 2s -> 20x HTTP 200; expected HTTP 429
- E2 [03] SYNTHETIC auth isolation test — SYNTHETIC: user B cannot read user A records (HTTP 404)

## 12. Remediation recommendations

- Finding #1 (12, HIGH): SYNTHETIC: enforce per-IP and per-account limits, return HTTP 429, and log abuse
- Finding #3 (25, HIGH): SYNTHETIC: rotate key, apply least privilege, set billing cap, revoke prior key

## 13. Outstanding actions

- 04 (manual_review): SYNTHETIC: production HTTPS 301/308 redirect and HSTS to be verified on live host
- 25 (manual_review): SYNTHETIC: rotate and restrict provider key in dashboard
- 26 (manual_review): SYNTHETIC: independent security review not yet performed
- 21 (blocked): SYNTHETIC: registry advisory DB lookup requires network/credentials
- Finding #1 (HIGH, 12): SYNTHETIC: Login endpoint lacks per-IP rate limiting
- Finding #3 (HIGH, 25): SYNTHETIC: Provider key rotation not confirmed

## 14. Overall assessment summary

12 of 18 selected checks passed; 1 failed; 3 require manual review; 3 findings recorded. This report is an evidence snapshot, not a certification or a claim that the application is completely secure.

## 15. Limitations and verification status

Automated scanners are pragmatic heuristics and do not replace code review or penetration testing. Dashboard-only controls (provider key restrictions, HTTPS/HSTS, DNS SPF/DKIM/DMARC, MFA, billing caps, backup restore tests) require operator verification. Only checks with recorded evidence are marked passed. 

Check status counts: passed=12, failed=1, blocked=1, skipped=0, not_run=1, manual_review=3.

---
Created and maintained by [Anirudh M.](https://github.com/Anirudhm44)
GitHub: [https://github.com/Anirudhm44](https://github.com/Anirudhm44)
LinkedIn: [https://www.linkedin.com/in/anirudhm4](https://www.linkedin.com/in/anirudhm4)
