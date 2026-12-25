# Pre-Launch Security Checklist (27 checks)

AI Application Security Assessment Toolkit · source trace: PDF pp. 2, 5–60. Tick a box only when every 'Done when' criterion is true.
Track progress locally with `prelaunch-security mark <id> done --note "..."`.

First hour (Priority Eight): 02 → 11 → 24 → 25 → 03 → 01 → 09 → 19

## IDENTITY & ACCESS

| Done | # | Check | Severity | Time | Evidence / notes |
|---|---|---|---|---|---|
| [ ] | 01 | Set up proper authentication | CRITICAL | 20-40 MIN | |
| [ ] | 05 | Hash passwords | CRITICAL | 15-30 MIN | |
| [ ] | 09 | Lock down my admin routes | CRITICAL | 20-40 MIN | |
| [ ] | 15 | Secure my session cookies | HIGH | 15-25 MIN | |
| [ ] | 17 | Make password-reset links expire | HIGH | 15-30 MIN | |

## SECRETS & KEYS

| Done | # | Check | Severity | Time | Evidence / notes |
|---|---|---|---|---|---|
| [ ] | 02 | Hide API keys | CRITICAL | 15-30 MIN | |
| [ ] | 11 | Check my environment variables | CRITICAL | 15-25 MIN | |
| [ ] | 24 | Scan my Git history for leaked secrets | CRITICAL | 15-30 MIN | |
| [ ] | 25 | Revoke and replace compromised keys | CRITICAL | 20-60 MIN | |

## DATA & INPUTS

| Done | # | Check | Severity | Time | Evidence / notes |
|---|---|---|---|---|---|
| [ ] | 03 | Secure my database | CRITICAL | 30-60 MIN | |
| [ ] | 06 | Validate my forms server-side | HIGH | 20-45 MIN | |
| [ ] | 07 | Protect against XSS | HIGH | 20-40 MIN | |
| [ ] | 10 | Use parameterized queries | CRITICAL | 15-30 MIN | |
| [ ] | 18 | Restrict file upload types and sizes | HIGH | 20-45 MIN | |
| [ ] | 19 | Verify prices and payments | CRITICAL | 30-60 MIN | |

## NETWORK & BROWSER

| Done | # | Check | Severity | Time | Evidence / notes |
|---|---|---|---|---|---|
| [ ] | 04 | Enforce HTTPS | HIGH | 10-20 MIN | |
| [ ] | 12 | Add rate limiting | HIGH | 20-40 MIN | |
| [ ] | 13 | Restrict my CORS settings | MEDIUM | 10-20 MIN | |
| [ ] | 14 | Add security headers | MEDIUM | 20-45 MIN | |
| [ ] | 16 | Add CSRF protection | HIGH | 15-30 MIN | |

## DEPLOYMENT & SUPPLY CHAIN

| Done | # | Check | Severity | Time | Evidence / notes |
|---|---|---|---|---|---|
| [ ] | 20 | Disable production debug mode | HIGH | 10-20 MIN | |
| [ ] | 21 | Update vulnerable dependencies | HIGH | 20-60 MIN | |
| [ ] | 22 | Remove unused packages | MEDIUM | 15-30 MIN | |
| [ ] | 23 | Check for exposed files | CRITICAL | 10-20 MIN | |

## MONITORING & RESPONSE

| Done | # | Check | Severity | Time | Evidence / notes |
|---|---|---|---|---|---|
| [ ] | 08 | Log and monitor suspicious activity | MEDIUM | 20-40 MIN | |
| [ ] | 26 | Run a thorough security review | REVIEW | 45-90 MIN | |
| [ ] | 27 | Test the protections and give me a report | VERIFY | 45-90 MIN | |

## Bonus checks

| Done | ID | Check | Severity | Evidence / notes |
|---|---|---|---|---|
| [ ] | B1 | Secure your AI features | HIGH | |
| [ ] | B2 | Block SSRF in URL-fetching features | HIGH | |
| [ ] | B3 | Backups you can actually restore | HIGH | |
| [ ] | B4 | Lock down your own accounts | CRITICAL | |
| [ ] | B5 | Spending caps and abuse alarms | HIGH | |
| [ ] | B6 | Privacy and data minimisation | MEDIUM | |
| [ ] | B7 | Protect your email domain | MEDIUM | |

## Report quality (PDF p. 66)

- Every check listed, including N/A ones.
- Evidence for every 'Passed': a test name or a command.
- Specific next steps for open items.
- A clear list of what you must do manually.

Push back if you see:
- 'Everything looks secure!' with no evidence.
- Tests that were deleted or weakened to pass.
- Findings with no file, line or endpoint.
- Critical items quietly marked 'N/A'.
