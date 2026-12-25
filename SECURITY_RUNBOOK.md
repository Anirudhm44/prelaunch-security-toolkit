# SECURITY_RUNBOOK.md

Generated from Check 08 (PDF pp. 21–22).

## Where logs live
- Service and retention:
- Who can access logs:

## Search one user's activity
```sh
# Replace USER_ID with an opaque internal ID, never an email or password
grep '"user_id":USER_ID' PATH_TO_LOGS
```

## What each alert means & first three actions
| Alert | Meaning | First 3 actions |
|---|---|---|
| >10 failed logins / 5 min | Brute force or credential stuffing | 1. Check IP/user in logs. 2. Rate-limit or block source. 3. Force reset if login succeeded. |
| Spike in 401 / 403 / 429 | Enumeration or unauthorized access attempts | 1. Identify endpoints. 2. Verify server-side auth & limits. 3. Preserve evidence. |
| Spike in 5xx | Outage, abuse, or error-based probing | 1. Inspect server logs by request ID. 2. Confirm no stack trace leaked. 3. Patch root cause. |
| New admin / role change | Privilege escalation | 1. Verify legitimacy with owner. 2. Revoke unauthorized role. 3. Revoke sessions. |
| Webhook signature failure | Forged webhook or misconfigured secret | 1. Do not fulfil order. 2. Compare raw body & secret version. 3. Rotate secret if leaked. |

## Response checklist
1. Stay calm; preserve logs, users and repository.
2. Follow the emergency card in `SECURITY_PROMPTS.md` (INCIDENT, PDF p. 64).
3. Rotate exposed keys per Check 25 before rewriting any Git history (Check 24).
