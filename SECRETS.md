# SECRETS.md

Generated from Check 25 (PDF pp. 55–56). **Names and metadata only — NEVER secret values.**

| Variable name | Purpose | Owner | Where stored (env/platform) | Last rotated | Rotation runbook |
|---|---|---|---|---|---|
| `PLANTLY_SECRET_KEY` | Session / CSRF signing key (server only) | [owner] | [host env per environment] | [date] | Check 25 step 3 |
| `PLANTLY_WEBHOOK_SECRET` | Payment webhook HMAC verification (server only) | [owner] | [host env per environment] | [date] | Check 25 step 3 |

## Rotation order (Check 25)
1. Create a new least-privilege key in the provider dashboard.
2. Update every host environment / CI secret / local `.env` and redeploy.
3. Confirm the app works with the new key.
4. Revoke the old key.
5. Confirm the old key now fails with 401/403 and check provider usage logs.
6. Note side effects: rotating a session secret logs everyone out; rotating a DB password requires updating all services; rotating a webhook secret requires updating the provider endpoint config.

Never paste live secrets into chat or commit `.env`.
