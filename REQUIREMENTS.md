# Requirements

Unique requirement identifiers traceable to the supplied PDF (`Claude.pdf`, 67 pages). **Source** requirements are faithful transformations of the PDF; **Engineering recommendation** requirements are additions that make the toolkit executable and verifiable.

## Functional requirements (PDF-derived)

| ID | Requirement | PDF source | Origin |
|---|---|---|---|
| FR-001 | Toolkit identity & audience: 27 pre-launch checks for AI-built apps with 36 prompts and companion plain-text prompt file | p. 1–3 | Source |
| FR-002 | 27-check severity index (CRITICAL/HIGH/MEDIUM/REVIEW/VERIFY) covering 8 security areas | p. 1–2 | Source |
| FR-003 | Check card anatomy: WHAT THIS MEANS, WHAT GOES WRONG, 2-MINUTE SELF-CHECK, CLAUDE PROMPT, DONE WHEN, WATCH OUT FOR | p. 1, 3 | Source |
| FR-004 | Four-step workflow: checkpoint → context + Prompt 00 → checks 01–25 → review 26 & test/report 27; one check per session | p. 3 | Source |
| FR-005 | Priority Eight for the first hour and 10 drop-everything red flags mapped to check numbers | p. 4 | Source |
| FR-006 | Printable 27-check checklist grouped by area with severity and completion notes | p. 5 | Source |
| FR-007 | Reusable Project Context block (10 fields) pasted above every prompt | p. 6 | Source |
| FR-008 | Prompt 00 generates SECURITY_MAP.md (stack, data, auth, entry points, third parties, env names, risky features, questions, Top 5 concerns) | p. 6 | Source |
| FR-009 | Check 01: server-side authentication on every entry point, not UI/middleware alone | p. 7–8 | Source |
| FR-010 | Verify sessions server-side or JWTs with a library (signature, expiry, issuer, audience); no alg:none; user ID from verified session | p. 7 | Source |
| FR-011 | Reusable requireUser() helper; generic auth errors; session invalidation on logout/password change; OAuth state and redirect allowlist | p. 7–8 | Source |
| FR-012 | Check 02: discover every API key/token/credential that could reach browser or mobile bundle and move secrets server-only | p. 9–10 | Source |
| FR-013 | Classify publishable vs secret keys and flag secrets under public env prefixes | p. 9 | Source |
| FR-014 | Production build secret scan; scoped server proxy routes (no open relay); dashboard restrictions and rotation list | p. 9–10 | Source |
| FR-015 | Check 03: RLS / security rules enabled on every table, collection and bucket; policies for SELECT/INSERT/UPDATE/DELETE with WITH CHECK | p. 11–12 | Source |
| FR-016 | Per-table/collection/bucket read/create/update/delete access matrix (owner/team/admin/public) | p. 11 | Source |
| FR-017 | Database least privilege, no public internet exposure, TLS, automated backups, no sensitive columns in responses | p. 11–12 | Source |
| FR-018 | Two-test-user proof that A cannot read/update/delete B's rows/files; signed-out public-key visitor reads nothing private | p. 12 | Source |
| FR-019 | Check 04: HTTP→HTTPS 301/308 redirect on all domains/subdomains, HSTS header, no mixed content | p. 13–14 | Source |
| FR-020 | Remove hard-coded http:// URLs; enforce TLS on DB, Redis, email and other outgoing connections; Secure cookies | p. 13 | Source |
| FR-021 | HSTS includeSubDomains only when all subdomains serve HTTPS; omit preload by default; proxy trust config | p. 13–14 | Source |
| FR-022 | Check 05: Argon2id (19 MiB, 2 iterations, p=1), scrypt, or bcrypt cost ≥12; constant-time verify | p. 15–16 | Source |
| FR-023 | Enumerate every password handling path; confirm no duplicate storage/forwarding/logging when using an auth provider | p. 15 | Source |
| FR-024 | NIST-style password policy (min 8, allow ≥64 and spaces, no symbol rules), optional HIBP k-anonymity, 72-byte bcrypt limit | p. 15 | Source |
| FR-025 | No password/hash in logs, error reports, emails, responses or localStorage; safe weak-hash migration on login | p. 15–16 | Source |
| FR-026 | Check 06: one validation schema at the start of every input handler; types, ranges, max lengths, enums, formats, integer cents | p. 17–18 | Source |
| FR-027 | Strict unknown-field rejection; copy only allowed fields; server-controlled fields never from client | p. 17 | Source |
| FR-028 | Consistent 400 field-level errors, max request body size, shared client/server schemas; TS types are not runtime validation | p. 17–18 | Source |
| FR-029 | Check 07: eliminate unsanitized output sinks; escaped rendering; URL scheme allowlist (http/https/mailto) | p. 19–20 | Source |
| FR-030 | Sanitize Markdown/rich text/SVG/HTML emails and AI/LLM output treated as untrusted | p. 19 | Source |
| FR-031 | XSS payload tests render as harmless text everywhere, including admin panels | p. 20 | Source |
| FR-032 | Check 08: structured JSON logSecurityEvent for auth, denials, admin, rate-limit, payment/webhook, upload, 5xx; redaction and log-injection stripping | p. 21–22 | Source |
| FR-033 | Alerts for >10 failed logins/5 min, 401/403/429/5xx spikes, new admin/role changes, webhook signature failures | p. 21 | Source |
| FR-034 | SECURITY_RUNBOOK.md with log location, search by user, alert meanings, first three response actions; retention & access control | p. 21–22 | Source |
| FR-035 | Check 09: requireAdmin() server-side on every admin/staff/internal/seed/test/debug route | p. 23–24 | Source |
| FR-036 | Role from trusted DB table/server-only provider metadata; constant-time cron/webhook shared secret; admin MFA guidance | p. 23 | Source |
| FR-037 | No user-editable role sources; unguessable URLs not protection; admin actions logged; seed/debug routes removed in production | p. 23–24 | Source |
| FR-038 | Check 10: parameterized queries/bound parameters for SQL, NoSQL, filter strings and shell commands | p. 25–26 | Source |
| FR-039 | Audit ORM raw escape hatches; allowlist dynamic identifiers (ORDER BY, columns, limit); validate NoSQL input types | p. 25 | Source |
| FR-040 | Injection payloads (' OR '1'='1, '; DROP TABLE users; --, {"$ne": null}) return normal empty/400 responses | p. 25–26 | Source |
| FR-041 | Check 11: env var inventory (name/location/public vs secret), public-prefix audit, .gitignore coverage, startup fail-fast validation | p. 27–28 | Source |
| FR-042 | Remove insecure fallbacks/dev defaults in production; separate dev/prod keys & DBs; signing secrets ≥32 random bytes | p. 27 | Source |
| FR-043 | No secret leakage via /api/config, /api/health, errors, client logs, SSR props, Docker build args or CI logs | p. 27 | Source |
| FR-044 | List every possibly exposed variable for Check 25 rotation; note that host env changes require redeploy | p. 28 | Source |
| FR-045 | Check 12: rate limiting on auth, expensive/paid, UGC and general API endpoints using a shared store (not in-memory on serverless) | p. 29–30 | Source |
| FR-046 | Default limits: login 5/min IP+email, sign-up 5/hr IP, reset 3/hr email + 10/hr IP, OTP 5/code, AI per-user per-min + daily quota, general 100/min | p. 29 | Source |
| FR-047 | 429 + Retry-After, verified client IP (no spoofed X-Forwarded-For), no account enumeration, log hits, provider spending caps | p. 29–30 | Source |
| FR-048 | Check 13: exact-origin CORS allowlist from config; no wildcard, reflection, "null" or loose suffix matching | p. 31–32 | Source |
| FR-049 | Credentials only when needed and never with wildcard; restrict methods/headers; CORS is not authentication | p. 31 | Source |
| FR-050 | Separate CORS configuration review for cloud storage buckets | p. 32 | Source |
| FR-051 | Check 14: CSP baseline + HSTS, nosniff, X-Frame-Options: DENY, Referrer-Policy, Permissions-Policy, COOP; report-only rollout first | p. 33–34 | Source |
| FR-052 | Remove X-Powered-By/server version headers; Cache-Control: no-store on authenticated/personal responses | p. 33 | Source |
| FR-053 | Verify all headers on the live URL; target securityheaders.com grade A or better | p. 34 | Source |
| FR-054 | Check 15: HttpOnly, Secure, SameSite=Lax/Strict, Path=/, narrow Domain, sensible Max-Age on all auth cookies | p. 35–36 | Source |
| FR-055 | Regenerate session on login/privilege change, destroy server-side on logout, idle + absolute timeout, revoke all on password change | p. 35 | Source |
| FR-056 | Avoid long-lived localStorage tokens; short-lived JWT with refresh rotation; __Host- prefix where supported | p. 36 | Source |
| FR-057 | Check 16: no state-changing GET; CSRF synchronizer/signed double-submit token or Origin check on every state-changing request | p. 37–38 | Source |
| FR-058 | Require Content-Type: application/json; SameSite cookies; webhook exemption via signature; re-auth for high-risk changes | p. 37 | Source |
| FR-059 | CSRF negative test with foreign Origin/no token; protect login CSRF too | p. 38 | Source |
| FR-060 | Check 17: ≥32-byte CSPRNG tokens for reset/magic/verify/invite, stored as SHA-256 hash only, 15–30 min expiry (24h verify, 7d invites) | p. 39–40 | Source |
| FR-061 | Single-use tokens; invalidate all outstanding tokens on new request or password change | p. 39 | Source |
| FR-062 | Identical response message and timing for known/unknown email; per-email and per-IP rate limits | p. 39 | Source |
| FR-063 | Build links from configured APP_URL (not Host header); no-referrer & no third-party scripts on reset page; allowlist redirects; revoke sessions & notify | p. 39–40 | Source |
| FR-064 | Check 18: upload allowlist per feature checked by extension AND magic bytes; block HTML/SVG/XML/JS/executables | p. 41–42 | Source |
| FR-065 | Server-side and presigned size caps, max files per request, per-user storage quota | p. 41 | Source |
| FR-066 | UUID names prevent path traversal; private storage; signed URLs; correct Content-Type, nosniff, attachment; image re-encode/EXIF strip; CSV formula defense | p. 41 | Source |
| FR-067 | Upload negative tests (renamed .html, script SVG, oversize, ../ filename); presigned policy and bucket privacy | p. 41–42 | Source |
| FR-068 | Check 19: server computes all prices/totals/tax/discounts from DB or provider price IDs; integer minor units; quantity ≥1 with max | p. 43–44 | Source |
| FR-069 | Fulfilment only from signature-verified raw-body webhooks; idempotent event-ID store; out-of-order handling; amount/currency match | p. 43 | Source |
| FR-070 | Server-side entitlements; cancellations/refunds/revoke access; atomic credits/stock; card data never touches server; test vs live keys | p. 43 | Source |
| FR-071 | Coupon validation in transaction; tampered price/negative qty/reused coupon/success URL/forged & duplicate webhook tests; provider CLI webhook steps | p. 44 | Source |
| FR-072 | Check 20: production debug off in framework config; no public source maps, directory listing, API docs, GraphQL playground or debug routes | p. 45–46 | Source |
| FR-073 | Global error handler returns generic message + request ID; full details only in server logs; DB errors mapped to generic messages | p. 45 | Source |
| FR-074 | Password-protect preview/staging; never return raw error.message from catch blocks | p. 46 | Source |
| FR-075 | Check 21: run stack-appropriate dependency audits; committed lockfile + CI frozen install; Dependabot/Renovate enabled | p. 47–48 | Source |
| FR-076 | Audit report table: package, installed version, fixed version, severity, direct/transitive, prod/dev, purpose | p. 47 | Source |
| FR-077 | Supply-chain sanity check of direct deps (real package, no typosquat/slopsquat, repo/downloads/owner changes, unexpected postinstall) | p. 47 | Source |
| FR-078 | Smallest safe version bumps, read changelogs for majors, avoid blind audit fix --force, rebuild and test after upgrades | p. 48 | Source |
| FR-079 | Check 22: find unused dependencies, dev-only packages in prod, dead routes/pages/webhooks/seed routes, unused scripts/env vars/keys | p. 49–50 | Source |
| FR-080 | Remove unused items, relocate dev-only dependencies, report item/evidence/action and keys to revoke | p. 49 | Source |
| FR-081 | Account for detector false positives; rebuild, test and start app after cleanup | p. 50 | Source |
| FR-082 | Check 23: inspect public/static/build folders; deliver scripts/check-exposed.sh with exact 30+ sensitive path list | p. 51–52 | Source |
| FR-083 | Deny rules for dotfiles/dumps, disable directory listing, private non-listable buckets, .dockerignore/.vercelignore | p. 51 | Source |
| FR-084 | robots.txt is not protection; re-run exposed-file check after every major deploy | p. 51–52 | Source |
| FR-085 | If an exposed file contained secrets, add every key to the Check 25 rotation list | p. 52 | Source |
| FR-086 | Check 24: scan FULL Git history, all branches and tags with gitleaks/TruffleHog or documented manual git log fallback | p. 53–54 | Source |
| FR-087 | Masked finding report: secret type, file, commit hash, date, branch, still present in current code? | p. 53 | Source |
| FR-088 | Pre-commit secret scan hook, CI scan on each push, GitHub secret scanning and push protection | p. 53 | Source |
| FR-089 | Rotate first, rewrite history (git filter-repo) later only if desired, with collaboration impact explained | p. 54 | Source |
| FR-090 | Check 25: credential inventory and SECRETS.md (names, purpose, owner, location, last rotated — NEVER values) | p. 55–56 | Source |
| FR-091 | Blast-radius prioritization and per-key runbook: create minimal-scope key → update all env → deploy → revoke old → confirm 401/403 → review logs → side effects | p. 55 | Source |
| FR-092 | Never paste live secrets into chat; deploy new key before revoking old to avoid outage | p. 56 | Source |
| FR-093 | Check 26: full attacker-perspective review producing SECURITY_REVIEW.md with ≤5-line executive summary and severity-sorted findings table | p. 57–58 | Source |
| FR-094 | Phase 1 attack-surface map including trust boundaries; Phase 2 review across 11 specified areas | p. 57 | Source |
| FR-095 | Explicit list of what was checked with no problems and what could NOT be verified with exact manual steps | p. 58 | Source |
| FR-096 | Honest severity/confidence ratings; STOP for approval before fixes; re-run after big features | p. 58 | Source |
| FR-097 | Check 27: automated repeatable 'try to break it' tests for every applicable protection, mapped to checks 01–25 | p. 59–60 | Source |
| FR-098 | Localhost/staging only, dedicated accounts (visitor, A, B, admin), fix & re-test without weakening/deleting tests | p. 59–60 | Source |
| FR-099 | SECURITY_REPORT.md summary counts (total, passed, fixed & re-tested, open, N/A) and all-27 table with evidence per pass | p. 59, 66 | Source |
| FR-100 | Report findings & fixes, open items with risk & next step, manual-only actions checklist, how to run tests in CI | p. 59–60, 66 | Source |
| FR-101 | Report anti-patterns: no unsupported 'everything looks secure', no findings without file/line/endpoint, no hidden N/A | p. 60, 66 | Source |
| FR-102 | B1 AI features: prompt injection, secret/data/tool scoping, untrusted output sanitization, token & spend caps, privacy | p. 61 | Source |
| FR-103 | B2 SSRF: allow http/https, resolve and block private/loopback/link-local/internal ranges on initial request AND every redirect | p. 61 | Source |
| FR-104 | B3 Backups: frequency, isolation from production credentials, RESTORE.md, routine test restore | p. 62 | Source |
| FR-105 | B4 Owner accounts: MFA/passkeys, least privilege, remove stale members, review OAuth apps/tokens, domain lock, login alerts | p. 62 | Source |
| FR-106 | B5 Spending caps: billing alerts, hard caps, per-key usage limits, SMS destination country restriction, daily usage summary | p. 62 | Source |
| FR-107 | B6 Privacy/data minimisation: personal data map, delete/export, analytics/error-tracker minimization, GDPR/DPDP/CCPA legal review | p. 63 | Source |
| FR-108 | B7 Email domain: single SPF record, DKIM per provider, DMARC p=none→quarantine/reject, safe email content and APP_URL links | p. 63 | Source |
| FR-109 | Emergency card 8-step incident order and immediate payment/cloud/AI key revocation rule | p. 64 | Source |
| FR-110 | Incident response prompt: containment, rotation order, investigation queries, likely vulnerability + test, plain-English user summary | p. 64 | Source |
| FR-111 | Feature→checks matrix (11 feature types) and maintenance cadence (commit/push/weekly/monthly/quarterly/big feature) | p. 65 | Source |
| FR-112 | AI rules file (CLAUDE.md / .cursorrules) with standing security rules for generated code | p. 65 | Source |
| FR-113 | Final report quality criteria and illustrative 27-check report shape | p. 66 | Source |
| FR-114 | Plain-English glossary of 20 security terms | p. 67 | Source |

## Non-functional requirements (PDF-derived)

| ID | Requirement | PDF source | Origin |
|---|---|---|---|
| NFR-001 | Honesty: AI reviewers can miss real issues or invent fake ones; toolkit raises baseline but is not a guarantee | p. 3, 58 | Source |
| NFR-002 | Standard HOW TO WORK rules for every check: audit first, fix Critical/High directly, ask before user-visible changes, smallest safe fix, verify packages, never print secret values, findings table + files changed + 5-minute verification | p. 8–54 | Source |
| NFR-003 | Security logging must minimize personal data and use a service with retention; restrict log access to the team | p. 22 | Source |
| NFR-004 | Prevent cost abuse on paid/AI/SMS endpoints with per-user quotas and provider-side hard spending limits | p. 30 | Source |
| NFR-005 | Secrets discipline: never print or paste secret values; refer to keys by variable name only | p. 56 | Source |

## Engineering recommendations

| ID | Requirement | Origin |
|---|---|---|
| ER-001 | Machine-readable check catalog (data/checks.json) and CLI to list/show/export checks and prompts | Engineering recommendation |
| ER-002 | SQLite state store for persistent checklist progress and audit-run history (no in-memory primary DB) | Engineering recommendation |
| ER-003 | Static scanners implementing the mechanically checkable parts of checks 02, 06, 07, 10, 11, 20, 21, 22, 23, 24, B2 | Engineering recommendation |
| ER-004 | Live HTTP probes implementing checks 04, 12, 13, 14, 15, 16, 23 against localhost/staging targets | Engineering recommendation |
| ER-005 | Hardened Plantly reference application (stdlib HTTP + SQLite) with optional --vulnerable teaching mode | Engineering recommendation |
| ER-006 | Automated pytest 'try to break it' suite + GitHub Actions CI + Docker compose | Engineering recommendation |

## Counts

- Functional source requirements: 114
- Non-functional source requirements: 5
- Engineering recommendations: 6
