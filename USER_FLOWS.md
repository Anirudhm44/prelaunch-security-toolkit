# User Flows

All flows are derived from PDF pp. 3, 4, 6, 57–60, 64, 65.

## 1. Main pre-launch workflow (PDF p. 3)

```mermaid
flowchart TD
    A[1. Save checkpoint: commit / duplicate project, work on a branch] --> B[2. Fill Project Context + run Prompt 00 → SECURITY_MAP.md]
    B --> C[3. Checks 01–25 one at a time]
    C --> C1[2-minute self-check]
    C1 --> C2[Paste check prompt into AI coding tool]
    C2 --> C3[Review findings table & diff]
    C3 --> C4[Tick DONE WHEN criteria]
    C4 --> C{more checks?}
    C -->|yes| C1
    C -->|no| D[4. Check 26: full review → SECURITY_REVIEW.md]
    D --> E[Approve fixes in severity order]
    E --> F[5. Check 27: automated try-to-break-it tests]
    F --> G[SECURITY_REPORT.md + tests committed to CI]
```

## 2. First-hour triage flow (PDF p. 4)

1. Check any of the 10 red flags. If one is true, jump directly to its mapped check(s).
2. Otherwise run Priority Eight: `02 → 11 → 24 → 25 → 03 → 01 → 09 → 19`.
3. Continue with remaining checks 01–25, then 26 and 27.
4. If already live with users, work on a branch/preview, test, then deploy; expect possible session invalidation from cookie/secret changes.

## 3. Per-check operator flow (PDF pp. 3, 8, 10, …)

1. `prelaunch-security show <id>` — read meaning, failure scenario, self-check, done-when, watch-outs.
2. Run the 2-minute self-check against your own app.
3. Copy `prelaunch-security prompt <id>` (or the corresponding section of `SECURITY_PROMPTS.md`) with Project Context prepended into a **fresh** AI conversation with full codebase access.
4. Review the findings table (`issue · file:line · severity · status`) before accepting changes.
5. Test the app's main flows (login, checkout, core features).
6. Mark progress with `prelaunch-security mark <id> done --note "..."`.

## 4. Toolkit CLI verification flow (engineering recommendation)

```mermaid
flowchart LR
    S[Source repo / URL] --> A[prelaunch-security audit --path . --url http://127.0.0.1:8000]
    A --> SC[Static scanners: secrets, code sinks, deps, exposed paths, git history]
    A --> HC[HTTP probes: HTTPS/HSTS, headers, CORS, rate limits, exposed paths, cookies]
    SC --> ST[(SQLite audit_runs / audit_findings)]
    HC --> ST
    ST --> R[prelaunch-security report → SECURITY_REPORT.md]
    T[pytest try-to-break-it suite] --> R
```

## 5. Check 26 → 27 review and proof loop (PDF pp. 57–60)

1. Check 26 (fresh session, most capable model): Phase 1 attack surface → Phase 2 eleven areas → Phase 3 `SECURITY_REVIEW.md`, then **stop** for approval.
2. Fix Critical and High findings one at a time in severity order.
3. Check 27: write repeatable tests for all applicable protections using dedicated test accounts (visitor, user A, user B, admin), run against localhost/staging only.
4. For every failing test: diagnose, apply the smallest correct fix, re-run. Never weaken or delete a test.
5. Produce `SECURITY_REPORT.md` with per-check evidence, findings/fixes, open items with risk, and manual-only actions.

## 6. Incident response flow (PDF p. 64)

1. Stay calm, preserve evidence (do not delete logs, users, or repo; record what and when).
2. Stop the bleeding: revoke exposed payment/cloud/AI key immediately; follow Check 25 rotation order.
3. Kill sessions: rotate session/JWT secrets or revoke sessions; force resets if accounts affected.
4. Investigate: app logs, DB logs, provider dashboards (time started, accessed data, accounts).
5. Close the hole: fix vulnerability, add Check 27 regression test, deploy.
6. Check data & backups (B3).
7. Notify users honestly; consider GDPR 72-hour regulator notice / India DPDP Act; get legal advice.
8. Write a short post-mortem (cause, impact, fix, prevention).

## 7. Post-launch maintenance flow (PDF p. 65)

| Trigger | Action |
|---|---|
| Every commit | Pre-commit secret scanning (Check 24) |
| Every push / deploy | Security tests in CI (Check 27); `scripts/check-exposed.sh` after big deploys (Check 23) |
| Weekly | Review Dependabot/Renovate PRs & security alerts; glance at failed-login and 5xx alerts |
| Monthly | Dependency audit (21), remove unused packages (22), review admin users (B4), check billing (B5) |
| Quarterly | Full review (26), test run (27), test backup restore (B3), rotate high-value keys |
| New feature | Re-run the feature→checks matrix in `docs/MAINTENANCE.md` |
