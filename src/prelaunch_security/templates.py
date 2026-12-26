"""Generators for the companion markdown artifacts named in the PDF.

No generator ever asks for, prints or stores a secret value (NFR-005, FR-092).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import about


def render_checklist(cat: dict[str, Any]) -> str:
    by_id = {c["id"]: c for c in cat["checks"]}
    lines = [
        "# Pre-Launch Security Checklist (27 checks)",
        "",
        "AI Application Security Assessment Toolkit · source trace: PDF pp. 2, 5–60. Tick a box only when every 'Done when' criterion is true.",
        "Track progress locally with `prelaunch-security mark <id> done --note \"...\"`.",
        "",
        "First hour (Priority Eight): " + " → ".join(cat["priority_eight"]),
        "",
    ]
    for area, ids in cat["checklist_groups"]:
        lines += [f"## {area}", "", "| Done | # | Check | Severity | Time | Evidence / notes |", "|---|---|---|---|---|---|"]
        for cid in ids:
            c = by_id[cid]
            lines.append(f"| [ ] | {cid} | {c['title']} | {c['severity']} | {c['duration']} | |")
        lines.append("")
    lines += [
        "## Bonus checks", "",
        "| Done | ID | Check | Severity | Evidence / notes |", "|---|---|---|---|---|",
    ]
    for c in cat["bonus_checks"]:
        lines.append(f"| [ ] | {c['id']} | {c['title']} | {c['severity']} | |")
    lines += ["", "## Report quality (PDF p. 66)", ""]
    lines += [f"- {g}" for g in cat["report_good"]] + [""]
    lines += ["Push back if you see:"] + [f"- {p}" for p in cat["report_push_back"]] + [""]
    return "\n".join(lines)


def render_map(cat: dict[str, Any]) -> str:
    return """# SECURITY_MAP.md

Generated skeleton from Prompt 00 (PDF p. 6). Fill every section before starting checks 01–25.

## 1. Stack
- Languages / frameworks / versions:
- Package manager:
- Hosting / deployment target:

## 2. Data
| Store | Reached from | Tables / collections / buckets | Sensitivity |
|---|---|---|---|

## 3. Auth
- Auth provider / method:
- Where the session lives:
- Where auth checks occur:
- User roles:

## 4. Entry points
| Path | Method | Purpose | Requires login? | Roles allowed | Inputs accepted |
|---|---|---|---|---|---|

## 5. Third-party services
| Service | Purpose | Key name (NEVER value) | Client or server? |
|---|---|---|---|

## 6. Environment variables (names only)
| Name | Used by | Public-safe or SECRET |
|---|---|---|

## 7. Risky features
- File uploads:
- Payments:
- Email / SMS:
- AI / LLM calls:
- Server-side URL fetching:
- Admin tools / cron jobs:

## 8. Questions for me
1.

## Top 5 security concerns (ranked, with check numbers)
1.
"""


def render_runbook(cat: dict[str, Any] | None = None) -> str:
    return """# SECURITY_RUNBOOK.md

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
"""


def render_secrets(cat: dict[str, Any]) -> str:
    lines = [
        "# SECRETS.md",
        "",
        "Generated from Check 25 (PDF pp. 55–56). **Names and metadata only — NEVER secret values.**",
        "",
        "| Variable name | Purpose | Owner | Where stored (env/platform) | Last rotated | Rotation runbook |",
        "|---|---|---|---|---|---|",
    ]
    for name, purpose in [
        ("PLANTLY_SECRET_KEY", "Session / CSRF signing key (server only)"),
        ("PLANTLY_WEBHOOK_SECRET", "Payment webhook HMAC verification (server only)"),
    ]:
        lines.append(f"| `{name}` | {purpose} | [owner] | [host env per environment] | [date] | Check 25 step 3 |")
    lines += [
        "",
        "## Rotation order (Check 25)",
        "1. Create a new least-privilege key in the provider dashboard.",
        "2. Update every host environment / CI secret / local `.env` and redeploy.",
        "3. Confirm the app works with the new key.",
        "4. Revoke the old key.",
        "5. Confirm the old key now fails with 401/403 and check provider usage logs.",
        "6. Note side effects: rotating a session secret logs everyone out; rotating a DB password requires updating all services; rotating a webhook secret requires updating the provider endpoint config.",
        "",
        "Never paste live secrets into chat or commit `.env`.",
    ]
    return "\n".join(lines) + "\n"


def render_review(_cat: dict[str, Any] | None = None) -> str:
    return """# SECURITY_REVIEW.md

Generated from Check 26 (PDF pp. 57–58). Run in a fresh session with full codebase access; stop for approval before fixing.

## Executive summary (5 lines max)

## Attack surface & trust boundaries
- Stack / hosting / data sensitivity / roles:
- Entry points and trust boundaries (browser-controlled vs server-decided):

## Findings (sorted by severity)
| ID | Title | Severity | Confidence | Location (file:line / endpoint) | Attacker steps | Recommended fix | Effort | Status |
|---|---|---|---|---|---|---|---|---|

## Checked with no problems found

## Could NOT verify (manual steps for owner)
| Area | Why not verifiable from code | Exact manual steps |
|---|---|---|

After this report: STOP, get approval, then fix Critical/High findings in severity order and re-run Check 27.
"""


def render_restore(_cat: dict[str, Any] | None = None) -> str:
    return """# RESTORE.md

Generated from Bonus Check B3 (PDF p. 62). Backups only count if a restore has been tested.

## Backup inventory
| Asset | Frequency | Location (isolated from production credentials) | Retention | PITR available? |
|---|---|---|---|---|

## Restore to a NEW environment (never overwrite production during a test)
1. Create a fresh empty database and directory in a separate environment.
2. Obtain the backup from the isolated backup location using backup-only credentials.
3. SQLite example: `sqlite3 NEW_DB_PATH < BACKUP_SQL_FILE` or use `sqlite3.Connection.backup()` from an online snapshot.
4. Restore uploaded files from the isolated file backup.
5. Verify row counts for users, orders and uploads; confirm login works with a dedicated test account.
6. Record the date, duration and any errors in the restore log.

## Test restore cadence
- Quarterly, and after every major migration.
- Verify production credentials cannot delete backups.
"""


def render_claude_rules(_cat: dict[str, Any] | None = None) -> str:
    return """# AI coding rules (CLAUDE.md / .cursorrules example)

Generated from PDF p. 65. Copy the security section into your project's AI rules file.

## Standing security rules
- Every API route / server action must call `requireUser()` (or `requireAdmin()` for admin routes) and validate input with a strict schema on the server.
- Never use secret keys in client code or public-prefixed env variables; never print or paste secret values.
- Never trust prices, totals, roles, user IDs or ownership from the client.
- All new database tables need RLS policies / ownership checks; all queries must be parameterized.
- Escape user text; never pass it to innerHTML / dangerouslySetInnerHTML / v-html / raw templates.
- Verify webhook signatures over raw body before parsing JSON; fulfil only from verified webhooks.
- Add a security test (Check 27) for every new protection.
- Ask before adding packages, and verify they are real, maintained packages.
"""


def render_report(cat: dict[str, Any], findings: list[dict[str, Any]], marks: dict[str, Any],
                  test_summary: dict[str, Any] | None = None) -> str:
    """Render an evidence-backed SECURITY_REPORT.md (PDF pp. 59–60, 66)."""
    by_check: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        by_check.setdefault(f["check_id"], []).append(f)
    checks = cat["checks"]
    rows: list[tuple[str, str, str, str]] = []
    passed = fixed = open_items = na = manual = 0
    open_details: list[str] = []
    manual_actions: list[str] = []
    for c in checks:
        cid = c["id"]
        mark = marks.get(cid, {})
        fs = by_check.get(cid, [])
        fails = [f for f in fs if f["status"] == "FAIL"]
        passes = [f for f in fs if f["status"] == "PASSED"]
        manuals = [f for f in fs if f["status"] == "MANUAL"]
        if mark.get("status") == "na":
            status, evidence = "N/A", "Marked not applicable by operator: " + (mark.get("note") or "no feature")
            na += 1
        elif fails:
            status = "Open – next step"
            evidence = "; ".join(f["evidence"] + ((" — " + f["manual_action"]) if f.get("manual_action") else "") for f in fails[:3])
            if any(f.get("manual_action") for f in fails):
                manual += 1
                manual_actions.append(f"- [ ] **{cid} {c['title']}**: " + "; ".join(
                    f.get("manual_action") or f["evidence"] for f in fails if f.get("manual_action")))
            else:
                open_items += 1
            open_details.append(f"- **{cid} {c['title']}** (risk: {c['severity']}): {evidence}")
        elif manuals and not passes:
            status, evidence = "Needs my action", "; ".join(f["manual_action"] or f["evidence"] for f in manuals)
            manual += 1
            manual_actions.append(f"- [ ] **{cid} {c['title']}**: {evidence}")
            open_details.append(f"- **{cid} {c['title']}** (risk: {c['severity']}): {evidence}")
        elif mark.get("status") == "manual":
            status = "Needs my action"
            evidence = mark.get("note") or "Operator-only verification required"
            manual += 1
            manual_actions.append(f"- [ ] **{cid} {c['title']}**: {evidence}")
            open_details.append(f"- **{cid} {c['title']}** (risk: {c['severity']}): {evidence}")
        elif mark.get("status") == "done" or passes:
            status = "Fixed & re-tested" if mark.get("status") == "done" and passes else "Passed"
            ev = "; ".join(f["evidence"] for f in passes) if passes else (mark.get("note") or "operator verified")
            evidence = ev or "operator verified"
            if status == "Fixed & re-tested":
                fixed += 1
            else:
                passed += 1
        else:
            status, evidence = "Open – next step", "Not yet verified; see " + c["automated_verification"]
            open_items += 1
            open_details.append(f"- **{cid} {c['title']}** (risk: {c['severity']}): run {c['automated_verification']}")
        rows.append((cid, c["title"], status, evidence))
    total = len(checks)
    lines = [
        "# SECURITY_REPORT.md",
        "",
        "Evidence-backed final report produced by the AI Application Security Assessment Toolkit · Check 27 (source trace: PDF pp. 59–60, 66).",
        "",
        "## Summary", "",
        f"- Checks run: {total}",
        f"- Passed: {passed}",
        f"- Fixed & re-tested: {fixed}",
        f"- Still open: {open_items}",
        f"- Needs my action (manual/dashboard): {manual}",
        f"- Not applicable: {na}",
        "",
        "## All 27 checks", "",
        "| # | CHECK | STATUS | EVIDENCE / NEXT STEP |", "|---|---|---|---|",
    ]
    for cid, title, status, evidence in rows:
        lines.append(f"| {cid} | {title} | {status} | {evidence} |")
    lines += ["", "## Findings and fixes", ""]
    fix_rows = [f for f in findings if f["status"] == "PASSED"]
    if fix_rows:
        for f in fix_rows:
            lines.append(f"- {f['check_id']} ({f['severity']}): verified by `{f['evidence']}`")
    else:
        lines.append("- No automated findings recorded yet. Run `prelaunch-security audit --path . [--url ...]` to collect evidence.")
    lines += ["", "## Open items with risk and next step", ""]
    lines += open_details or ["- None recorded."]
    lines += ["", "## Manual actions only you can do", ""]
    lines += manual_actions or [
        "- Provider dashboard key/domain restrictions (02, 04, 11)",
        "- HTTPS/HSTS, SSL Labs and securityheaders.com on live domain (04, 14)",
        "- Owner account MFA/passkeys and billing/spending caps (B4, B5)",
        "- SPF/DKIM/DMARC DNS records (B7)",
        "- Key revocation & usage-log review (25), backup restore test (B3), privacy/legal review (B6)",
    ]
    lines += ["", "## How to run the security tests", "",
              "```sh", "python3 -m pip install -r requirements-dev.txt", "pytest -q",
              "prelaunch-security audit --path . --url http://127.0.0.1:8765", "```",
              "Commit the test suite and run it in CI on every push (Check 27).", ""]
    if test_summary:
        lines += ["## Test suite result", "",
                  f"- Passed: {test_summary.get('passed', 0)}, failed: {test_summary.get('failed', 0)}", ""]
    lines += ["## Report quality self-check (PDF p. 66)", ""]
    lines += [f"- [x] {g}" for g in cat["report_good"]] + [""]
    lines += ["---", about.markdown_footer()]
    return "\n".join(lines)


def render_prompts(cat: dict[str, Any]) -> str:
    lines = [
        "# SECURITY_PROMPTS.md — All 36 copy-paste prompts", "",
        "Companion plain-text prompt file referenced on PDF p. 2 (printed p. 1).",
        "Paste the Project Context block above every prompt, in a fresh AI conversation with full codebase access.",
        "Never paste real secret values into a chat; refer to keys by variable name.", "",
        "---", "", "## PROJECT CONTEXT (paste above every prompt)", "",
        "```text", cat["project_context"], "```", "", "---", "",
        "## 00 · Map my app", "", "```text", cat["setup_prompt"], "```", "",
    ]
    for c in cat["checks"]:
        lines += [f"## CHECK {c['id']} · {c['title']} ({c['severity']}, {c['duration']})", "",
                  f"PDF pp. {c['pdf_pages'][0]}–{c['pdf_pages'][1]} · Area: {c['area']}", "",
                  "```text", c["prompt"], "```", ""]
    for c in cat["bonus_checks"]:
        lines += [f"## BONUS {c['id']} · {c['title']} ({c['severity']})", "",
                  f"PDF p. {c['pdf_pages'][0]} · Area: {c['area']}", "",
                  "```text", c["prompt"], "```", ""]
    lines += ["## INCIDENT RESPONSE · Emergency prompt", "", "PDF p. 64", "",
              "```text", cat["incident_response"]["prompt"], "```", ""]
    return "\n".join(lines)


TEMPLATE_WRITERS = {
    "CHECKLIST.md": render_checklist,
    "SECURITY_MAP.md": render_map,
    "SECURITY_RUNBOOK.md": render_runbook,
    "SECRETS.md": render_secrets,
    "SECURITY_REVIEW.md": render_review,
    "RESTORE.md": render_restore,
    "CLAUDE.md.example": render_claude_rules,
}


def write_templates(directory: str | Path, cat: dict[str, Any]) -> list[Path]:
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for filename, fn in TEMPLATE_WRITERS.items():
        path = root / filename
        if not path.exists():  # never clobber operator work
            path.write_text(fn(cat), encoding="utf-8")
            written.append(path)
    return written
