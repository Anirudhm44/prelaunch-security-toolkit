# Project Definition

**Product name:** AI Application Security Assessment Toolkit (independent, reusable assessment toolkit; source provenance below).

## Derived from the source document

| Field | Determination | Evidence |
|---|---|---|
| Document title | *Pre-Launch Security Toolkit — Lock down your vibe-coded app before launch* | PDF p. 1 |
| Document purpose | Operator playbook that turns 27 security checks + 7 bonus checks + 36 copy-paste AI prompts into a repeatable pre-launch security workflow | PDF pp. 1–3, 5, 61–66 |
| Main subject | Application security hardening for AI-assisted ("vibe-coded") web apps | PDF p. 3 |
| Technical domains | AuthN/AuthZ, secrets, database access control, validation, XSS, logging/alerting, HTTPS/HSTS, CORS, security headers, session cookies, CSRF, reset tokens, uploads, payments, debug config, supply chain, exposed files, Git secret history, key rotation, AI/LLM security, SSRF, backups, privacy, email auth, incident response | PDF pp. 2, 6–67 |
| Project category | **Integrated software and documentation product**: a developer security toolkit (documentation + machine-readable catalog + executable CLI/verification engine + hardened reference application + automated test suite) | PDF pp. 3, 5, 51, 59–60 |

## Why this deliverable type

The PDF is not a specification for a single business application; it is a technical methodology with explicit markdown artifacts and executable helper requirements:

- It names companion/output files: `SECURITY_PROMPTS.md` (p. 3), `SECURITY_MAP.md` (p. 6), `SECURITY_RUNBOOK.md` (p. 21), `SECRETS.md` (p. 56), `SECURITY_REVIEW.md` (p. 58), `SECURITY_REPORT.md` (p. 60), `RESTORE.md` (p. 62), `scripts/check-exposed.sh` (pp. 51–52), `CLAUDE.md` (p. 65).
- It asks for automated "try to break it" tests kept in the repo and run in CI on every push (pp. 59–60).
- It uses a recurring demo application, **Plantly** (houseplant tracking/ordering), throughout the "WHAT GOES WRONG" scenarios and the illustrative report (pp. 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 29, 31, 33, 35, 37, 39, 41, 43, 45, 49, 51, 53, 55, 57, 59, 66).

Therefore this repository delivers:
1. **Complete structured documentation** covering every page and every check (no content discarded).
2. **A machine-readable check/prompt catalog** (`data/checks.json`) plus the plain-text companion `SECURITY_PROMPTS.md` with all 36 prompts.
3. **An executable Python 3 CLI and verification engine** that audits a local project or live localhost/staging URL against the mechanically verifiable checks and produces the PDF's required report artifacts.
4. **A runnable, hardened Plantly reference application** with SQLite persistence and a `--vulnerable` teaching mode, providing a real target for the Check 27 "try to break it" test suite.

## Technology stack selection

| Layer | Selected | Justification |
|---|---|---|
| Language | Python 3.11+ (stdlib only at runtime) | Minimal supply chain (Checks 21–22), `sqlite3`/`hashlib.scrypt`/`hmac`/`secrets` built in, reproducible in Docker and CI without native builds |
| Database | SQLite (WAL mode, foreign keys, parameterized queries) | Real persistent storage for checklist progress, audit results, and Plantly data; testable RLS-equivalent ownership enforcement |
| CLI | `argparse` (`python -m prelaunch_security`) | Zero runtime dependencies; easy local install via `pip install -e .` |
| HTTP server | `http.server.ThreadingHTTPServer` | Full control over raw body (webhook HMAC), headers, cookies, and teaching-mode fault injection |
| Tests | `pytest` (dev-only) | Matches PDF p. 59 ("pytest + httpx" family); all security tests run against real local HTTP + SQLite |
| CI | GitHub Actions + Dependabot | PDF pp. 47, 60, 65 |

## Explicit non-goals

- Not a hosted SaaS, not a paid service, and not a replacement for a professional penetration test (PDF p. 3 honest note).
- Does not execute arbitrary AI prompts or call Anthropic/OpenAI APIs; prompts are operator-ready copy/paste artifacts with a documented audit→fix→verify→report contract.
- Does not perform destructive tests against production (PDF p. 59 rule).
- Does not include the source PDF as a redistributed asset (authorization not established).

## Source vs. engineering recommendation

Everything in `docs/CHECKS_REFERENCE.md`, `SECURITY_PROMPTS.md`, and `docs/MAINTENANCE.md` is a faithful structured transformation of the PDF. The CLI, SQLite schema, Plantly reference app, Docker setup, and automated test harness are **engineering recommendations** that make the PDF's requirements executable and verifiable; they are labeled as such in `docs/REQUIREMENTS.md` and `docs/IMPLEMENTATION_TRACEABILITY.md`.
