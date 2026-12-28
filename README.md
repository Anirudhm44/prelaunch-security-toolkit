# AI Application Security Assessment Toolkit

An independent, CLI-first security engineering product for assessing AI-built and fast-shipped web applications. It combines a structured 27-check security catalogue, 36 copy-paste operator prompts, deterministic static and live scanners, a SQLite-backed assessment lifecycle, and a hardened reference application. Use it to move from **Application → Scope → Checks → Tests → Evidence → Findings → Remediation → Final Report** with explicit status semantics and redacted evidence.

**Created and developed by [Anirudh M.](https://github.com/Anirudhm44)** · [GitHub](https://github.com/Anirudhm44) · [LinkedIn](https://www.linkedin.com/in/anirudhm4)

*Python 3.11+ · standard-library runtime (zero third-party runtime dependencies) · MIT License*

> **Scope of this tool:** this is an **assessment and evidence-management toolkit**, not a security certification, a penetration-test substitute, or a guarantee that an application is secure. See [Security limitations and responsible use](#security-limitations-and-responsible-use).

---

## Table of contents

- [Problem and solution](#problem-and-solution)
- [Key features](#key-features)
- [Architecture](#architecture)
- [Technology stack](#technology-stack)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Assessment workflow](#assessment-workflow)
  - [Optional demonstration](#optional-demonstration)
- [CLI command reference](#cli-command-reference)
- [The 27 primary checks, 7 bonus checks and 36 prompts](#the-27-primary-checks-7-bonus-checks-and-36-prompts)
- [Reports: Markdown, JSON and PDF](#reports-markdown-json-and-pdf)
- [Example assessment report (synthetic data)](#example-assessment-report-synthetic-data)
- [Configuration](#configuration)
- [Security limitations and responsible use](#security-limitations-and-responsible-use)
- [Testing and verification](#testing-and-verification)
- [Docker and CI](#docker-and-ci)
- [Roadmap](#roadmap)
- [Documentation index](#documentation-index)
- [Contributing, security and license](#contributing-security-and-license)
- [Author & Connect](#author--connect)

---

## Problem and solution

Applications generated or accelerated by AI assistants reach launch quickly, often with authentication gaps, exposed secrets, client-trusted prices, permissive CORS, missing security headers, and untested admin routes. A static checklist does not tell you what was actually tested, what evidence exists, or what remains open.

This toolkit separates **human/AI judgment** from **mechanically verifiable evidence**:

- The catalogue and 36 prompts guide what to examine and how to fix it, including Priority Eight and the 10 red flags (14 check mappings to 10 distinct checks) for the first hour.
- Deterministic scanners inspect source, dependencies, Git history, configuration, and authorized local/staging HTTP endpoints, and record findings in SQLite.
- The assessment lifecycle lets you declare scope and authorization, select checks, import scanner results, record manual checks with evidence, track findings and remediation, compare assessments, and export reproducible reports.
- A check is never marked `passed` without evidence or a verification note; dashboard-only and external controls remain explicitly `manual_review` or `blocked`.

## Key features

- **27 primary checks** (`01`–`27`) across six areas, plus **7 bonus checks** (`B1`–`B7`), 10 red flags (14 check mappings to 10 distinct checks), 20 glossary terms, a 12-row feature→checks matrix, a 6-part maintenance cadence, and 29 exposed paths in `data/checks.json` (also bundled in `src/prelaunch_security/data/checks.json`).
- **36 prompts** (`00`, `01`–`27`, `B1`–`B7`, `INCIDENT`) with a shared Project Context block, printable individually or exported in bulk.
- **Static scanners:** secret patterns and public-prefix misuse, insecure environment fallbacks, `.gitignore`/`.env.example`, Git-history secret scanning, dangerous HTML/eval/SQL/debug/SSRF sinks, dependency/lockfile/CI hygiene, exposed files, and `.dockerignore`.
- **Live HTTP probes (authorized targets only):** localhost or `PRELAUNCH_ALLOWED_PROBE_HOSTS` (your own staging), checking headers, exposed paths and error leakage directly, plus CORS, CSRF Origin behavior and login rate limiting on routes you configure (`--cors-path`, `--csrf-path`, `--login-path`).
- **Assessment lifecycle:** scoped assessments with explicit `--authorized` confirmation, six check statuses, redacted evidence items, findings with severity and remediation status, assessment comparison, explicit deletion with `--confirm`.
- **Reports in Markdown, JSON, and PDF** (stdlib-only PDF 1.4 writer) with 15 required sections, evidence references, outstanding actions, and explicit limitations.
- **Hardened Plantly reference app** (Python stdlib `http.server` + SQLite), including a localhost-only `--vulnerable` teaching mode for Check 27 attack tests.

Red-flag count vs. mapping count: `red_flags` in `data/checks.json` and `src/prelaunch_security/data/checks.json` are byte-for-byte equal lists of **10** entries (`red_flags` rows). Each row's `checks` field is a comma-separated string: 6 rows list one check and 4 rows list two (`02, 25`, `24, 25`, `23, 25`, `12, B5`), giving `6×1 + 4×2 = 14` check mappings (row→check pairs). Those 14 mappings reference **10 distinct check IDs** (`02, 03, 09, 12, 19, 20, 23, 24, 25, B5`), because `25` is mapped from 3 flags and `03` and `19` from 2 flags each. Earlier wording saying "11 check mappings" matched none of these counts; the underlying mappings are unchanged.

## Architecture

```mermaid
flowchart TB
    Operator["Operator / AI coding assistant"]
    CLI["CLI: prelaunch_security.cli"]

    subgraph Core["Core engine (stdlib only)"]
        Catalog["catalog.py + data/checks.json<br/>27 checks, 7 bonus, 36 prompts"]
        Assessment["assessment.py<br/>scope, authorization, statuses,<br/>evidence, findings, comparison"]
        Store["store.py<br/>SQLite persistent state"]
        Report["report.py + pdf_report.py<br/>Markdown / JSON / PDF"]
        Templates["templates.py<br/>operator checklists & docs"]
    end

    subgraph Verification["Verification plane"]
        Static["scanners/: secrets, code,<br/>deps, exposed"]
        History["scanners/secrets.py<br/>Git-history scan"]
        Live["scanners/http_probe.py<br/>localhost / own staging only"]
    end

    subgraph Reference["Optional local reference target"]
        Plantly["plantly/: hardened app<br/>config, db, security, app<br/>localhost-only --vulnerable mode"]
    end

    Operator -->|commands / prompts| CLI
    CLI --> Catalog
    CLI --> Assessment
    CLI --> Static
    CLI --> History
    CLI --> Live
    CLI --> Report
    CLI --> Templates
    Assessment --> Store
    Static --> Store
    History --> Store
    Live --> Store
    Report --> Store
    Live -.->|authorized HTTP probes| Plantly
```

| Module | Responsibility |
|---|---|
| `cli.py` | Argument parsing, command dispatch, readable output, exit codes |
| `catalog.py` | Loads the bundled machine-readable catalogue, resolves check cards and prompts |
| `assessment.py` | Authorization boundaries, check statuses, evidence/findings, comparison, redaction, export validation |
| `store.py` | SQLite schema and queries for checklist marks, audit runs, assessments, checks, findings, evidence |
| `report.py`, `pdf_report.py` | 15-section report payload, Markdown/JSON renderers, dependency-free PDF 1.4 writer |
| `templates.py` | Companion operator markdown templates (`CHECKLIST.md`, `SECURITY_MAP.md`, etc.) |
| `scanners/secrets.py` | Secret patterns, working-tree and Git-history scanning, masked findings |
| `scanners/code.py`, `deps.py`, `exposed.py` | Static code sinks, dependency/CI hygiene, exposed file checks |
| `scanners/http_probe.py` | Host-allowlisted live HTTP checks and rate-limit probe |
| `plantly/` | Hardened SQLite-backed reference application |

The core engine is CLI-first and does not depend on any UI. See `ARCHITECTURE.md` and `docs/architecture/` for additional diagrams.

## Technology stack

- **Runtime:** Python 3.11+ standard library only — zero third-party runtime dependencies (`sqlite3`, `hashlib.scrypt`, `hmac`, `http.server`, `urllib`, `argparse`).
- **Development/test only:** `pytest` (pinned in `requirements.lock`), optional `pre-commit`, optional `gitleaks`.
- **Packaging:** `pyproject.toml` (setuptools), console script `prelaunch-security`, bundled catalogue data file.
- **Optional:** Docker / Docker Compose and GitHub Actions CI.

## Installation

Tested from a clean virtual environment with no project-specific environment variables, both inside and outside the repository directory.

**Requires:** Python 3.11+, Git. Docker is optional.

```bash
git clone https://github.com/Anirudhm44/prelaunch-security-toolkit.git
cd prelaunch-security-toolkit
python3 -m venv .venv
source .venv/bin/activate                 # Windows: .venv\Scripts\activate
python -m pip install -r requirements.lock
python -m pip install -e .                # editable install (development)
# or: python -m pip install --no-deps .   # non-editable install (use from any directory)
```

Both `python -m prelaunch_security ...` and the installed `prelaunch-security ...` entry point work. No absolute paths or original-developer files are required.

- **Upgrade:** `git pull && python -m pip install -r requirements.lock && python -m pip install -e .` (or `pip install --no-deps .` for non-editable installs). Assessments are stored in SQLite (`.prelaunch-security/state.db` or `PRELAUNCH_STATE_DB`), separate from installed code, so upgrades preserve state.
- **Uninstall:** `python -m pip uninstall prelaunch-security-toolkit`, then delete the workspace directory containing `.prelaunch-security/state.db` and any generated templates if you no longer need them.

## Quick start

```bash
python -m prelaunch_security --help
python -m prelaunch_security about                       # product, author and profile links
python -m prelaunch_security init --dir .                 # templates + SQLite state + guided next steps
python -m prelaunch_security list                         # all 27 primary checks
python -m prelaunch_security priority                     # Priority Eight + red flags
python -m prelaunch_security show 01                      # full check card
python -m prelaunch_security prompt 02                    # prompt + Project Context
python -m prelaunch_security prompts --out SECURITY_PROMPTS.md
```

`init` never overwrites existing operator templates; it prints the exact next commands for a first assessment.

## Assessment workflow

1. **Initialize the workspace** and review the catalogue:
   ```bash
   python -m prelaunch_security init --dir .
   python -m prelaunch_security list --severity CRITICAL
   python -m prelaunch_security priority
   ```
2. **Create a scoped assessment.** `--scope` plus `--authorized` confirms you own or have written permission for the declared targets and unlocks audit import:
   ```bash
   python -m prelaunch_security assessment create \
     --name "Staging audit" --application "My App" --environment staging \
     --scope "http://127.0.0.1:8765 (my local staging)" --authorized
   ```
   Without `--authorized`, the assessment is a draft and `assessment import-audit` is refused.
3. **Select checks:** `assessment select-priority 1` or `assessment select 1 --checks 01,02,03,09,24`.
4. **Run automated checks and import results (static + your own running app):** run static scanners against your app's source path, then run live HTTP probes against your own running local app at `http://127.0.0.1:<port>` (within the allowlist and authorization rules):
   ```bash
   # static scan (no HTTP probes)
   python -m prelaunch_security audit --path /path/to/your/app --no-history

   # live probes against your own running app (localhost / allowlisted own staging only)
   python -m prelaunch_security audit --path /path/to/your/app --url http://127.0.0.1:<port>
   python -m prelaunch_security check-exposed http://127.0.0.1:<port>
   python -m prelaunch_security assessment import-audit 1
   ```
   `audit --url` and `check-exposed` are restricted to `localhost`, `127.0.0.1`, `::1`, or hosts explicitly listed in `PRELAUNCH_ALLOWED_PROBE_HOSTS` (your own staging). Every request and every redirect hop is validated against this allowlist before it is sent; redirects to disallowed hosts are refused without being requested. They only work for targets you own/have written permission to test and that are covered by the assessment's declared scope and `--authorized` confirmation.

   Live CORS, CSRF and login rate-limit probes never assume framework routes: pass `--cors-path`, `--csrf-path` and `--login-path` (or `PRELAUNCH_PROBE_CORS_PATH`, `PRELAUNCH_PROBE_CSRF_PATH`, `PRELAUNCH_PROBE_LOGIN_PATH`). When a route is not configured or returns `404`, the probe reports `MANUAL` (`NOT RUN`) rather than `PASSED` or `FAIL`.
5. **Record manual results, evidence and findings:**
   ```bash
   python -m prelaunch_security assessment set 1 25 manual_review --note "Rotate provider key in dashboard"
   python -m prelaunch_security assessment evidence add 1 --label "auth test output" --check 01 --file evidence.txt
   python -m prelaunch_security assessment finding add 1 --check 03 \
     --title "Missing owner_id filter" --severity CRITICAL \
     --remediation "Scope every query by owner_id"
   python -m prelaunch_security assessment finding status 1 fixed
   ```
   `assessment set ... passed` requires `--evidence` or `--note`; all evidence text is redacted before storage.
6. **Compare, export and close:**
   ```bash
   python -m prelaunch_security assessment compare 1 2
   python -m prelaunch_security assessment export 1 --format md --out SECURITY_REPORT.md
   python -m prelaunch_security assessment status 1 completed
   ```

**Status semantics:** check statuses are `not_run`, `passed`, `failed`, `blocked`, `skipped`, `manual_review`; finding statuses are `open`, `in_progress`, `fixed`, `accepted_risk`; legacy checklist marks use `pending`, `in_progress`, `done`, `na`, `manual`.

### Optional demonstration

To exercise live probes against the bundled **Plantly** reference app (included with this toolkit, not your application), start it locally on `127.0.0.1` and pass its routes explicitly:

```bash
cp .env.example .env
# set PLANTLY_SECRET_KEY and PLANTLY_WEBHOOK_SECRET to random 32+ byte values
export $(grep -v '^#' .env | xargs)
python -m prelaunch_security serve-plantly --host 127.0.0.1 --port 8765
# second terminal (Plantly demo routes configured explicitly):
python -m prelaunch_security audit --path . --url http://127.0.0.1:8765 \
  --cors-path /api/products --csrf-path /api/plants --login-path /api/auth/login
python -m prelaunch_security check-exposed http://127.0.0.1:8765
```

`--vulnerable` teaching mode is restricted to `127.0.0.1` (`--host 127.0.0.1`) and refuses non-localhost binds.

## CLI command reference

All commands below match `python -m prelaunch_security <command> --help`. Exit codes: `0` on normal completion (including recorded scanner findings), `1` when `check-exposed` finds exposed paths, `2` for invalid input or refused authorization.

### Catalogue, prompts and workspace

| Command | Example | Behavior |
|---|---|---|
| `about` | `python -m prelaunch_security about` | Prints product name, version, author and official GitHub/LinkedIn links |
| `list` | `python -m prelaunch_security list --severity CRITICAL --area "DATA & INPUTS"` | Lists primary checks with optional filters |
| `priority` | `python -m prelaunch_security priority` | Prints Priority Eight (`02 11 24 25 03 01 09 19`) and the 10 red flags (14 check mappings to 10 distinct checks) |
| `show` | `python -m prelaunch_security show 19` | Prints the full check card (meaning, failures, self-check, done-when, watch-outs) |
| `prompt` | `python -m prelaunch_security prompt 02` / `prompt 02 --no-context` | Prints one of the 36 prompts, with or without Project Context |
| `prompts` | `python -m prelaunch_security prompts --out SECURITY_PROMPTS.md` | Exports all 36 prompts |
| `context` | `python -m prelaunch_security context --out context.txt` | Prints or writes the Project Context block |
| `map` | `python -m prelaunch_security map --out SECURITY_MAP.md` | Writes a `SECURITY_MAP.md` skeleton if absent |
| `init` | `python -m prelaunch_security init --dir .` | Generates companion templates and initializes SQLite state |
| `mark` | `python -m prelaunch_security mark 02 manual --note "Dashboard step"` | Records legacy checklist progress in SQLite |

### Scanning and local verification

| Command | Example | Behavior |
|---|---|---|
| `audit` | `python -m prelaunch_security audit --path .` | Static scanners + Git-history scan, recorded in SQLite; `--url` adds live probes (`--cors-path`, `--csrf-path`, `--login-path` configure CORS/CSRF/login routes), `--no-history`, `--no-rate-limit-probe`, `--json`, `--state-db` available |
| `check-exposed` | `python -m prelaunch_security check-exposed http://127.0.0.1:8765` | Probes sensitive paths on your own domain or localhost |
| `serve-plantly` | `python -m prelaunch_security serve-plantly --host 127.0.0.1 --port 8765` | Runs the hardened reference app; `--vulnerable` enables localhost-only teaching mode |

### Assessment lifecycle (`assessment`)

| Command | Example | Behavior |
|---|---|---|
| `assessment create` | `python -m prelaunch_security assessment create --name "Audit" --application "App" --environment staging --scope "http://127.0.0.1:8765" --authorized` | Creates an assessment; `--authorized` requires `--scope` |
| `assessment list` | `python -m prelaunch_security assessment list` | Lists assessments with status and authorization flag |
| `assessment show` | `python -m prelaunch_security assessment show 1` | Prints scope, check status counts, findings and evidence counts |
| `assessment select` | `python -m prelaunch_security assessment select 1 --checks 01,02,03,B1` | Selects checks by ID |
| `assessment select-priority` | `python -m prelaunch_security assessment select-priority 1` | Selects the Priority Eight |
| `assessment set` | `python -m prelaunch_security assessment set 1 12 failed --evidence "429 not returned"` | Records a manual check result (`not_run`, `passed`, `failed`, `blocked`, `skipped`, `manual_review`) |
| `assessment import-audit` | `python -m prelaunch_security assessment import-audit 1 [--run 3]` | Imports the latest (or specified) audit run; blocked without authorization |
| `assessment evidence add` | `python -m prelaunch_security assessment evidence add 1 --label "probe" --check 12 --file evidence.txt` | Attaches redacted evidence (≤64 KiB; `--text` also supported) |
| `assessment evidence list` | `python -m prelaunch_security assessment evidence list 1` | Lists attached evidence items |
| `assessment finding add` | `python -m prelaunch_security assessment finding add 1 --check 12 --title "No rate limit" --severity HIGH --remediation "Add 429"` | Records a finding with severity, evidence, remediation |
| `assessment finding status` | `python -m prelaunch_security assessment finding status 1 fixed` | Sets a finding to `open`, `in_progress`, `fixed`, or `accepted_risk` |
| `assessment finding list` | `python -m prelaunch_security assessment finding list 1` | Lists findings with severity and status |
| `assessment compare` | `python -m prelaunch_security assessment compare 1 2` | Shows status transitions and summary differences |
| `assessment status` | `python -m prelaunch_security assessment status 1 completed` | Sets `in_progress` or `completed` |
| `assessment delete` | `python -m prelaunch_security assessment delete 1 --confirm` | Deletes the assessment and cascade-linked checks, findings, evidence |
| `assessment export` | `python -m prelaunch_security assessment export 1 --format pdf --out assessment.pdf` | Exports a 15-section report in `md`, `json`, or `pdf` |

### Reporting

| Command | Example | Behavior |
|---|---|---|
| `report` | `python -m prelaunch_security report --assessment 1 --format json --out report.json` | Equivalent to `assessment export`; without `--assessment`, renders the legacy `SECURITY_REPORT.md` (Markdown only) |

Every assessment command accepts `--state-db <path>` to target a separate SQLite database; otherwise `PRELAUNCH_STATE_DB` or `./.prelaunch-security/state.db` is used.

## The 27 primary checks, 7 bonus checks and 36 prompts

### 27 primary checks

| Severity | Count | IDs |
|---|---|---|
| CRITICAL | 11 | 01, 02, 03, 05, 09, 10, 11, 19, 23, 24, 25 |
| HIGH | 10 | 04, 06, 07, 12, 15, 16, 17, 18, 20, 21 |
| MEDIUM | 4 | 08, 13, 14, 22 |
| REVIEW | 1 | 26 |
| VERIFY | 1 | 27 |

Areas: `IDENTITY & ACCESS` (5), `DATA & INPUTS` (6), `NETWORK & BROWSER` (5), `SECRETS & KEYS` (4), `DEPLOYMENT & SUPPLY CHAIN` (4), `MONITORING & RESPONSE` (3).

### Automated vs. manual checks

Based on the scanners in `src/prelaunch_security/scanners/`, the checks fall into these groups (some checks have both static and live coverage):

| Coverage | Checks | Evidence source |
|---|---|---|
| Static (source, config and Git history) | 02, 07, 10, 11, 20, 21, 22, 23, 24, B2 | `scanners/secrets.py`, `scanners/code.py`, `scanners/deps.py`, `scanners/exposed.py` |
| Live (HTTP probes on allowlisted hosts only) | 04, 12, 13, 14, 16, 20, 23 | `scanners/http_probe.py`, `scripts/check-exposed.sh` |
| Manual (code review, provider dashboards or app-specific tests) | 01, 03, 05, 06, 08, 09, 15, 17, 18, 19, 25, 26, 27, B1, B3, B4, B5, B6, B7 | `prelaunch_security prompt <id>` and `docs/CHECKS_REFERENCE.md` |

`audit --path` runs the static scanners; add `--url http://127.0.0.1:<port>` to also run the live probes. A `PASSED` finding means only that a heuristic found no issue in the files it scanned; when there are no relevant files to scan, the audit reports `MANUAL` (`NOT RUN`) instead of `PASSED`. Manual checks are never marked `PASSED` by automated scanners.

Full titles, severities, durations, self-checks, done-when criteria, and source notes are in `docs/CHECKS_REFERENCE.md` and `data/checks.json`; use `prelaunch_security list` and `prelaunch_security show <id>` for interactive detail.

### 7 bonus checks

| ID | Severity | Check |
|---|---|---|
| B1 | HIGH | Secure your AI features |
| B2 | HIGH | Block SSRF in URL-fetching features |
| B3 | HIGH | Backups you can actually restore |
| B4 | CRITICAL | Lock down your own accounts |
| B5 | HIGH | Spending caps and abuse alarms |
| B6 | MEDIUM | Privacy and data minimisation |
| B7 | MEDIUM | Protect your email domain |

### 36 prompts

Prompt IDs are `00` (setup), `01`–`27` (primary checks), `B1`–`B7` (bonus checks), and `INCIDENT` (incident response). Each includes or can be prefixed with a Project Context block. Print one with `prelaunch_security prompt <id>`, export all with `prelaunch_security prompts --out SECURITY_PROMPTS.md`, and read the full file at `SECURITY_PROMPTS.md`.

**No direct AI API integration is claimed.** These are copy-paste prompts for use with Claude, ChatGPT, Cursor, or other coding assistants. Treat AI-generated observations as unverified analysis: convert confirmed issues into findings with `assessment finding add`, and verify them through tests or recorded evidence before marking a check `passed`. Never paste real secret values into a chat.

Internal source provenance for the catalogue and prompt set is preserved in `docs/PDF_CONTENT_INVENTORY.md`, `docs/PDF_COVERAGE_MATRIX.md`, `docs/IMPLEMENTATION_TRACEABILITY.md`, and `docs/FINAL_PDF_AUDIT.md`; the source document is not redistributed and is not needed to use this toolkit.

## Reports: Markdown, JSON and PDF

`assessment export` and `report --assessment` produce reproducible reports with the same 15 sections:

1. Product and assessment information
2. Application details
3. Assessment scope (including authorization status)
4. Assessment date
5. Security checks performed
6. Passed checks
7. Failed checks
8. Blocked and skipped checks
9. Manual review items
10. Findings and severity
11. Evidence references
12. Remediation recommendations
13. Outstanding actions
14. Overall assessment summary
15. Limitations and verification status

```bash
python -m prelaunch_security assessment export 1 --format md --out SECURITY_REPORT.md
python -m prelaunch_security assessment export 1 --format json --out assessment.json
python -m prelaunch_security assessment export 1 --format pdf --out assessment.pdf
```

Secret patterns and credential-like assignments in notes, evidence, and findings are masked before storage and again before export. Export paths are validated against `..` traversal and must match the requested format's extension. Every report states that it is an evidence snapshot, **not a certification or a claim that the application is completely secure**.

## Example assessment report (synthetic data)

`examples/synthetic-assessment.md`, `.json`, and `.pdf` were generated by the real CLI from a fabricated assessment of `ExamplePlant (SYNTHETIC)` on the reserved `.invalid` domain. They contain no real target or credentials (only `[SYNTHETIC-KEY-NOT-REAL]`), and demonstrate passed, failed, blocked, manual-review, and not-run statuses alongside findings and outstanding actions. Regenerate them with `bash examples/generate_synthetic_example.sh`.

Excerpt from `examples/synthetic-assessment.md`:

```markdown
# Security Assessment Report

**Product:** AI Application Security Assessment Toolkit · **Created and developed by Anirudh M.**
**Assessment:** #1 Example: Demo App staging assessment (SYNTHETIC) · status: completed

## 3. Assessment scope
- Declared scope: SYNTHETIC EXAMPLE ONLY — https://demo-plant.example.invalid (reserved .invalid domain, no real target)
- Authorization: confirmed by operator

## 14. Overall assessment summary

12 of 18 selected checks passed; 1 failed; 3 require manual review; 3 findings recorded. This report is an evidence snapshot, not a certification or a claim that the application is completely secure.

## 15. Limitations and verification status

Automated scanners are pragmatic heuristics and do not replace code review or penetration testing. Dashboard-only controls (provider key restrictions, HTTPS/HSTS, DNS SPF/DKIM/DMARC, MFA, billing caps, backup restore tests) require operator verification. Only checks with recorded evidence are marked passed.
```

## Configuration

Environment variables (see `.env.example` — placeholders only) or `--state-db` on assessment commands:

| Variable | Purpose |
|---|---|
| `PRELAUNCH_STATE_DB` | SQLite state database path (default: `./.prelaunch-security/state.db`) |
| `PRELAUNCH_CATALOG` | Override path to `data/checks.json` |
| `PRELAUNCH_ALLOWED_PROBE_HOSTS` | Comma-separated extra hosts allowed for live probes (your own staging only) |
| `PLANTLY_SECRET_KEY`, `PLANTLY_WEBHOOK_SECRET` | Required 32+ random-byte secrets for Plantly |
| `PLANTLY_DB_PATH`, `PLANTLY_BASE_URL`, `PLANTLY_ALLOWED_ORIGINS`, `PLANTLY_SECURE_COOKIE` | Plantly runtime settings |
| `PLANTLY_VULNERABLE` | `1` enables localhost-only teaching mode |

Generate secrets with `python3 -c "import secrets; print(secrets.token_hex(32))"`. Never commit `.env` or paste real secrets into prompts, logs, or issues.

## Security limitations and responsible use

- **Authorized targets only.** Live HTTP probes are restricted to `localhost`, `127.0.0.1`, `::1`, or hosts explicitly allowlisted in `PRELAUNCH_ALLOWED_PROBE_HOSTS` (your own staging). Audit import into an assessment requires `--scope` and `--authorized`. Do not run live checks against systems you do not own or have written permission to test.
- **No destructive tests.** Checks are passive/static or conservative HTTP probes; Plantly's `--vulnerable` teaching mode is refused on non-localhost binds.
- **Not a certification or penetration test.** This is an assessment and evidence-management tool. Static scanners are pragmatic heuristics (Python-focused), not a full code review, exploit chain validation, or an independent penetration test. Passing checks does **not** establish that an application is completely secure.
- **Manual operator controls remain outside automation:** provider key rotation/least privilege/billing caps/usage logs (Check 25), independent security review (Check 26), registry advisory database lookup (Check 21), production HTTPS 301/308 + HSTS, DNS SPF/DKIM/DMARC, owner MFA, and backup restore verification.
- **Evidence hygiene:** notes, evidence, and findings are redacted before storage and export, but operators remain responsible for not submitting real credentials to prompts, logs, or public issues.
- **Data retention and deletion:** SQLite state persists locally; use `assessment delete <id> --confirm` to remove an assessment and its linked checks, findings, and evidence. Back up or destroy the database according to your own retention policy.
- **Environment-specific verification status:** GitHub Actions execution is verified via `gh run view` (see Testing and verification). Locally on 2026-12-28, `docker compose config --quiet` passed, but `docker build` failed to reach the Docker daemon socket, so local Docker image build and container runtime execution remain **UNVERIFIED**. Dashboard-only and manual operator controls listed above remain manual (not automatically verified). No external security certification or endorsement is claimed.

## Testing and verification

```bash
python -m compileall -q src tests scripts
python -m pytest -q
PYTHON=/path/to/python-with-pytest bash scripts/verify.sh
python -m prelaunch_security audit --path .
```

`scripts/verify.sh` runs compile, pytest, static audit, and `gitleaks git` (when installed) and fails on secret findings. `audit --path .` includes the toolkit's Git-history secret scan.

**CI and Docker (exact workflow behavior, `.github/workflows/ci.yml`):**

- `verify` job (`ubuntu-latest`, Python `3.12`):
  - Checkout with `fetch-depth: 0` (full Git history); `pip install -r requirements.lock`; `pip install --no-deps -e .`.
  - `python -m compileall -q src tests scripts` and `python -m pytest -q`.
  - Static-only toolkit audit: `python -m prelaunch_security audit --path . --json > audit-results.json` (no `--url`, so this step runs no live HTTP probes).
  - Pinned Gitleaks `8.24.3` full-history scan: `./gitleaks git --no-banner --redact --exit-code 1`.
  - Local Plantly (`serve-plantly --port 8765`) + exposed-path check: `bash scripts/check-exposed.sh http://127.0.0.1:8765`.
  - Uploads `audit-results.json` as artifact `security-audit-results`.
- `docker-build` job (`ubuntu-latest`): checkout and `docker build -t prelaunch-security-toolkit:ci .` **only**. This builds the image — **it does not start a container or run any container runtime test**.

Verified GitHub Actions runs (checked via `gh run view`, `headSha` and job conclusions confirmed):

- Commit `f569ec6c5fce613588bcb589be08cd57465a39b7`: run `52301366688` (`2026-12-28`) — `verify` and `docker-build` both `success`, no steps skipped.
- Commit `24e19ff2c5973397d5b951342dbb1c3338369ff5`: run `51916194975` (`2026-12-26`) — `verify` and `docker-build` both `success`.

Local Docker status (2026-12-28): `docker compose config --quiet` passed (exit `0`), but `docker build -t prelaunch-security-toolkit:local .` failed (exit `1`) with `failed to connect to the docker API at unix:///Users/anirudhm/.docker/run/docker.sock` (`no such file or directory`). Local image build and container runtime execution are therefore **UNVERIFIED**.

## Docker and CI

```bash
docker compose config --quiet
docker build -t prelaunch-security-toolkit:local .
docker compose run --rm toolkit
docker compose up --build plantly
```

> **Docker verification status:** CI `docker-build` runs `docker build -t prelaunch-security-toolkit:ci .` only — an image build, **not** a container runtime test (passed on `f569ec6`, run `52301366688`, and on `24e19ff`, run `51916194975`). Locally on 2026-12-28, `docker compose config --quiet` passed, but `docker build -t prelaunch-security-toolkit:local .` failed because the Docker daemon socket was unavailable, so local image build and container execution remain **UNVERIFIED**.

## Roadmap

- Additional language/framework static detectors (Node.js, Go, Ruby) beyond current Python-focused heuristics.
- Structured SARIF export for CI security dashboards.
- Optional JSON/YAML assessment configuration file for repeatable check selection.
- Optional web UI as a separate layer over the CLI core (never a dependency of the core engine).

## Documentation index

- `docs/CHECKS_REFERENCE.md` — all 27 checks, 7 bonus checks, Priority Eight, red flags
- `SECURITY_PROMPTS.md` — all 36 prompts
- `SECURITY_REPORT.md` — evidence-backed report on this toolkit itself
- `examples/README.md` and `examples/synthetic-assessment.{md,json,pdf}` — synthetic example reports and their generator
- `ARCHITECTURE.md`, `docs/architecture/*.md`, `DATABASE_DESIGN.md`, `API_SPECIFICATION.md`, `SECURITY_ARCHITECTURE.md`
- `docs/IMPLEMENTATION_TRACEABILITY.md`, `docs/PDF_CONTENT_INVENTORY.md`, `docs/PDF_COVERAGE_MATRIX.md`, `docs/FINAL_PDF_AUDIT.md` — internal source traceability
- `CHECKLIST.md`, `SECURITY_MAP.md`, `SECURITY_RUNBOOK.md`, `SECRETS.md`, `SECURITY_REVIEW.md`, `RESTORE.md`, `CLAUDE.md.example` — companion operator templates
- `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `LICENSE`

## Contributing, security and license

Contributions are welcome under `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`. Please do not weaken tests, shorten prompts, or commit secrets or the source document. Report security issues privately as described in `SECURITY.md`.

Released under the MIT License — see `LICENSE`.

## Author & Connect

**Author:** [Anirudh M.](https://github.com/Anirudhm44) — Electrical and Electronics Engineering student and creator of the AI Application Security Assessment Toolkit.

- **GitHub:** [https://github.com/Anirudhm44](https://github.com/Anirudhm44)
- **LinkedIn:** [https://www.linkedin.com/in/anirudhm4](https://www.linkedin.com/in/anirudhm4)
- **Repository:** [https://github.com/Anirudhm44/prelaunch-security-toolkit](https://github.com/Anirudhm44/prelaunch-security-toolkit)

These same profile links appear in `prelaunch-security about` and in every generated Markdown, JSON, and PDF report.

---

**AI Application Security Assessment Toolkit**  
Created and maintained by [Anirudh M.](https://github.com/Anirudhm44)  
GitHub: [https://github.com/Anirudhm44](https://github.com/Anirudhm44)  
LinkedIn: [https://www.linkedin.com/in/anirudhm4](https://www.linkedin.com/in/anirudhm4)
