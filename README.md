# AI Application Security Assessment Toolkit

*Created and developed by Anirudh M.*

An independent, reusable security assessment CLI and automation toolkit for AI-built web applications. It combines a 27-check security catalogue, 36 operator prompts, static and live scanners, a SQLite-backed assessment lifecycle, and a hardened reference application — so a developer can scope an assessment, collect evidence, track findings and remediation, and export reproducible reports.

> **Provenance:** the check catalogue and prompt set were transformed from a 67-page source document (*Pre-Launch Security Toolkit — Lock down your vibe-coded app before launch*). The source PDF is **not redistributed** (redistribution authorization is not established). Page-level traceability is preserved in `docs/PDF_CONTENT_INVENTORY.md`, `docs/PDF_COVERAGE_MATRIX.md`, and `docs/FINAL_PDF_AUDIT.md`. The toolkit itself is standalone and does not read or require that document.

## Problem statement

AI-assisted development ships fast, but authentication gaps, exposed secrets, client-trusted prices, permissive CORS, missing headers, and untested admin routes reach production. Manual checklists are easy to skip and hard to evidence. This toolkit gives developers a repeatable, testable workflow from **Application → Scope → Checks → Tests → Evidence → Findings → Remediation → Final Report**, with explicit status semantics and redacted evidence.

## Key features

- **27 primary security checks** (`01`–`27`) and **7 bonus checks** (`B1`–`B7`) in a machine-readable catalogue (`data/checks.json`), plus Priority Eight, 10 red flags, 20 glossary terms, a feature→checks matrix, a maintenance cadence, and 29 exposed paths.
- **36 copy-paste operator prompts** (`00`, `01`–`27`, `B1`–`B7`, `INCIDENT`) exported to `SECURITY_PROMPTS.md` and available individually via `prompt <id>`. Prompt export is *not* a direct AI API integration; AI-generated observations must be converted into findings and verified with tests.
- **Static scanners:** secret patterns, public-prefix misuse, insecure env fallbacks, `.gitignore`/`.env.example`, Git history, dangerous HTML/SQL/debug/SSRF sinks, dependency/lockfile/CI hygiene, exposed files and `.dockerignore`.
- **Live HTTP probes (authorized targets only):** localhost or `PRELAUNCH_ALLOWED_PROBE_HOSTS` (your own staging), checking headers, CORS, CSRF Origin behavior, exposed paths, error leakage, and rate limiting.
- **Assessment lifecycle:** create scoped assessments with explicit authorization, select checks, import audit findings, record manual results (never `passed` without evidence), attach redacted evidence, track findings and remediation status, compare assessments, and delete assessment data explicitly.
- **Reports in Markdown, JSON, and PDF** (stdlib-only PDF writer), with 15 required sections, evidence references, outstanding actions, and explicit verification limitations.
- **Hardened Plantly reference app** (Python stdlib `http.server` + SQLite) with a localhost-only `--vulnerable` teaching mode for Check 27 attack tests.

## Architecture

```text
CLI (prelaunch_security.cli)
  ├── catalog.py             27 checks + 7 bonus + 36 prompts (bundled data/checks.json)
  ├── assessment.py          scopes, check status, evidence, findings, comparison, redaction
  ├── store.py               SQLite state (checklist_state, audit_runs, assessment tables)
  ├── report.py              Markdown / JSON / PDF report builders
  ├── pdf_report.py          stdlib PDF 1.4 writer (zero runtime dependencies)
  ├── templates.py           companion operator markdown templates
  ├── scanners/              secrets (incl. Git history), code, deps, exposed, http_probe
  └── plantly/               hardened reference app (config, db, security, app)
```

The core engine is CLI-first and independent of any UI. See `ARCHITECTURE.md` and `docs/architecture/` for diagrams, `DATABASE_DESIGN.md` for schemas, `API_SPECIFICATION.md` for the Plantly API, and `SECURITY_ARCHITECTURE.md` for security boundaries.

## Technology stack

- **Python 3.11+ standard library at runtime** — zero third-party runtime dependencies (`sqlite3`, `hashlib.scrypt`, `hmac`, `http.server`, `urllib`).
- **Development only:** `pytest` (pinned in `requirements.lock`), optional `pre-commit`, `gitleaks` for secret scanning.
- **Packaging:** `pyproject.toml` (setuptools), console script `prelaunch-security`.
- **Optional:** Docker / Docker Compose and GitHub Actions CI.

## Installation

Requires Python 3.11+, Git, and (optionally) Docker. No project-specific environment variables are needed for basic use.

```bash
git clone <your-fork-or-clone-url>/prelaunch-security-toolkit.git
cd prelaunch-security-toolkit
python3 -m venv .venv
source .venv/bin/activate                 # Windows: .venv\Scripts\activate
python -m pip install -r requirements.lock
python -m pip install -e .                # editable (development)
# or: python -m pip install --no-deps .   # non-editable (installed package, from any directory)
```

**Upgrade:** `git pull && python -m pip install -r requirements.lock && python -m pip install -e .` (or re-run `pip install --no-deps .` for non-editable installs). State lives in SQLite (`.prelaunch-security/state.db` or `PRELAUNCH_STATE_DB`), separate from the installed code, so upgrades preserve assessments.

**Uninstall:** `python -m pip uninstall prelaunch-security-toolkit`, then delete the workspace directory containing `.prelaunch-security/state.db` and any generated templates if you no longer need them.

## Quick start

```bash
python -m prelaunch_security --help
python -m prelaunch_security init --dir .                 # templates + SQLite state + guided next steps
python -m prelaunch_security list                         # 27 checks
python -m prelaunch_security priority                     # Priority Eight + red flags
python -m prelaunch_security show 01                      # full check card
python -m prelaunch_security prompt 02                    # copy-paste prompt with Project Context
python -m prelaunch_security prompts --out SECURITY_PROMPTS.md
```

## Security assessment workflow

1. **Initialize a workspace:** `python -m prelaunch_security init --dir .`
2. **Create a scoped assessment:** declare the target and confirm authorization for live testing:
   ```bash
   python -m prelaunch_security assessment create \
     --name "Staging audit" --application "My App" --environment staging \
     --scope "http://127.0.0.1:8765 (local staging)" --authorized
   ```
   Without `--authorized`, the assessment is a draft and **importing audit evidence is blocked**.
3. **Select checks:** `python -m prelaunch_security assessment select-priority 1` or `assessment select 1 --checks 01,02,03,09`.
4. **Run automated checks:**
   ```bash
   python -m prelaunch_security audit --path /path/to/your/app --no-history
   python -m prelaunch_security assessment import-audit 1
   ```
   To run live probes against your own local app:
   ```bash
   cp .env.example .env
   # set PLANTLY_SECRET_KEY and PLANTLY_WEBHOOK_SECRET to random 32+ byte values
   export $(grep -v '^#' .env | xargs)
   python -m prelaunch_security serve-plantly --host 127.0.0.1 --port 8765
   # second terminal:
   python -m prelaunch_security audit --path /path/to/your/app --url http://127.0.0.1:8765
   bash scripts/check-exposed.sh http://127.0.0.1:8765
   ```
   `--vulnerable` teaching mode is localhost-only (`--host 127.0.0.1`). Never expose it.
5. **Record manual results and evidence:**
   ```bash
   python -m prelaunch_security assessment set 1 25 manual_review --note "Rotate provider key in dashboard"
   python -m prelaunch_security assessment evidence add 1 --label "auth test output" \
     --check 01 --file evidence.txt
   python -m prelaunch_security assessment finding add 1 --check 03 \
     --title "Missing owner_id filter" --severity CRITICAL --remediation "Scope every query by owner_id"
   python -m prelaunch_security assessment finding status 1 fixed
   ```
   A check can only be marked `passed` when `--evidence` or `--note` is supplied; evidence is redacted before storage.
6. **Compare and export:**
   ```bash
   python -m prelaunch_security assessment compare 1 2
   python -m prelaunch_security assessment export 1 --format md --out SECURITY_REPORT.md
   python -m prelaunch_security assessment export 1 --format json --out assessment.json
   python -m prelaunch_security assessment export 1 --format pdf --out assessment.pdf
   python -m prelaunch_security assessment status 1 completed
   ```
   Statuses are distinct: `not_run`, `passed`, `failed`, `blocked`, `skipped`, `manual_review`; findings use `open`, `in_progress`, `fixed`, `accepted_risk`.

### Example report excerpt

```markdown
# Security Assessment Report
**Product:** AI Application Security Assessment Toolkit · **Created and developed by Anirudh M.**
**Assessment:** #1 Staging audit · status: in_progress

## 14. Overall assessment summary
8 of 11 selected checks passed; 1 failed; 1 require manual review; 1 findings recorded.
This report is an evidence snapshot, not a certification or a claim that the application is completely secure.
```

A full generated example for this toolkit is in `SECURITY_REPORT.md`.

## AI-assisted workflow (no false integration claims)

`prompt <id>` and `prompts` export complete prompts with a Project Context block for use with Claude, ChatGPT, Cursor, or other coding assistants. Review the assistant's observations critically, convert confirmed issues into findings with `assessment finding add`, and verify them with actual tests or scanner evidence before marking a check `passed`.

## Configuration

Configuration is via environment variables (see `.env.example` — placeholders only) or `--state-db` on assessment commands:

| Variable | Purpose |
|---|---|
| `PRELAUNCH_STATE_DB` | SQLite state database path (default: `./.prelaunch-security/state.db`) |
| `PRELAUNCH_CATALOG` | Override path to `data/checks.json` |
| `PRELAUNCH_ALLOWED_PROBE_HOSTS` | Comma-separated extra hosts allowed for live probes (own staging only) |
| `PLANTLY_SECRET_KEY`, `PLANTLY_WEBHOOK_SECRET` | Required 32+ random-byte secrets for Plantly |
| `PLANTLY_DB_PATH`, `PLANTLY_BASE_URL`, `PLANTLY_ALLOWED_ORIGINS`, `PLANTLY_SECURE_COOKIE` | Plantly runtime settings |
| `PLANTLY_VULNERABLE` | `1` enables localhost-only teaching mode |

Generate secrets with `python3 -c "import secrets; print(secrets.token_hex(32))"`. Never commit `.env` or paste real secrets into prompts, logs, or issues.

## Testing

```bash
python -m compileall -q src tests scripts
python -m pytest -q
PYTHON=/path/to/python-with-pytest bash scripts/verify.sh
python -m prelaunch_security audit --path .
```

`audit --path .` includes the Git-history secret scan; `scripts/verify.sh` also runs `gitleaks git` when installed. CI (`.github/workflows/ci.yml`) runs compile, pytest, static audit, gitleaks, exposed-path checks against local Plantly, and a Docker build job.

## Docker

```bash
docker build -t prelaunch-security-toolkit:local .
docker compose run --rm toolkit
docker compose up --build plantly
```

> **Docker verification status: UNVERIFIED** in the development environment (Docker daemon socket unavailable). `docker compose config --quiet` validated the compose file; the image build and container run have not been executed here.

## Limitations

- Automated scanners are pragmatic heuristics, not a penetration test or certification; no claim of complete security is made.
- Dashboard-only controls (provider key rotation/restrictions, HTTPS 301/308 + HSTS, DNS SPF/DKIM/DMARC, owner MFA, billing caps, backup restore test) require manual operator action.
- AI prompt export provides no direct AI API integration; AI-generated analysis is unverified until backed by evidence.
- Live probes only target localhost or explicitly allowlisted own-staging hosts.
- Docker build/run and GitHub Actions execution are not verified locally.

## Roadmap

- Additional language/framework static detectors (Node.js, Go, Ruby) beyond the current Python-focused heuristics.
- Structured SARIF export for CI security dashboards.
- Optional JSON/YAML assessment configuration file for repeatable check selection.
- Optional web UI as a separate layer over the CLI core (never a dependency of the core engine).

## Contributing

See `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`. Do not weaken tests, shorten prompts, or commit secrets or the source PDF.

## Security

See `SECURITY.md` for scope, safe local use, and private vulnerability reporting.

## License

MIT — see `LICENSE`.

---

**AI Application Security Assessment Toolkit**  
*Created and developed by Anirudh M.*
