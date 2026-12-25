# AI Application Security Assessment Toolkit

An independent, reusable security assessment toolkit for AI-built web applications. It provides a machine-readable 27-check catalog, 36 operator prompts, executable static/live scanners, a persistent evidence workflow, and a hardened reference application for validating fixes — usable on any project, not tied to a single document or framework.

**What you get:**

- a complete, machine-readable check catalog (`data/checks.json`)
- all 36 copy-paste prompts (`SECURITY_PROMPTS.md`)
- an executable Python CLI and static/live scanner (`prelaunch-security`)
- a hardened “Plantly” reference web app with a deliberate `--vulnerable` teaching mode
- a persistent SQLite state/report workflow for Check 27 evidence
- Docker, CI, tests, and traceability/audit docs

> Provenance note: the check catalog and prompt set were transformed from the 67-page **“Pre-Launch Security Toolkit — Lock down your vibe-coded app before launch”** source document. The source PDF is **not redistributed** because redistribution authorization is not established; page-level traceability is preserved in `docs/PDF_CONTENT_INVENTORY.md`, `docs/PDF_COVERAGE_MATRIX.md`, and `docs/FINAL_PDF_AUDIT.md`.

## Assessment coverage

- **27 primary security checks** (CRITICAL/HIGH/MEDIUM/REVIEW/VERIFY) and **7 bonus checks**.
- **36 operator prompts**: `00` setup + `01`–`27` check prompts + `B1`–`B7` bonus prompts + `INCIDENT` emergency card (`SECURITY_PROMPTS.md`).
- Priority Eight: `02, 11, 24, 25, 03, 01, 09, 19`.
- 10 red flags, 20-term glossary, feature-to-check matrix, maintenance cadence, exposed-path list (29 paths), report quality criteria.
- Automated evidence: `SECURITY_REPORT.md` (generated from real audit runs and test marks); source provenance: `docs/PDF_CONTENT_INVENTORY.md`, `docs/PDF_COVERAGE_MATRIX.md`, `docs/FINAL_PDF_AUDIT.md`.

## Features (implemented)

- `list/show/priority/prompt/prompts/context/map/init/mark/audit/report/check-exposed/serve-plantly` CLI commands.
- Static scanners: secret patterns + public-prefix misuse + insecure env fallbacks + `.gitignore/.env.example` checks + Git history scan (Check 02/11/24), XSS/SQL/debug/SSRF code sinks (07/10/20/B2), dependency/lockfile/CI/Dependabot checks (21/22), exposed-file/dockerignore checks (23).
- Live HTTP probe (localhost/own-staging only): security headers, CORS reflection/wildcard, CSRF Origin behavior, exposed sensitive paths, stack-trace/error leakage, 429 rate-limit signal.
- SQLite state DB (`.prelaunch-security/state.db` or `PRELAUNCH_STATE_DB`) for checklist marks, audit runs, findings.
- Evidence-backed `SECURITY_REPORT.md` generator with all 27 checks, statuses, evidence, manual actions.
- Hardened Plantly reference app (stdlib `http.server` + SQLite): signup/login/logout/reset, server-side sessions, CSRF origin+token checks, owner-scoped plant CRUD, strict validation, security headers, safe errors/request IDs, rate limiting, upload magic-byte checks, signed/idempotent webhooks, server-side pricing/coupons, admin role checks, redacted security logging.
- `--vulnerable` teaching mode (localhost-only) that intentionally disables selected protections for Check 27 demonstrations.

## Tech stack

- Python 3.11+ standard library (runtime) — zero runtime third-party dependencies (Check 21/22 supply-chain minimization).
- SQLite (`sqlite3`) for persistent state and Plantly data.
- Pytest for the Check 27 “try to break it” suite (dev dependency).
- Docker / Docker Compose for reproducible runs.
- GitHub Actions for CI (`compileall`, pytest, static audit, gitleaks, exposed-path check, Docker build).

## Repository layout

```text
.
├── data/checks.json                 # machine-readable catalog (generated)
├── docs/                            # PDF analysis, requirements, architecture, traceability, audit
├── scripts/
│   ├── build_catalog.py             # regenerates checks.json
│   ├── check-exposed.sh             # Check 23 exposed-path probe (own domain only)
│   └── verify.sh                    # local verification gate
├── src/prelaunch_security/
│   ├── cli.py / catalog.py / store.py / report.py / templates.py
│   ├── scanners/                    # secrets/code/deps/exposed/http_probe
│   └── plantly/                     # hardened reference app (+ vulnerable mode)
├── tests/                           # pytest “try to break it” suite
├── .github/workflows/ci.yml
├── Dockerfile
├── docker-compose.yml
├── SECURITY_PROMPTS.md
└── .env.example
```

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.lock
python -m pip install -e .
python -m prelaunch_security --help
```

### CLI examples

```bash
python -m prelaunch_security list
python -m prelaunch_security priority
python -m prelaunch_security show 01
python -m prelaunch_security prompt 00
python -m prelaunch_security init --dir .
python -m prelaunch_security mark 01 done --note "verified by pytest"
python -m prelaunch_security audit --path . --no-history
python -m prelaunch_security report --out SECURITY_REPORT.md
python -m prelaunch_security check-exposed https://your-own-domain.example
```

### Run Plantly (hardened reference app)

```bash
cp .env.example .env
# set PLANTLY_SECRET_KEY and PLANTLY_WEBHOOK_SECRET to random 32+ byte values
export $(grep -v '^#' .env | xargs)
python -m prelaunch_security serve-plantly --host 127.0.0.1 --port 8765
# vulnerable teaching mode (localhost only, NEVER expose):
python -m prelaunch_security serve-plantly --host 127.0.0.1 --port 8765 --vulnerable
```

## Testing / verification

```bash
python -m compileall -q src tests scripts
python -m pytest -q
python -m prelaunch_security audit --path . --no-history
bash scripts/verify.sh
```

Evidence-backed Check 27 tests cover auth/IDOR/role checks, validation, XSS escaping, injection-shaped inputs, upload restrictions, security headers/CORS/CSRF/rate limits/error handling, webhook signature/idempotency/pricing integrity, scanner behavior, CLI state persistence, and report quality criteria.

## Docker

```bash
docker build -t prelaunch-security-toolkit:local .
docker compose run --rm toolkit
docker compose up --build plantly
```

> Docker verification status: **BLOCKED in this environment** (`docker` daemon/socket unavailable). CI includes a Docker build job; run the commands above on a machine with Docker running.

## Security notes

- Never commit `.env` or real secrets; `.env.example` contains placeholders only.
- The scanner masks suspected secrets (first 4 chars + `[REDACTED]`).
- Plantly secrets are loaded from env vars and never printed; config fails fast when missing/weak.
- Live HTTP probing is restricted to localhost/own-staging targets to avoid accidental scanning of third-party systems.
- Dashboard-only controls (provider key restrictions, billing caps, DNS SPF/DKIM/DMARC, hosting WAF/HSTS/redirects, MFA enforcement in external accounts) are documented as manual operator actions.

## Documentation index

- `docs/PDF_CONTENT_INVENTORY.md` / `docs/PDF_COVERAGE_MATRIX.md` — page-by-page PDF extraction and coverage.
- `docs/PROJECT_DEFINITION.md`, `docs/PRODUCT_SCOPE.md`, `docs/REQUIREMENTS.md`, `docs/PRD.md`, `docs/USER_FLOWS.md`, `docs/ACCEPTANCE_CRITERIA.md` (also mirrored at the repository root).
- `docs/ARCHITECTURE.md`, `docs/architecture/*`, `docs/DATABASE_DESIGN.md`, `docs/API_SPECIFICATION.md`, `docs/SECURITY_ARCHITECTURE.md` (also mirrored at the repository root).
- `docs/IMPLEMENTATION_TRACEABILITY.md`, `docs/FINAL_PDF_AUDIT.md`, `docs/MAINTENANCE.md`, `docs/GLOSSARY.md`.
- `SECURITY_PROMPTS.md`, `docs/CHECKS_REFERENCE.md`, `SECURITY_REPORT.md`.
- Operator templates generated by `init`: `CHECKLIST.md`, `SECURITY_MAP.md`, `SECURITY_RUNBOOK.md`, `SECRETS.md`, `SECURITY_REVIEW.md`, `RESTORE.md`, `CLAUDE.md.example`.

## Known limitations

- No live provider dashboards were rotated/configured (manual by design).
- Docker runtime verification is blocked in this execution environment (daemon unavailable).
- GitHub publication cannot be performed automatically here (`gh` not installed/authenticated). See “Publish to GitHub”.
- The toolkit’s static scanners are pragmatic heuristics; they do not replace a professional penetration test (PDF Check 26/27 honesty note).

## Publish to GitHub

The repository is already initialized on `main` with its initial commits and a clean history scan. Verify before publishing:

```bash
cd /Users/anirudhm/prelaunch-security-toolkit
git status --short                  # must be empty
gitleaks git --no-banner -v
python -m prelaunch_security audit --path .
# create a PUBLIC repo under your account (requires gh auth login)
gh repo create <your-account>/prelaunch-security-toolkit --public --source=. --remote=origin --push
# or manually:
# git remote add origin git@github.com:<your-account>/prelaunch-security-toolkit.git
# git branch -M main
# git push -u origin main
```

Do not publish the source PDF unless redistribution is authorized.

## License

MIT (see `LICENSE`). The source PDF text/structure is referenced for transformation; the PDF itself is not redistributed.
