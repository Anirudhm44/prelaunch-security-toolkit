# Acceptance Criteria

Derived from the "DONE WHEN" and "WATCH OUT FOR" blocks of PDF pp. 8–60, the report quality criteria of p. 66, and the engineering verification needs of this repository.

## A. Content fidelity

| Criterion | Verification |
|---|---|
| Every one of the 67 PDF pages appears in `docs/PDF_CONTENT_INVENTORY.md` with section, concepts, requirements, workflows, tables and destination | `tests/test_catalog.py::test_inventory_covers_all_pages` |
| Every PDF page has a row in `docs/PDF_COVERAGE_MATRIX.md` | `tests/test_catalog.py::test_coverage_matrix_covers_all_pages` |
| All 36 prompts (00, 01–27, B1–B7, INCIDENT) exist in `SECURITY_PROMPTS.md` and `data/checks.json` | `tests/test_catalog.py::test_all_prompts_present` |
| All 27 checks carry area, severity, estimated duration, meaning, failure scenario, self-check, done-when, watch-outs and PDF page refs | `tests/test_catalog.py::test_check_completeness` |
| Priority Eight, red flags, glossary (20 terms), feature→checks matrix, maintenance cadence and report anti-patterns are documented | `tests/test_catalog.py::test_reference_content_present` |

## B. Check-level acceptance (PDF "DONE WHEN" translated to executable criteria)

| Check(s) | Acceptance criteria | Automated evidence |
|---|---|---|
| 01, 09, 15, 17 | Signed-out → 401 on all protected endpoints; user A → 403/404 on user B's resources; normal user → 403 on admin routes; cookie flags `HttpOnly; Secure; SameSite=Lax`; logout destroys session; used/expired/superseded reset tokens rejected; unknown email response identical | `tests/test_plantly_auth.py` |
| 02, 11, 24, 25 | No secret patterns in source/build/git history; no secret under public prefix; `.env` gitignored; fail-fast config; `SECRETS.md` contains no values; rotation list surfaced | `tests/test_scanners.py`, `tests/test_cli.py` |
| 03, 06, 07, 10, 18 | Two-user isolation proven; strict validation rejects negative/oversized/wrong-type/extra `role` fields; XSS payloads rendered as escaped text; injection payloads return 400/empty; disguised HTML, script SVG, oversize and `../` uploads rejected | `tests/test_plantly_data.py`, `tests/test_scanners.py` |
| 04, 12, 13, 14, 16, 20 | Security header set present; CSP enforced; X-Powered-By absent; unknown Origin gets no Allow-Origin; 429 + Retry-After after threshold; foreign Origin state-changing request rejected; 404/500/validation errors contain no stack traces, paths or SQL | `tests/test_plantly_network.py`, `tests/test_scanners.py` |
| 08 | Failed login produces structured JSON event with UTC timestamp, user, IP, request ID, outcome; no passwords/tokens in logs | `tests/test_plantly_auth.py` |
| 19 | Tampered client price ignored; negative quantity rejected; reused coupon rejected atomically; success URL never fulfils; unsigned and duplicate webhooks rejected/ignored | `tests/test_plantly_payments.py` |
| 21, 22, 23 | Dependency & unused-package audit works; `scripts/check-exposed.sh` covers the exact PDF path list; sensitive paths return 404; `.dockerignore` excludes secrets | `tests/test_scanners.py`, `tests/test_plantly_network.py` |
| 26, 27 | `SECURITY_REVIEW.md` and `SECURITY_REPORT.md` include all PDF-required sections; every "Passed" has evidence; manual-only actions listed | `tests/test_report.py`, `tests/test_cli.py` |

## C. Report quality (PDF p. 66)

A valid generated `SECURITY_REPORT.md` **must**:
- List all 27 checks including N/A ones.
- Give evidence (test name or command) for every "Passed".
- Provide specific next steps for every open item.
- Provide a clear list of manual actions only the operator can perform.
- Never say "Everything looks secure!" without evidence, never hide Critical items as N/A, and never weaken/delete tests to pass.

## D. Operational acceptance

- `python -m prelaunch_security --help` and all subcommands run without runtime third-party packages.
- `pytest -q` passes completely.
- `python -m compileall -q src tests` passes.
- `docker compose up --build` starts the toolkit CLI container and Plantly service (when Docker daemon is available).
- `.env.example` contains placeholders only; no real secret is committed anywhere.
- CI runs compile, pytest, secret scan and exposed-path checks on every push.

## E. Actual verification status (2026-12-25)

| Criterion | Status | Evidence / limitation |
|---|---|---|
| A (content fidelity: 67 pages, 36 prompts, 27 checks, reference content) | VERIFIED | `pytest -q`: 40 passed; `docs/FINAL_PDF_AUDIT.md` |
| B (check-level acceptance against hardened Plantly + scanners) | VERIFIED | `pytest -q`: 40 passed, 0 failed |
| C (report quality) | VERIFIED | `SECURITY_REPORT.md` generated from real audit + marks; all 27 checks listed, evidence per pass, manual actions listed |
| D — compile / pytest / CLI / `.env.example` | VERIFIED | `compileall`, `pytest -q`, `audit --path .`, `init`, `report` all executed |
| D — `docker compose up --build` | BLOCKED | Docker daemon socket unavailable in this environment; image/compose files authored but not built/run |
| D — CI execution on GitHub | NOT IMPLEMENTED (external) | `.github/workflows/ci.yml` authored; no GitHub push performed (`gh` unavailable) |
| Git history secret scan of this repository | DOCUMENTED | Scanner tested on temp Git repo; gitleaks wired into CI and pre-commit; repo not yet initialized |
