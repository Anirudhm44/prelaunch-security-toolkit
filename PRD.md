# Product Requirements Document (PRD)

## Problem statement

AI coding tools produce working features quickly, but omit security controls that do not produce visible failures (PDF p. 3). Builders without security specialization need to know **what to ask**, **how to self-test**, and **what "done" looks like** before launching an app that handles authentication, secrets, user data, uploads, or payments.

## Objectives

1. Preserve the PDF's complete 27-check + 7-bonus-check methodology in a navigable, structured form (`FR-001`–`FR-114`, `NFR-001`–`NFR-005`).
2. Provide all 36 copy-paste prompts in plain text (`SECURITY_PROMPTS.md`) plus a machine-readable catalog (`data/checks.json`).
3. Provide executable automation for the verifiable portions of the checks so a developer does not rely on guesswork (`ER-001`–`ER-006`).
4. Provide a real, persistent reference target (Plantly) and an automated "try to break it" test suite matching Check 27 (`FR-097`–`FR-101`).
5. Generate the exact report artifacts the PDF names, with evidence-backed statuses and explicit manual-only actions.

## Personas

| Persona | Need | Toolkit support |
|---|---|---|
| Solo AI-app builder (Claude Code / Cursor / Lovable / Bolt / v0 / Replit) | Fast triage and copy-paste prompts | Priority Eight, red flags, `SECURITY_PROMPTS.md`, `prelaunch-security show <id>` |
| Security-minded developer | Reproducible automation & CI enforcement | `prelaunch-security audit`, `report`, `scripts/check-exposed.sh`, pytest suite |
| Operator / incident responder | Clear actions under pressure | Emergency card, `INCIDENT` prompt, `SECURITY_RUNBOOK.md` template |
| Reviewer / portfolio viewer | Understand coverage & fidelity | Content inventory, coverage matrix, traceability, final audit |

## Functional overview

| Capability | PDF reference | Implementation |
|---|---|---|
| Check catalog & prompt export | pp. 2, 5, 6–64 | `data/checks.json`, `SECURITY_PROMPTS.md`, `CHECKLIST.md`, `cli.py` |
| Setup & artifact templates | pp. 6, 21, 51, 56, 58, 60, 62, 65 | `templates.py`, `cli.py init/map/runbook/review/report` |
| Persistent progress tracking | p. 5 | `store.py` (SQLite: `checklist_state`, `audit_runs`, `audit_findings`) |
| Static verification | pp. 9, 17, 19, 25, 27, 45, 47–54 | `scanners/secrets.py`, `code.py`, `deps.py`, `exposed.py` |
| Live HTTP verification | pp. 13, 29, 31, 33, 51 | `scanners/http_probe.py`, `scripts/check-exposed.sh` |
| Reference target + attack tests | pp. 7–45, 59 | `plantly/` + `tests/test_plantly_*.py` |
| Final evidence-backed report | pp. 59–60, 66 | `report.py` |

## Prioritization (PDF p. 4)

First hour: `02` Hide API keys → `11` Environment variables → `24` Scan Git history → `25` Rotate leaked keys → `03` Secure database → `01` Server-side auth → `09` Lock admin routes → `19` Prices & payments. Then 01–25 in order, finishing with 26 and 27.

## Constraints & assumptions

- Runtime uses Python 3.11+ standard library only to minimize supply-chain risk (`FR-075`–`FR-081`); `pytest` is a dev/test dependency.
- Live HTTP probes are restricted to `localhost` / `127.0.0.1` / explicitly configured staging URLs (`FR-098`).
- The toolkit never prints or stores secret values (`NFR-005`, `FR-092`).
- Dashboard-only controls are surfaced as manual actions rather than falsely marked "Passed" (`FR-095`, `FR-100`, `FR-101`, `NFR-001`).
- Source PDF text is summarized and structured rather than bulk-republished; the PDF binary is not included.
