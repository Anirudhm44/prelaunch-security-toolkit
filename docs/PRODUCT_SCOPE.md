# Product Scope

## In scope (from the PDF)

1. **Prompt & checklist system** — all 36 copy-paste prompts (00, 01–27, B1–B7, Incident Response), 27-check severity-indexed checklist, Priority Eight, red flags, "done when" and "watch out for" criteria, glossary, and post-launch maintenance tables.
2. **Operator workflow** — checkpoint → Project Context + `SECURITY_MAP.md` → checks 01–25 → Check 26 review → Check 27 verification & `SECURITY_REPORT.md`; plus incident response and maintenance cadence.
3. **Executable local/lab verification** — static scanners (secrets, env, dangerous sinks, injection patterns, dependency hygiene, exposed files, Git history), live HTTP probes (headers, CORS, HTTPS/HSTS, exposed paths, rate limiting), and "try to break it" integration tests against the Plantly reference app.
4. **Report artifact generation** — `SECURITY_MAP.md`, `CHECKLIST.md`, `SECURITY_RUNBOOK.md`, `SECRETS.md`, `SECURITY_REVIEW.md`, `RESTORE.md`, `SECURITY_REPORT.md`, plus `scripts/check-exposed.sh`.
5. **Hardened Plantly reference application** — implementing the security controls described in checks 01–20 and 23 so that the verification suite has a real, persistent, testable target.

## Out of scope (explicitly documented, not silently dropped)

| Area | Reason | Preserved in |
|---|---|---|
| Live provider dashboard actions (stripe listen, OpenAI billing caps, DNS SPF/DKIM/DMARC, GitHub push protection, MFA on owner accounts, key revocation) | Require the operator's credentials and external consoles; cannot be automated safely from this repo | `SECURITY_PROMPTS.md`, `docs/CHECKS_REFERENCE.md`, `docs/MAINTENANCE.md`, generated `SECURITY_REPORT.md` manual-actions section |
| Full LLM-driven code review (Check 26) and AI-generated code fixes | Requires user's chosen AI tool and full target codebase; toolkit supplies the exact prompt + report schema | `SECURITY_PROMPTS.md`, `templates.py` |
| Attacks against third-party production domains | PDF p. 59 prohibits destructive tests against production | `docs/ACCEPTANCE_CRITERIA.md`, `scripts/check-exposed.sh` (own-domain guard message) |
| Real payment processing / external Stripe calls | Would require live credentials and external side effects | Local deterministic HMAC-verified webhook simulator in Plantly (Check 19 semantics preserved) |
| Redistribution of the source PDF | Authorization not established | Repository does not embed `Claude.pdf` |

## Deliverable boundaries

```
docs/ + SECURITY_PROMPTS.md + CHECKLIST.md + CLAUDE.md.example   → PDF content coverage
data/checks.json + src/prelaunch_security/catalog.py             → structured catalog
src/prelaunch_security/cli.py + scanners/ + store.py + report.py → executable toolkit
src/prelaunch_security/plantly/                                  → reference target app
tests/ + .github/workflows/ci.yml + scripts/                     → verification & CI
Dockerfile + docker-compose.yml + .env.example                   → reproducible execution
```
