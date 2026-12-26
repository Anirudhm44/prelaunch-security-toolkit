# System Architecture

## Architectural rationale

The PDF's methodology separates **human/AI judgment** (audit, fix, review) from **mechanically verifiable evidence** (self-checks, probes, automated tests). The repository mirrors that boundary:

- **Content plane**: faithful structured knowledge (catalog + prompts + check reference + maintenance + glossary) consumed by humans and AI coding tools.
- **Verification plane**: deterministic Python scanners + HTTP probes + Check 27 test suite + SQLite state/reporting.
- **Reference plane**: hardened Plantly application providing a real, persistent target to demonstrate and test the 27 protections.

```mermaid
flowchart TB
    subgraph Content["Content plane (PDF source of truth)"]
        PDF["Claude.pdf (external, not redistributed)"]
        CAT["data/checks.json + SECURITY_PROMPTS.md + docs/"]
        PDF -->|structured transformation| CAT
    end
    subgraph Operator["Operator / AI coding tool"]
        CLI["prelaunch_security CLI"]
        AI["Claude Code / Cursor / Lovable / Bolt / v0 / Replit"]
    end
    subgraph Verification["Verification plane (Python 3 stdlib)"]
        SC["Static scanners<br/>secrets · code · deps · exposed"]
        HP["HTTP probes<br/>headers · CORS · HTTPS · rate limit"]
        ST[("SQLite state<br/>checklist · audit_runs · findings")]
        RP["Report generator<br/>SECURITY_REPORT.md"]
    end
    subgraph Target["Reference plane"]
        PL["Plantly reference app (stdlib HTTP)"]
        PDB[("Plantly SQLite DB<br/>WAL + FK")]
    end
    CAT --> CLI --> AI
    CLI --> SC & HP & ST & RP
    SC & HP --> ST --> RP
    HP -->|localhost / staging only| PL
    PL --> PDB
    TESTS["pytest try-to-break-it suite"] --> PL
    TESTS --> RP
```

Detailed diagrams: [system overview](architecture/system-overview.md), [components](architecture/component-architecture.md), [data flow](architecture/data-flow.md), [sequence](architecture/sequence-diagrams.md), [database ERD](architecture/database-relationships.md), [deployment](architecture/deployment.md).

## Component responsibilities

| Component | Responsibility | PDF checks served |
|---|---|---|
| `catalog.py` + `data/checks.json` | Single source of truth for 27 checks, 7 bonus checks, prompt 00, incident prompt, severities, done-when, watch-outs, page refs | All |
| `templates.py` | Generate named PDF artifacts with no secret values | 00, 08, 23, 25, 26, 27, B3 |
| `store.py` | Persistent SQLite state: checklist marks, audit runs, assessments, checks, findings, evidence | 05 (checklist), 27 |
| `assessment.py` | Assessment lifecycle: authorization/scope, check statuses, redacted evidence, findings, comparison, deletion | 26, 27 |
| `pdf_report.py` | Dependency-free PDF 1.4 writer for assessment exports | 27, p. 66 |
| `scanners/secrets.py` | File/build/env/git-history secret scanning with masked findings | 02, 11, 24 |
| `scanners/code.py` | Dangerous output sinks, raw SQL/filter patterns, unsafe eval, SSRF URL fetch patterns | 06, 07, 10, 20, B2 |
| `scanners/deps.py` | Lockfile presence, dependency hygiene, dev/prod placement, unused package detection | 21, 22 |
| `scanners/exposed.py` | Public/build folder sensitive-file inspection & ignore-rule checks | 23 |
| `scanners/http_probe.py` | Live HTTP probes for headers, HSTS, CORS, rate limiting, cookie flags, exposed paths | 04, 12, 13, 14, 15, 23 |
| `report.py` | Evidence-backed `SECURITY_REPORT.md` and 15-section assessment exports (MD/JSON/PDF) | 27, p. 66 |
| `plantly/` | Hardened demo app (auth, ownership, uploads, payments, logging) + teaching mode | 01–20, 23, 27 |

## Trust boundaries

1. **Browser → Plantly**: untrusted input; validated strictly, CSRF-checked, no price or role trusted.
2. **Plantly → SQLite**: all queries parameterized; ownership enforced in every query; foreign keys on.
3. **Payment provider → Webhook route**: raw body HMAC verification before JSON parsing; idempotent event processing.
4. **Toolkit → target repo/URL**: read-only scans; HTTP probes restricted to localhost/staging; never destructive.
5. **Operator → external dashboards**: manual-only actions explicitly separated from automated results.

## Security & operational design

- **Deny by default**: `requireUser()` / `requireAdmin()` called inside handlers, not only middleware.
- **Fail-fast configuration**: `plantly/config.py` validates required secrets at startup without printing values; dev/prod separation.
- **Least privilege**: runtime uses only the Python standard library; dev tooling isolated in `requirements-dev.txt`.
- **Auditability**: every security-relevant event written as structured JSON with UTC timestamp, user ID, IP, user agent, request ID, outcome, with redaction and newline stripping.
- **Evidence orientation**: a check is `PASSED` only with a concrete test/command; dashboard-only items are `MANUAL`.
