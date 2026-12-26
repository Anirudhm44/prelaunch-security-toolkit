# Contributing

Contributions are welcome — especially new detector patterns, attack tests, and corrections to the assessment catalog and source-derived documentation.

## Ground rules

1. **Source fidelity:** Every PDF-derived change must map to a PDF page in `docs/PDF_CONTENT_INVENTORY.md` and `docs/PDF_COVERAGE_MATRIX.md`. Mark additions that are not in the PDF as `Engineering recommendation` in `docs/REQUIREMENTS.md`.
2. **No fabricated verification:** Statuses in `docs/IMPLEMENTATION_TRACEABILITY.md` and generated reports use `IMPLEMENTED`, `VERIFIED`, `DEPLOYED`, `DOCUMENTED`, `BLOCKED`, or `NOT IMPLEMENTED` and cite a command that actually ran.
3. **Never weaken or delete security tests** to make CI pass. Fix the root cause (PDF Check 27).
4. **No secret values** in code, fixtures, issues, or commits. `.env.example` must contain placeholders only.
5. **Do not redistribute the source PDF.**

## Local setup

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.lock
python -m pip install --no-deps -e .
```

## Before opening a PR

```sh
python -m compileall -q src tests scripts
python -m pytest -q
python -m prelaunch_security audit --path . --no-history --no-rate-limit-probe
```

Update `docs/CHECKS_REFERENCE.md`, `SECURITY_PROMPTS.md`, and `data/checks.json` via `scripts/build_catalog.py` when changing the catalog (do not hand-edit generated files). Add a test for every new protection or detector pattern; keep false positives low by excluding toolkit-owned detector/catalog/doc/test fixtures where appropriate.

## Style

- Python 3.11+, standard library only in `src/` (zero runtime third-party dependencies by design).
- Pytest for tests; `pytest` is dev-only.
- Keep CLI flags backwards compatible; document new flags in `README.md` and `docs/API_SPECIFICATION.md`.

## Security reports

See `SECURITY.md` for private disclosure instructions and `CODE_OF_CONDUCT.md` for community standards.

---

**AI Application Security Assessment Toolkit**  
Created and maintained by [Anirudh M.](https://github.com/Anirudhm44)  
GitHub: [https://github.com/Anirudhm44](https://github.com/Anirudhm44)  
LinkedIn: [https://www.linkedin.com/in/anirudhm4](https://www.linkedin.com/in/anirudhm4)
