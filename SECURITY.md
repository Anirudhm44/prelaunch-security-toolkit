# Security Policy

## Scope

This repository contains the **AI Application Security Assessment Toolkit** — an independent, reusable security assessment CLI, prompt catalog, and documentation set for AI-built web applications — plus a hardened "Plantly" reference application with an intentional `--vulnerable` teaching mode. The catalog's original provenance is documented in `docs/PDF_CONTENT_INVENTORY.md`. Security issues in the hardened toolkit/app are in scope; intentional weaknesses in `--vulnerable` mode are by design and must never be deployed.

## Supported versions

| Version | Security fixes |
|---|---|
| `1.1.x` (current) | Yes |
| `1.0.x` | Yes |

## Reporting a vulnerability

Do **not** open a public GitHub issue for an exploitable vulnerability.

1. Use GitHub's private vulnerability reporting (Security → Report a vulnerability) on the repository, or contact the maintainers privately.
2. Include: affected file/line or endpoint, steps to reproduce, impact, and any suggested fix. Never attach real credentials or personal data.
3. Expect an acknowledgement within 7 days and a remediation plan within 30 days for confirmed issues.

## Secrets discipline

- Never commit `.env`, API keys, tokens, or passwords. `.env.example` contains placeholders only.
- Suspected secrets found in code or history should be **rotated in the provider dashboard first**, then removed and history-purged if appropriate (PDF Checks 24–25).
- The toolkit masks detected secret values in every finding; do not paste live secrets into AI prompts, chat, or issue trackers.

## Safe local use

- Run `python -m prelaunch_security serve-plantly --vulnerable` **only** on `127.0.0.1` for teaching/demonstration. Never expose it to a network or deploy it.
- Live HTTP probes are restricted to localhost / `PRELAUNCH_ALLOWED_PROBE_HOSTS` (your own staging). Do not scan third-party systems.
- Before deploying any app built with this toolkit, complete the manual operator actions in `SECURITY_REPORT.md` (HTTPS redirect/HSTS, provider key restrictions, billing caps, DNS SPF/DKIM/DMARC, owner MFA, backup restore test).

## Verification gate

```sh
python3 -m compileall -q src tests scripts
python3 -m pytest -q
python3 -m prelaunch_security audit --path . --url http://127.0.0.1:8765
gitleaks git --no-banner -v   # on an initialized Git repository
```

---

**AI Application Security Assessment Toolkit**  
Created and maintained by [Anirudh M.](https://github.com/Anirudhm44)  
GitHub: [https://github.com/Anirudhm44](https://github.com/Anirudhm44)  
LinkedIn: [https://www.linkedin.com/in/anirudhm4](https://www.linkedin.com/in/anirudhm4)
