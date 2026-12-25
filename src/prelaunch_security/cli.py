"""Command-line interface for the AI Application Security Assessment Toolkit."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import catalog, templates
from .report import generate_report
from .scanners import code as code_scan
from .scanners import deps as deps_scan
from .scanners import exposed as exposed_scan
from .scanners import http_probe
from .scanners import secrets as secrets_scan
from .store import StateStore


def _audit(path: Path, url: str | None, *, scan_history: bool = True, probe_rate_limit: bool = True) -> list[dict]:
    findings: list[dict] = []
    findings.extend(secrets_scan.run(path, scan_history=scan_history))
    findings.extend(code_scan.run(path))
    findings.extend(deps_scan.run(path))
    findings.extend(exposed_scan.run(path))
    if url:
        findings.extend(http_probe.run(url, probe_login_rate_limit=probe_rate_limit))
    return findings


def main(argv: list[str] | None = None) -> int:
    cat = catalog.load_catalog()
    parser = argparse.ArgumentParser(prog="prelaunch-security", description="AI Application Security Assessment Toolkit CLI (27 checks, 36 prompts)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list", help="List numbered checks")
    p.add_argument("--area", help="Filter by security area")
    p.add_argument("--severity", help="Filter by severity")

    sub.add_parser("priority", help="Priority Eight and red flags")

    p = sub.add_parser("show", help="Show a full check card")
    p.add_argument("id")

    p = sub.add_parser("prompt", help="Print one prompt with Project Context")
    p.add_argument("id")
    p.add_argument("--no-context", action="store_true")

    p = sub.add_parser("prompts", help="Export all 36 prompts")
    p.add_argument("--out", default="SECURITY_PROMPTS.md")

    p = sub.add_parser("context", help="Print or write the Project Context block")
    p.add_argument("--out")

    p = sub.add_parser("map", help="Generate SECURITY_MAP.md skeleton")
    p.add_argument("--out", default="SECURITY_MAP.md")

    p = sub.add_parser("init", help="Generate companion templates and initialise SQLite state")
    p.add_argument("--dir", default=".")

    p = sub.add_parser("mark", help="Record checklist progress in SQLite")
    p.add_argument("--state-db", default=None)
    p.add_argument("id")
    p.add_argument("status", choices=["pending", "in_progress", "done", "na", "manual"])
    p.add_argument("--note", default="")

    p = sub.add_parser("audit", help="Run static scanners and optional live HTTP probes")
    p.add_argument("--path", default=".")
    p.add_argument("--url", default=None)
    p.add_argument("--no-history", action="store_true")
    p.add_argument("--no-rate-limit-probe", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--state-db", default=None)

    p = sub.add_parser("report", help="Generate evidence-backed SECURITY_REPORT.md")
    p.add_argument("--out", default="SECURITY_REPORT.md")
    p.add_argument("--state-db", default=None)

    p = sub.add_parser("check-exposed", help="Probe sensitive paths on your own domain")
    p.add_argument("domain", help="Own domain or localhost URL (HTTPS recommended)")

    p = sub.add_parser("serve-plantly", help="Run the hardened Plantly reference app")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--vulnerable", action="store_true", help="Teaching mode (localhost only)")

    args = parser.parse_args(argv)
    store = StateStore(args.state_db) if hasattr(args, "state_db") and args.state_db else None

    if args.command == "list":
        rows = cat["checks"]
        if args.area:
            rows = [c for c in rows if c["area"].lower() == args.area.lower()]
        if args.severity:
            rows = [c for c in rows if c["severity"].lower() == args.severity.lower()]
        print(f"{'ID':<4} {'SEVERITY':<9} {'TIME':<12} {'AREA':<28} CHECK")
        for c in rows:
            print(f"{c['id']:<4} {c['severity']:<9} {c['duration']:<12} {c['area']:<28} {c['title']}")
        return 0

    if args.command == "priority":
        by_id = {c["id"]: c["title"] for c in cat["checks"]}
        print("THE PRIORITY EIGHT (first hour):")
        for i, cid in enumerate(cat["priority_eight"], 1):
            print(f"  {i}. {cid} — {by_id[cid]}")
        print("\nRED FLAGS: DROP EVERYTHING IF ANY IS TRUE")
        for r in cat["red_flags"]:
            print(f"  ! {r['flag']} -> {r['checks']}")
        return 0

    if args.command == "show":
        entry = catalog.get_entry(args.id)
        print(f"{entry['id']} · {entry['title']} — {entry['severity']} ({entry.get('duration', '')})")
        if "pdf_pages" in entry:
            print(f"PDF pp. {', '.join(str(p) for p in entry['pdf_pages'])} · {entry['area']}")
        if entry.get("meaning"):
            print("\nWHAT THIS MEANS\n" + entry["meaning"])
        if entry.get("goes_wrong"):
            print("\nWHAT GOES WRONG\n" + entry["goes_wrong"])
        if entry.get("self_check"):
            print("\n2-MINUTE SELF-CHECK\n" + entry["self_check"])
        if entry.get("done_when"):
            print("\nDONE WHEN\n" + "\n".join("- " + d for d in entry["done_when"]))
        if entry.get("watch_out_for"):
            print("\nWATCH OUT FOR\n" + "\n".join("- " + w for w in entry["watch_out_for"]))
        if entry.get("emergency_order"):
            print("\nEMERGENCY ORDER\n" + "\n".join(f"{i}. {s}" for i, s in enumerate(entry["emergency_order"], 1)))
        return 0

    if args.command == "prompt":
        prompt = catalog.with_context(catalog.prompt_for(args.id)) if not args.no_context else catalog.prompt_for(args.id)
        print(prompt)
        return 0

    if args.command == "prompts":
        out = Path(args.out)
        out.write_text(catalog.export_prompts(), encoding="utf-8")
        print(f"Wrote {len(cat['checks']) + len(cat['bonus_checks']) + 2} prompts to {out}")
        return 0

    if args.command == "context":
        text = cat["project_context"]
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
            print("Wrote Project Context to", args.out)
        else:
            print(text)
        return 0

    if args.command == "map":
        out = Path(args.out)
        if not out.exists():
            out.write_text(templates.render_map(cat), encoding="utf-8")
        print("SECURITY_MAP.md ready at", out)
        return 0

    if args.command == "init":
        written = templates.write_templates(args.dir, cat)
        st = StateStore(Path(args.dir) / ".prelaunch-security" / "state.db")
        print(f"Initialised state DB: {st.db_path}")
        for p in written:
            print("Created", p)
        return 0

    if args.command == "mark":
        catalog.get_entry(args.id)
        st = store or StateStore()
        row = st.mark(args.id, args.status, args.note)
        print(f"{row['check_id']}: {row['status']} ({row['updated_at']})")
        return 0

    if args.command == "audit":
        target = Path(args.path)
        findings = _audit(target, args.url, scan_history=not args.no_history,
                          probe_rate_limit=not args.no_rate_limit_probe)
        st = store or StateStore()
        run_id = st.record_audit(str(target), args.url or "", findings)
        if args.json:
            print(json.dumps({"run_id": run_id, "findings": findings}, indent=2))
        else:
            counts: dict[str, int] = {}
            for f in findings:
                counts[f["status"]] = counts.get(f["status"], 0) + 1
            print(f"Audit run #{run_id}: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
            for f in findings:
                if f["status"] in {"FAIL", "MANUAL"}:
                    print(f"  [{f['status']}] {f['check_id']} ({f['severity']}): {f['evidence']}")
        return 0

    if args.command == "report":
        st = store or StateStore()
        out = Path(args.out)
        out.write_text(generate_report(st), encoding="utf-8")
        print(f"Wrote {out}")
        return 0

    if args.command == "check-exposed":
        domain = args.domain if args.domain.startswith("http") else "https://" + args.domain
        findings = http_probe.run(domain.rstrip("/"), probe_login_rate_limit=False)
        bad = [f for f in findings if f["status"] == "FAIL"]
        for f in bad:
            print("EXPOSED:", f["evidence"])
        if not bad:
            print(f"No sensitive paths returned 200 on {domain} (verify manually that access was not blocked by a proxy).")
        return 1 if bad else 0

    if args.command == "serve-plantly":
        from .plantly.app import main as plantly_main
        return plantly_main(["--port", str(args.port), "--host", args.host] + (["--vulnerable"] if args.vulnerable else []))

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
