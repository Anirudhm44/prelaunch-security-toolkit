"""Command-line interface for the AI Application Security Assessment Toolkit."""
from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path

from . import about, catalog, templates
from .assessment import AssessmentManager
from .report import export_assessment, generate_report
from .scanners import code as code_scan
from .scanners import deps as deps_scan
from .scanners import exposed as exposed_scan
from .scanners import http_probe
from .scanners import secrets as secrets_scan
from .store import StateStore


def _audit(path: Path, url: str | None, *, scan_history: bool = True, probe_rate_limit: bool = True,
           routes: dict[str, str | None] | None = None) -> list[dict]:
    findings: list[dict] = []
    findings.extend(secrets_scan.run(path, scan_history=scan_history))
    findings.extend(code_scan.run(path))
    findings.extend(deps_scan.run(path))
    findings.extend(exposed_scan.run(path))
    if url:
        findings.extend(http_probe.run(url, probe_login_rate_limit=probe_rate_limit, routes=routes))
    return findings


def _assessment_store(args: argparse.Namespace) -> AssessmentManager:
    db = getattr(args, "state_db", None)
    return AssessmentManager(StateStore(db) if db else StateStore())


def _handle_assessment(args: argparse.Namespace) -> int:
    mgr = _assessment_store(args)
    cmd = args.assessment_cmd
    try:
        if cmd == "create":
            a = mgr.create(args.name, args.application, environment=args.environment,
                           scope=args.scope, authorized=args.authorized)
            print(f"Created assessment #{a['id']} ({a['name']}) for {a['application']} [{a['environment']}]")
            print("Next: prelaunch-security assessment select-priority " + str(a["id"]))
            return 0
        if cmd == "list":
            rows = mgr.list()
            if not rows:
                print("No assessments yet. Create one with: prelaunch-security assessment create --name ... --application ...")
            for a in rows:
                print(f"#{a['id']:<3} {a['status']:<12} authorized={a['authorized']} {a['application']} [{a['environment']}] — {a['name']}")
            return 0
        if cmd == "show":
            s = mgr.summary(args.id)
            a = s["assessment"]
            print(f"#{a['id']} {a['name']} · {a['application']} [{a['environment']}] · {a['status']}")
            print(f"Authorized: {bool(a['authorized'])} · Scope: {a['scope'] or '(none)'}")
            print("Checks: " + ", ".join(f"{k}={v}" for k, v in s["check_status_counts"].items()))
            print(f"Findings: {s['findings_total']} · Evidence items: {s['evidence_count']}")
            return 0
        if cmd == "select":
            rows = mgr.select(args.id, [x.strip() for x in args.checks.split(",") if x.strip()])
            print(f"Selected {len(rows)} checks in assessment #{args.id}")
            return 0
        if cmd == "select-priority":
            rows = mgr.select_priority(args.id)
            print(f"Selected Priority Eight ({len(rows)} checks) in assessment #{args.id}")
            return 0
        if cmd == "set":
            row = mgr.set_check(args.id, args.check_id, args.status, note=args.note, evidence=args.evidence)
            print(f"Assessment #{args.id} check {row['check_id']}: {row['status']} ({row['updated_at']})")
            return 0
        if cmd == "import-audit":
            counts = mgr.import_audit(args.id, args.run)
            print(f"Imported audit findings into assessment #{args.id}: " +
                  (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "no findings"))
            return 0
        if cmd == "evidence":
            if args.evidence_cmd == "add":
                text = args.text
                if args.file:
                    p = Path(args.file)
                    if p.stat().st_size > 65_536:
                        raise ValueError("Evidence file exceeds 64 KiB")
                    text = p.read_text(encoding="utf-8", errors="replace")
                e = mgr.add_evidence(args.id, args.label, text, args.check)
                print(f"Attached evidence E{e['id']} to assessment #{args.id} (redacted)")
                return 0
            rows = mgr.evidence(args.id)
            for e in rows:
                print(f"E{e['id']} [{e['check_id'] or 'general'}] {e['label']} ({e['created_at']})")
            return 0
        if cmd == "finding":
            if args.finding_cmd == "add":
                f = mgr.add_finding(args.id, args.check, args.title, args.severity, status=args.status,
                                    evidence=args.evidence, remediation=args.remediation)
                print(f"Added finding #{f['id']} ({f['severity']}, {f['check_id']}) to assessment #{args.id}")
                return 0
            if args.finding_cmd == "status":
                f = mgr.set_finding_status(args.finding_id, args.status)
                print(f"Finding #{f['id']}: {f['status']}")
                return 0
            rows = mgr.findings(args.id)
            if not rows:
                print("No findings recorded.")
            for f in rows:
                print(f"#{f['id']:<3} {f['severity']:<8} {f['status']:<14} {f['check_id']} {f['title']}")
            return 0
        if cmd == "compare":
            diff = mgr.compare(args.baseline, args.current)
            print(f"Baseline #{args.baseline}: {diff['baseline']['check_status_counts']}")
            print(f"Current  #{args.current}: {diff['current']['check_status_counts']}")
            for t in diff["status_transitions"]:
                print(f"  {t['check_id']}: {t['from']} -> {t['to']}")
            return 0
        if cmd == "status":
            a = mgr.set_status(args.id, args.status)
            print(f"Assessment #{a['id']}: {a['status']}")
            return 0
        if cmd == "delete":
            if not args.confirm:
                print("Refusing deletion without --confirm", file=sys.stderr)
                return 2
            mgr.delete(args.id)
            print(f"Deleted assessment #{args.id} and linked checks, findings and evidence")
            return 0
        if cmd == "export":
            out = export_assessment(mgr, args.id, args.format, args.out)
            print(f"Wrote {args.format.upper()} report to {out}")
            return 0
    except (ValueError, KeyError, PermissionError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 1


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint with predictable error reporting and exit codes."""
    try:
        return _main(argv)
    except (ValueError, KeyError, PermissionError, OSError, UnicodeError,
            json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        message = exc.args[0] if isinstance(exc, KeyError) and exc.args else str(exc)
        print(f"Error: {message}", file=sys.stderr)
        return 2


def _main(argv: list[str] | None = None) -> int:
    cat = catalog.load_catalog()
    parser = argparse.ArgumentParser(prog="prelaunch-security", description="AI Application Security Assessment Toolkit CLI (27 checks, 36 prompts)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("about", help="Show product, author and official profile links")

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
    p.add_argument("--cors-path", default=None, help="Route for the CORS probe (NOT RUN if omitted or 404)")
    p.add_argument("--csrf-path", default=None, help="POST route for the CSRF probe (NOT RUN if omitted or 404)")
    p.add_argument("--login-path", default=None, help="Login POST route for the rate-limit probe (NOT RUN if omitted or 404)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--state-db", default=None)

    p = sub.add_parser("report", help="Generate evidence-backed SECURITY_REPORT.md or an assessment report")
    p.add_argument("--out", default="SECURITY_REPORT.md")
    p.add_argument("--format", choices=["md", "json", "pdf"], default="md")
    p.add_argument("--assessment", type=int, default=None, help="Export a specific assessment ID")
    p.add_argument("--state-db", default=None)

    ap = sub.add_parser("assessment", help="Manage the full assessment lifecycle")
    asub = ap.add_subparsers(dest="assessment_cmd", required=True)

    def _db(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--state-db", default=None)

    p = asub.add_parser("create", help="Create a scoped assessment (--authorized confirms target permission)")
    p.add_argument("--name", required=True)
    p.add_argument("--application", required=True)
    p.add_argument("--environment", default="staging")
    p.add_argument("--scope", default="", help="Authorized targets/scope description")
    p.add_argument("--authorized", action="store_true", help="Confirm written authorization for --scope")
    _db(p)

    p = asub.add_parser("list", help="List assessments")
    _db(p)

    p = asub.add_parser("show", help="Show an assessment summary")
    p.add_argument("id", type=int)
    _db(p)

    p = asub.add_parser("select", help="Select checks by ID (e.g. 01,02,09 or B1)")
    p.add_argument("id", type=int)
    p.add_argument("--checks", required=True, help="Comma-separated check IDs")
    _db(p)

    p = asub.add_parser("select-priority", help="Select the Priority Eight checks")
    p.add_argument("id", type=int)
    _db(p)

    p = asub.add_parser("set", help="Record a manual check result (passed requires evidence or --note)")
    p.add_argument("id", type=int)
    p.add_argument("check_id")
    p.add_argument("status", choices=["not_run", "passed", "failed", "blocked", "skipped", "manual_review"])
    p.add_argument("--note", default="")
    p.add_argument("--evidence", default="")
    _db(p)

    p = asub.add_parser("import-audit", help="Import recorded audit findings into the assessment")
    p.add_argument("id", type=int)
    p.add_argument("--run", type=int, default=None, help="Audit run ID (defaults to latest)")
    _db(p)

    ev = asub.add_parser("evidence", help="Attach redacted evidence to an assessment")
    esub = ev.add_subparsers(dest="evidence_cmd", required=True)
    p = esub.add_parser("add", help="Attach evidence text")
    p.add_argument("id", type=int)
    p.add_argument("--label", required=True)
    p.add_argument("--check", default="")
    p.add_argument("--text", default="")
    p.add_argument("--file", default=None, help="Read evidence text from a UTF-8 file (<=64 KiB)")
    _db(p)
    p = esub.add_parser("list", help="List evidence items")
    p.add_argument("id", type=int)
    _db(p)

    fd = asub.add_parser("finding", help="Track vulnerabilities and remediation status")
    fsub = fd.add_subparsers(dest="finding_cmd", required=True)
    p = fsub.add_parser("add", help="Add a finding")
    p.add_argument("id", type=int)
    p.add_argument("--check", required=True)
    p.add_argument("--title", required=True)
    p.add_argument("--severity", required=True, choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
    p.add_argument("--status", default="open", choices=["open", "in_progress", "fixed", "accepted_risk"])
    p.add_argument("--evidence", default="")
    p.add_argument("--remediation", default="")
    _db(p)
    p = fsub.add_parser("status", help="Update a finding's remediation status")
    p.add_argument("finding_id", type=int)
    p.add_argument("status", choices=["open", "in_progress", "fixed", "accepted_risk"])
    _db(p)
    p = fsub.add_parser("list", help="List findings")
    p.add_argument("id", type=int)
    _db(p)

    p = asub.add_parser("compare", help="Compare status transitions between two assessments")
    p.add_argument("baseline", type=int)
    p.add_argument("current", type=int)
    _db(p)

    p = asub.add_parser("status", help="Mark an assessment in_progress or completed")
    p.add_argument("id", type=int)
    p.add_argument("status", choices=["in_progress", "completed"])
    _db(p)

    p = asub.add_parser("delete", help="Delete an assessment and its linked data")
    p.add_argument("id", type=int)
    p.add_argument("--confirm", action="store_true", help="Required to confirm deletion")
    _db(p)

    p = asub.add_parser("export", help="Export a report in Markdown, JSON or PDF")
    p.add_argument("id", type=int)
    p.add_argument("--format", choices=["md", "json", "pdf"], default="md")
    p.add_argument("--out", required=True)
    _db(p)

    p = sub.add_parser("check-exposed", help="Probe sensitive paths on your own domain")
    p.add_argument("domain", help="Own domain or localhost URL (HTTPS recommended)")

    p = sub.add_parser("serve-plantly", help="Run the hardened Plantly reference app")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--vulnerable", action="store_true", help="Teaching mode (localhost only)")

    args = parser.parse_args(argv)
    store = StateStore(args.state_db) if hasattr(args, "state_db") and args.state_db else None

    if args.command == "about":
        print(about.about_text())
        return 0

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
        print("\nNext steps:")
        print("  1. prelaunch-security list                       # review the 27 checks")
        print("  2. prelaunch-security priority                   # start with the Priority Eight")
        print("  3. prelaunch-security assessment create --name <name> --application <app> --scope <targets> --authorized")
        print("  4. prelaunch-security assessment select-priority <assessment_id>")
        print("  5. prelaunch-security audit --path <app-dir> [--url http://127.0.0.1:8765]")
        print("  6. prelaunch-security assessment import-audit <assessment_id>")
        print("  7. prelaunch-security assessment export <assessment_id> --format md --out SECURITY_REPORT.md")
        return 0

    if args.command == "mark":
        catalog.get_entry(args.id)
        st = store or StateStore()
        row = st.mark(args.id, args.status, args.note)
        print(f"{row['check_id']}: {row['status']} ({row['updated_at']})")
        return 0

    if args.command == "audit":
        target = Path(args.path)
        if not target.exists():
            raise ValueError(f"--path does not exist: {target}")
        if not target.is_dir():
            raise ValueError(f"--path is not a directory: {target}")
        routes = None
        if args.cors_path or args.csrf_path or args.login_path:
            routes = {"cors": args.cors_path, "csrf": args.csrf_path, "login": args.login_path}
        findings = _audit(target, args.url, scan_history=not args.no_history,
                          probe_rate_limit=not args.no_rate_limit_probe, routes=routes)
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
        if args.assessment is not None:
            out = export_assessment(AssessmentManager(st), args.assessment, args.format, args.out)
            print(f"Wrote {args.format.upper()} report to {out}")
            return 0
        if args.format != "md":
            print("Error: --format json/pdf requires --assessment <id>", file=sys.stderr)
            return 2
        out = Path(args.out)
        out.write_text(generate_report(st), encoding="utf-8")
        print(f"Wrote {out}")
        return 0

    if args.command == "assessment":
        return _handle_assessment(args)

    if args.command == "check-exposed":
        domain = args.domain if args.domain.startswith("http") else "https://" + args.domain
        findings = http_probe.run(domain.rstrip("/"), probe_login_rate_limit=False)
        refusals = [f for f in findings if f["status"] == "MANUAL" and "Refusing to probe" in f["evidence"]]
        bad = [f for f in findings if f["status"] == "FAIL"]
        for f in refusals:
            print("REFUSED:", f["evidence"])
            if f.get("manual_action"):
                print(" ", f["manual_action"])
        if refusals:
            return 2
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
