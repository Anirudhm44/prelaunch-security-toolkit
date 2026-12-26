"""Public report rendering entrypoints (Check 27, PDF pp. 59–60, 66)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import about, templates
from .assessment import AssessmentManager, CHECK_STATUSES, redact_text, safe_output_path
from .catalog import load_catalog
from .pdf_report import write_pdf
from .store import StateStore, utc_now

PRODUCT_NAME = about.PRODUCT_NAME
AUTHOR = about.AUTHOR
EXPORT_SUFFIXES = frozenset({".md", ".json", ".pdf"})


def generate_report(store: StateStore, *, test_summary: dict[str, Any] | None = None) -> str:
    """Legacy single-workspace SECURITY_REPORT.md renderer (preserved for compatibility)."""
    cat = load_catalog()
    run = store.latest_run()
    findings = store.findings_for_run(run["id"]) if run else []
    return templates.render_report(cat, findings, store.all_marks(), test_summary=test_summary)


def build_assessment_data(manager: AssessmentManager, assessment_id: int,
                          *, test_summary: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a complete, JSON-serializable, redacted assessment report payload."""
    summary = manager.summary(assessment_id)
    assessment = summary["assessment"]
    checks = manager.checks(assessment_id)
    findings = manager.findings(assessment_id)
    evidence = manager.evidence(assessment_id)
    cat = load_catalog()
    by_id = {c["id"]: c for c in cat["checks"] + cat["bonus_checks"]}
    grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in CHECK_STATUSES}
    for c in checks:
        entry = by_id.get(c["check_id"], {})
        row = {
            "check_id": c["check_id"],
            "title": entry.get("title", c["check_id"]),
            "severity": c["severity"] or entry.get("severity", ""),
            "status": c["status"],
            "evidence": redact_text(c["evidence"]),
            "note": redact_text(c["note"]),
            "updated_at": c["updated_at"],
        }
        grouped[c["status"]].append(row)
    outstanding: list[str] = []
    for row in grouped["manual_review"] + grouped["blocked"]:
        outstanding.append(f"{row['check_id']} ({row['status']}): {row['note'] or row['evidence'] or 'manual action required'}")
    for f in findings:
        if f["status"] in ("open", "in_progress"):
            outstanding.append(f"Finding #{f['id']} ({f['severity']}, {f['check_id']}): {f['title']}")
    return {
        "generated_at": utc_now(),
        "attribution": about.attribution(),
        "product": {"name": PRODUCT_NAME, "created_by": AUTHOR, "version": "1.1.0"},
        "assessment": assessment,
        "scope": {
            "declared_scope": assessment["scope"],
            "authorized": bool(assessment["authorized"]),
            "authorization_note": (
                "Operator confirmed authorization for the declared scope."
                if assessment["authorized"]
                else "NOT AUTHORIZED for live testing; declare scope and re-create with --authorized."
            ),
        },
        "assessment_date": {"created_at": assessment["created_at"], "updated_at": assessment["updated_at"]},
        "summary": {
            "selected_checks": summary["selected_checks"],
            "check_status_counts": summary["check_status_counts"],
            "findings_total": summary["findings_total"],
            "findings_by_status": summary["findings_by_status"],
            "evidence_count": summary["evidence_count"],
        },
        "checks_performed": [row for status in CHECK_STATUSES for row in grouped[status]],
        "passed_checks": grouped["passed"],
        "failed_checks": grouped["failed"],
        "blocked_and_skipped_checks": grouped["blocked"] + grouped["skipped"] + grouped["not_run"],
        "manual_review_items": grouped["manual_review"],
        "findings": [
            {
                "id": f["id"],
                "check_id": f["check_id"],
                "title": redact_text(f["title"]),
                "severity": f["severity"],
                "status": f["status"],
                "evidence": redact_text(f["evidence"]),
                "remediation": redact_text(f["remediation"]),
            }
            for f in findings
        ],
        "evidence_references": [
            {
                "id": e["id"],
                "check_id": e["check_id"],
                "label": redact_text(e["label"]),
                "content": redact_text(e["content"]),
                "created_at": e["created_at"],
            }
            for e in evidence
        ],
        "remediation_recommendations": [
            {"finding_id": f["id"], "check_id": f["check_id"], "severity": f["severity"],
             "remediation": redact_text(f["remediation"]) or "Define remediation for this finding."}
            for f in findings if f["status"] in ("open", "in_progress")
        ],
        "outstanding_actions": outstanding,
        "overall_assessment_summary": (
            f"{summary['check_status_counts']['passed']} of {summary['selected_checks']} selected checks passed; "
            f"{summary['check_status_counts']['failed']} failed; "
            f"{summary['check_status_counts']['manual_review']} require manual review; "
            f"{summary['findings_total']} findings recorded. "
            "This report is an evidence snapshot, not a certification or a claim that the application is completely secure."
        ),
        "limitations_and_verification_status": (
            "Automated scanners are pragmatic heuristics and do not replace code review or penetration testing. "
            "Dashboard-only controls (provider key restrictions, HTTPS/HSTS, DNS SPF/DKIM/DMARC, MFA, billing caps, "
            "backup restore tests) require operator verification. Only checks with recorded evidence are marked passed. "
            + (f"Test suite: {test_summary['passed']} passed, {test_summary['failed']} failed. "
               if test_summary else "")
        ),
    }


def render_assessment_markdown(data: dict[str, Any]) -> str:
    a = data["assessment"]
    c = data["summary"]["check_status_counts"]
    attr = data["attribution"]
    lines = [
        "# Security Assessment Report",
        "",
        f"**Product:** {data['product']['name']} · **Created and developed by {data['product']['created_by']}**",
        f"**Assessment:** #{a['id']} {a['name']} · status: {a['status']}",
        f"**Generated at:** {data['generated_at']}",
        "",
        "## Author and maintainer",
        f"- Project: {attr['project']}",
        f"- Created by: [{attr['created_by']}]({attr['github']})",
        f"- Maintained by: [{attr['maintained_by']}]({attr['github']})",
        f"- GitHub: [{attr['github']}]({attr['github']})",
        f"- LinkedIn: [{attr['linkedin']}]({attr['linkedin']})",
        "",
        "## 1. Product and assessment information",
        f"- Product: {data['product']['name']} v{data['product']['version']} ({data['product']['created_by']})",
        f"- Assessment ID/name: {a['id']} / {a['name']}",
        f"- Assessment status: {a['status']}",
        "",
        "## 2. Application details",
        f"- Application: {a['application']}",
        f"- Environment: {a['environment']}",
        "",
        "## 3. Assessment scope",
        f"- Declared scope: {data['scope']['declared_scope'] or '(none declared)'}",
        f"- Authorization: {'confirmed by operator' if data['scope']['authorized'] else 'NOT AUTHORIZED for live testing'}",
        f"- {data['scope']['authorization_note']}",
        "",
        "## 4. Assessment date",
        f"- Created: {data['assessment_date']['created_at']}",
        f"- Last updated: {data['assessment_date']['updated_at']}",
        "",
        "## 5. Security checks performed",
        f"- Selected checks: {data['summary']['selected_checks']}",
        "| Check | Title | Severity | Status | Evidence / note |",
        "|---|---|---|---|---|",
    ]
    for row in data["checks_performed"]:
        detail = "; ".join(x for x in (row["evidence"], row["note"]) if x) or "-"
        lines.append(f"| {row['check_id']} | {row['title']} | {row['severity'] or '-'} | {row['status']} | {detail} |")
    for heading, key in [
        ("6. Passed checks", "passed_checks"),
        ("7. Failed checks", "failed_checks"),
        ("8. Blocked and skipped checks", "blocked_and_skipped_checks"),
        ("9. Manual review items", "manual_review_items"),
    ]:
        lines += ["", f"## {heading}", ""]
        rows = data[key]
        if rows:
            for r in rows:
                lines.append(f"- {r['check_id']} {r['title']}: {r['note'] or r['evidence'] or r['status']}")
        else:
            lines.append("- None recorded.")
    lines += ["", "## 10. Findings and severity", ""]
    if data["findings"]:
        lines += ["| ID | Check | Title | Severity | Status | Evidence |", "|---|---|---|---|---|---|"]
        for f in data["findings"]:
            lines.append(f"| {f['id']} | {f['check_id']} | {f['title']} | {f['severity']} | {f['status']} | {f['evidence'] or '-'} |")
    else:
        lines.append("- No findings recorded.")
    lines += ["", "## 11. Evidence references", ""]
    if data["evidence_references"]:
        for e in data["evidence_references"]:
            suffix = f" — {e['content']}" if e["content"] else ""
            lines.append(f"- E{e['id']} [{e['check_id'] or 'general'}] {e['label']}{suffix}")
    else:
        lines.append("- No evidence items attached.")
    lines += ["", "## 12. Remediation recommendations", ""]
    if data["remediation_recommendations"]:
        for r in data["remediation_recommendations"]:
            lines.append(f"- Finding #{r['finding_id']} ({r['check_id']}, {r['severity']}): {r['remediation']}")
    else:
        lines.append("- No open findings require remediation recommendations.")
    lines += ["", "## 13. Outstanding actions", ""]
    lines += [f"- {item}" for item in data["outstanding_actions"]] or ["- None recorded."]
    lines += ["", "## 14. Overall assessment summary", "", data["overall_assessment_summary"], ""]
    lines += ["## 15. Limitations and verification status", "", data["limitations_and_verification_status"], ""]
    lines += [
        f"Check status counts: passed={c['passed']}, failed={c['failed']}, blocked={c['blocked']}, "
        f"skipped={c['skipped']}, not_run={c['not_run']}, manual_review={c['manual_review']}.",
        "",
        "---",
        about.markdown_footer(),
    ]
    return "\n".join(lines) + "\n"


def export_assessment(manager: AssessmentManager, assessment_id: int, fmt: str, out: str | Path,
                      *, test_summary: dict[str, Any] | None = None) -> Path:
    """Export an assessment report in md, json or pdf format with path validation."""
    fmt = fmt.lower()
    if fmt not in ("md", "markdown", "json", "pdf"):
        raise ValueError("Format must be one of: md, json, pdf")
    suffix = ".md" if fmt in ("md", "markdown") else "." + fmt
    target = safe_output_path(out, EXPORT_SUFFIXES)
    if target.suffix.lower() != suffix:
        raise ValueError(f"--format {fmt} requires an output path ending with {suffix}")
    data = build_assessment_data(manager, assessment_id, test_summary=test_summary)
    if suffix == ".md":
        target.write_text(render_assessment_markdown(data), encoding="utf-8")
    elif suffix == ".json":
        target.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    else:
        write_pdf(render_assessment_markdown(data), target)
    return target
