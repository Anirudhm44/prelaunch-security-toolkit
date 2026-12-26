"""Assessment lifecycle, evidence, findings, authorization boundaries and exports."""
from __future__ import annotations

import json

from prelaunch_security import cli
from prelaunch_security.assessment import AssessmentManager, redact_text
from prelaunch_security.store import StateStore

# Clearly synthetic, provider-neutral evidence fixture (never a real credential).
SYNTHETIC_SECRET = "SYNTHETIC_EVIDENCE_VALUE_0123456789abcdef"


def test_first_run_assessment_lifecycle(tmp_path, capsys):
    db = tmp_path / "state.db"
    assert cli.main(["init", "--dir", str(tmp_path / "workspace")]) == 0
    assert "Next steps:" in capsys.readouterr().out
    assert cli.main(["assessment", "create", "--name", "Staging audit",
                     "--application", "Plantly", "--environment", "staging",
                     "--scope", "http://127.0.0.1:8765", "--authorized",
                     "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "select-priority", "1", "--state-db", str(db)]) == 0
    # Refuse to claim a pass without evidence.
    assert cli.main(["assessment", "set", "1", "02", "passed", "--state-db", str(db)]) == 2
    assert cli.main(["assessment", "set", "1", "02", "passed", "--evidence", "scanner clean",
                     "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "set", "1", "24", "blocked", "--note", "no git history",
                     "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "set", "1", "25", "manual_review", "--note", "dashboard rotation",
                     "--state-db", str(db)]) == 0
    fake_secret = SYNTHETIC_SECRET
    assert cli.main(["assessment", "evidence", "add", "1", "--label", "auth test",
                     "--check", "01", "--text", f'api_key="{fake_secret}"',
                     "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "finding", "add", "1", "--check", "03",
                     "--title", "Missing owner check", "--severity", "CRITICAL",
                     "--remediation", "Scope query by owner_id", "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "finding", "status", "1", "fixed", "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "status", "1", "completed", "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "show", "1", "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "list", "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "finding", "list", "1", "--state-db", str(db)]) == 0
    assert capsys.readouterr().err == "Error: Refusing to mark a check passed without evidence or a verification note\n"
    mgr = AssessmentManager(StateStore(db))
    assert mgr.summary(1)["check_status_counts"]["passed"] == 1
    assert mgr.summary(1)["check_status_counts"]["blocked"] == 1
    assert mgr.summary(1)["check_status_counts"]["manual_review"] == 1
    assert mgr.get_finding(1)["status"] == "fixed"
    assert fake_secret not in mgr.evidence(1)[0]["content"]
    assert "[REDACTED]" in mgr.evidence(1)[0]["content"]
    assert redact_text(f"api_key={fake_secret}").endswith("[REDACTED]")


def test_authorization_boundary_and_audit_import(tmp_path, capsys):
    db = tmp_path / "state.db"
    assert cli.main(["assessment", "create", "--name", "Draft", "--application", "App",
                     "--state-db", str(db)]) == 0
    store = StateStore(db)
    store.record_audit("/target", "http://127.0.0.1:8765", [
        {"check_id": "01", "severity": "CRITICAL", "status": "PASSED", "evidence": "pytest auth"},
        {"check_id": "02", "severity": "CRITICAL", "status": "FAIL", "evidence": "hardcoded key"},
        {"check_id": "21", "severity": "HIGH", "status": "MANUAL", "evidence": "registry", "manual_action": "run pip-audit"},
    ])
    assert cli.main(["assessment", "import-audit", "1", "--state-db", str(db)]) == 2
    assert "not authorized" in capsys.readouterr().err
    assert cli.main(["assessment", "create", "--name", "Authorized", "--application", "App",
                     "--scope", "http://127.0.0.1:8765", "--authorized",
                     "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "import-audit", "2", "--state-db", str(db)]) == 0
    mgr = AssessmentManager(store)
    assert mgr.get_check(2, "01")["status"] == "passed"
    assert mgr.get_check(2, "02")["status"] == "failed"
    assert mgr.get_check(2, "21")["status"] == "manual_review"
    assert mgr.get_check(2, "03")["status"] == "not_run"


def test_compare_and_export_md_json_pdf_and_path_validation(tmp_path, capsys):
    db = tmp_path / "state.db"
    mgr = AssessmentManager(StateStore(db))
    mgr.create("Baseline", "App", scope="http://127.0.0.1:8765", authorized=True)
    mgr.create("Current", "App", scope="http://127.0.0.1:8765", authorized=True)
    for aid in (1, 2):
        mgr.select(aid, ["01", "02", "18"])
    mgr.set_check(1, "01", "failed", evidence="initial failure")
    mgr.set_check(2, "01", "passed", evidence="fixed and retested")
    mgr.add_evidence(2, "test log", "Authorization=Bearer abc123", "01")
    fake_secret = SYNTHETIC_SECRET
    mgr.add_finding(2, "02", "Exposed key", "HIGH", evidence=f"api_key={fake_secret}",
                    remediation="Move key to env and rotate")
    diff = mgr.compare(1, 2)
    assert {"check_id": "01", "from": "failed", "to": "passed"} in diff["status_transitions"]

    md = tmp_path / "report.md"
    js = tmp_path / "report.json"
    pdf = tmp_path / "report.pdf"
    assert cli.main(["assessment", "export", "2", "--format", "md", "--out", str(md),
                     "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "export", "2", "--format", "json", "--out", str(js),
                     "--state-db", str(db)]) == 0
    assert cli.main(["assessment", "export", "2", "--format", "pdf", "--out", str(pdf),
                     "--state-db", str(db)]) == 0
    assert cli.main(["report", "--assessment", "2", "--format", "json", "--out", str(tmp_path / "r2.json"),
                     "--state-db", str(db)]) == 0
    text = md.read_text(encoding="utf-8")
    for heading in [f"## {i}." for i in range(1, 16)]:
        assert heading in text
    assert "Created and developed by Anirudh M." in text
    assert "not a certification" in text
    fake_secret = SYNTHETIC_SECRET
    assert fake_secret not in text
    assert "abc123" not in text
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["assessment"]["id"] == 2 and len(data["checks_performed"]) == 3
    assert fake_secret not in js.read_text()
    raw = pdf.read_bytes()
    assert raw.startswith(b"%PDF-1.4") and raw.rstrip().endswith(b"%%EOF")
    assert b"Security Assessment Report" in raw
    # Path traversal and suffix mismatch are rejected.
    assert cli.main(["assessment", "export", "2", "--format", "pdf", "--out", "../escape.pdf",
                     "--state-db", str(db)]) == 2
    assert cli.main(["assessment", "export", "2", "--format", "pdf", "--out", str(tmp_path / "wrong.md"),
                     "--state-db", str(db)]) == 2


def test_report_attribution_in_md_json_pdf(tmp_path):
    db = tmp_path / "state.db"
    mgr = AssessmentManager(StateStore(db))
    mgr.create("Attribution", "App", scope="http://127.0.0.1:8765", authorized=True)
    mgr.select(1, ["01"])
    mgr.set_check(1, "01", "passed", evidence="SYNTHETIC verification")
    md = tmp_path / "report.md"
    js = tmp_path / "report.json"
    pdf = tmp_path / "report.pdf"
    for fmt, out in [("md", md), ("json", js), ("pdf", pdf)]:
        assert cli.main(["assessment", "export", "1", "--format", fmt, "--out", str(out),
                         "--state-db", str(db)]) == 0
    text = md.read_text(encoding="utf-8")
    assert "## Author and maintainer" in text
    assert "[Anirudh M.](https://github.com/Anirudhm44)" in text
    assert "[https://github.com/Anirudhm44](https://github.com/Anirudhm44)" in text
    assert "[https://www.linkedin.com/in/anirudhm4](https://www.linkedin.com/in/anirudhm4)" in text
    assert "Created and maintained by [Anirudh M.](https://github.com/Anirudhm44)" in text
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["attribution"] == {
        "project": "AI Application Security Assessment Toolkit",
        "created_by": "Anirudh M.",
        "maintained_by": "Anirudh M.",
        "github": "https://github.com/Anirudhm44",
        "linkedin": "https://www.linkedin.com/in/anirudhm4",
    }
    raw = pdf.read_bytes()
    assert raw.startswith(b"%PDF-1.4") and raw.rstrip().endswith(b"%%EOF")
    assert b"/Subtype /Link" in raw
    assert b"/S /URI" in raw
    assert b"Created and maintained by Anirudh M." in raw
    assert b"(https://github.com/Anirudhm44)" in raw
    assert b"(https://www.linkedin.com/in/anirudhm4)" in raw


def test_delete_requires_confirmation(tmp_path, capsys):
    db = tmp_path / "state.db"
    mgr = AssessmentManager(StateStore(db))
    mgr.create("Temporary", "App")
    assert cli.main(["assessment", "delete", "1", "--state-db", str(db)]) == 2
    assert "Refusing deletion without --confirm" in capsys.readouterr().err
    assert cli.main(["assessment", "delete", "1", "--confirm", "--state-db", str(db)]) == 0
    assert mgr.list() == []
