"""Check 27 report quality criteria (PDF p. 66)."""
from __future__ import annotations

from prelaunch_security.catalog import load_catalog
from prelaunch_security.report import generate_report
from prelaunch_security.store import StateStore


def test_report_quality_criteria(tmp_path):
    store = StateStore(tmp_path / "state.db")
    store.mark("01", "done", "tested by test_protected_endpoints_require_auth")
    store.mark("18", "na", "No upload features in target app")
    store.record_audit("/target", "http://127.0.0.1:8765", [
        {"check_id": "03", "severity": "CRITICAL", "status": "FAIL",
         "evidence": "test_cross_user_isolation", "manual_action": "Enforce owner_id in every query"},
        {"check_id": "25", "severity": "CRITICAL", "status": "MANUAL",
         "evidence": "provider dashboard", "manual_action": "Rotate OpenAI key in dashboard"},
    ])
    text = generate_report(store, test_summary={"passed": 42, "failed": 0})
    cat = load_catalog()
    for c in cat["checks"]:
        assert f"| {c['id']} | {c['title']} |" in text
    assert "Still open: 23" in text
    assert "Not applicable: 1" in text
    assert "Needs my action (manual/dashboard): 2" in text
    assert "Rotate OpenAI key in dashboard" in text
    assert "Every check listed, including N/A ones." in text
    assert "Evidence for every 'Passed'" in text
    assert "Specific next steps for open items." in text
    assert "A clear list of what you must do manually." in text
    assert "Everything looks secure!" not in text
