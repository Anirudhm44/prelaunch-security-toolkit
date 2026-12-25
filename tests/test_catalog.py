"""Content-fidelity tests for the PDF-to-repository transformation."""
from __future__ import annotations

import json
import re
from pathlib import Path

from prelaunch_security import catalog

ROOT = Path(__file__).resolve().parents[1]


def test_inventory_covers_all_pages():
    text = (ROOT / "docs" / "PDF_CONTENT_INVENTORY.md").read_text(encoding="utf-8")
    pages = {int(m.group(1)) for m in re.finditer(r"^\| (\d+) \|", text, re.M)}
    assert pages == set(range(1, 68))


def test_coverage_matrix_covers_all_pages():
    text = (ROOT / "docs" / "PDF_COVERAGE_MATRIX.md").read_text(encoding="utf-8")
    pages = {int(m.group(1)) for m in re.finditer(r"^\| Page (\d+) ", text, re.M)}
    assert pages == set(range(1, 68))


def test_all_prompts_present():
    cat = catalog.load_catalog()
    expected = {"00"} | {f"{i:02d}" for i in range(1, 28)} | {f"B{i}" for i in range(1, 8)} | {"INCIDENT"}
    prompts = (ROOT / "SECURITY_PROMPTS.md").read_text(encoding="utf-8")
    for eid in expected:
        assert catalog.prompt_for(eid), eid
        assert f"## " in prompts
    assert len(expected) == 36
    assert prompts == catalog.export_prompts()
    for heading in ["## 00 ·", "## CHECK 01 ·", "## CHECK 27 ·", "## BONUS B1 ·", "## BONUS B7 ·", "## INCIDENT RESPONSE"]:
        assert heading in prompts


def test_check_completeness():
    cat = catalog.load_catalog()
    checks = cat["checks"]
    assert len(checks) == 27
    assert [c["id"] for c in checks] == [f"{i:02d}" for i in range(1, 28)]
    for c in checks:
        for field in ("title", "area", "severity", "duration", "pdf_pages", "meaning",
                      "goes_wrong", "self_check", "done_when", "watch_out_for", "prompt", "automated_verification"):
            assert c.get(field), (c["id"], field)
        assert c["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "REVIEW", "VERIFY"}
        assert len(c["pdf_pages"]) == 2
    assert len(cat["bonus_checks"]) == 7
    assert len(cat["glossary"]) == 20
    assert len(cat["feature_matrix"]) == 12
    assert len(cat["maintenance"]) == 6
    assert len(cat["red_flags"]) == 10
    assert cat["priority_eight"] == ["02", "11", "24", "25", "03", "01", "09", "19"]
    assert len(cat["exposed_paths"]) >= 29


def test_reference_content_present():
    ref = (ROOT / "docs" / "CHECKS_REFERENCE.md").read_text(encoding="utf-8")
    for term in ["Priority Eight", "Red flags", "Glossary", "Feature → checks matrix",
                 "Maintenance cadence", "Report quality", "Emergency card", "INCIDENT"]:
        assert term in ref
    assert "Everything looks secure!" in ref
    assert "Slopsquatting" in ref


def test_checks_json_matches_catalog():
    data = json.loads((ROOT / "data" / "checks.json").read_text(encoding="utf-8"))
    assert data == catalog.load_catalog()


def test_catalog_bundled_for_non_editable_install():
    """Non-editable installs (including Docker) must carry the catalog inside the package."""
    bundled = ROOT / "src" / "prelaunch_security" / "data" / "checks.json"
    assert bundled.is_file()
    assert json.loads(bundled.read_text(encoding="utf-8")) == catalog.load_catalog()
    assert catalog.catalog_path().is_file()
