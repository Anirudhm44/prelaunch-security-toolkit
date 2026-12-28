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


def test_prompts_include_how_to_work_and_finish_with_for_checks_01_to_25():
    cat = catalog.load_catalog()
    export = catalog.export_prompts()
    for c in cat["checks"]:
        if int(c["id"]) > 25:
            continue
        prompt = catalog.prompt_for(c["id"])
        assert c["how_to_work"] and c["finish_with"], c["id"]
        for line in c["how_to_work"] + c["finish_with"]:
            assert line in prompt, (c["id"], line)
            assert line in export, (c["id"], line)


def test_check_01_prompt_has_verify_step():
    assert "\nVERIFY\n" in catalog.prompt_for("01")


def test_readme_lists_automated_and_manual_checks():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    rows = {}
    for line in readme.splitlines():
        if line.startswith("| Static") or line.startswith("| Live") or line.startswith("| Manual"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            ids = set(re.findall(r"\b(?:0[1-9]|1[0-9]|2[0-7]|B[1-7])\b", cells[1]))
            rows[cells[0].split()[0]] = ids
    assert set(rows) >= {"Static", "Live", "Manual"}, rows
    all_ids = {f"{i:02d}" for i in range(1, 28)} | {f"B{i}" for i in range(1, 8)}
    assert rows["Manual"] == {"01", "03", "05", "06", "08", "09", "15", "17", "18", "19",
                              "25", "26", "27", "B1", "B3", "B4", "B5", "B6", "B7"}, rows["Manual"]
    assert rows["Static"] == {"02", "07", "10", "11", "20", "21", "22", "23", "24", "B2"}, rows["Static"]
    assert rows["Live"] == {"04", "12", "13", "14", "16", "20", "23"}, rows["Live"]
    assert all_ids == rows["Static"] | rows["Live"] | rows["Manual"]
