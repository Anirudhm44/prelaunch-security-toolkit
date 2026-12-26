"""Guard against drift in author attribution and official profile links."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from prelaunch_security import about, cli
from prelaunch_security.assessment import AssessmentManager
from prelaunch_security.store import StateStore

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_GITHUB = "https://github.com/Anirudhm44"
EXPECTED_LINKEDIN = "https://www.linkedin.com/in/anirudhm4"


def test_profile_links_match_single_source_of_truth():
    assert about.GITHUB_URL == EXPECTED_GITHUB
    assert about.LINKEDIN_URL == EXPECTED_LINKEDIN
    assert about.AUTHOR == "Anirudh M."
    assert about.PRODUCT_NAME == "AI Application Security Assessment Toolkit"


def test_readme_cli_and_package_metadata_agree(capsys):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"[{EXPECTED_GITHUB}]({EXPECTED_GITHUB})" in readme
    assert f"[{EXPECTED_LINKEDIN}]({EXPECTED_LINKEDIN})" in readme
    assert "## Author & Connect" in readme

    assert cli.main(["about"]) == 0
    out = capsys.readouterr().out
    assert EXPECTED_GITHUB in out and EXPECTED_LINKEDIN in out
    assert "Created by: Anirudh M." in out

    urls = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["urls"]
    assert urls["Author GitHub"] == EXPECTED_GITHUB
    assert urls["Author LinkedIn"] == EXPECTED_LINKEDIN
    assert urls["Repository"] == about.REPOSITORY_URL

    # Only the verified author profile and repository URLs appear in the README.
    github_urls = set(re.findall(r"https?://github\.com/[^\s)\]`>\"']+", readme))
    linkedin_urls = set(re.findall(r"https?://(?:www\.)?linkedin\.com/[^\s)\]`>\"']+", readme))
    assert github_urls <= {EXPECTED_GITHUB, about.REPOSITORY_URL, about.REPOSITORY_URL + ".git"}, github_urls
    assert linkedin_urls <= {EXPECTED_LINKEDIN}, linkedin_urls


def test_generated_reports_use_same_links(tmp_path, capsys):
    db = tmp_path / "state.db"
    mgr = AssessmentManager(StateStore(db))
    mgr.create("Attribution", "App", scope="http://127.0.0.1:8765", authorized=True)
    mgr.select(1, ["01"])
    mgr.set_check(1, "01", "passed", evidence="SYNTHETIC verification")
    md, js, pdf = tmp_path / "r.md", tmp_path / "r.json", tmp_path / "r.pdf"
    for fmt, out in [("md", md), ("json", js), ("pdf", pdf)]:
        assert cli.main(["assessment", "export", "1", "--format", fmt, "--out", str(out),
                         "--state-db", str(db)]) == 0
    text = md.read_text(encoding="utf-8")
    assert f"[{EXPECTED_GITHUB}]({EXPECTED_GITHUB})" in text
    assert f"[{EXPECTED_LINKEDIN}]({EXPECTED_LINKEDIN})" in text
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["attribution"]["github"] == EXPECTED_GITHUB
    assert data["attribution"]["linkedin"] == EXPECTED_LINKEDIN
    raw = pdf.read_bytes()
    assert f"/URI ({EXPECTED_GITHUB})".encode() in raw
    assert f"/URI ({EXPECTED_LINKEDIN})".encode() in raw
