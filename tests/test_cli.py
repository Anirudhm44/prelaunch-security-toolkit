"""CLI and persistent-state tests."""
from __future__ import annotations

from pathlib import Path

from prelaunch_security import cli, catalog
from prelaunch_security.store import StateStore


def test_about_prints_author_and_profile_links(capsys):
    assert cli.main(["about"]) == 0
    out = capsys.readouterr().out
    assert "AI Application Security Assessment Toolkit" in out
    assert "Created by: Anirudh M." in out
    assert "GitHub: https://github.com/Anirudhm44" in out
    assert "LinkedIn: https://www.linkedin.com/in/anirudhm4" in out


def test_list_priority_show_prompt_context(capsys):
    assert cli.main(["list", "--severity", "CRITICAL"]) == 0
    out = capsys.readouterr().out
    assert "01" in out and "Set up proper authentication" in out
    assert cli.main(["priority"]) == 0
    assert "THE PRIORITY EIGHT" in capsys.readouterr().out
    assert cli.main(["show", "19"]) == 0
    assert "Verify prices and payments" in capsys.readouterr().out
    assert cli.main(["prompt", "00"]) == 0
    assert catalog.load_catalog()["setup_prompt"] in capsys.readouterr().out
    assert cli.main(["context"]) == 0
    assert "PROJECT CONTEXT" in capsys.readouterr().out


def test_init_and_prompts_and_map(tmp_path, capsys):
    assert cli.main(["init", "--dir", str(tmp_path)]) == 0
    for name in ["CHECKLIST.md", "SECURITY_MAP.md", "SECURITY_RUNBOOK.md", "SECRETS.md",
                 "SECURITY_REVIEW.md", "RESTORE.md", "CLAUDE.md.example"]:
        assert (tmp_path / name).exists(), name
    assert (tmp_path / ".prelaunch-security" / "state.db").exists()
    assert cli.main(["prompts", "--out", str(tmp_path / "SECURITY_PROMPTS.md")]) == 0
    assert "## INCIDENT RESPONSE" in (tmp_path / "SECURITY_PROMPTS.md").read_text(encoding="utf-8")
    assert cli.main(["map", "--out", str(tmp_path / "SECURITY_MAP.md")]) == 0
    assert "## Top 5 security concerns" in (tmp_path / "SECURITY_MAP.md").read_text(encoding="utf-8")


def test_mark_audit_and_report_persist_to_sqlite(tmp_path, capsys):
    db = tmp_path / "state.db"
    assert cli.main(["mark", "01", "done", "--note", "auth tests pass", "--state-db", str(db)]) == 0
    store = StateStore(db)
    assert store.get_mark("01")["status"] == "done"
    assert store.get_mark("01")["note"] == "auth tests pass"
    assert cli.main(["audit", "--path", str(Path(__file__).resolve().parents[1]),
                     "--no-history", "--state-db", str(db)]) == 0
    assert store.latest_run() is not None
    report_path = tmp_path / "SECURITY_REPORT.md"
    assert cli.main(["report", "--out", str(report_path), "--state-db", str(db)]) == 0
    text = report_path.read_text(encoding="utf-8")
    assert "All 27 checks" in text
    assert "01" in text and "27" in text
    assert "Manual actions only you can do" in text
    assert "Everything looks secure!" not in text
