"""Tests for the static scanners and HTTP-probe safety guard."""
from __future__ import annotations

import base64
import subprocess

from prelaunch_security.scanners import code as code_scan
from prelaunch_security.scanners import deps as deps_scan
from prelaunch_security.scanners import exposed as exposed_scan
from prelaunch_security.scanners import http_probe
from prelaunch_security.scanners import secrets as secrets_scan

# Clearly synthetic, provider-neutral detector fixtures (never real credentials).
SYNTHETIC_SECRET = "SYNTHETIC_TEST_VALUE_0123456789abcdef"
SYNTHETIC_HISTORY_SECRET = "SYNTHETIC_HISTORY_VALUE_0123456789abcdef"
SYNTHETIC_ALLOWLISTED_SECRET = "SYNTHETIC_FIXTURE_VALUE_0123456789abcdef"
SYNTHETIC_VISIBLE_SECRET = "SYNTHETIC_VISIBLE_VALUE_0123456789abcdef"


def test_secret_scanner_detects_keys_and_public_prefixes(tmp_path):
    (tmp_path / "app.py").write_text(
        f'SECRET = "{SYNTHETIC_SECRET}"\n'
        'NEXT_PUBLIC_OPENAI_SECRET = "project-secret-token-123456"\n'
        'JWT = os.environ.get("JWT_SECRET", "fallback-jwt-value-123")\n',
        encoding="utf-8",
    )
    (tmp_path / ".gitignore").write_text(".env\n.env.*\n!.env.example\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("PLANTLY_SECRET_KEY=REPLACE_WITH_32_RANDOM_BYTES\n", encoding="utf-8")
    findings = secrets_scan.run(tmp_path, scan_history=False)
    ev = " | ".join(f["evidence"] for f in findings)
    assert "suspected" in ev
    assert "SYNT…[REDACTED]" in ev and "[REDACTED]" in ev
    assert SYNTHETIC_SECRET not in ev
    assert "public prefix" in ev
    assert "insecure fallback" in ev
    assert any(f["check_id"] == "11" and f["status"] == "PASSED" and "placeholders only" in f["evidence"] for f in findings)


def test_gitignore_and_tracked_env(tmp_path):
    findings = secrets_scan.scan_gitignore(tmp_path)
    assert any(f["status"] == "FAIL" and ".gitignore missing" in f["evidence"] for f in findings)
    (tmp_path / ".gitignore").write_text(".env\n.env.local\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("API_KEY=REPLACE_ME\n", encoding="utf-8")
    assert all(f["status"] == "PASSED" for f in secrets_scan.scan_gitignore(tmp_path))


def test_git_history_secret_scan(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "config.py").write_text(f'API_KEY = "{SYNTHETIC_HISTORY_SECRET}"\n', encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-q", "-m", "add config"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "config.py").write_text("API_KEY = os.environ['API_KEY']\n", encoding="utf-8")
    subprocess.run(["git", "commit", "-q", "-am", "remove key"], cwd=tmp_path, check=True, capture_output=True)
    findings = secrets_scan.scan_git_history(tmp_path)
    assert findings and findings[0]["status"] == "FAIL"
    assert "[REDACTED]" in findings[0]["evidence"]
    assert SYNTHETIC_HISTORY_SECRET not in findings[0]["evidence"]


def test_history_fixture_allowlist_keeps_real_leaks_visible():
    diff = (
        "diff --git a/tests/test_scanners.py b/tests/test_scanners.py\n"
        f'+API_KEY = "{SYNTHETIC_ALLOWLISTED_SECRET}"\n'
        "diff --git a/config.py b/config.py\n"
        f'+STRIPE_SECRET = "{SYNTHETIC_VISIBLE_SECRET}"\n'
    )
    scanned = secrets_scan._history_scan_text(diff)
    assert SYNTHETIC_ALLOWLISTED_SECRET not in scanned
    assert SYNTHETIC_VISIBLE_SECRET in scanned


def test_history_catalog_allowlist_keeps_real_leaks_visible():
    diff = (
        "diff --git a/data/checks.json b/data/checks.json\n"
        '+PROMPT = "search for -----BEGIN PRIVATE KEY----- in git history"\n'
        "diff --git a/scripts/build_catalog.py b/scripts/build_catalog.py\n"
        '+PROMPT = "search for -----BEGIN PRIVATE KEY----- in git history"\n'
        "diff --git a/config.py b/config.py\n"
        f'+STRIPE_SECRET = "{SYNTHETIC_VISIBLE_SECRET}"\n'
    )
    scanned = secrets_scan._history_scan_text(diff)
    assert "BEGIN PRIVATE KEY" not in scanned
    assert SYNTHETIC_VISIBLE_SECRET in scanned


def test_code_scanner_detects_sinks_and_sql(tmp_path):
    (tmp_path / "view.js").write_text("el.innerHTML = user.bio; const x = eval(user.input);\n", encoding="utf-8")
    (tmp_path / "db.py").write_text('cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n', encoding="utf-8")
    (tmp_path / "fetch.py").write_text("urllib.request.urlopen(request.args.get('url'))\n", encoding="utf-8")
    (tmp_path / "settings.py").write_text("DEBUG = True\n", encoding="utf-8")
    findings = {f["check_id"]: f for f in code_scan.run(tmp_path)}
    assert findings["07"]["status"] == "FAIL" and "view.js" in findings["07"]["evidence"]
    assert findings["10"]["status"] == "FAIL" and "db.py" in findings["10"]["evidence"]
    assert findings["20"]["status"] == "FAIL" and "settings.py" in findings["20"]["evidence"]
    assert findings["B2"]["status"] == "FAIL"


def test_dependency_hygiene_scanner(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests>=2.31\nnever-used-lib==1.0\n", encoding="utf-8")
    (tmp_path / "requirements.lock").write_text("requests==2.32.3\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\nversion='1.0'\ndependencies=[]\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import requests\n", encoding="utf-8")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (tmp_path / ".github" / "dependabot.yml").write_text("version: 2\n", encoding="utf-8")
    findings = deps_scan.run(tmp_path)
    assert any(f["status"] == "PASSED" and "Lockfile present" in f["evidence"] for f in findings)
    assert any(f["check_id"] == "22" and f["status"] == "FAIL" and "never-used-lib" in f["evidence"] for f in findings)


def test_exposed_scanner_checks_public_dirs_and_script():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    findings = exposed_scan.run(root)
    assert any(f["check_id"] == "23" and f["status"] == "PASSED" and "all 29 PDF paths" in f["evidence"] for f in findings)
    assert any(f["status"] == "PASSED" and ".dockerignore excludes" in f["evidence"] for f in findings)


def test_audit_never_passes_without_relevant_files(tmp_path, capsys):
    import json
    from prelaunch_security import cli

    (tmp_path / "photo.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    db = tmp_path / "state.db"
    assert cli.main(["audit", "--path", str(tmp_path), "--no-history", "--json", "--state-db", str(db)]) == 0
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert findings
    assert all(f["status"] != "PASSED" for f in findings), findings
    assert any(f["status"] == "MANUAL" for f in findings)


def test_missing_check_exposed_script_does_not_fail_project(tmp_path):
    findings = exposed_scan.run(tmp_path)
    script_findings = [f for f in findings if "check-exposed.sh" in f["evidence"]]
    assert script_findings
    assert all(f["status"] != "FAIL" for f in script_findings), script_findings


def test_http_probe_refuses_external_host():
    findings = http_probe.run("https://example.com")
    assert findings[0]["status"] == "MANUAL"
    assert "Refusing to probe" in findings[0]["evidence"]


def test_mask_never_returns_full_secret():
    assert secrets_scan.mask(SYNTHETIC_SECRET) == "SYNT…[REDACTED]"
    assert SYNTHETIC_SECRET not in secrets_scan.mask(SYNTHETIC_SECRET)


def test_git_history_scan_handles_non_utf8_diff_bytes(tmp_path):
    import subprocess

    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / "fixture.bin").write_bytes(b"binary \xe2\x28\xa1 payload\n")
    subprocess.run(["git", "add", "fixture.bin"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
         "commit", "-q", "-m", "add binary fixture"],
        cwd=tmp_path, check=True,
    )
    findings = secrets_scan.scan_git_history(tmp_path)
    assert len(findings) == 1
    assert findings[0]["check_id"] == "24"
    assert findings[0]["status"] in {"PASSED", "MANUAL"}
