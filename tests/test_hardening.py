"""Regression tests for security boundaries and CLI error handling."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from prelaunch_security import about, cli
from prelaunch_security.assessment import AssessmentManager
from prelaunch_security.scanners import http_probe
from prelaunch_security.store import StateStore


def test_is_allowed_host_rejects_unsafe_urls(monkeypatch):
    monkeypatch.setenv("PRELAUNCH_ALLOWED_PROBE_HOSTS", "staging.example.invalid")
    assert http_probe.is_allowed_host("http://127.0.0.1:8765")
    assert http_probe.is_allowed_host("https://staging.example.invalid")
    assert not http_probe.is_allowed_host("https://example.com")
    assert not http_probe.is_allowed_host("file:///etc/passwd")
    assert not http_probe.is_allowed_host("http://user:pass@127.0.0.1:8765")


def test_http_probe_caps_response_size():
    class BigHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(http_probe.MAX_RESPONSE_BYTES + 4096))
            self.end_headers()
            self.wfile.write(b"A" * (http_probe.MAX_RESPONSE_BYTES + 4096))

        def log_message(self, fmt, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), BigHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, _headers, body = http_probe._request(f"http://127.0.0.1:{server.server_port}/")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert status == 200
    assert len(body) == http_probe.MAX_RESPONSE_BYTES


def test_no_local_username_in_scanner_source():
    root = Path(__file__).resolve().parents[1]
    source = (root / "src" / "prelaunch_security" / "scanners" / "http_probe.py").read_text(encoding="utf-8")
    assert '"/users/anirudhm"' not in source
    assert b"/users/" in source.encode()
    assert b"/home/" in source.encode()


def test_cli_invalid_inputs_return_clean_exit_2(tmp_path, capsys):
    assert cli.main(["show", "99"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("Error: Unknown check/prompt id")
    assert "Traceback" not in err

    assert cli.main(["prompt", "99"]) == 2
    assert "Traceback" not in capsys.readouterr().err

    bad = tmp_path / "bad-project"
    bad.mkdir()
    (bad / "pyproject.toml").write_text("not = [valid\n", encoding="utf-8")
    assert cli.main(["audit", "--path", str(bad), "--no-history"]) == 2
    assert "Error:" in capsys.readouterr().err

    import pytest

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["assessment", "export", "1", "--format", "exe", "--out", str(tmp_path / "x.exe")])
    assert excinfo.value.code == 2

    assert cli.main(["assessment", "export", "1", "--format", "md", "--out", "../escape.md"]) == 2
    assert "Error: Output path must not contain '..'" in capsys.readouterr().err


def test_legacy_report_includes_author_attribution(tmp_path, capsys):
    db = tmp_path / "state.db"
    out = tmp_path / "SECURITY_REPORT.md"
    assert cli.main(["report", "--out", str(out), "--state-db", str(db)]) == 0
    text = out.read_text(encoding="utf-8")
    assert about.markdown_footer() in text
    assert f"[{about.GITHUB_URL}]({about.GITHUB_URL})" in text
    assert f"[{about.LINKEDIN_URL}]({about.LINKEDIN_URL})" in text


def test_sqlite_state_persists_across_instances(tmp_path):
    db = tmp_path / "state.db"
    mgr = AssessmentManager(StateStore(db))
    mgr.create("Restart check", "App", scope="http://127.0.0.1:8765", authorized=True)
    mgr.select(1, ["01"])
    mgr.set_check(1, "01", "passed", evidence="SYNTHETIC verification")
    fake_secret = "SYNTHETIC_HARDENING_VALUE_0123456789abcdef"
    mgr.add_evidence(1, "probe output", f"api_key={fake_secret}", "01")
    mgr.add_finding(1, "01", "Synthetic finding", "LOW")

    reopened = AssessmentManager(StateStore(db))
    assert reopened.get(1)["name"] == "Restart check"
    assert reopened.get_check(1, "01")["status"] == "passed"
    ev = reopened.evidence(1)[0]
    assert fake_secret not in ev["content"]
    assert "[REDACTED]" in ev["content"]
    assert len(reopened.findings(1)) == 1
