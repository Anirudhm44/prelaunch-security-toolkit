"""Checks 04, 12, 13, 14, 16, 20, 23 — transport, headers, CORS, CSRF, rate limit tests."""
from __future__ import annotations

from .conftest import create_user, http_call, login


def test_security_headers_present(app):
    base, _ = app
    status, headers, _ = http_call(base + "/")
    assert status == 200
    for name in ("Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options",
                 "X-Frame-Options", "Referrer-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy"):
        assert name in headers, name
    assert "X-Powered-By" not in headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in headers["Content-Security-Policy"]


def test_cors_unknown_origin_rejected(app):
    base, _ = app
    _, headers, _ = http_call(base + "/api/products", headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in headers
    _, ok_headers, _ = http_call(base + "/api/products", headers={"Origin": base})
    assert ok_headers.get("Access-Control-Allow-Origin") == base


def test_csrf_foreign_origin_rejected(app):
    base, config = app
    create_user(config, "csrf@example.com")
    cookie, csrf = login(base, "csrf@example.com")
    hostile = {"Content-Type": "application/json", "Origin": "https://evil.example", "X-CSRF-Token": csrf}
    assert http_call(base + "/api/plants", "POST", {"name": "X", "species": "Y"}, hostile, cookie)[0] == 403
    no_token = {"Content-Type": "application/json"}
    assert http_call(base + "/api/plants", "POST", {"name": "X", "species": "Y"}, no_token, cookie)[0] == 403
    good = {"Content-Type": "application/json", "X-CSRF-Token": csrf}
    assert http_call(base + "/api/plants", "POST", {"name": "X", "species": "Y"}, good, cookie)[0] == 201


def test_rate_limit_returns_429_with_retry_after(app):
    base, _ = app
    codes = []
    retry_after = None
    for _ in range(8):
        status, headers, _ = http_call(base + "/api/auth/login", "POST",
                                       {"email": "bruteforce@example.invalid", "password": "wrong-password"})
        codes.append(status)
        if status == 429:
            retry_after = headers.get("Retry-After")
            break
    assert 429 in codes
    assert retry_after is not None


def test_errors_do_not_leak_internals(app):
    base, _ = app
    status, _, body = http_call(base + "/does-not-exist")
    assert status == 404
    text = body.lower()
    for token in (b"traceback", b"sqlite", b"select ", b"file ", b"/users/"):
        assert token not in text
    status, _, body = http_call(base + "/api/products", "POST", b"not-json", {"Content-Type": "application/json"})
    assert status == 400
    assert b"traceback" not in body.lower()


def test_exposed_paths_return_404(app):
    from prelaunch_security.catalog import load_catalog
    base, _ = app
    for path in load_catalog()["exposed_paths"]:
        status, _, _ = http_call(base + path)
        assert status == 404, (path, status)


def test_vulnerable_env_refuses_non_localhost_bind(monkeypatch):
    from prelaunch_security.plantly.app import main
    monkeypatch.setenv("PLANTLY_SECRET_KEY", "a" * 40)
    monkeypatch.setenv("PLANTLY_WEBHOOK_SECRET", "b" * 40)
    monkeypatch.setenv("PLANTLY_VULNERABLE", "1")
    assert main(["--host", "0.0.0.0", "--port", "0"]) == 2
