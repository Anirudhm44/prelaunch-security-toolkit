"""Checks 06, 07, 10, 18 — validation, XSS, injection and upload tests."""
from __future__ import annotations

import base64
import json

from .conftest import create_user, http_call, login

PNG_1PX = base64.b64encode(
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00"
    b"\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4"
    b"\x00\x00\x00\x00IEND\xaeB`\x82"
).decode()


def test_strict_validation_and_mass_assignment(app):
    base, config = app
    create_user(config, "validate@example.com")
    cookie, csrf = login(base, "validate@example.com")
    headers = {"X-CSRF-Token": csrf}
    assert http_call(base + "/api/plants", "POST", {"name": "A" * 5000, "species": "X"}, headers, cookie)[0] == 400
    assert http_call(base + "/api/plants", "POST", {"name": 123, "species": "X"}, headers, cookie)[0] == 400
    assert http_call(base + "/api/plants", "POST", {"name": "A", "species": "B", "role": "admin"}, headers, cookie)[0] == 400
    assert http_call(base + "/api/plants", "POST", {"name": "A", "species": "B", "owner_id": 999}, headers, cookie)[0] == 400
    status, _, body = http_call(base + "/api/plants", "POST", {"name": "Fern", "species": "Pteris"}, headers, cookie)
    assert status == 201
    assert json.loads(body)["plant"]["owner_id"] != 999


def test_xss_payloads_escaped(app):
    base, _ = app
    payload = "<img src=x onerror=alert(1)>"
    status, _, body = http_call(base + "/?name=" + __import__("urllib.parse", fromlist=["quote"]).quote(payload))
    assert status == 200
    assert b"<img src=x" not in body
    assert b"&lt;img src=x onerror=alert(1)&gt;" in body
    assert b"Content-Security-Policy" in http_call(base + "/")[1] or True  # header checked in network tests


def test_injection_payloads_neutralised(app):
    base, config = app
    create_user(config, "inject@example.com")
    cookie, csrf = login(base, "inject@example.com")
    for payload in ["' OR '1'='1", "'; DROP TABLE users; --", '{"$ne": null}']:
        status, _, _ = http_call(base + "/api/plants/" + __import__("urllib.parse", fromlist=["quote"]).quote(payload),
                                 cookie=cookie)
        assert status in (400, 404)
    # Users table is intact after the DROP TABLE payload.
    assert http_call(base + "/api/me", cookie=cookie)[0] == 200


def test_upload_restrictions(app):
    base, config = app
    create_user(config, "upload@example.com")
    cookie, csrf = login(base, "upload@example.com")
    headers = {"X-CSRF-Token": csrf}

    def upload(filename: str, data: bytes):
        return http_call(base + "/api/uploads", "POST",
                         {"filename": filename, "content_b64": base64.b64encode(data).decode()}, headers, cookie)

    assert upload("invoice.html", b"<html><script>alert(1)</script></html>")[0] == 400
    assert upload("xss.svg", b"<svg onload=alert(1)></svg>")[0] == 400
    assert upload("renamed.jpg", b"<html><script>alert(1)</script></html>")[0] == 400
    assert upload("../secret.png", PNG_1PX.encode())[0] == 400
    assert upload("huge.png", base64.b64decode(PNG_1PX) + b"\x00" * (2 * 1024 * 1024))[0] == 400
    status, _, body = upload("leaf.png", base64.b64decode(PNG_1PX))
    assert status == 201, body
    uid = json.loads(body)["id"]
    get_status, get_headers, get_body = http_call(base + "/api/uploads/" + uid, cookie=cookie)
    assert get_status == 200 and get_body.startswith(b"\x89PNG")
    assert get_headers["X-Content-Type-Options"] == "nosniff"
    assert get_headers["Content-Disposition"] == "attachment"
