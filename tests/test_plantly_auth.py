"""Checks 01, 03, 05, 08, 09, 15, 17 — auth, ownership, password & session tests."""
from __future__ import annotations

import json

from .conftest import create_user, http_call, login


def test_protected_endpoints_require_auth(app):
    base, _ = app
    for path in ["/api/me", "/api/plants", "/api/admin/users", "/api/admin/security-events"]:
        status, _, body = http_call(base + path)
        assert status == 401, (path, status, body)


def test_cross_user_isolation(app):
    base, config = app
    create_user(config, "a@example.com")
    create_user(config, "b@example.com")
    cookie_a, csrf_a = login(base, "a@example.com")
    cookie_b, csrf_b = login(base, "b@example.com")
    status, _, body = http_call(base + "/api/plants", "POST", {"name": "Fern", "species": "Pteris"},
                                headers={"X-CSRF-Token": csrf_a}, cookie=cookie_a)
    assert status == 201, body
    plant_id = json.loads(body)["plant"]["id"]
    assert http_call(base + f"/api/plants/{plant_id}", cookie=cookie_b)[0] == 404
    assert http_call(base + f"/api/plants/{plant_id}", "PATCH", {"name": "Stolen"},
                     headers={"X-CSRF-Token": csrf_b}, cookie=cookie_b)[0] == 404
    assert http_call(base + f"/api/plants/{plant_id}", "DELETE",
                     headers={"X-CSRF-Token": csrf_b}, cookie=cookie_b)[0] == 404
    assert len(json.loads(http_call(base + "/api/plants", cookie=cookie_a)[2])["plants"]) == 1
    assert len(json.loads(http_call(base + "/api/plants", cookie=cookie_b)[2])["plants"]) == 0


def test_admin_role_enforced_on_server(app):
    base, config = app
    create_user(config, "user@example.com", role="user")
    create_user(config, "admin@example.com", role="admin")
    user_cookie, user_csrf = login(base, "user@example.com")
    admin_cookie, admin_csrf = login(base, "admin@example.com")
    assert http_call(base + "/api/admin/users", cookie=user_cookie)[0] == 403
    assert http_call(base + "/api/admin/security-events", cookie=user_cookie)[0] == 403
    status, _, body = http_call(base + "/api/admin/users", cookie=admin_cookie)
    assert status == 200, body
    assert "password_hash" not in body.decode()
    # Cross-origin admin action must fail CSRF even with valid admin cookie.
    assert http_call(base + "/api/plants", "POST", {"name": "X", "species": "Y"},
                     headers={"Origin": "https://evil.example", "X-CSRF-Token": admin_csrf},
                     cookie=admin_cookie)[0] == 403


def test_cookie_flags_and_logout_invalidation(app):
    base, config = app
    create_user(config, "cookie@example.com")
    status, headers, body = http_call(base + "/api/auth/login", "POST",
                                      {"email": "cookie@example.com", "password": "correct horse battery staple"})
    assert status == 200
    set_cookie = headers.get("Set-Cookie", "")
    for flag in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/"):
        assert flag in set_cookie, set_cookie
    cookie = set_cookie.split(";", 1)[0]
    assert http_call(base + "/api/me", cookie=cookie)[0] == 200
    csrf = json.loads(body)["csrf_token"]
    status, _, _ = http_call(base + "/api/auth/logout", "POST", headers={"X-CSRF-Token": csrf}, cookie=cookie)
    assert status == 200
    assert http_call(base + "/api/me", cookie=cookie)[0] == 401


def test_password_hashing_and_redaction(app):
    base, config = app
    create_user(config, "pw@example.com", "UniqueSecretPassword!42")
    status, _, _ = http_call(base + "/api/auth/login", "POST",
                             {"email": "pw@example.com", "password": "UniqueSecretPassword!42"})
    assert status == 200
    conn = __import__("prelaunch_security.plantly.db", fromlist=["connect"]).connect(config.db_path)
    row = conn.execute("SELECT password_hash FROM users WHERE email = ?", ("pw@example.com",)).fetchone()
    assert row["password_hash"].startswith("scrypt$")
    assert "UniqueSecretPassword!42" not in row["password_hash"]
    events = conn.execute("SELECT details_json FROM security_events").fetchall()
    assert all("UniqueSecretPassword!42" not in r["details_json"] for r in events)
    conn.close()


def test_failed_login_logged_and_redacted(app):
    base, config = app
    create_user(config, "fail@example.com", "UniqueCorrectPassword!99")
    status, _, body = http_call(base + "/api/auth/login", "POST",
                                {"email": "fail@example.com", "password": "UniqueCorrectPassword!99" + "WRONG"})
    assert status == 401
    assert "Invalid email or password" in body.decode()
    conn = __import__("prelaunch_security.plantly.db", fromlist=["connect"]).connect(config.db_path)
    events = [dict(r) for r in conn.execute("SELECT * FROM security_events").fetchall()]
    assert any(e["event"] == "auth.login_failed" and e["outcome"] == "denied" for e in events)
    assert all("UniqueCorrectPassword!99" not in e["details_json"] for e in events)
    conn.close()


def test_reset_token_lifecycle(app):
    from prelaunch_security.plantly.db import connect
    from prelaunch_security.plantly.security import sign_reset_token, token_hash, utc_now

    base, config = app
    uid = create_user(config, "reset@example.com", "OldPassword!1234")
    conn = connect(config.db_path)

    # Unknown email gets the identical response as a known email.
    r1 = http_call(base + "/api/auth/reset/request", "POST", {"email": "reset@example.com"})
    r2 = http_call(base + "/api/auth/reset/request", "POST", {"email": "nobody@example.invalid"})
    assert r1[0] == r2[0] == 200 and r1[2] == r2[2]
    rows = conn.execute("SELECT token_hash, used_at FROM reset_tokens WHERE user_id = ?", (uid,)).fetchall()
    assert len(rows) == 1
    assert rows[0]["used_at"] is None
    # Token is random per issuance (anti-replay by hash storage); cannot be reconstructed from secret alone.
    # Capture a valid token by generating one and inserting its hash, simulating the emailed link.
    token = sign_reset_token(uid, "password_reset", config.secret_key)
    with conn:
        conn.execute("UPDATE reset_tokens SET token_hash = ? WHERE user_id = ? AND purpose='password_reset'",
                     (__import__('prelaunch_security.plantly.security', fromlist=['token_hash']).token_hash(token), uid))

    # Requesting a second reset invalidates the first token and revokes old sessions.
    cookie, csrf = login(base, "reset@example.com", "OldPassword!1234")
    assert http_call(base + "/api/auth/reset/request", "POST", {"email": "reset@example.com"})[0] == 200
    assert http_call(base + "/api/auth/reset/confirm", "POST",
                     {"token": token, "new_password": "NewPassword!5678"})[0] == 400
    assert http_call(base + "/api/me", cookie=cookie)[0] == 401

    # New token works once, then fails; old password dead, new password works.
    fresh = sign_reset_token(uid, "password_reset", config.secret_key)
    with conn:
        conn.execute("UPDATE reset_tokens SET token_hash = ?, used_at=NULL WHERE user_id = ? AND purpose='password_reset'",
                     (__import__('prelaunch_security.plantly.security', fromlist=['token_hash']).token_hash(fresh), uid))
    assert http_call(base + "/api/auth/reset/confirm", "POST",
                     {"token": fresh, "new_password": "NewPassword!5678"})[0] == 200
    assert http_call(base + "/api/auth/reset/confirm", "POST",
                     {"token": fresh, "new_password": "AnotherPassword!9"})[0] == 400
    assert http_call(base + "/api/auth/login", "POST",
                     {"email": "reset@example.com", "password": "OldPassword!1234"})[0] == 401
    assert http_call(base + "/api/auth/login", "POST",
                     {"email": "reset@example.com", "password": "NewPassword!5678"})[0] == 200
    conn.close()
