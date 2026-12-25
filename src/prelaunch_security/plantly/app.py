"""Hardened Plantly reference HTTP application (stdlib only).

Implements the controls of PDF checks 01–20 and 23 so Check 27 'try to break it'
tests have a real, persistent target. `--vulnerable` teaching mode deliberately
disables selected protections for local demonstration only.
"""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .config import PlantlyConfig
from .db import init_db
from .security import (
    ValidationError,
    create_session,
    escape_html,
    get_session,
    hash_password,
    log_security_event,
    make_webhook_signature,
    parse_reset_token,
    rate_limit,
    revoke_all_user_sessions,
    revoke_session,
    secure_log_details,
    sign_reset_token,
    token_hash,
    utc_now,
    validate_email,
    validate_json,
    validate_password,
    validate_positive_int,
    validate_text,
    verify_password,
    verify_webhook_signature,
    decode_upload,
)

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; "
                               "upgrade-insecure-requests",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}
BASE_HEADERS = {"Cache-Control": "no-store"}


class PlantlyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    config: PlantlyConfig
    db_path: str

    @property
    def conn(self) -> sqlite3.Connection:
        """One SQLite connection per handler/thread (sqlite3 check_same_thread safety)."""
        if not hasattr(self, "_conn"):
            self._conn = init_db(self.db_path)
        return self._conn

    def version_string(self) -> str:
        return "Plantly"

    def log_message(self, format: str, *args: object) -> None:
        # Never log raw request lines (may contain query tokens or credentials).
        return

    def _request_id(self) -> str:
        return uuid.uuid4().hex[:16]

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "unknown"

    def _send(self, status: int, body: bytes = b"", *, content_type: str = "application/json; charset=utf-8",
              extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in {**SECURITY_HEADERS, **BASE_HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        origin = self.headers.get("Origin")
        if origin and origin.rstrip("/") in self.config.allowed_origins:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token, X-Payment-Signature, X-Payment-Timestamp")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", content_type)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, status: int, obj: dict[str, object], *, extra: dict[str, str] | None = None) -> None:
        self._send(status, json.dumps(obj, separators=(",", ":")).encode("utf-8"), extra=extra)

    def _error(self, status: int, code: str, message: str, request_id: str,
               *, extra: dict[str, str] | None = None) -> None:
        self._json(status, {"error": {"code": code, "message": message, "request_id": request_id}}, extra=extra)

    def _cookie_header(self, sid: str) -> str:
        parts = [f"plantly_session={sid}", "HttpOnly", "Path=/", "SameSite=Lax"]
        if self.config.secure_cookie:
            parts.append("Secure")
        return "; ".join(parts)

    def _session(self) -> sqlite3.Row | None:
        cookie = self.headers.get("Cookie", "")
        sid = None
        for part in cookie.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "plantly_session":
                sid = v
                break
        return get_session(self.conn, sid)

    def _check_origin(self, request_id: str) -> bool:
        if self.config.vulnerable:
            return True
        origin = self.headers.get("Origin")
        if origin is None:
            return True  # non-browser client; cookie auth + CSRF token still required
        if origin.rstrip("/") not in self.config.allowed_origins:
            log_security_event(self.conn, "csrf.origin_rejected", ip=self._client_ip(),
                               user_agent=self.headers.get("User-Agent", ""), request_id=request_id,
                               outcome="denied", details={"origin": origin})
            return False
        return True

    def _check_csrf(self, session: sqlite3.Row | None, request_id: str) -> bool:
        if self.config.vulnerable:
            return True
        if not session:
            return True  # unauthenticated state-changing requests handled by their own auth rules
        token = self.headers.get("X-CSRF-Token", "")
        ok = secrets.compare_digest(token, session["csrf_token"])
        if not ok:
            log_security_event(self.conn, "csrf.token_rejected", ip=self._client_ip(),
                               user_agent=self.headers.get("User-Agent", ""), request_id=request_id,
                               outcome="denied", user_id=session["user_id"])
        return ok

    def _require_user(self, request_id: str) -> sqlite3.Row | None:
        session = self._session()
        if not session and not self.config.vulnerable:
            log_security_event(self.conn, "auth.required", ip=self._client_ip(),
                               user_agent=self.headers.get("User-Agent", ""), request_id=request_id, outcome="denied")
            self._error(401, "unauthorized", "Authentication required", request_id)
        return session

    def _require_admin(self, request_id: str) -> sqlite3.Row | None:
        session = self._require_user(request_id)
        if not session:
            return None
        if session["role"] != "admin" and not self.config.vulnerable:
            log_security_event(self.conn, "admin.denied", ip=self._client_ip(),
                               user_agent=self.headers.get("User-Agent", ""), request_id=request_id,
                               outcome="denied", user_id=session["user_id"])
            self._error(403, "forbidden", "Admin access required", request_id)
            return None
        return session

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return b""
        if length < 0:
            return b""
        if length > 3 * 1024 * 1024:
            # Drain to avoid broken-pipe on client; cap stored payload.
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            return b"__TOO_LARGE__"
        return self.rfile.read(length)

    def _base_ip_bucket(self) -> str:
        return self._client_ip()

    def _dispatch(self, method: str) -> None:
        rid = self._request_id()
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        try:
            # Global rate limit on all requests (Check 12).
            if not self.config.vulnerable and path.startswith("/api/"):
                if not rate_limit(self.conn, f"global:{self._base_ip_bucket()}", 1000, 60):
                    log_security_event(self.conn, "ratelimit.hit", ip=self._client_ip(),
                                       user_agent=self.headers.get("User-Agent", ""), request_id=rid,
                                       outcome="denied", details={"endpoint": path})
                    self._send(429, json.dumps({"error": {"code": "rate_limited", "message": "Too many requests", "request_id": rid}}).encode(),
                               extra={"Retry-After": "60"})
                    return
            if method == "OPTIONS":
                self._send(204)
                return
            if method == "GET":
                self._get(path, query, rid)
            elif method == "POST":
                self._post(path, rid)
            elif method == "PATCH":
                self._patch(path, rid)
            elif method == "DELETE":
                self._delete(path, rid)
            else:
                self._error(405, "method_not_allowed", "Method not allowed", rid)
        except ValidationError as exc:
            self._error(400, "validation_error", "Invalid request: " + str(exc), rid)
        except Exception:
            log_security_event(self.conn, "server.error", ip=self._client_ip(),
                               user_agent=self.headers.get("User-Agent", ""), request_id=rid,
                               outcome="error", details={"endpoint": path})
            self._error(500, "internal_error", "An unexpected error occurred. Reference: " + rid, rid)

    def do_GET(self) -> None: self._dispatch("GET")
    def do_POST(self) -> None: self._dispatch("POST")
    def do_PATCH(self) -> None: self._dispatch("PATCH")
    def do_DELETE(self) -> None: self._dispatch("DELETE")
    def do_OPTIONS(self) -> None: self._dispatch("OPTIONS")

    def _get(self, path: str, query: dict[str, list[str]], rid: str) -> None:
        if path == "/":
            name = query.get("name", ["world"])[0][:80]
            body = ("<!doctype html><html><head><title>Plantly</title></head>"
                    f"<body><h1>Plantly</h1><p>Hello, {escape_html(name)}.</p></body></html>").encode("utf-8")
            self._send(200, body, content_type="text/html; charset=utf-8")
            return
        if path == "/api/health":
            self._json(200, {"status": "ok"})
            return
        if path == "/api/products":
            rows = self.conn.execute("SELECT id, sku, name, price_cents FROM products ORDER BY id").fetchall()
            self._json(200, {"products": [dict(r) for r in rows]})
            return
        if path == "/api/me":
            session = self._require_user(rid)
            if session:
                self._json(200, {"user": {"id": session["user_id"], "email": session["email"], "role": session["role"]},
                                 "csrf_token": session["csrf_token"]})
            return
        if path == "/api/plants":
            session = self._session()
            if not session and not self.config.vulnerable:
                log_security_event(self.conn, "auth.required", ip=self._client_ip(),
                                   user_agent=self.headers.get("User-Agent", ""), request_id=rid, outcome="denied")
                self._error(401, "unauthorized", "Authentication required", rid)
                return
            if not session and self.config.vulnerable:
                rows = self.conn.execute("SELECT id, owner_id, name, species, created_at FROM plants ORDER BY id").fetchall()
                self._json(200, {"plants": [dict(r) for r in rows], "warning": "vulnerable mode: authentication bypassed"})
                return
            rows = self.conn.execute("SELECT id, owner_id, name, species, created_at FROM plants WHERE owner_id = ? ORDER BY id",
                                     (session["user_id"],)).fetchall()
            self._json(200, {"plants": [dict(r) for r in rows]})
            return
        m = re.fullmatch(r"/api/plants/(\d+)", path)
        if m:
            session = self._require_user(rid)
            if session:
                row = self.conn.execute("SELECT id, owner_id, name, species, created_at FROM plants WHERE id = ? AND owner_id = ?",
                                        (int(m.group(1)), session["user_id"])).fetchone()
                if not row:
                    self._error(404, "not_found", "Not found", rid)
                else:
                    self._json(200, {"plant": dict(row)})
            return
        if path == "/api/admin/users":
            session = self._require_admin(rid)
            if session:
                rows = self.conn.execute("SELECT id, email, role, created_at FROM users ORDER BY id").fetchall()
                log_security_event(self.conn, "admin.users_listed", ip=self._client_ip(),
                                   user_agent=self.headers.get("User-Agent", ""), request_id=rid,
                                   outcome="success", user_id=session["user_id"])
                self._json(200, {"users": [dict(r) for r in rows]})
            return
        if path == "/api/admin/security-events":
            session = self._require_admin(rid)
            if session:
                rows = self.conn.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT 100").fetchall()
                self._json(200, {"events": [dict(r) for r in rows]})
            return
        m = re.fullmatch(r"/api/uploads/([0-9a-f-]{36})", path)
        if m:
            session = self._require_user(rid)
            if session:
                row = self.conn.execute("SELECT content_type, data FROM uploads WHERE id = ? AND owner_id = ?",
                                        (m.group(1), session["user_id"])).fetchone()
                if not row:
                    self._error(404, "not_found", "Not found", rid)
                else:
                    self._send(200, bytes(row["data"]), content_type=row["content_type"],
                               extra={"Content-Disposition": "attachment", "Content-Security-Policy": "default-src 'none'; sandbox"})
            return
        m = re.fullmatch(r"/api/orders/(\d+)", path)
        if m:
            session = self._require_user(rid)
            if session:
                row = self.conn.execute("SELECT id, user_id, product_id, quantity, total_cents, status, coupon_code, created_at "
                                        "FROM orders WHERE id = ? AND user_id = ?", (int(m.group(1)), session["user_id"])).fetchone()
                if not row:
                    self._error(404, "not_found", "Not found", rid)
                else:
                    self._json(200, {"order": dict(row)})
            return
        if path == "/api/checkout/success":
            # Success redirect NEVER fulfils an order (Check 19).
            self._json(200, {"status": "pending_payment", "message": "Awaiting signature-verified payment webhook"})
            return
        self._error(404, "not_found", "Not found", rid)

    def _post(self, path: str, rid: str) -> None:
        if path == "/api/webhooks/payment":
            self._webhook(rid)
            return
        if not self._check_origin(rid):
            self._error(403, "forbidden", "Origin not allowed", rid)
            return
        raw = self._read_body()
        ctype = self.headers.get("Content-Type", "")
        if raw == b"__TOO_LARGE__":
            if path == "/api/uploads":
                self._error(400, "validation_error", "Invalid request: File empty or exceeds 2 MiB limit", rid)
            else:
                self._error(413, "payload_too_large", "Request body exceeds limit", rid)
            return
        session = self._session()
        if session and not self._check_csrf(session, rid):
            self._error(403, "forbidden", "CSRF validation failed", rid)
            return

        if path in ("/api/auth/signup", "/api/auth/login"):
            if not self.config.vulnerable and not rate_limit(self.conn, f"auth:{self._client_ip()}", 10, 60):
                self._error(429, "rate_limited", "Too many requests", rid, extra={"Retry-After": "60"})
                return
            data = validate_json(raw, ctype, {"email", "password"}, required={"email", "password"})
            email = validate_email(data["email"])
            password = validate_password(data["password"])
            if path == "/api/auth/signup":
                if not self.config.vulnerable and not rate_limit(self.conn, f"signup:{self._client_ip()}", 5, 3600):
                    self._error(429, "rate_limited", "Too many requests", rid)
                    return
                try:
                    with self.conn:
                        cur = self.conn.execute("INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, 'user', ?)",
                                                (email, hash_password(password), utc_now()))
                        user_id = int(cur.lastrowid)
                except sqlite3.IntegrityError:
                    log_security_event(self.conn, "auth.signup_duplicate", ip=self._client_ip(),
                                       user_agent=self.headers.get("User-Agent", ""), request_id=rid, outcome="denied")
                    self._error(400, "invalid_credentials", "Could not complete sign-up", rid)
                    return
                log_security_event(self.conn, "auth.signup", ip=self._client_ip(), user_agent=self.headers.get("User-Agent", ""),
                                   request_id=rid, outcome="success", user_id=user_id, details={"email": email})
            else:
                row = self.conn.execute("SELECT id, email, password_hash, role FROM users WHERE email = ?", (email,)).fetchone()
                if not row or not verify_password(password, row["password_hash"]):
                    log_security_event(self.conn, "auth.login_failed", ip=self._client_ip(),
                                       user_agent=self.headers.get("User-Agent", ""), request_id=rid,
                                       outcome="denied", user_id=row["id"] if row else None, details={"email": email})
                    if not self.config.vulnerable:
                        if not rate_limit(self.conn, f"login:{self._client_ip()}:{email}", 5, 60):
                            self._error(429, "rate_limited", "Too many login attempts", rid, extra={"Retry-After": "60"})
                            return
                    self._error(401, "invalid_credentials", "Invalid email or password", rid)
                    return
                user_id = int(row["id"])
                revoke_all_user_sessions(self.conn, user_id)
                log_security_event(self.conn, "auth.login", ip=self._client_ip(), user_agent=self.headers.get("User-Agent", ""),
                                   request_id=rid, outcome="success", user_id=user_id, details={"email": email})
            sid, csrf = create_session(self.conn, user_id)
            self._json(201 if path.endswith("signup") else 200,
                       {"user": {"id": user_id, "email": email, "role": "user"}, "csrf_token": csrf},
                       extra={"Set-Cookie": self._cookie_header(sid)})
            return

        if path == "/api/auth/reset/request":
            data = validate_json(raw, ctype, {"email"}, required={"email"})
            email = validate_email(data["email"])
            if not self.config.vulnerable:
                if not rate_limit(self.conn, f"reset:ip:{self._client_ip()}", 10, 3600) or not rate_limit(self.conn, f"reset:email:{email}", 3, 3600):
                    self._error(429, "rate_limited", "Too many requests", rid)
                    return
            row = self.conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if row:
                token = sign_reset_token(int(row["id"]), "password_reset", self.config.secret_key)
                with self.conn:
                    self.conn.execute("DELETE FROM reset_tokens WHERE user_id = ? AND purpose = 'password_reset'", (row["id"],))
                    self.conn.execute(
                        "INSERT INTO reset_tokens (token_hash, user_id, purpose, expires_at, used_at) VALUES (?, ?, 'password_reset', ?, NULL)",
                        (token_hash(token), row["id"], utc_now()),
                    )
                    self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
                # Real deployment emails a link built from config.base_url; never from Host header.
                log_security_event(self.conn, "auth.reset_requested", ip=self._client_ip(),
                                   user_agent=self.headers.get("User-Agent", ""), request_id=rid,
                                   outcome="success", user_id=int(row["id"]),
                                   details={"link_prefix": self.config.base_url + "/reset?token="})
            # Identical response for known and unknown emails.
            self._json(200, {"message": "If an account exists, we've sent a reset link."})
            return

        if path == "/api/auth/reset/confirm":
            data = validate_json(raw, ctype, {"token", "new_password"}, required={"token", "new_password"})
            if not isinstance(data["token"], str) or len(data["token"]) > 512:
                raise ValidationError("Invalid token", "token")
            new_password = validate_password(data["new_password"])
            uid = parse_reset_token(data["token"], self.config.secret_key, "password_reset")
            th = token_hash(data["token"])
            row = self.conn.execute("SELECT user_id, used_at, expires_at FROM reset_tokens WHERE token_hash = ?", (th,)).fetchone()
            if uid is None or not row or row["used_at"] is not None or row["user_id"] != uid:
                self._error(400, "invalid_token", "Reset link invalid or expired", rid)
                return
            with self.conn:
                self.conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password), uid))
                self.conn.execute("UPDATE reset_tokens SET used_at = ? WHERE user_id = ? AND purpose = 'password_reset'", (utc_now(), uid))
                self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (uid,))
            log_security_event(self.conn, "auth.password_reset", ip=self._client_ip(),
                               user_agent=self.headers.get("User-Agent", ""), request_id=rid,
                               outcome="success", user_id=uid)
            self._json(200, {"message": "Password updated. All previous sessions were revoked."})
            return

        if path == "/api/auth/logout":
            if session:
                sid = session["id"]
                revoke_session(self.conn, sid)
                log_security_event(self.conn, "auth.logout", ip=self._client_ip(),
                                   user_agent=self.headers.get("User-Agent", ""), request_id=rid,
                                   outcome="success", user_id=session["user_id"])
            clear = "plantly_session=; Max-Age=0; HttpOnly; Path=/; SameSite=Lax"
            if self.config.secure_cookie:
                clear += "; Secure"
            self._json(200, {"message": "Logged out"}, extra={"Set-Cookie": clear})
            return

        if path == "/api/plants":
            session = self._require_user(rid)
            if not session:
                return
            allowed = {"name", "species"} | ({"owner_id"} if self.config.vulnerable else set())
            required = {"name", "species"} - ({"owner_id"} if self.config.vulnerable else set())
            data = validate_json(raw, ctype, allowed, required=required)
            name = validate_text(data["name"], "name")
            species = validate_text(data["species"], "species")
            owner_id = int(data.get("owner_id", session["user_id"])) if self.config.vulnerable else session["user_id"]
            with self.conn:
                cur = self.conn.execute("INSERT INTO plants (owner_id, name, species, created_at) VALUES (?, ?, ?, ?)",
                                        (owner_id, name, species, utc_now()))
                plant_id = int(cur.lastrowid)
            self._json(201, {"plant": {"id": plant_id, "owner_id": owner_id, "name": name, "species": species}})
            return

        if path == "/api/uploads":
            session = self._require_user(rid)
            if not session:
                return
            uid, raw_bytes, mime = decode_upload(raw, ctype)
            with self.conn:
                self.conn.execute("INSERT INTO uploads (id, owner_id, content_type, data, created_at) VALUES (?, ?, ?, ?, ?)",
                                  (uid, session["user_id"], mime, raw_bytes, utc_now()))
            log_security_event(self.conn, "upload.accepted", ip=self._client_ip(),
                               user_agent=self.headers.get("User-Agent", ""), request_id=rid,
                               outcome="success", user_id=session["user_id"], details={"content_type": mime})
            self._json(201, {"id": uid, "content_type": mime})
            return

        if path == "/api/checkout":
            session = self._require_user(rid)
            if not session:
                return
            allowed = {"product_id", "quantity", "coupon"} | ({"price_cents"} if self.config.vulnerable else set())
            data = validate_json(raw, ctype, allowed, required={"product_id", "quantity"})
            product_id = validate_positive_int(data["product_id"], "product_id", maximum=100000)
            quantity = validate_positive_int(data["quantity"], "quantity", maximum=20)
            coupon = data.get("coupon")
            if coupon is not None and (not isinstance(coupon, str) or len(coupon) > 40):
                raise ValidationError("Invalid coupon", "coupon")
            product = self.conn.execute("SELECT id, price_cents FROM products WHERE id = ?", (product_id,)).fetchone()
            if not product:
                if self.config.vulnerable:
                    product = self.conn.execute("SELECT id, price_cents FROM products WHERE id = 1").fetchone()
                if not product:
                    self._error(404, "not_found", "Product not found", rid)
                    return
            total = int(data["price_cents"]) * quantity if self.config.vulnerable and "price_cents" in data else product["price_cents"] * quantity
            if total < 0:
                raise ValidationError("Invalid total", "price_cents")
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                if coupon:
                    c = self.conn.execute("SELECT discount_cents, max_uses, used_count FROM coupons WHERE code = ?", (coupon,)).fetchone()
                    if not c or c["used_count"] >= c["max_uses"]:
                        self.conn.rollback()
                        self._error(400, "invalid_coupon", "Coupon not valid", rid)
                        return
                    total = max(0, total - c["discount_cents"] * quantity)
                    updated = self.conn.execute(
                        "UPDATE coupons SET used_count = used_count + 1 WHERE code = ? AND used_count < max_uses",
                        (coupon,),
                    )
                    if updated.rowcount != 1:
                        self.conn.rollback()
                        self._error(400, "invalid_coupon", "Coupon not valid", rid)
                        return
                cur = self.conn.execute(
                    "INSERT INTO orders (user_id, product_id, quantity, total_cents, status, coupon_code, created_at) VALUES (?, ?, ?, ?, 'pending_payment', ?, ?)",
                    (session["user_id"], product_id, quantity, total, coupon, utc_now()),
                )
                order_id = int(cur.lastrowid)
                self.conn.commit()
            except Exception:
                self.conn.rollback()
                raise
            self._json(201, {"order": {"id": order_id, "total_cents": total, "status": "pending_payment"}})
            return
        if path == "/api/products":
            self._error(400, "bad_request", "Invalid request", rid)
            return
        self._error(404, "not_found", "Not found", rid)

    def _webhook(self, rid: str) -> None:
        raw = self._read_body()
        sig = self.headers.get("X-Payment-Signature")
        ts = self.headers.get("X-Payment-Timestamp")
        if not self.config.vulnerable and not verify_webhook_signature(raw, sig, ts, self.config.webhook_secret):
            log_security_event(self.conn, "webhook.signature_failed", ip=self._client_ip(),
                               user_agent=self.headers.get("User-Agent", ""), request_id=rid, outcome="denied")
            self._error(400, "invalid_signature", "Webhook signature invalid", rid)
            return
        try:
            event = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._error(400, "invalid_json", "Invalid JSON", rid)
            return
        if not isinstance(event, dict) or not isinstance(event.get("id"), str):
            self._error(400, "invalid_event", "Missing event id", rid)
            return
        event_id = event["id"][:120]
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self.conn.execute("SELECT event_id FROM webhook_events WHERE event_id = ?", (event_id,)).fetchone()
            if existing:
                self.conn.rollback()
                self._json(200, {"received": True, "duplicate": True})
                return
            if event.get("type") == "order.paid":
                data = event.get("data") if isinstance(event.get("data"), dict) else {}
                order_id = data.get("order_id")
                amount = data.get("amount_cents")
                currency = data.get("currency", "usd")
                order = self.conn.execute("SELECT id, total_cents, status FROM orders WHERE id = ?", (order_id,)).fetchone() if isinstance(order_id, int) else None
                if not order or order["total_cents"] != amount or currency != "usd":
                    self.conn.rollback()
                    log_security_event(self.conn, "webhook.amount_mismatch", ip=self._client_ip(),
                                       user_agent=self.headers.get("User-Agent", ""), request_id=rid, outcome="denied")
                    self._error(400, "amount_mismatch", "Order amount or currency mismatch", rid)
                    return
                self.conn.execute("UPDATE orders SET status = 'paid' WHERE id = ?", (order_id,))
            self.conn.execute("INSERT INTO webhook_events (event_id, event_type, processed_at) VALUES (?, ?, ?)",
                              (event_id, str(event.get("type", ""))[:80], utc_now()))
        except Exception:
            self.conn.rollback()
            raise
        else:
            self.conn.commit()
        log_security_event(self.conn, "webhook.processed", ip=self._client_ip(),
                           user_agent=self.headers.get("User-Agent", ""), request_id=rid,
                           outcome="success", details={"event_type": str(event.get("type", ""))[:80]})
        self._json(200, {"received": True})

    def _patch(self, path: str, rid: str) -> None:
        if not self._check_origin(rid):
            self._error(403, "forbidden", "Origin not allowed", rid)
            return
        session = self._require_user(rid)
        if not session:
            return
        if not self._check_csrf(session, rid):
            self._error(403, "forbidden", "CSRF validation failed", rid)
            return
        m = re.fullmatch(r"/api/plants/(\d+)", path)
        if not m:
            self._error(404, "not_found", "Not found", rid)
            return
        data = validate_json(self._read_body(), self.headers.get("Content-Type", ""), {"name", "species"})
        if not data:
            raise ValidationError("No fields to update")
        fields: dict[str, str] = {}
        if "name" in data:
            fields["name"] = validate_text(data["name"], "name")
        if "species" in data:
            fields["species"] = validate_text(data["species"], "species")
        sets = ", ".join(f"{k} = ?" for k in fields)
        with self.conn:
            cur = self.conn.execute(f"UPDATE plants SET {sets} WHERE id = ? AND owner_id = ?",
                                    (*fields.values(), int(m.group(1)), session["user_id"]))
            if cur.rowcount == 0:
                self._error(404, "not_found", "Not found", rid)
                return
            row = self.conn.execute("SELECT id, owner_id, name, species, created_at FROM plants WHERE id = ? AND owner_id = ?",
                                    (int(m.group(1)), session["user_id"])).fetchone()
        self._json(200, {"plant": dict(row)})

    def _delete(self, path: str, rid: str) -> None:
        if not self._check_origin(rid):
            self._error(403, "forbidden", "Origin not allowed", rid)
            return
        session = self._require_user(rid)
        if not session:
            return
        if not self._check_csrf(session, rid):
            self._error(403, "forbidden", "CSRF validation failed", rid)
            return
        m = re.fullmatch(r"/api/plants/(\d+)", path)
        if not m:
            self._error(404, "not_found", "Not found", rid)
            return
        with self.conn:
            cur = self.conn.execute("DELETE FROM plants WHERE id = ? AND owner_id = ?", (int(m.group(1)), session["user_id"]))
        if cur.rowcount == 0:
            self._error(404, "not_found", "Not found", rid)
        else:
            self._json(200, {"deleted": True})


def create_server(config: PlantlyConfig) -> ThreadingHTTPServer:
    init_db(config.db_path)  # ensure schema exists before serving
    handler = type("BoundPlantlyHandler", (PlantlyHandler,), {"config": config, "db_path": config.db_path})
    return ThreadingHTTPServer((config.host, config.port), handler)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run the hardened Plantly reference application")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--vulnerable", action="store_true", help="Teaching mode: disable selected protections (localhost only)")
    args = parser.parse_args(argv)
    if args.vulnerable and args.host not in {"127.0.0.1", "localhost", "::1"}:
        print("Refusing --vulnerable mode on a non-localhost host.", file=sys.stderr)
        return 2
    overrides: dict[str, object] = {"host": args.host, "port": args.port}
    if args.vulnerable:
        overrides["vulnerable"] = True  # otherwise let PLANTLY_VULNERABLE from env take effect
    try:
        config = PlantlyConfig.from_env(**overrides)
    except Exception as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    if config.vulnerable and config.host not in {"127.0.0.1", "localhost", "::1"}:
        print("Refusing vulnerable mode on a non-localhost host (PLANTLY_VULNERABLE env or --vulnerable).", file=sys.stderr)
        return 2
    if config.vulnerable:
        print("WARNING: Plantly teaching mode is active. Protections are intentionally disabled. Do NOT expose this server.", file=sys.stderr)
    server = create_server(config)
    print(f"Plantly listening on http://{config.host}:{server.server_port} (vulnerable={config.vulnerable})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
