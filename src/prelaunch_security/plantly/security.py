"""Core security primitives for Plantly: hashing, sessions, validation, logging, webhooks."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

SESSION_TTL = timedelta(days=7)
RESET_TTL = timedelta(minutes=20)
MAX_BODY_BYTES = 65_536
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
SENSITIVE_LOG_KEYS = frozenset({
    "password", "new_password", "password_hash", "token", "token_hash", "secret",
    "api_key", "authorization", "cookie", "session", "csrf_token", "card",
})
REDACT = re.compile(r"(?i)(password|token|secret|authorization|cookie|api[_-]?key)\s*[:=]\s*\S+")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + salt.hex() + "$" + dk.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_hex, dk_hex = stored.split("$")
        if algo != "scrypt":
            return False
        expected = bytes.fromhex(dk_hex)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
                                n=int(n), r=int(r), p=int(p), dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(conn: sqlite3.Connection, user_id: int) -> tuple[str, str]:
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    with conn:
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now.isoformat(timespec="seconds"),))
        conn.execute(
            "INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (sid, user_id, csrf, now.isoformat(timespec="seconds"), (now + SESSION_TTL).isoformat(timespec="seconds")),
        )
    return sid, csrf


def get_session(conn: sqlite3.Connection, sid: str | None) -> sqlite3.Row | None:
    if not sid:
        return None
    row = conn.execute(
        """SELECT s.id, s.user_id, s.csrf_token, s.expires_at, u.email, u.role
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.id = ?""",
        (sid,),
    ).fetchone()
    if row and row["expires_at"] <= utc_now():
        with conn:
            conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))
        return None
    return row


def revoke_session(conn: sqlite3.Connection, sid: str | None) -> None:
    if sid:
        with conn:
            conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))


def revoke_all_user_sessions(conn: sqlite3.Connection, user_id: int) -> None:
    with conn:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


def secure_log_details(details: dict[str, Any]) -> str:
    clean: dict[str, Any] = {}
    for k, v in details.items():
        if k.lower() in SENSITIVE_LOG_KEYS:
            clean[k] = "[REDACTED]"
        elif isinstance(v, str):
            clean[k] = REDACT.sub(r"\1=[REDACTED]", v).replace("\r", " ").replace("\n", " ")[:300]
        elif isinstance(v, (int, float, bool)) or v is None:
            clean[k] = v
        else:
            clean[k] = "[REDACTED]"
    return json.dumps(clean, sort_keys=True)


def log_security_event(conn: sqlite3.Connection, event: str, *, ip: str, user_agent: str,
                       request_id: str, outcome: str, user_id: int | None = None,
                       details: dict[str, Any] | None = None) -> None:
    details_json = secure_log_details(details or {})
    with conn:
        conn.execute(
            """INSERT INTO security_events (timestamp, event, user_id, ip, user_agent, request_id, outcome, details_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (utc_now(), event.replace("\r", " ").replace("\n", " ")[:100], user_id,
             ip[:64], user_agent.replace("\r", " ").replace("\n", " ")[:200],
             request_id, outcome[:40], details_json),
        )


def rate_limit(conn: sqlite3.Connection, bucket: str, limit: int, window_seconds: int) -> bool:
    """Return True when allowed, False when over limit. SQLite-backed shared store."""
    now = time.time()
    cutoff = now - window_seconds
    with conn:
        conn.execute("DELETE FROM rate_hits WHERE ts < ?", (cutoff,))
        count = conn.execute("SELECT COUNT(*) FROM rate_hits WHERE bucket = ? AND ts >= ?", (bucket, cutoff)).fetchone()[0]
        if count >= limit:
            return False
        conn.execute("INSERT INTO rate_hits (bucket, ts) VALUES (?, ?)", (bucket, now))
    return True


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SAFE_NAME_RE = re.compile(r"^[\w\s .,'-]{1,80}$", re.UNICODE)


class ValidationError(ValueError):
    def __init__(self, message: str, field: str = "body") -> None:
        super().__init__(message)
        self.field = field


def validate_json(raw: bytes, content_type: str, allowed_fields: set[str],
                  *, required: set[str] | None = None) -> dict[str, Any]:
    if "application/json" not in content_type.lower():
        raise ValidationError("Content-Type must be application/json")
    if len(raw) > MAX_BODY_BYTES:
        raise ValidationError("Request body too large")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValidationError("Invalid JSON")
    if not isinstance(data, dict):
        raise ValidationError("JSON body must be an object")
    extra = set(data) - allowed_fields
    if extra:
        raise ValidationError("Unknown field: " + sorted(extra)[0], sorted(extra)[0])
    for key in required or set():
        if key not in data:
            raise ValidationError("Missing required field: " + key, key)
    return data


def validate_email(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 254 or not EMAIL_RE.match(value.strip()):
        raise ValidationError("Invalid email", "email")
    return value.strip().lower()


def validate_password(value: Any) -> str:
    if not isinstance(value, str) or not (8 <= len(value) <= 128):
        raise ValidationError("Password must be 8-128 characters", "password")
    return value


def validate_text(value: Any, field: str, *, max_len: int = 80, pattern: re.Pattern[str] = SAFE_NAME_RE) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len or not pattern.match(value.strip()):
        raise ValidationError(f"Invalid {field}", field)
    return value.strip()


def validate_positive_int(value: Any, field: str, *, minimum: int = 1, maximum: int = 100) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (minimum <= value <= maximum):
        raise ValidationError(f"Invalid {field}", field)
    return value


def safe_url_scheme(url: str) -> bool:
    parsed = re.match(r"^\s*([a-zA-Z][a-zA-Z0-9+.-]*):", url)
    return bool(parsed and parsed.group(1).lower() in {"http", "https", "mailto"})


def escape_html(value: str) -> str:
    return html.escape(value, quote=True)


def detect_image_magic(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    return None


def decode_upload(body_raw: bytes, content_type: str) -> tuple[str, bytes, str]:
    """Accept multipart/form-data (single 'file' part) or JSON base64; verify magic bytes."""
    if "application/json" in content_type.lower():
        data = validate_json(body_raw, content_type, {"filename", "content_b64"}, required={"filename", "content_b64"})
        filename = validate_text(data["filename"], "filename", max_len=120, pattern=re.compile(r"^[^/\\\x00]{1,120}$"))
        if not isinstance(data["content_b64"], str):
            raise ValidationError("Invalid content_b64", "content_b64")
        try:
            raw = base64.b64decode(data["content_b64"], validate=True)
        except (ValueError, base64.binascii.Error):
            raise ValidationError("Invalid base64 content", "content_b64")
    else:
        boundary_m = re.search(r"boundary=([^;\s]+)", content_type)
        if not boundary_m:
            raise ValidationError("Unsupported Content-Type for upload")
        boundary = boundary_m.group(1).strip('"').encode("ascii", errors="ignore")
        parts = body_raw.split(b"--" + boundary)
        raw = b""
        filename = ""
        for part in parts:
            header_blob, sep, payload = part.partition(b"\r\n\r\n")
            if not sep or b'name="file"' not in header_blob:
                continue
            fm = re.search(rb'filename="([^"]*)"', header_blob)
            filename = fm.group(1).decode("utf-8", errors="replace") if fm else ""
            raw = payload.rsplit(b"\r\n", 1)[0]
            break
    if not filename or "/" in filename or "\\" in filename or filename in {".", ".."}:
        raise ValidationError("Invalid filename", "filename")
    if not raw or len(raw) > MAX_UPLOAD_BYTES:
        raise ValidationError("File empty or exceeds 2 MiB limit")
    mime = detect_image_magic(raw)
    if mime is None:
        raise ValidationError("Only PNG, JPEG, WebP and GIF images are accepted")
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    expected_ext = {"image/png": "png", "image/jpeg": {"jpg", "jpeg"}, "image/webp": "webp", "image/gif": "gif"}[mime]
    allowed_ext = expected_ext if isinstance(expected_ext, set) else {expected_ext}
    if ext not in allowed_ext:
        raise ValidationError("File extension does not match its content")
    return str(uuid.uuid4()), raw, mime


def verify_webhook_signature(raw_body: bytes, signature: str | None, timestamp: str | None, secret: str,
                             *, now: float | None = None) -> bool:
    if not signature or not timestamp:
        return False
    try:
        ts = float(timestamp)
        current = now if now is not None else time.time()
        if abs(current - ts) > 300:  # 5-minute replay window
            return False
    except ValueError:
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode("utf-8") + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip())


def make_webhook_signature(raw_body: bytes, timestamp: str, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), timestamp.encode("utf-8") + b"." + raw_body, hashlib.sha256).hexdigest()


def sign_reset_token(user_id: int, purpose: str, secret: str) -> str:
    """HMAC-signed, short-lived token whose SHA-256 hash is stored in the database."""
    payload = json.dumps({"uid": user_id, "purpose": purpose, "exp": int(time.time()) + int(RESET_TTL.total_seconds())},
                         separators=(",", ":"), sort_keys=True).encode()
    nonce = secrets.token_hex(16)
    sig = hmac.new(secret.encode("utf-8"), payload + b"." + nonce.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(payload + b"." + nonce.encode() + b"." + sig.encode()).decode().rstrip("=")


def parse_reset_token(token: str, secret: str, purpose: str) -> int | None:
    try:
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
        payload, nonce, sig = raw.rsplit(b".", 2)
        expected = hmac.new(secret.encode("utf-8"), payload + b"." + nonce, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig.decode()):
            return None
        data = json.loads(payload.decode("utf-8"))
        if data.get("purpose") != purpose or int(data.get("exp", 0)) < time.time():
            return None
        return int(data["uid"])
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return None
