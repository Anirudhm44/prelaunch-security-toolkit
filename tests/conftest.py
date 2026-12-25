"""Shared fixtures for the Check 27 'try to break it' suite."""
from __future__ import annotations

import json
import secrets
import socket
import sqlite3
import threading
from dataclasses import replace
from typing import Any
from urllib import error, request

import pytest

from prelaunch_security.plantly.app import create_server
from prelaunch_security.plantly.config import PlantlyConfig
from prelaunch_security.plantly.db import init_db
from prelaunch_security.plantly.security import hash_password, utc_now


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_call(url: str, method: str = "GET", body: Any = None,
              headers: dict[str, str] | None = None, cookie: str | None = None):
    hdrs = dict(headers or {})
    if cookie:
        hdrs["Cookie"] = cookie
    raw: bytes | None = None
    if isinstance(body, (dict, list)):
        raw = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        raw = body
    req = request.Request(url, data=raw, method=method, headers=hdrs)
    try:
        with request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def make_config(tmp_path, *, vulnerable: bool = False) -> PlantlyConfig:
    port = free_port()
    return PlantlyConfig(
        secret_key=secrets.token_hex(32),
        webhook_secret=secrets.token_hex(32),
        db_path=str(tmp_path / "plantly.db"),
        base_url=f"http://127.0.0.1:{port}",
        allowed_origins=(f"http://127.0.0.1:{port}",),
        secure_cookie=True,
        vulnerable=vulnerable,
        host="127.0.0.1",
        port=port,
    )


@pytest.fixture
def config(tmp_path) -> PlantlyConfig:
    return make_config(tmp_path)


@pytest.fixture
def app(config: PlantlyConfig):
    server = create_server(config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", config
    server.shutdown()
    server.server_close()


@pytest.fixture
def vulnerable_app(tmp_path):
    cfg = make_config(tmp_path, vulnerable=True)
    server = create_server(cfg)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", cfg
    server.shutdown()
    server.server_close()


def create_user(config: PlantlyConfig, email: str, password: str = "correct horse battery staple",
                role: str = "user") -> int:
    conn = init_db(config.db_path)
    with conn:
        cur = conn.execute("INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                           (email, hash_password(password), role, utc_now()))
        uid = int(cur.lastrowid)
    conn.close()
    return uid


def login(base: str, email: str, password: str = "correct horse battery staple") -> tuple[str, str]:
    status, headers, body = http_call(
        base + "/api/auth/login", "POST", {"email": email, "password": password},
    )
    assert status == 200, body
    set_cookie = headers.get("Set-Cookie", "")
    cookie = set_cookie.split(";", 1)[0]
    csrf = json.loads(body)["csrf_token"]
    return cookie, csrf
