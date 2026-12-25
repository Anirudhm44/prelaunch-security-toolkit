"""Fail-fast configuration for Plantly (Checks 11, 15, 20).

Secrets are read from environment variables only and are NEVER printed or logged.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


class ConfigError(RuntimeError):
    """Raised at startup when required configuration is missing or weak."""


@dataclass(frozen=True)
class PlantlyConfig:
    secret_key: str
    webhook_secret: str
    db_path: str = "./.prelaunch-security/plantly.db"
    base_url: str = "http://127.0.0.1:8765"
    allowed_origins: tuple[str, ...] = ("http://127.0.0.1:8765",)
    secure_cookie: bool = True
    vulnerable: bool = False
    host: str = "127.0.0.1"
    port: int = 8765

    @classmethod
    def from_env(cls, **overrides: object) -> "PlantlyConfig":
        secret_key = str(overrides.get("secret_key", os.environ.get("PLANTLY_SECRET_KEY", "")))
        webhook_secret = str(overrides.get("webhook_secret", os.environ.get("PLANTLY_WEBHOOK_SECRET", "")))
        if len(secret_key) < 32:
            raise ConfigError("PLANTLY_SECRET_KEY must be set to at least 32 random bytes (name only; value never printed).")
        if len(webhook_secret) < 32:
            raise ConfigError("PLANTLY_WEBHOOK_SECRET must be set to at least 32 random bytes (name only; value never printed).")
        origins_raw = str(overrides.get("allowed_origins", os.environ.get("PLANTLY_ALLOWED_ORIGINS", cls.allowed_origins[0])))
        origins = tuple(o.strip().rstrip("/") for o in origins_raw.split(",") if o.strip())
        return cls(
            secret_key=secret_key,
            webhook_secret=webhook_secret,
            db_path=str(overrides.get("db_path", os.environ.get("PLANTLY_DB_PATH", cls.db_path))),
            base_url=str(overrides.get("base_url", os.environ.get("PLANTLY_BASE_URL", cls.base_url))).rstrip("/"),
            allowed_origins=origins,
            secure_cookie=bool(overrides.get("secure_cookie", os.environ.get("PLANTLY_SECURE_COOKIE", "1") == "1")),
            vulnerable=bool(overrides.get("vulnerable", os.environ.get("PLANTLY_VULNERABLE", "0") == "1")),
            host=str(overrides.get("host", os.environ.get("PLANTLY_HOST", "127.0.0.1"))),
            port=int(overrides.get("port", os.environ.get("PLANTLY_PORT", "8765"))),
        )
