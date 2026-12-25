"""Exposed-file and ignore-rule static scanner (Check 23)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..catalog import load_catalog
from . import finding

SENSITIVE_NAMES = (".env", ".env.", "id_rsa", "id_ed25519", ".npmrc", ".DS_Store", "backup.sql", "dump.sql")
SENSITIVE_SUFFIXES = (".sql", ".sqlite", ".sqlite3", ".db", ".zip", ".tar.gz", ".pem", ".key")
PUBLIC_DIRS = ("public", "static", "assets", "dist", "build", "out")


def run(root: str | Path) -> list[dict[str, Any]]:
    root = Path(root)
    cat = load_catalog()
    out: list[dict[str, Any]] = []
    bad: list[str] = []
    for dirname in PUBLIC_DIRS:
        d = root / dirname
        if not d.is_dir():
            continue
        for p in d.rglob("*"):
            if not p.is_file():
                continue
            rel = str(p.relative_to(root))
            if p.name.startswith(SENSITIVE_NAMES) or p.name.endswith(SENSITIVE_SUFFIXES):
                bad.append(rel)
    if bad:
        out.append(finding("23", "CRITICAL", "FAIL", "Sensitive files in public/build folders: " + ", ".join(bad[:10]),
                           "Move or delete these files and add deny rules; rotate any secrets they contained (Check 25)."))
    else:
        out.append(finding("23", "CRITICAL", "PASSED", "No sensitive files detected in public/build folders"))

    dockerignore = root / ".dockerignore"
    if dockerignore.exists():
        text = dockerignore.read_text(encoding="utf-8")
        missing = [p for p in (".env", ".git", "*.db") if p not in text]
        if missing:
            out.append(finding("23", "CRITICAL", "FAIL", ".dockerignore missing exclusions: " + ", ".join(missing),
                               "Add .env, .git and *.db to .dockerignore."))
        else:
            out.append(finding("23", "CRITICAL", "PASSED", ".dockerignore excludes .env, .git and database files"))
    else:
        out.append(finding("23", "CRITICAL", "FAIL", ".dockerignore is missing",
                           "Create .dockerignore excluding .env, .env.*, .git and *.db."))

    script = root / "scripts" / "check-exposed.sh"
    if script.exists():
        body = script.read_text(encoding="utf-8")
        missing_paths = [p for p in cat["exposed_paths"] if p not in body]
        if missing_paths:
            out.append(finding("23", "CRITICAL", "FAIL", f"check-exposed.sh missing {len(missing_paths)} PDF paths",
                               "Include every path from PDF pp. 51–52 in scripts/check-exposed.sh."))
        else:
            out.append(finding("23", "CRITICAL", "PASSED", f"scripts/check-exposed.sh covers all {len(cat['exposed_paths'])} PDF paths"))
    else:
        out.append(finding("23", "CRITICAL", "FAIL", "scripts/check-exposed.sh missing",
                           "Add scripts/check-exposed.sh with the exact path list from PDF pp. 51–52."))
    return out
