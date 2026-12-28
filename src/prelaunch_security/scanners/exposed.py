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
    scanned_dirs = 0
    for dirname in PUBLIC_DIRS:
        d = root / dirname
        if not d.is_dir():
            continue
        scanned_dirs += 1
        for p in d.rglob("*"):
            if not p.is_file():
                continue
            rel = str(p.relative_to(root))
            if p.name.startswith(SENSITIVE_NAMES) or p.name.endswith(SENSITIVE_SUFFIXES):
                bad.append(rel)
    if bad:
        out.append(finding("23", "CRITICAL", "FAIL", "Sensitive files in public/build folders: " + ", ".join(bad[:10]),
                           "Move or delete these files and add deny rules; rotate any secrets they contained (Check 25)."))
    elif not scanned_dirs:
        out.append(finding("23", "CRITICAL", "MANUAL",
                           "NOT RUN: no public/build folders found to scan for sensitive files",
                           "Point --path at a project with a public/build folder, or verify deployed static assets manually (Check 23)."))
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

    # scripts/check-exposed.sh is a toolkit-provided live probe helper, not a
    # required file in an arbitrary user's project. Never FAIL a user's project
    # for omitting or customising it.
    script = root / "scripts" / "check-exposed.sh"
    if script.exists():
        body = script.read_text(encoding="utf-8")
        missing_paths = [p for p in cat["exposed_paths"] if p not in body]
        if missing_paths:
            out.append(finding("23", "CRITICAL", "MANUAL", f"check-exposed.sh missing {len(missing_paths)} PDF paths",
                               "To use the toolkit's full live path list, copy scripts/check-exposed.sh from the toolkit."))
        else:
            out.append(finding("23", "CRITICAL", "PASSED", f"scripts/check-exposed.sh covers all {len(cat['exposed_paths'])} PDF paths"))
    else:
        out.append(finding("23", "CRITICAL", "MANUAL", "scripts/check-exposed.sh missing (toolkit-provided helper)",
                           "Optional: copy scripts/check-exposed.sh from the toolkit and run it against your own localhost/staging host."))
    return out
