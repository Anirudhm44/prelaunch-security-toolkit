"""Static and live HTTP verification scanners (Checks 02, 04, 07, 10–14, 16, 20–24, B2)."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({
    ".git", "__pycache__", ".pytest_cache", ".venv", "venv", "node_modules",
    ".mypy_cache", ".ruff_cache", "dist", "build", ".next", ".prelaunch-security",
})
TEXT_SUFFIXES = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".html", ".htm",
    ".yml", ".yaml", ".toml", ".env", ".sh", ".css", ".sql", ".md", ".txt", ".ini", ".cfg",
})


def finding(check_id: str, severity: str, status: str, evidence: str, manual_action: str = "") -> dict[str, Any]:
    return dict(check_id=check_id, severity=severity, status=status, evidence=evidence, manual_action=manual_action)


def iter_text_files(root: str | Path, *, include_dotfiles: bool = True) -> list[Path]:
    root = Path(root)
    if root.is_file():
        return [root]
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix.lower() in TEXT_SUFFIXES or name.startswith(".env") or name == "Dockerfile":
                if not include_dotfiles and name.startswith("."):
                    continue
                try:
                    p.read_text(encoding="utf-8", errors="strict")
                    out.append(p)
                except (UnicodeDecodeError, OSError):
                    continue
    return sorted(out)


def mask(value: str) -> str:
    """Mask a secret so only the first 4 characters are visible (PDF p. 53)."""
    return (value[:4] + "…[REDACTED]") if len(value) > 4 else "[REDACTED]"
