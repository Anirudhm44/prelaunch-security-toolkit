"""Machine-readable catalog loader for the 27 checks, 7 bonus checks and 36 prompts."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any


def catalog_path() -> Path:
    env = __import__("os").environ.get("PRELAUNCH_CATALOG")
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    # Packaged installation bundles data/checks.json inside the package.
    packaged = here.parent / "data" / "checks.json"
    if packaged.is_file():
        return packaged
    # Source checkout: src/prelaunch_security/catalog.py -> repo root/data/checks.json
    return here.parents[2] / "data" / "checks.json"


@lru_cache(maxsize=1)
def load_catalog() -> dict[str, Any]:
    path = catalog_path()
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def all_entries() -> list[dict[str, Any]]:
    cat = load_catalog()
    return cat["checks"] + cat["bonus_checks"] + [cat["incident_response"]]


def get_entry(check_id: str) -> dict[str, Any]:
    key = check_id.strip().upper()
    for entry in all_entries():
        if str(entry["id"]).upper() == key:
            return entry
    raise KeyError(f"Unknown check/prompt id: {check_id!r}")


def get_check(check_id: str) -> dict[str, Any]:
    key = check_id.strip().upper()
    for entry in load_catalog()["checks"]:
        if entry["id"] == key:
            return entry
    raise KeyError(f"Unknown numbered check: {check_id!r}")


def prompt_for(check_id: str) -> str:
    key = check_id.strip().upper()
    if key == "00":
        return load_catalog()["setup_prompt"]
    return get_entry(key)["prompt"]


def with_context(prompt: str) -> str:
    return load_catalog()["project_context"] + "\n\n" + prompt


def export_prompts() -> str:
    from . import templates

    return templates.render_prompts(load_catalog())
