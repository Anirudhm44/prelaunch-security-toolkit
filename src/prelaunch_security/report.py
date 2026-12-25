"""Public report rendering entrypoint (Check 27, PDF pp. 59–60, 66)."""
from __future__ import annotations

from typing import Any

from . import templates
from .catalog import load_catalog
from .store import StateStore


def generate_report(store: StateStore, *, test_summary: dict[str, Any] | None = None) -> str:
    cat = load_catalog()
    run = store.latest_run()
    findings = store.findings_for_run(run["id"]) if run else []
    return templates.render_report(cat, findings, store.all_marks(), test_summary=test_summary)
