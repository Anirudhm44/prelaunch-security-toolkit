"""Persistent SQLite state for checklist progress and audit runs (ER-002)."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VALID_STATUSES = frozenset({"pending", "in_progress", "done", "na", "manual"})


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def default_db_path() -> Path:
    env = os.environ.get("PRELAUNCH_STATE_DB")
    if env:
        return Path(env)
    return Path.cwd() / ".prelaunch-security" / "state.db"


class StateStore:
    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS checklist_state (
                    check_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL CHECK(status IN ('pending','in_progress','done','na','manual')),
                    note TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_path TEXT NOT NULL,
                    target_url TEXT NOT NULL DEFAULT '',
                    started_at TEXT NOT NULL,
                    summary_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS audit_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
                    check_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    manual_action TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_findings_run ON audit_findings(run_id);
                CREATE INDEX IF NOT EXISTS idx_findings_check ON audit_findings(check_id);
                CREATE TABLE IF NOT EXISTS assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    application TEXT NOT NULL,
                    environment TEXT NOT NULL DEFAULT 'staging',
                    scope TEXT NOT NULL DEFAULT '',
                    authorized INTEGER NOT NULL DEFAULT 0 CHECK(authorized IN (0, 1)),
                    status TEXT NOT NULL DEFAULT 'in_progress' CHECK(status IN ('in_progress','completed')),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS assessment_checks (
                    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                    check_id TEXT NOT NULL,
                    selected INTEGER NOT NULL DEFAULT 1 CHECK(selected IN (0, 1)),
                    status TEXT NOT NULL DEFAULT 'not_run'
                        CHECK(status IN ('not_run','passed','failed','blocked','skipped','manual_review')),
                    severity TEXT NOT NULL DEFAULT '',
                    evidence TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (assessment_id, check_id)
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                    check_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
                    status TEXT NOT NULL DEFAULT 'open'
                        CHECK(status IN ('open','in_progress','fixed','accepted_risk')),
                    evidence TEXT NOT NULL DEFAULT '',
                    remediation TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                    check_id TEXT NOT NULL DEFAULT '',
                    label TEXT NOT NULL,
                    content TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_assessment_checks_aid ON assessment_checks(assessment_id);
                CREATE INDEX IF NOT EXISTS idx_findings_aid ON findings(assessment_id);
                CREATE INDEX IF NOT EXISTS idx_evidence_aid ON evidence_items(assessment_id);
                """
            )

    def mark(self, check_id: str, status: str, note: str = "") -> dict[str, Any]:
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status {status!r}; expected one of {sorted(VALID_STATUSES)}")
        now = utc_now()
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """INSERT INTO checklist_state (check_id, status, note, updated_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(check_id) DO UPDATE SET
                     status=excluded.status, note=excluded.note, updated_at=excluded.updated_at""",
                (check_id.upper(), status, note, now),
            )
        return self.get_mark(check_id.upper())

    def get_mark(self, check_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT check_id, status, note, updated_at FROM checklist_state WHERE check_id = ?",
                (check_id.upper(),),
            ).fetchone()
        return dict(row) if row else None

    def all_marks(self) -> dict[str, dict[str, Any]]:
        with closing(self._connect()) as conn, conn:
            rows = conn.execute("SELECT * FROM checklist_state").fetchall()
        return {r["check_id"]: dict(r) for r in rows}

    def record_audit(self, target_path: str, target_url: str, findings: list[dict[str, Any]]) -> int:
        from collections import Counter

        summary = dict(Counter(f["status"] for f in findings))
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "INSERT INTO audit_runs (target_path, target_url, started_at, summary_json) VALUES (?, ?, ?, ?)",
                (str(target_path), str(target_url), utc_now(), json.dumps(summary)),
            )
            run_id = int(cur.lastrowid)
            conn.executemany(
                """INSERT INTO audit_findings (run_id, check_id, severity, status, evidence, manual_action)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                [
                    (
                        run_id,
                        f["check_id"],
                        f["severity"],
                        f["status"],
                        f["evidence"],
                        f.get("manual_action", ""),
                    )
                    for f in findings
                ],
            )
        return run_id

    def latest_run(self) -> dict[str, Any] | None:
        with closing(self._connect()) as conn, conn:
            row = conn.execute("SELECT * FROM audit_runs ORDER BY id DESC LIMIT 1").fetchone()
        return dict(row) if row else None

    def findings_for_run(self, run_id: int) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn, conn:
            rows = conn.execute(
                "SELECT check_id, severity, status, evidence, manual_action FROM audit_findings WHERE run_id = ? ORDER BY id",
                (run_id,),
            ).fetchall()
        return [dict(r) for r in rows]
