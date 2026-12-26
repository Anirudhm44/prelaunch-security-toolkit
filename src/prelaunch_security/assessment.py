"""Assessment lifecycle: scope, checks, evidence, findings, comparison and deletion.

All state lives in the SQLite database managed by :class:`StateStore`. This module
never marks a check as passed without evidence and never stores unredacted secrets.
"""
from __future__ import annotations

import re
from contextlib import closing
from pathlib import Path
from typing import Any

from .catalog import get_entry, load_catalog
from .scanners import mask
from .scanners.secrets import SECRET_PATTERNS
from .store import StateStore, utc_now

CHECK_STATUSES = ("not_run", "passed", "failed", "blocked", "skipped", "manual_review")
FINDING_STATUSES = ("open", "in_progress", "fixed", "accepted_risk")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
MAX_EVIDENCE_CHARS = 65_536
REDACT_ASSIGNMENT = re.compile(
    r"(?i)\b(authorization|cookie|api[_-]?key|secret|token|password|passwd)\s*[:=]\s*[^\n]+"
)


def redact_text(text: str) -> str:
    """Replace suspected secret values with a masked marker before persistence/export."""
    out = text
    for _label, pat in SECRET_PATTERNS:
        out = pat.sub(lambda m, p=pat: mask(m.group(1) if p.groups else m.group(0)), out)
    out = REDACT_ASSIGNMENT.sub(lambda m: f"{m.group(1)}=[REDACTED]", out)
    return out


def safe_output_path(path: str | Path, allowed_suffixes: frozenset[str]) -> Path:
    """Validate an export path: no traversal components and an allowed file extension."""
    p = Path(path)
    if ".." in p.parts:
        raise ValueError("Output path must not contain '..' traversal components")
    if p.suffix.lower() not in allowed_suffixes:
        raise ValueError("Output path must end with one of: " + ", ".join(sorted(allowed_suffixes)))
    resolved = p.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved


class AssessmentManager:
    def __init__(self, store: StateStore) -> None:
        self.store = store

    def _conn(self):
        return self.store._connect()

    @staticmethod
    def _validate_check(check_id: str) -> str:
        return get_entry(check_id)["id"].upper()

    def create(self, name: str, application: str, *, environment: str = "staging",
               scope: str = "", authorized: bool = False) -> dict[str, Any]:
        if not name.strip() or not application.strip():
            raise ValueError("Both --name and --application are required")
        if not authorized:
            # Allow drafting an assessment, but live evidence import is blocked until
            # the operator explicitly confirms authorization for the declared scope.
            authorized_int = 0
        else:
            if not scope.strip():
                raise ValueError("--authorized requires a --scope describing authorized targets")
            authorized_int = 1
        now = utc_now()
        with closing(self._conn()) as conn, conn:
            cur = conn.execute(
                """INSERT INTO assessments (name, application, environment, scope, authorized, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, 'in_progress', ?, ?)""",
                (name.strip(), application.strip(), environment.strip(), scope.strip(), authorized_int, now, now),
            )
            aid = int(cur.lastrowid)
        return self.get(aid)

    def get(self, assessment_id: int) -> dict[str, Any]:
        with closing(self._conn()) as conn, conn:
            row = conn.execute("SELECT * FROM assessments WHERE id = ?", (assessment_id,)).fetchone()
        if row is None:
            raise KeyError(f"Assessment {assessment_id} does not exist")
        return dict(row)

    def list(self) -> list[dict[str, Any]]:
        with closing(self._conn()) as conn, conn:
            rows = conn.execute("SELECT * FROM assessments ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]

    def select(self, assessment_id: int, check_ids: list[str]) -> list[dict[str, Any]]:
        self.get(assessment_id)
        now = utc_now()
        ids = [self._validate_check(c) for c in check_ids]
        with closing(self._conn()) as conn, conn:
            for cid in ids:
                conn.execute(
                    """INSERT INTO assessment_checks (assessment_id, check_id, selected, status, severity, updated_at)
                       VALUES (?, ?, 1, 'not_run', '', ?)
                       ON CONFLICT(assessment_id, check_id) DO UPDATE SET selected=1, updated_at=excluded.updated_at""",
                    (assessment_id, cid, now),
                )
            conn.execute("UPDATE assessments SET updated_at = ? WHERE id = ?", (now, assessment_id))
        return self.checks(assessment_id)

    def select_priority(self, assessment_id: int) -> list[dict[str, Any]]:
        return self.select(assessment_id, load_catalog()["priority_eight"])

    def checks(self, assessment_id: int) -> list[dict[str, Any]]:
        self.get(assessment_id)
        with closing(self._conn()) as conn, conn:
            rows = conn.execute(
                "SELECT * FROM assessment_checks WHERE assessment_id = ? AND selected = 1 ORDER BY check_id",
                (assessment_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def set_check(self, assessment_id: int, check_id: str, status: str, *,
                  note: str = "", evidence: str = "") -> dict[str, Any]:
        self.get(assessment_id)
        cid = self._validate_check(check_id)
        if status not in CHECK_STATUSES:
            raise ValueError(f"Invalid check status {status!r}; expected one of {CHECK_STATUSES}")
        note, evidence = redact_text(note.strip()), redact_text(evidence.strip())
        if status == "passed" and not (note or evidence):
            raise ValueError("Refusing to mark a check passed without evidence or a verification note")
        now = utc_now()
        with closing(self._conn()) as conn, conn:
            conn.execute(
                """INSERT INTO assessment_checks (assessment_id, check_id, selected, status, severity, evidence, note, updated_at)
                   VALUES (?, ?, 1, ?, '', ?, ?, ?)
                   ON CONFLICT(assessment_id, check_id) DO UPDATE SET
                     selected=1, status=excluded.status, evidence=excluded.evidence,
                     note=excluded.note, updated_at=excluded.updated_at""",
                (assessment_id, cid, status, evidence, note, now),
            )
            conn.execute("UPDATE assessments SET updated_at = ? WHERE id = ?", (now, assessment_id))
        return self.get_check(assessment_id, cid)

    def get_check(self, assessment_id: int, check_id: str) -> dict[str, Any]:
        with closing(self._conn()) as conn, conn:
            row = conn.execute(
                "SELECT * FROM assessment_checks WHERE assessment_id = ? AND check_id = ?",
                (assessment_id, self._validate_check(check_id)),
            ).fetchone()
        if row is None:
            raise KeyError(f"Check {check_id} is not selected in assessment {assessment_id}")
        return dict(row)

    def import_audit(self, assessment_id: int, run_id: int | None = None) -> dict[str, int]:
        """Import recorded audit findings into check statuses without overwriting other checks."""
        assessment = self.get(assessment_id)
        if not assessment["authorized"]:
            raise PermissionError(
                "Assessment is not authorized for live testing. Re-create with --scope and --authorized "
                "after confirming you own or have written permission for the target."
            )
        run = self.store.latest_run() if run_id is None else {"id": run_id}
        if run is None:
            raise ValueError("No audit runs recorded; run `prelaunch-security audit --path . [--url ...]` first")
        findings = self.store.findings_for_run(int(run["id"]))
        status_map = {"PASSED": "passed", "FAIL": "failed", "MANUAL": "manual_review"}
        now = utc_now()
        counts: dict[str, int] = {}
        with closing(self._conn()) as conn, conn:
            # Ensure every primary check has an explicit, honest 'not_run' row.
            for cid in [c["id"] for c in load_catalog()["checks"]]:
                conn.execute(
                    """INSERT OR IGNORE INTO assessment_checks
                       (assessment_id, check_id, selected, status, severity, updated_at)
                       VALUES (?, ?, 1, 'not_run', '', ?)""",
                    (assessment_id, cid, now),
                )
            for f in findings:
                status = status_map.get(f["status"])
                if not status:
                    continue
                cid = f["check_id"]
                evidence = redact_text(f["evidence"])
                manual = redact_text(f.get("manual_action", ""))
                note = manual if status == "manual_review" else ""
                conn.execute(
                    """INSERT INTO assessment_checks (assessment_id, check_id, selected, status, severity, evidence, note, updated_at)
                       VALUES (?, ?, 1, ?, ?, ?, ?, ?)
                       ON CONFLICT(assessment_id, check_id) DO UPDATE SET
                         selected=1, status=excluded.status, severity=excluded.severity,
                         evidence=excluded.evidence, note=excluded.note, updated_at=excluded.updated_at""",
                    (assessment_id, cid, status, f["severity"], evidence, note, now),
                )
                counts[status] = counts.get(status, 0) + 1
            conn.execute("UPDATE assessments SET updated_at = ? WHERE id = ?", (now, assessment_id))
        return counts

    def add_evidence(self, assessment_id: int, label: str, content: str = "",
                     check_id: str = "") -> dict[str, Any]:
        self.get(assessment_id)
        if not label.strip():
            raise ValueError("Evidence --label is required")
        if len(content) > MAX_EVIDENCE_CHARS:
            raise ValueError(f"Evidence content exceeds {MAX_EVIDENCE_CHARS} characters")
        cid = self._validate_check(check_id) if check_id else ""
        now = utc_now()
        with closing(self._conn()) as conn, conn:
            cur = conn.execute(
                "INSERT INTO evidence_items (assessment_id, check_id, label, content, created_at) VALUES (?, ?, ?, ?, ?)",
                (assessment_id, cid, label.strip(), redact_text(content), now),
            )
            eid = int(cur.lastrowid)
        return self.get_evidence(eid)

    def get_evidence(self, evidence_id: int) -> dict[str, Any]:
        with closing(self._conn()) as conn, conn:
            row = conn.execute("SELECT * FROM evidence_items WHERE id = ?", (evidence_id,)).fetchone()
        if row is None:
            raise KeyError(f"Evidence item {evidence_id} does not exist")
        return dict(row)

    def evidence(self, assessment_id: int) -> list[dict[str, Any]]:
        self.get(assessment_id)
        with closing(self._conn()) as conn, conn:
            rows = conn.execute(
                "SELECT * FROM evidence_items WHERE assessment_id = ? ORDER BY id", (assessment_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def add_finding(self, assessment_id: int, check_id: str, title: str, severity: str, *,
                    status: str = "open", evidence: str = "", remediation: str = "") -> dict[str, Any]:
        self.get(assessment_id)
        cid = self._validate_check(check_id)
        if severity.upper() not in SEVERITIES:
            raise ValueError(f"Invalid severity {severity!r}; expected one of {SEVERITIES}")
        if status not in FINDING_STATUSES:
            raise ValueError(f"Invalid finding status {status!r}; expected one of {FINDING_STATUSES}")
        if not title.strip():
            raise ValueError("Finding --title is required")
        now = utc_now()
        with closing(self._conn()) as conn, conn:
            cur = conn.execute(
                """INSERT INTO findings (assessment_id, check_id, title, severity, status, evidence, remediation, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (assessment_id, cid, title.strip(), severity.upper(), status,
                 redact_text(evidence.strip()), redact_text(remediation.strip()), now, now),
            )
            fid = int(cur.lastrowid)
        return self.get_finding(fid)

    def get_finding(self, finding_id: int) -> dict[str, Any]:
        with closing(self._conn()) as conn, conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if row is None:
            raise KeyError(f"Finding {finding_id} does not exist")
        return dict(row)

    def set_finding_status(self, finding_id: int, status: str) -> dict[str, Any]:
        if status not in FINDING_STATUSES:
            raise ValueError(f"Invalid finding status {status!r}; expected one of {FINDING_STATUSES}")
        self.get_finding(finding_id)
        now = utc_now()
        with closing(self._conn()) as conn, conn:
            conn.execute("UPDATE findings SET status = ?, updated_at = ? WHERE id = ?", (status, now, finding_id))
        return self.get_finding(finding_id)

    def findings(self, assessment_id: int) -> list[dict[str, Any]]:
        self.get(assessment_id)
        with closing(self._conn()) as conn, conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE assessment_id = ? ORDER BY id", (assessment_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def summary(self, assessment_id: int) -> dict[str, Any]:
        assessment = self.get(assessment_id)
        checks = self.checks(assessment_id)
        findings = self.findings(assessment_id)
        evidence = self.evidence(assessment_id)
        by_status = {s: 0 for s in CHECK_STATUSES}
        for c in checks:
            by_status[c["status"]] = by_status.get(c["status"], 0) + 1
        findings_by_status: dict[str, int] = {}
        for f in findings:
            findings_by_status[f["status"]] = findings_by_status.get(f["status"], 0) + 1
        return {
            "assessment": assessment,
            "check_status_counts": by_status,
            "selected_checks": len(checks),
            "findings_total": len(findings),
            "findings_by_status": findings_by_status,
            "evidence_count": len(evidence),
        }

    def compare(self, a_id: int, b_id: int) -> dict[str, Any]:
        """Compare two assessments' check statuses and outstanding findings."""
        left, right = self.summary(a_id), self.summary(b_id)
        left_map = {c["check_id"]: c["status"] for c in self.checks(a_id)}
        right_map = {c["check_id"]: c["status"] for c in self.checks(b_id)}
        transitions = []
        for cid in sorted(set(left_map) & set(right_map)):
            if left_map[cid] != right_map[cid]:
                transitions.append({"check_id": cid, "from": left_map[cid], "to": right_map[cid]})
        return {"baseline": left, "current": right, "status_transitions": transitions}

    def set_status(self, assessment_id: int, status: str) -> dict[str, Any]:
        if status not in ("in_progress", "completed"):
            raise ValueError("Assessment status must be 'in_progress' or 'completed'")
        self.get(assessment_id)
        now = utc_now()
        with closing(self._conn()) as conn, conn:
            conn.execute("UPDATE assessments SET status = ?, updated_at = ? WHERE id = ?", (status, now, assessment_id))
        return self.get(assessment_id)

    def delete(self, assessment_id: int) -> None:
        """Explicitly delete an assessment and its cascade-linked checks, findings and evidence."""
        self.get(assessment_id)
        with closing(self._conn()) as conn, conn:
            conn.execute("DELETE FROM assessments WHERE id = ?", (assessment_id,))
