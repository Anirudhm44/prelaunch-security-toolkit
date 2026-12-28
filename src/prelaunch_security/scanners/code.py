"""Static source scanners for code sinks, injection, debug mode and SSRF (Checks 06, 07, 10, 20, B2)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import finding, iter_text_files

XSS_SINKS = re.compile(
    r"dangerouslySetInnerHTML|v-html|\{@html\}|\binnerHTML\s*=|outerHTML\s*=|document\.write\s*\(|\.html\(\s*[a-zA-Z_$]|"
    r"\|safe\b|mark_safe\s*\(|autoescape off|\{\{\s*-\s*\}\}|\braw\(\s*[a-zA-Z_$]|\beval\s*\(|new Function\s*\("
)
SQL_CONCAT = re.compile(
    r"(?i)(f[\"']\s*SELECT\b|[\"']SELECT\b[^\"']*[\"']\s*\+|\$\{[^}]*\}\s*(?:FROM|WHERE|ORDER BY)|"
    r"\$queryRawUnsafe\s*\(|\$executeRawUnsafe\s*\(|sequelize\.literal\s*\(|knex\.raw\s*\(|"
    r"text\s*\(\s*f[\"']|extra\s*\(\s*[\"']|\.or\s*\(\s*[`f][\"'`])"
)
DEBUG_FLAGS = re.compile(r"(?i)\bDEBUG\s*=\s*True\b|\bAPP_DEBUG\s*=\s*true\b|\bNODE_ENV\s*=\s*['\"]development['\"]")
SSRF_FETCH = re.compile(
    r"\b(?:fetch|urlopen|requests\.(?:get|post)|httpx\.(?:get|post))\s*\(\s*"
    r"(?:(?:req|request)\.(?:args|form|query|GET|POST|json|body|params)|user|params|body|query|url\b)"
)
DOC_FILES = frozenset({"SECURITY_PROMPTS.md", "CHECKS_REFERENCE.md", "checks.json", "build_catalog.py", "PDF_CONTENT_INVENTORY.md"})
# Toolkit-owned documentation templates and test harnesses contain rule text / localhost clients, not app sinks.
TOOLKIT_HARNESS = frozenset({"templates.py", "conftest.py"})


def run(root: str | Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    hits: dict[str, list[str]] = {"07": [], "10": [], "20": [], "B2": []}
    scanned = 0
    for path in iter_text_files(root):
        if (path.name in DOC_FILES or path.name in TOOLKIT_HARNESS
                or path.name.startswith("test_") or "scanners/code.py" in str(path)):
            continue
        scanned += 1
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, 1):
            if XSS_SINKS.search(line):
                hits["07"].append(f"{path}:{lineno}")
            if SQL_CONCAT.search(line):
                hits["10"].append(f"{path}:{lineno}")
            if DEBUG_FLAGS.search(line) and "docs/" not in str(path):
                hits["20"].append(f"{path}:{lineno}")
            if SSRF_FETCH.search(line):
                hits["B2"].append(f"{path}:{lineno}")
    specs = [
        ("07", "HIGH", "Dangerous HTML/eval output sink", "Use escaped rendering or a strict allowlist sanitiser (Check 07)."),
        ("10", "CRITICAL", "Possible concatenated SQL / unsafe raw query", "Use parameterized queries and allowlisted identifiers (Check 10)."),
        ("20", "HIGH", "Debug mode flag in source", "Ensure debug is disabled in production via environment config (Check 20)."),
        ("B2", "HIGH", "Server fetch of user-influenced URL without visible SSRF guard", "Validate scheme and resolved IP ranges on initial request and every redirect (B2)."),
    ]
    for cid, sev, label, action in specs:
        places = hits[cid]
        if places:
            out.append(finding(cid, sev, "FAIL", f"{label} at " + ", ".join(places[:8]), action))
        elif not scanned:
            out.append(finding(cid, sev, "MANUAL", f"NOT RUN: no source files to scan for {label.lower()}",
                               "Point --path at the application source tree, then re-run the audit."))
        else:
            out.append(finding(cid, sev, "PASSED", f"No {label.lower()} patterns found in scanned source"))
    return out
