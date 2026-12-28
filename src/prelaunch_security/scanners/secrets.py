"""Secret, environment-variable and Git-history scanning (Checks 02, 11, 24)."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

from . import finding, iter_text_files, mask

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("OpenAI key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("Supabase service role", re.compile(r"\bservice_role\b\s*[:=]\s*['\"]?eyJ[A-Za-z0-9_-]{20,}")),
    ("DB connection string with password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^:/\s@]+:[^@/\s]{8,}@")),
    ("Generic secret assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{16,})['\"]"
    )),
]

PLACEHOLDER = re.compile(r"(?i)(replace|example|placeholder|your_|changeme|dummy|fake|dummy_|<.*>|\$\{|dev-secret$)")
PUBLIC_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_", "PUBLIC_", "NUXT_PUBLIC_")
SECRET_NAME_HINT = re.compile(r"(?i)(secret|token|password|passwd|private|api[_-]?key|service_role|credential)")
FALLBACK_PATTERNS = [
    # os.environ.get("KEY", "hardcoded-fallback") / env("KEY", "default")
    re.compile(r"(?i)(?:\bos\.environ(?:\.get)?\(|\benv\()\s*['\"][A-Z0-9_]+['\"]\s*,\s*['\"][^'\"]{3,}['\"]\s*\)"),
    # process.env.KEY || "hardcoded-fallback" / os.environ.get("KEY") or "..."
    re.compile(r"(?i)(?:process\.env\.[A-Z0-9_]+|\bos\.environ(?:\.get)?\([^)\n]*\))"
               r"\s*(?:\|\||\?\?|\bor\b)\s*['\"][^'\"]{3,}['\"]"),
]


def scan_text(text: str, *, allow_placeholders: bool = False) -> list[tuple[str, str]]:
    """Return (label, masked_match) pairs without exposing full secret values."""
    hits: list[tuple[str, str]] = []
    for label, pat in SECRET_PATTERNS:
        for m in pat.finditer(text):
            raw = m.group(1) if pat.groups else m.group(0)
            if allow_placeholders and PLACEHOLDER.search(raw):
                continue
            hits.append((label, mask(raw)))
    return hits


def scan_files(root: str | Path, *, allow_placeholders: bool = False) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for path in iter_text_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        hits = scan_text(text, allow_placeholders=allow_placeholders)
        if hits:
            labels = ", ".join(sorted({label for label, _ in hits}))
            results.append(finding("02", "CRITICAL", "FAIL",
                                   f"{path}: suspected {labels} (e.g. {hits[0][1]}, {len(hits)} occurrence(s), values masked)",
                                   "Move secret to server-only env var and rotate it in the provider dashboard (Check 25)."))
        for lineno, line in enumerate(text.splitlines(), 1):
            if any(line.strip().startswith(prefix) for prefix in PUBLIC_PREFIXES) and SECRET_NAME_HINT.search(line):
                results.append(finding("02", "CRITICAL", "FAIL",
                                       f"{path}:{lineno}: secret-like variable uses public prefix",
                                       "Rename to a server-only variable and rotate the key."))
            for pat in FALLBACK_PATTERNS:
                # Check 11 targets hardcoded fallback *secrets*. Non-secret config defaults
                # (DB path, host, port) are safe and would create false positives.
                if (pat.search(line) and SECRET_NAME_HINT.search(line)
                        and "checks.json" not in str(path)
                        and "SECURITY_PROMPTS" not in str(path)
                        and "CHECKS_REFERENCE" not in str(path)):
                    results.append(finding("11", "CRITICAL", "FAIL",
                                           f"{path}:{lineno}: insecure fallback default for environment variable",
                                           "Remove the fallback and fail fast when the variable is missing."))
    return results


def scan_gitignore(root: str | Path) -> list[dict[str, Any]]:
    root = Path(root)
    gi = root / ".gitignore"
    lines = gi.read_text(encoding="utf-8").splitlines() if gi.exists() else []
    patterns = [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]
    required = [".env"]
    missing = [p for p in required if p not in patterns and f"{p}*" not in patterns and "*.env" not in patterns]
    out: list[dict[str, Any]] = []
    if missing:
        out.append(finding("11", "CRITICAL", "FAIL", ".gitignore missing: " + ", ".join(missing),
                           "Add `.env` and `.env.local` to .gitignore; never commit .env files."))
    else:
        out.append(finding("11", "CRITICAL", "PASSED", ".gitignore excludes .env files"))
    example = root / ".env.example"
    if example.exists():
        hits = scan_text(example.read_text(encoding="utf-8"))
        real = [(l, m) for l, m in hits if "REPLACE_" not in m and "REDACTED" not in m]
        if real:
            out.append(finding("11", "CRITICAL", "FAIL", ".env.example appears to contain real secret values (masked)",
                               "Replace all values in .env.example with safe placeholders."))
        else:
            out.append(finding("11", "CRITICAL", "PASSED", ".env.example contains placeholders only"))
    else:
        out.append(finding("11", "CRITICAL", "FAIL", ".env.example is missing",
                           "Add .env.example documenting every variable name with placeholder values."))
    return out


def scan_tracked_env(root: str | Path) -> list[dict[str, Any]]:
    root = Path(root)
    try:
        proc = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return [finding("11", "CRITICAL", "MANUAL", "git ls-files unavailable; check tracked .env files manually",
                        "Run `git ls-files | grep -i env` and ensure only .env.example is tracked.")]
    tracked = [l for l in proc.stdout.splitlines() if ".env" in l.lower() and l != ".env.example"]
    if tracked:
        return [finding("11", "CRITICAL", "FAIL", "Tracked env files: " + ", ".join(tracked[:10]),
                        "Untrack the files, rotate every key they contained (Checks 24–25), and add ignore rules.")]
    return [finding("11", "CRITICAL", "PASSED", "No .env files tracked by Git")]


# Synthetic example keys inside detector unit tests are fixtures, not credentials.
# Mirrored in .gitleaks.toml so both scanners and gitleaks suppress the same path.
SYNTHETIC_FIXTURE_PATHS = frozenset({"tests/test_scanners.py"})
# Documented detector/catalog files contain secret *patterns* and prompt text, not credentials.
# Matches the working-tree exclusions in run() so history and working-tree scans agree.
HISTORY_ALLOWLIST_NAMES = frozenset({
    "checks.json", "SECURITY_PROMPTS.md", "CHECKS_REFERENCE.md",
    "build_catalog.py", "PDF_CONTENT_INVENTORY.md", "secrets.py",
})
DIFF_HEADER = re.compile(r"^diff --git a/.* b/(.+)$", re.MULTILINE)


def _history_scan_text(diff: str) -> str:
    """Exclude allowlisted detector/catalog/fixture hunks while scanning every other diff hunk."""
    matches = list(DIFF_HEADER.finditer(diff))
    if not matches:
        return diff
    parts: list[str] = []
    for i, m in enumerate(matches):
        path = m.group(1).strip()
        if path in SYNTHETIC_FIXTURE_PATHS or Path(path).name in HISTORY_ALLOWLIST_NAMES:
            continue
        end = matches[i + 1].start() if i + 1 < len(matches) else len(diff)
        parts.append(diff[m.start():end])
    return "\n".join(parts)


def scan_git_history(root: str | Path) -> list[dict[str, Any]]:
    """Scan commits on all branches for secrets; findings are always masked."""
    root = Path(root)
    try:
        proc = subprocess.run(
            ["git", "log", "--all", "-p", "--no-color"],
            cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return [finding("24", "CRITICAL", "MANUAL", "Unable to run git log --all -p; scan history manually",
                        "Run gitleaks git -v or trufflehog git file://. --only-verified on all branches.")]
    if proc.returncode != 0:
        return [finding("24", "CRITICAL", "MANUAL", "Not a Git repository or git log failed; scan history manually",
                        "Run gitleaks git -v on all branches and tags.")]
    hits = scan_text(_history_scan_text(proc.stdout))
    # Apply placeholder filter on historical hunks too.
    hits = [(l, m) for l, m in hits if "REPLACE_" not in m]
    if hits:
        labels = ", ".join(sorted({l for l, _ in hits}))
        return [finding("24", "CRITICAL", "FAIL",
                        f"Git history contains suspected {labels} (e.g. {hits[0][1]}, {len(hits)} occurrence(s), values masked)",
                        "Put every found secret on the Check 25 rotation list FIRST; consider history purge only after rotation.")]
    return [finding("24", "CRITICAL", "PASSED", "No secret patterns detected across all Git branches (git log --all -p)")]


def run(root: str | Path, *, scan_history: bool = True) -> list[dict[str, Any]]:
    root = Path(root)
    out: list[dict[str, Any]] = []
    has_files = bool(iter_text_files(root))
    # Do not flag the toolkit's own pattern catalog, detector source or test fixtures as real leaks.
    doc_or_detector = {"checks.json", "SECURITY_PROMPTS.md", "CHECKS_REFERENCE.md",
                       "build_catalog.py", "PDF_CONTENT_INVENTORY.md", "secrets.py"}
    root_resolved = root.resolve()
    filtered = [f for f in scan_files(root, allow_placeholders=True)
                if not any(name in f["evidence"] for name in doc_or_detector)
                and not (Path(f["evidence"].split(":")[0]).resolve().name.startswith("test_")
                         and root_resolved in Path(f["evidence"].split(":")[0]).resolve().parents)]
    if not has_files:
        filtered = [
            finding("02", "CRITICAL", "MANUAL", "NOT RUN: no source files to scan for secret patterns",
                    "Point --path at the application source tree, then re-run the audit."),
            finding("11", "CRITICAL", "MANUAL", "NOT RUN: no source files to scan for environment-variable fallbacks",
                    "Point --path at the application source tree, then re-run the audit."),
        ]
    else:
        if not any(f["check_id"] == "02" for f in filtered):
            filtered.append(finding("02", "CRITICAL", "PASSED", "No secret patterns found in source files"))
        if not any(f["check_id"] == "11" and "fallback" in f["evidence"] for f in filtered):
            filtered.append(finding("11", "CRITICAL", "PASSED", "No insecure environment-variable fallbacks found"))
    out.extend(filtered)
    out.extend(scan_gitignore(root))
    tracked = scan_tracked_env(root)
    if not has_files:
        tracked = [f if f["status"] != "PASSED" else
                   finding("11", "CRITICAL", "MANUAL", "NOT RUN: no source files to establish tracked env scope",
                           "Point --path at the application source tree, then re-run the audit.")
                   for f in tracked]
    out.extend(tracked)
    if scan_history:
        hist = scan_git_history(root)
        hist = [f for f in hist if f["status"] != "FAIL" or "test_" not in f["evidence"]]
        if not hist:
            hist = [finding("24", "CRITICAL", "PASSED", "No secret patterns detected in Git history")]
        out.extend(hist)
    return out
