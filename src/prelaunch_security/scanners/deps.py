"""Dependency and attack-surface hygiene scanner (Checks 21, 22)."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from . import finding, iter_text_files

SUSPICIOUS = re.compile(r"(?i)(?:slopsquat|typosquat|evil|malware|postinstall\s*:\s*curl|postinstall\s*:\s*wget)")
LOCKFILES = ("requirements.lock", "poetry.lock", "uv.lock", "Pipfile.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock")


def _python_requirements(root: Path) -> list[str]:
    names: list[str] = []
    for fname in ("requirements.txt", "requirements-dev.txt", "requirements-prod.txt"):
        p = root / fname
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and not line.startswith("-"):
                    names.append(re.split(r"[=<>!~;\[]", line, maxsplit=1)[0].strip())
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        deps = data.get("project", {}).get("dependencies", [])
        for extra_deps in data.get("project", {}).get("optional-dependencies", {}).values():
            deps.extend(extra_deps)
        for d in deps:
            names.append(re.split(r"[=<>!~;\[]", str(d), maxsplit=1)[0].strip())
    return sorted(set(n for n in names if n))


def _js_deps(root: Path) -> list[str]:
    p = root / "package.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    return sorted(set(data.get("dependencies", {})) | set(data.get("devDependencies", {})))


def run(root: str | Path) -> list[dict[str, Any]]:
    root = Path(root)
    out: list[dict[str, Any]] = []
    py_deps = _python_requirements(root)
    js_deps = _js_deps(root)
    direct = py_deps + js_deps
    if any((root / l).exists() for l in LOCKFILES):
        out.append(finding("21", "HIGH", "PASSED", "Lockfile present: " + next(l for l in LOCKFILES if (root / l).exists())))
    else:
        out.append(finding("21", "HIGH", "MANUAL",
                           "No recognised lockfile; commit one and install with frozen dependencies in CI",
                           "Commit requirements.lock / uv.lock / package-lock.json and use frozen install in CI."))
    out.append(finding("21", "HIGH", "MANUAL",
                       f"Static dependency inventory: {len(direct)} direct declaration(s); registry audit requires network/credentials",
                       "Run `pip-audit` / `npm audit --omit=dev`, review Dependabot alerts and verify every package on the official registry."))
    if any(SUSPICIOUS.search(d) for d in direct):
        out.append(finding("21", "HIGH", "FAIL", "Suspicious package name detected in dependency list",
                           "Verify package provenance on the official registry before installing (slopsquatting)."))
    ci = root / ".github" / "workflows"
    has_ci = ci.is_dir() and any(ci.glob("*.yml"))
    dependabot = (root / ".github" / "dependabot.yml").exists()
    if has_ci and dependabot:
        out.append(finding("21", "HIGH", "PASSED", "CI workflow and Dependabot configuration present"))
    else:
        out.append(finding("21", "HIGH", "MANUAL", "Missing CI workflow or Dependabot configuration",
                           "Enable Dependabot/Renovate and run security tests plus audits in CI."))

    # Heuristic unused Python packages: import name not referenced anywhere in source/docs.
    source_text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in iter_text_files(root)
                            if p.suffix in {".py", ".toml", ".yml", ".yaml", ".md", ".cfg", ".ini"})
    unused: list[str] = []
    for dep in py_deps:
        module = dep.replace("-", "_").lower()
        if module in {"pytest", "pre-commit", "pre_commit", "setuptools"}:
            continue
        if not re.search(r"\b" + re.escape(module) + r"\b", source_text, re.IGNORECASE):
            unused.append(dep)
    if unused:
        out.append(finding("22", "MEDIUM", "FAIL", "Possibly unused Python dependencies: " + ", ".join(unused),
                           "Verify with deptry/knip, remove unused packages, then rebuild and run tests."))
    elif not direct:
        out.append(finding("22", "MEDIUM", "MANUAL", "NOT RUN: no dependency declarations found to check for unused packages",
                           "Add requirements.txt / pyproject.toml / package.json, then re-run the audit."))
    else:
        out.append(finding("22", "MEDIUM", "PASSED", "No obviously unused Python dependencies detected"))
    return out
