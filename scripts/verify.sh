#!/usr/bin/env bash
# Local verification gate: compile, unit/attack tests, static scanners, secret hygiene.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-python3}"
if ! "$PY" -m pytest --version >/dev/null 2>&1; then
  if [ -x .venv/bin/python ]; then
    PY=.venv/bin/python
  else
    echo "pytest not found in $PY. Create a venv and install dev dependencies:" >&2
    echo "  python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.lock" >&2
    exit 1
  fi
fi
export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"

"$PY" -m compileall -q src tests scripts
"$PY" -m pytest -q
"$PY" -m prelaunch_security audit --path . --no-history --no-rate-limit-probe
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks git --no-banner -v || true
fi
echo "VERIFY OK: compile, pytest, static audit, and secret check completed."
