#!/usr/bin/env bash
# Regenerate the synthetic example reports using the real CLI and a temporary database.
# All data below is fabricated; no real target or credential is used.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-python3}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
export PRELAUNCH_STATE_DB="$TMP/state.db"

run() { "$PY" -m prelaunch_security "$@" >/dev/null; }

run assessment create \
  --name "Example: Demo App staging assessment (SYNTHETIC)" \
  --application "ExamplePlant (SYNTHETIC)" \
  --environment staging \
  --scope "SYNTHETIC EXAMPLE ONLY — https://demo-plant.example.invalid (reserved .invalid domain, no real target)" \
  --authorized
run assessment select 1 --checks 01,02,03,04,07,09,10,11,12,13,14,19,21,24,25,26,27,B1

for cid in 01 02 03 07 09 10 11 14 19 24 27; do
  run assessment set 1 "$cid" passed --evidence "SYNTHETIC: example verification log for check $cid"
done
run assessment set 1 12 failed --evidence "SYNTHETIC: 20 rapid login requests returned 200 instead of 429"
run assessment set 1 13 passed --evidence "SYNTHETIC: fixed wildcard CORS to exact allowlist and re-tested"
run assessment set 1 21 blocked --note "SYNTHETIC: registry advisory DB lookup requires network/credentials"
run assessment set 1 04 manual_review --note "SYNTHETIC: production HTTPS 301/308 redirect and HSTS to be verified on live host"
run assessment set 1 25 manual_review --note "SYNTHETIC: rotate and restrict provider key in dashboard"
run assessment set 1 26 manual_review --note "SYNTHETIC: independent security review not yet performed"

run assessment evidence add 1 --label "SYNTHETIC login rate-limit probe" --check 12 \
  --text "SYNTHETIC: 20 POST /login requests in 2s -> 20x HTTP 200; expected HTTP 429"
run assessment evidence add 1 --label "SYNTHETIC auth isolation test" --check 03 \
  --text "SYNTHETIC: user B cannot read user A records (HTTP 404)"

run assessment finding add 1 --check 12 \
  --title "SYNTHETIC: Login endpoint lacks per-IP rate limiting" \
  --severity HIGH --status open \
  --evidence "SYNTHETIC probe: 20 rapid login attempts all accepted" \
  --remediation "SYNTHETIC: enforce per-IP and per-account limits, return HTTP 429, and log abuse"
run assessment finding add 1 --check 13 \
  --title "SYNTHETIC: Wildcard CORS origin on /api/plants" \
  --severity MEDIUM --status fixed \
  --evidence "SYNTHETIC: Origin https://untrusted.example.invalid previously reflected" \
  --remediation "SYNTHETIC: replace Access-Control-Allow-Origin: * with exact allowlist"
run assessment finding add 1 --check 25 \
  --title "SYNTHETIC: Provider key rotation not confirmed" \
  --severity HIGH --status in_progress \
  --evidence "SYNTHETIC placeholder: [SYNTHETIC-KEY-NOT-REAL]" \
  --remediation "SYNTHETIC: rotate key, apply least privilege, set billing cap, revoke prior key"

run assessment status 1 completed
run assessment export 1 --format md --out examples/synthetic-assessment.md
run assessment export 1 --format json --out examples/synthetic-assessment.json
run assessment export 1 --format pdf --out examples/synthetic-assessment.pdf

echo "Generated examples/synthetic-assessment.{md,json,pdf} (synthetic data only)"
