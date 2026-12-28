#!/usr/bin/env bash
# Check 23 (PDF pp. 51-52): re-runnable exposed-file check.
# Usage: ./scripts/check-exposed.sh https://your-own-domain.com   (ONLY localhost or PRELAUNCH_ALLOWED_PROBE_HOSTS)
set -uo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 https://your-own-domain.com" >&2
  exit 2
fi

BASE="${1%/}"

# Mirror http_probe.is_allowed_host(): http(s) only, no userinfo, exact
# localhost/loopback hostname or an explicit PRELAUNCH_ALLOWED_PROBE_HOSTS entry.
check_allowed() {
  python3 - "$1" <<'PY'
import os
import sys
from urllib.parse import urlparse

url = sys.argv[1]
p = urlparse(url)
local = {"localhost", "127.0.0.1", "::1", "[::1]"}
extra = {
    h.strip().lower()
    for h in os.environ.get("PRELAUNCH_ALLOWED_PROBE_HOSTS", "").split(",")
    if h.strip()
}
host = (p.hostname or "").lower()
allowed = (
    p.scheme in {"http", "https"}
    and not p.username
    and not p.password
    and (host in local or host in extra)
)
sys.exit(0 if allowed else 1)
PY
}

refuse() {
  echo "REFUSED: $1" >&2
  echo "Only localhost/127.0.0.1/::1 or PRELAUNCH_ALLOWED_PROBE_HOSTS (own staging) allowed." >&2
  exit 2
}

if ! check_allowed "$BASE"; then
  refuse "Refusing to probe ${1}: host is not allowed"
fi

# Never follow redirects automatically: validate every hop before requesting it.
probe_url() {
  local url="$1" hops=0 code location
  while :; do
    check_allowed "$url" || refuse "Refusing to probe ${url}: host is not allowed"
    read -r code location < <(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 8 --max-redirs 0 "$url" || true)
    case "$code" in
      3[0-9][0-9])
        if [ -n "$location" ]; then
          hops=$((hops + 1))
          if [ "$hops" -gt 5 ]; then
            refuse "Too many redirects; last target: ${location}"
          fi
          url="$location"
          continue
        fi
        ;;
    esac
    printf '%s\n' "$code"
    return 0
  done
}

PATHS=(
  "/.env" "/.env.local" "/.env.production" "/.env.development"
  "/.env.backup" "/.env.bak" "/.env.old" "/.git/config" "/.git/HEAD"
  "/.gitignore" "/.DS_Store" "/.vscode/settings.json" "/.idea/workspace.xml"
  "/backup.zip" "/backup.tar.gz" "/db.sql" "/dump.sql" "/database.sql"
  "/database.sqlite" "/data.db" "/config.json" "/config.yml"
  "/docker-compose.yml" "/.npmrc" "/phpinfo.php" "/server-status"
  "/swagger.json" "/openapi.json" "/graphql"
)

FOUND=0
for p in "${PATHS[@]}"; do
  code="$(probe_url "${BASE}${p}")" || exit $?
  if [ "$code" = "200" ]; then
    echo "EXPOSED (200): ${p}"
    FOUND=$((FOUND + 1))
  fi
done

# Also check any .map files under static assets on the live host.
for p in "/_next/static/chunks/app/page.js.map" "/static/js/main.js.map" "/assets/index.js.map"; do
  code="$(probe_url "${BASE}${p}")" || exit $?
  if [ "$code" = "200" ]; then
    echo "EXPOSED SOURCE MAP (200): ${p}"
    FOUND=$((FOUND + 1))
  fi
done

if [ "$FOUND" -gt 0 ]; then
  echo "FAIL: ${FOUND} sensitive path(s) returned 200. Deny them and rotate any contained keys (Checks 23, 25)."
  exit 1
fi
echo "PASS: ${#PATHS[@]} sensitive paths returned non-200 on ${BASE}."
echo "Note: a 403/redirect can still reveal existence; verify responses manually on your host."
