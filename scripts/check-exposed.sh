#!/usr/bin/env bash
# Check 23 (PDF pp. 51-52): re-runnable exposed-file check.
# Usage: ./scripts/check-exposed.sh https://yourapp.com   (ONLY your own domain)
set -uo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 https://your-own-domain.com" >&2
  exit 2
fi

BASE="${1%/}"
case "$BASE" in
  http://localhost*|http://127.0.0.1*|https://localhost*|https://127.0.0.1*) ;;
  http://*|https://*)
    echo "Guard: confirm this domain is YOUR OWN before continuing." >&2
    ;;
  *) echo "Provide a full http(s):// URL" >&2; exit 2 ;;
esac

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
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "${BASE}${p}" || true)"
  if [ "$code" = "200" ]; then
    echo "EXPOSED (200): ${p}"
    FOUND=$((FOUND + 1))
  fi
done

# Also check any .map files under static assets on the live host.
for p in "/_next/static/chunks/app/page.js.map" "/static/js/main.js.map" "/assets/index.js.map"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "${BASE}${p}" || true)"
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
