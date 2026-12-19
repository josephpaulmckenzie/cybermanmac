#!/usr/bin/env bash
set -Eeuo pipefail

# Safe, read-only live smoke test for the running CybermanMac 2.3 agent.
# No mouse/key events, shell commands, uploads, deletes, or settings changes.
BASE_URL="${CYBERMAN_URL:-}"
if [[ -z "$BASE_URL" ]]; then
  read -r -p "Mac agent URL (for example http://192.168.1.20:8765): " BASE_URL
fi
BASE_URL="${BASE_URL%/}"
if [[ ! "$BASE_URL" =~ ^http://(\[[0-9a-fA-F:]+\]|[0-9.]+):[0-9]{1,5}$ ]]; then
  echo "Use an explicit numeric HTTP URL and port, e.g. http://192.168.1.20:8765" >&2
  exit 2
fi

read -r -s -p "CybermanMac pairing token: " TOKEN
printf '\n'
if [[ -z "$TOKEN" ]]; then echo "Token cannot be empty." >&2; exit 2; fi

TMP_DIR="$(mktemp -d)"
trap 'unset TOKEN; rm -rf "$TMP_DIR"' EXIT
PASS=0
FAIL=0

check_json() {
  local name="$1" path="$2" required_key="$3"
  local body="$TMP_DIR/response.json" code
  code="$(curl --silent --show-error --connect-timeout 4 --max-time 20 \
    -H "Authorization: Bearer $TOKEN" -H "Accept: application/json" \
    -o "$body" -w '%{http_code}' "$BASE_URL$path" || true)"
  if [[ "$code" == "200" ]] && python3 - "$body" "$required_key" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    value = json.load(f)
key = sys.argv[2]
if key and key not in value:
    raise SystemExit(1)
PY
  then
    printf 'PASS  %s (HTTP %s)\n' "$name" "$code"; ((PASS+=1))
  else
    printf 'FAIL  %s (HTTP %s; response: ' "$name" "${code:-no response}"
    head -c 220 "$body" 2>/dev/null || true
    printf ')\n'; ((FAIL+=1))
  fi
}

check_json "Pairing/authentication + agent version" "/api/ping" "version"
check_json "Status endpoint" "/api/status" ""
check_json "System monitor" "/api/monitor" ""
check_json "Input permission diagnostics" "/api/input/diagnostics" ""
check_json "Display information" "/api/screen/info" ""
check_json "File manager root listing" "/api/fs/list?path=" ""

SCREEN="$TMP_DIR/screenshot.jpg"
CODE="$(curl --silent --show-error --connect-timeout 4 --max-time 25 \
  -H "Authorization: Bearer $TOKEN" -o "$SCREEN" -w '%{http_code}' \
  "$BASE_URL/api/screenshot?w=800&q=65" || true)"
if [[ "$CODE" == "200" ]] && file "$SCREEN" | grep -qi 'JPEG image data'; then
  printf 'PASS  Screenshot capture (HTTP %s; valid JPEG)\n' "$CODE"; ((PASS+=1))
else
  printf 'FAIL  Screenshot capture (HTTP %s; check Screen Recording permission)\n' "${CODE:-no response}"
  ((FAIL+=1))
fi

BAD_CODE="$(curl --silent --show-error --connect-timeout 4 --max-time 10 \
  -H 'Authorization: Bearer deliberately-invalid-token' \
  -o "$TMP_DIR/unauthorized.json" -w '%{http_code}' "$BASE_URL/api/ping" || true)"
if [[ "$BAD_CODE" == "401" ]]; then
  printf 'PASS  Invalid pairing token rejected (HTTP 401)\n'; ((PASS+=1))
else
  printf 'FAIL  Invalid pairing token rejection (HTTP %s; expected 401)\n' "${BAD_CODE:-no response}"
  ((FAIL+=1))
fi

printf '\nCybermanMac live smoke test: %d passed, %d failed\n' "$PASS" "$FAIL"
[[ "$FAIL" -eq 0 ]]
