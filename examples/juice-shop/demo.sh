#!/usr/bin/env bash
# rp x OWASP Juice Shop: read-only send/diff/fuzz demo.
#
#   ./demo.sh                                  # public demo (may be rate-limited)
#   BASE=http://localhost:3000 ./demo.sh       # your own instance
#   BASE=http://localhost:3000 AUTH=1 ./demo.sh  # + login / --pre / --var diff
#
# Only a handful of read-only requests (plus one login when AUTH=1) are sent.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RP="$HERE/../../rp"
BASE="${BASE:-https://demo.owasp-juice.shop}"
BASE="${BASE%/}"
SCHEME="${BASE%%://*}"
HOST="${BASE#*://}"
OUT="${OUT_DIR:-$HERE/out}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

section() { printf '\n\033[1;36m### %s\033[0m\n\n' "$1"; }

# Add --scheme http for raw request files when the target is plain HTTP
rp_raw() {
  if [ "$SCHEME" = "http" ]; then
    "$RP" "$@" --scheme http --color never
  else
    "$RP" "$@" --color never
  fi
}

section "0. preflight: is Juice Shop reachable at $BASE?"
if ! "$RP" send "$BASE/rest/products/search?q=apple" --headers-only --color never 2>/dev/null \
    | grep -q '^HTTP/1.1 200'; then
  echo "Juice Shop at $BASE did not answer 200 (down or rate-limited)." >&2
  echo "Start your own instance:" >&2
  echo "  docker run --rm -p 3000:3000 bkimminich/juice-shop" >&2
  echo "Then run:" >&2
  echo "  BASE=http://localhost:3000 AUTH=1 $0" >&2
  exit 1
fi
echo "OK"

section "1. send: product search as readable JSON"
"$RP" send "$BASE/rest/products/search?q=apple" --body-only --color never \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print("status:", d["status"]); [print(" -", p["name"], "| price:", p["price"]) for p in d["data"]]'

section "2. diff: product #1 vs product #2 (structural JSON diff, noise ignored)"
set +e
"$RP" diff "$BASE/api/Products/1" "$BASE/api/Products/2" \
  --ignore-dynamic --max-lines 10 \
  --ignore-header Report-To --ignore-header Reporting-Endpoints --color never
echo "(exit code: $?)"
set -e

section "3. fuzz: search anomalies vs an empty-result baseline"
echo "payloads: apple, quote, URL-encoded SQLi-ish string, XSS string, nonexistent word"
echo "expect: apple -> normal results; SQLi-ish payload -> HTTP 500 flagged as status,len,sim"
echo
"$RP" fuzz "$BASE/rest/products/search?q=FUZZ" \
  -w "$HERE/payloads.txt" --baseline zzz_nonexistent \
  --workers 2 --delay 0.2 --only-interesting --color never

section "4. fuzz: save .resp + .req evidence for flagged payloads"
mkdir -p "$OUT"
"$RP" fuzz "$BASE/rest/products/search?q=FUZZ" \
  -w "$HERE/payloads.txt" --baseline zzz_nonexistent \
  --workers 2 --delay 0.2 --save-dir "$OUT" --save-requests --color never > /dev/null
echo "saved to $OUT:"
ls -1 "$OUT"

if [ "${AUTH:-0}" = "1" ]; then
  EMAIL="${JUICE_EMAIL:-admin@juice-sh.op}"
  PASS="${JUICE_PASSWORD:-admin123}"
  section "5. --pre/--var: login -> JWT -> authorized whoami (anon vs admin diff)"
  {
    printf 'POST /rest/user/login HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nAccept: application/json\r\n\r\n' "$HOST"
    printf '{"email":"%s","password":"%s"}' "$EMAIL" "$PASS"
  } > "$TMP/login.req"
  printf 'GET /rest/user/whoami HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\n\r\n' "$HOST" > "$TMP/anon.req"
  printf 'GET /rest/user/whoami HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\nAuthorization: Bearer {{token}}\r\n\r\n' "$HOST" > "$TMP/auth.req"

  rp_raw send "$TMP/auth.req" --pre "$TMP/login.req" \
    --var 'token="token"\s*:\s*"([^"]+)"' --body-only --pretty

  set +e
  rp_raw diff "$TMP/anon.req" "$TMP/auth.req" \
    --pre "$TMP/login.req" --var 'token="token"\s*:\s*"([^"]+)"' \
    --ignore-header Report-To --ignore-header Reporting-Endpoints
  echo "(exit code: $?)"
  set -e
else
  section "5. auth demo (login + --pre/--var) skipped"
  echo "Recommended against your own instance (the public demo may rate-limit logins):"
  echo "  docker run --rm -p 3000:3000 bkimminich/juice-shop"
  echo "  BASE=http://localhost:3000 AUTH=1 $0"
fi

echo
echo "Juice Shop demo finished."
