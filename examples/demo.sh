#!/usr/bin/env bash
# Self-contained demo for rp: starts a tiny local HTTP server, then shows
# send / diff / fuzz. No network access or external packages required.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RP="$HERE/../rp"
TMP="$(mktemp -d)"
SERVER_PID=""

cleanup() {
  if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT

PORT_FILE="$TMP/port"
python3 - "$PORT_FILE" <<'PY' &
import sys, json, time, uuid, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOT_FOUND = "<!doctype html><html><body><h1>Not found</h1><p>Try another id.</p></body></html>"
ADMIN = ("<!doctype html><html><body><h1>Admin panel</h1><p>Welcome, administrator.</p>"
         "<ul><li>secret alpha</li><li>secret beta</li><li>secret gamma</li>"
         "<li>secret delta</li></ul></body></html>")

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send(self, code, body, ctype="text/plain; charset=utf-8", headers=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or []): self.send_header(k, v)
        self.end_headers()
        try: self.wfile.write(body)
        except OSError: pass
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        def one(k, d=""): return q.get(k, [d])[0]
        if u.path == "/api/user/1":
            self.send(200, json.dumps({"id": 1, "name": "alice", "role": "user", "email": "alice@example.com"}), "application/json")
        elif u.path == "/api/user/2":
            self.send(200, json.dumps({"id": 2, "name": "bob", "role": "user", "email": "bob@example.com", "debug": {"token": "a1b2c3d4e5f60718"}}), "application/json")
        elif u.path == "/api/noise":
            self.send(200, json.dumps({"request_id": str(uuid.uuid4()), "user": "alice", "role": "user"}), "application/json")
        elif u.path == "/item":
            raw = one("id")
            try: n = int(raw) if raw else None
            except ValueError: n = None
            self.send(200, ADMIN if n == 42 else NOT_FOUND, "text/html; charset=utf-8")
        elif u.path == "/search":
            self.send(200, "<html><body><h1>Search</h1><p>Results for: " + one("q") + "</p></body></html>", "text/html; charset=utf-8")
        elif u.path == "/form":
            token = "tok_demo_ABC123"
            page = '<html><body><form><input type="hidden" name="csrf" value="%s"></form></body></html>' % token
            self.send(200, page, "text/html; charset=utf-8", headers=[("Set-Cookie", "demo_sid=xyz; Path=/")])
        elif u.path == "/echo":
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            payload = {"q": one("q"), "csrf": hdrs.get("x-csrf"), "cookie": hdrs.get("cookie")}
            self.send(200, json.dumps(payload, indent=2), "application/json")
        else:
            self.send(404, "not found\n")

srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
srv.request_queue_size = 64
open(sys.argv[1], "w").write(str(srv.server_address[1]))
srv.serve_forever()
PY
SERVER_PID=$!

for _ in $(seq 1 50); do
  [ -s "$PORT_FILE" ] && break
  sleep 0.1
done
PORT="$(cat "$PORT_FILE")"
HOST="127.0.0.1:$PORT"
BASE="http://$HOST"

section() { printf '\n\033[1;36m### %s\033[0m\n\n' "$1"; }

# A raw request exactly as Burp's "Copy request" gives it (here for an HTTP target)
cat > "$TMP/user1.req" <<EOF
GET /api/user/1 HTTP/1.1
Host: $HOST
Accept: application/json
Connection: close

EOF
cat > "$TMP/item.req" <<EOF
GET /item?id=FUZZ HTTP/1.1
Host: $HOST
Accept: text/html
Connection: close

EOF
cat > "$TMP/search.req" <<EOF
GET /search?q=FUZZ HTTP/1.1
Host: $HOST
Accept: text/html
Connection: close

EOF

section "1. send: replay a raw request (override path/header, pretty-print JSON)"
"$RP" send "$TMP/user1.req" --scheme http --path /api/user/2 --pretty

section "2. diff: user A vs user B (JSON-aware, exit 1 when different)"
set +e
"$RP" diff "$BASE/api/user/1" "$BASE/api/user/2"
echo "(exit code: $?)"
set -e

section "3. diff: random request_id noise vs --ignore-key request_id"
set +e
"$RP" diff "$BASE/api/noise" "$BASE/api/noise" | tail -4
echo "(exit code: ${PIPESTATUS[0]})"
"$RP" diff "$BASE/api/noise" "$BASE/api/noise" --ignore-key request_id | tail -3
echo "(exit code: ${PIPESTATUS[0]})"
set -e

section "4. fuzz: numeric range IDOR-style enumeration"
"$RP" fuzz "$TMP/item.req" --scheme http --range 38-45

section "5. fuzz: reflection radar with a wordlist"
printf '%s\n' '<script>alert(1)</script>' '<b>bold</b>' 'Results' 'hello' > "$TMP/wl.txt"
"$RP" fuzz "$TMP/search.req" --scheme http -w "$TMP/wl.txt"

section "6. fuzz: only interesting, save requests + responses"
"$RP" fuzz "$TMP/item.req" --scheme http --range 40-44 --only-interesting --save-dir "$TMP/out" --save-requests
echo
ls -1 "$TMP/out"
echo

section "7. pre-request variables: fetch a CSRF token + cookie, inject {{csrf}}"
cat > "$TMP/form.req" <<EOF
GET /form HTTP/1.1
Host: $HOST
Connection: close

EOF
cat > "$TMP/echo.req" <<EOF
GET /echo?q=hello HTTP/1.1
Host: $HOST
X-CSRF: {{csrf}}
Cookie: app=1
Connection: close

EOF
"$RP" send "$TMP/echo.req" --scheme http --pre "$TMP/form.req" \
  --var 'csrf=name="csrf" value="([^"]+)"' --pre-cookies --body-only

section "8. fuzz: dry-run preview (no requests are sent)"
"$RP" fuzz "$TMP/item.req" --scheme http --range 40-41 --dry-run

echo "Demo finished."
