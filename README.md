# rp — raw HTTP repeater, semantic diff & anomaly-aware fuzzer

<p align="center">
  <img src="assets/banner.png" alt="rp — raw HTTP repeater, semantic diff, anomaly-aware fuzzer" width="100%">
</p>

[![CI](https://github.com/ShasReshu/rp-repeater/actions/workflows/ci.yml/badge.svg)](https://github.com/ShasReshu/rp-repeater/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](pyproject.toml)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)
[![Version](https://img.shields.io/badge/version-1.2.0-informational.svg)](CHANGELOG.md)

**English** · [Русский](README.ru.md)

`rp` collapses the most repeated loop in web pentesting into three terminal commands:

> **capture a request → replay it with a tweak → understand what actually changed.**

```bash
rp send   # replay a raw request (Burp copy / URL / stdin) with overrides, through Burp or direct
rp diff   # compare responses semantically: JSON, HTML, text, binary + machine-readable JSON
rp fuzz   # replay a request with payloads, compare to a baseline and flag anomalies
```

One self-contained executable Python file. Python 3.8+, **standard library only**
(optional `brotli` for `Content-Encoding: br`). **131 tests**, CI on Python 3.9–3.14.

> ⚠️ **Authorized testing only.** Use `rp` only against systems you own or have
> written permission to test (bug bounty scope, signed engagement, deliberately
> vulnerable labs such as OWASP Juice Shop). See [SECURITY.md](SECURITY.md).

---

## Why rp

Burp Repeater + Comparer + Intruder are great — and they are also where a web
tester spends most of the day. `rp` takes that core loop and makes it scriptable,
noise-resistant and available anywhere Python runs:

| Pain | What `rp` does |
|---|---|
| Copying requests into Repeater again and again | `rp send req.txt -H ... -d ...` — raw Burp requests, URLs or stdin |
| Two HTML responses look different but only a CSRF token changed | HTML mode compares **visible text** only; JSON mode diffs by path; transport headers are ignored |
| CSRF tokens / UUIDs / timestamps flood the diff | `--ignore-dynamic`, `--ignore-key`, `--ignore-header` |
| Manually copying a CSRF token or session cookie between requests | `--pre login.req --var 'csrf=value="([^"]+)"' --pre-cookies` |
| 500 IDs and no idea which response is interesting | `rp fuzz --range 1-500 --only-interesting` with `status`/`len`/`sim`/`time`/`reflect` flags |
| Evidence for the report | `--save-dir out --save-requests` → replayable `.req` + raw `.resp`; `--json` / `--csv` |
| Glue code in CI | `rp diff --json -` and `rp fuzz --fail-on-interesting` return exit code 1 on findings |

<p align="center">
  <img src="assets/demo.png" alt="rp send / diff / fuzz terminal demo" width="100%">
</p>

## The loop

<p align="center">
  <img src="assets/workflow.png" alt="Capture → replay → compare → prove" width="100%">
</p>

---

## Install

```bash
# 1) single file
chmod +x rp
sudo install -m 755 rp /usr/local/bin/rp

# 2) pip / pipx (installs the `rp` command)
pip install .
pipx install .

# 3) optional: decode Content-Encoding: br
pip install '.[brotli]'
```

Check: `rp --version` → `rp 1.2.0`.

## Quick start

```bash
./examples/demo.sh                    # self-contained local demo, no external network
cd examples/juice-shop && ./demo.sh   # OWASP Juice Shop scenarios (see below)
```

### Try it on OWASP Juice Shop

`examples/juice-shop/` contains read-only `send` / `diff` / `fuzz` scenarios for
[Juice Shop](https://owasp.org/www-project-juice-shop/). The public demo is
shared and may be down or rate-limited, so a local instance is recommended:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
# in another terminal:
cd examples/juice-shop
BASE=http://localhost:3000 AUTH=1 ./demo.sh
```

`AUTH=1` adds the `--pre` / `--var` demo: login → extract JWT → authorized
`whoami` → diff "anonymous vs admin". Details and individual commands:
[`examples/juice-shop/README.md`](examples/juice-shop/README.md).

---

## `rp send` — replay a request

Input: a raw HTTP request (as produced by Burp's _Copy request_), a URL, or `-`
for stdin. Supports HTTP/1.x, LF/CRLF, folded headers, bodies containing blank
lines, and textual HTTP/2 dumps with pseudo-headers (`:method:`, `:path:`,
`:authority:`, `:scheme:`).

```bash
# From a Burp file, with overrides
rp send req.txt -H 'X-Forwarded-For: 127.0.0.1' -d 'user=admin'
rp send req.txt --path '/api/v2/users/1' -X DELETE --rm-header 'If-None-Match'

# URL (GET), stdin, pretty JSON, timing/size on stderr
rp send https://target/api/me
cat req.txt | rp send - --pretty --meta

# Save the decoded response (it can be fed straight to rp diff later)
rp send req.txt -o resp.txt -q

# Through Burp: plain HTTP (absolute-form) and HTTPS (CONNECT tunnel)
rp send req.txt --proxy http://127.0.0.1:8080
rp send req.txt --proxy http://user:pass@127.0.0.1:8080

# TLS verification (off by default) or a custom CA bundle (Burp / corporate CA)
rp send https://target/api/me --verify
rp send https://target/api/me --cafile burp-ca.pem

# Change the destination while keeping the Host header (vhosts / IP access)
rp send req.txt --connect-to 10.10.10.5
```

| Option | Behaviour |
|---|---|
| `-d/--data BODY` | replaces the body; `GET` becomes `POST` unless `-X` is given; adds `Content-Type: application/x-www-form-urlencoded` when missing; `Content-Length` is always recalculated |
| `-H/--header`, `--rm-header` | `-H` replaces the header with the same name (or adds it); `-H 'Host: ...'` also changes the destination |
| `--host HOST[:PORT]` | changes both destination and `Host` header |
| `--connect-to HOST[:PORT]` | changes only the destination; `Host` stays as in the request |
| `--scheme http\|https` | for raw requests without an absolute URL: `Host: ...:80` implies `http`, `:443` implies `https`, otherwise `https` |
| `--proxy URL` | HTTP proxy; HTTPS via CONNECT; Basic proxy auth from `user:pass@` |
| `--follow`, `--max-redirects N` | follow redirects (off by default); `Cookie` is updated from `Set-Cookie` within the same origin; `Cookie`/`Authorization` are dropped cross-origin; loops and the limit are reported |
| `--verify`, `--cafile FILE` | verify TLS certificates with the system store or a custom CA bundle (implies verification) |
| `--timeout SEC`, `--retries N` | per-request timeout (15 s) and retries on network errors |
| `--pretty`, `--headers-only`, `--body-only`, `-q`, `-o FILE`, `--meta` | JSON pretty-printing, output selection, saving the raw decoded response, status/size/time on stderr |
| `--color auto\|always\|never` | colours; `NO_COLOR` is honoured in `auto` mode |

**Decoding and integrity.** `gzip`, `deflate` and `br` (when `brotli` is
installed) are decoded transparently; chunked responses are reassembled. If
`brotli` is unavailable, `br` is removed from `Accept-Encoding` so the server
does not send a body we cannot read. `-o FILE` writes an already-decoded
response with corrected `Content-Length`/`Content-Encoding`, ready for `rp diff`.

---

## Pre-request variables: CSRF, login, sessions

`--pre`, `--var` and `--pre-cookies` work in all three commands.

```bash
# 1) the pre-request fetches a CSRF page (and maybe sets a session cookie)
# 2) --var extracts a value from the pre-response body + headers
# 3) {{csrf}} is substituted in the path, headers and body of the real request
# 4) --pre-cookies merges Set-Cookie from the pre-response into Cookie
rp send req.txt --scheme http --pre login.req \
  --var 'csrf=name="csrf" value="([^"]+)"' \
  --pre-cookies
```

- `NAME=REGEX`: capture group 1 if present, otherwise the whole match. Flags
  `re.S` and `re.M` are enabled (`.` spans newlines; `^`/`$` work per line, handy
  for header lines such as `^Set-Cookie: sid=([^;]+)`).
- `{{NAME}}` can be used in the target, header names and values, and the body.
  The network destination still comes from the original `Host` / `--host` /
  `--connect-to`; a variable in `Host` only changes the header.
- The pre-request is standalone: `--path`, `-d`, `-H`, `--method`, `--cookie` of
  the main request do **not** apply to it. Network options (`--proxy`,
  `--timeout`, `--follow`, `--verify`, ...) and an explicit `--scheme` (for raw
  pre-request files) do.
- `--pre-cookies` collects `Set-Cookie` from every redirect hop under `--follow`,
  not just the final response, and merges it with an existing `Cookie` header
  (pre-response values win on name collisions).
- In `rp diff` the pre-request is sent once and variables are applied to both
  sides. In `rp fuzz` it is sent once before the baseline; variables and cookies
  are applied after payload-marker substitution, so a token that happens to
  contain `FUZZ` is not rewritten per payload.
- `--dry-run` does not send the pre-request (no network at all).
- `--pre -` (stdin) cannot be combined with another stdin input.

---

## `rp diff` — semantic response comparison

Each side can be a saved response, a raw request file (sent first), a URL, or
`-`. Sides can be mixed. Request overrides (`-H`, `-d`, `-X`, `--proxy`,
`--pre`, ...) apply to both sides.

```bash
# IDOR / broken access control: user A's session vs user B's session
rp diff req_userA.txt req_userB.txt

# Two URLs
rp diff https://target/api/user/1 https://target/api/user/2

# Saved responses, volatile noise ignored
rp diff resp1.txt resp2.txt --ignore-dynamic --ignore-key 'timestamp|nonce'

# Machine-readable report (stdout is JSON only; exit 1 when different)
rp diff resp1.txt resp2.txt --json -
rp diff resp1.txt resp2.txt --json report.json   # human output stays on stdout + file
```

What is compared:

* **Status** — `200 OK -> 403 Forbidden`.
* **Headers** — transport/generated `Date`, `Content-Length`,
  `Content-Encoding`, `Transfer-Encoding` are ignored by default
  (`--all-headers` includes everything); exclude more with `--ignore-header NAME`.
* **Body** (`--mode auto|json|html|text`):
  * **JSON** — structural diff by path: `~ $.user.role: "user" -> "admin"`,
    `+ $.debug: {...}`, `- $.items[2]: 3`. Formatting and key order do not
    matter; `true` and `1` differ, `1` and `1.0` do not. A UTF-8 BOM is accepted.
  * **HTML** — compared by **visible text** (scripts, styles, hidden inputs and
    attributes do not add noise). If the text is identical but the markup is
    not, it says so and shows a bounded raw markup diff (e.g. a rotating CSRF
    token).
  * **text** — unified diff with context (`--context`).
  * **binary** — sizes, sha256, approximate similarity.
* **Noise**: `--ignore-dynamic` normalises UUIDs, ISO timestamps and long
  hex/base64 values (≥16/≥24 chars). `--ignore-key REGEX` skips JSON keys by
  name (repeatable). In HTML mode `--ignore-dynamic` normalises the raw markup
  too, so a rotating CSRF token stops being a difference.
* **Output limits**: `--max-lines N` (0 = unlimited), `--line-width N`
  (0 = no line truncation).

### `rp diff --json`

```json
{
  "tool": "rp",
  "version": "1.2.0",
  "mode": "diff",
  "different": true,
  "a": {"label": "", "status": 200, "reason": "OK", "length": 72,
        "request": {"method": "GET", "url": "https://target/api/user/1"}},
  "b": {"...": "..."},
  "status": {"different": false, "a": {"code": 200, "reason": "OK"}, "b": {"...": "..."}},
  "headers": {"different": false, "ignored": ["content-encoding", "content-length", "date", "transfer-encoding"], "changes": []},
  "body": {
    "mode": "json",
    "different": true,
    "similarity": 0.66,
    "summary": "JSON · 3 changed, 1 added · similarity 66.3%",
    "ignored": 0,
    "changes": [
      {"op": "~", "path": "$.name", "a": "alice", "b": "bob"},
      {"op": "+", "path": "$.debug", "a": null, "b": {"token": "..."}}
    ]
  },
  "exit_code": 1
}
```

For HTML/text, `body.diff` holds plain unified-diff lines and `body.meta`
holds flags (`visible_text_equal`, `markup_different`,
`dynamic_values_normalized`, ...). `--json -` suppresses human output; with
`--json FILE` human output stays on stdout and the file is written as well.

---

## `rp fuzz` — payloads with anomaly triage

The request (raw file or URL) must contain `FUZZ` (change with `--marker`). It
can be in the path, any header (including `Host`), or the body. Before sending
payloads, `rp` sends a **baseline** — the same template with the marker replaced
by `--baseline VALUE` (empty by default). Every response is compared to it.

```bash
# IDOR-style numeric enumeration (zero padding preserved: 001-100), save .req + .resp
rp fuzz req.txt --range 1-5000 --workers 16 --only-interesting \
  --save-dir out/ --save-requests

# Wordlist through Burp; hide 404s and exit 1 if anything is flagged
rp fuzz req.txt -w examples/payloads.txt --proxy http://127.0.0.1:8080 \
  --filter-status 404 --fail-on-interesting

# Inline payloads + JSON on stdout; progress on stderr
rp fuzz 'https://target/search?q=FUZZ' -p '<script>alert(1)</script>' -p 'test' \
  --json - --progress

# Preview requests without sending anything (no network I/O)
rp fuzz req.txt --range 1-5 --dry-run

# Vhost fuzzing: one IP, many Host headers
rp fuzz vhost_req.txt -w vhosts.txt --connect-to 10.10.10.5

# Filter by response body
rp fuzz req.txt -w payloads.txt --match-regex 'admin|debug' --filter-regex 'not found'
```

Payload sources (can be combined):

* `-w FILE` — one per line, empty lines skipped, `-w -` reads stdin;
* `-p VALUE` — inline, repeatable;
* `--range A-B` — inclusive integers, either direction, zero padding preserved
  (`040-043` → `040`, `041`, ...). Ranges over 1,000,000 values are rejected.

### Anomaly flags

| Flag | Condition |
|---|---|
| `status` | HTTP status differs from the baseline |
| `len` | `abs(body length delta) > max(16 B, --len-tolerance × baseline length)` (default 5%) |
| `sim` | body similarity to the baseline is below `--sim-threshold` (default 0.85) |
| `time` | response time `> max(--slow-ms, 3 × baseline + 200 ms)` (default floor `1000` ms) |
| `reflect:body` / `reflect:hdr` | the payload (raw, HTML-escaped or URL-encoded) appears in the body/headers and was **not** present in the baseline |
| `error` | the request failed, or that payload triggered an internal error |

Reflection scanning ignores server-generated headers (`Date`, `Content-Length`,
`Server`, `Connection`, `Keep-Alive`, `Transfer-Encoding`), otherwise short
payloads like `31` would match seconds in `Date`. Similarity for large bodies
samples head + middle + tail (up to 20,000 chars) and never reports exactly
100% for different bodies.

### Filters, evidence and automation

| Option | Purpose |
|---|---|
| `--match-status LIST`, `--filter-status LIST` | keep/hide status codes and ranges: `200,301-302,403` |
| `--match-regex REGEX`, `--filter-regex REGEX` | keep/hide responses whose decoded body matches/does not match the regex (`re.S`) |
| `--only-interesting` | show only flagged rows in the table (JSON/CSV are unaffected) |
| `--fail-on-interesting` | exit code 1 if at least one visible payload is flagged |
| `--dry-run` | print the count and first 3 requests without sending; with `--json -`/`--csv -` emits a machine-readable plan |
| `--progress` | progress `N/M (P%)` on stderr (stdout stays clean for `--json -`) |
| `--save-dir DIR` | save raw `.resp` for flagged payloads (`--save-all` for every payload) |
| `--save-requests` | also save the exact sent `.req` next to each `.resp`; replay it with `rp send` or diff it with `rp diff` |
| `--json FILE`, `--csv FILE` | structured output; `-` writes to stdout instead of the table |
| `--workers N` (1–256), `--delay SEC`, `--timeout SEC`, `--retries N`, `--follow` | performance and network |
| `--payload-width N`, `--color` | table cosmetics |

Filters are applied after sending: every payload is executed, but only
payloads that pass the filters appear in the table, `--json`/`--csv` and are
saved to `--save-dir` (errors are not hidden by status filters). `summary`
contains `sent`, `total` (shown), `filtered`, `interesting`, `errors`, `saved`
and `flags`.

### `rp fuzz --json -`

```json
{
  "tool": "rp", "version": "1.2.0", "mode": "fuzz",
  "request": {"method": "GET", "url": "http://target/item?id=FUZZ"},
  "baseline": {"value": "", "status": 200, "reason": "OK", "length": 81, "elapsed_ms": 3.4},
  "thresholds": {"len_tolerance": 0.05, "sim_threshold": 0.85, "slow_ms": 1000.0},
  "filters": {"match_status": null, "filter_status": null, "match_regex": null, "filter_regex": null},
  "results": [
    {"index": 5, "payload": "42", "status": 200, "length": 183, "delta": 102,
     "words": 8, "similarity": 0.4697, "elapsed_ms": 2.0,
     "flags": ["len", "sim"], "reflection": "", "location": "",
     "error": null, "saved": "out/005_42.resp", "saved_request": "out/005_42.req"}
  ],
  "summary": {"sent": 8, "total": 8, "filtered": 0, "interesting": 1,
              "errors": 0, "saved": 1, "flags": {"len": 1, "sim": 1}}
}
```

---

## Help

All CLI help is in English and covers every command and option:

```bash
rp --help          # overview, examples, pre-request variables, exit codes
rp send --help     # send: inputs, overrides, network/TLS, output, examples
rp diff --help     # diff: modes, noise filters, JSON output, exit codes
rp fuzz --help     # fuzz: sources, flags, filters, evidence, automation
rp --version       # rp 1.2.0
```

## Burp Suite workflow

1. In Burp: _Copy request_ → save to `req.txt`.
2. Put `FUZZ` where the payload should go (or use `rp send` / `rp diff`
   overrides).
3. `rp fuzz req.txt -w ... --proxy http://127.0.0.1:8080` — HTTP requests use
   absolute-form, HTTPS goes through a CONNECT tunnel.
4. Raw requests for an HTTPS target use TLS by default; for a plain HTTP target
   add `--scheme http` (or use `Host: host:80` / an absolute URL).
5. For an intercepting proxy CA, use `--cafile burp-ca.pem`.

Common scenarios:

* **IDOR / access control:** two sessions → `rp diff a b --json -`; enumerate IDs
  → `rp fuzz req.txt --range 1-1000 --save-dir out --save-requests`.
* **CSRF / login:** `--pre login.req --var 'csrf=...' --pre-cookies`.
* **XSS / reflections:** `rp fuzz` with a wordlist → `reflect:body`/`reflect:hdr`,
  saved `.resp`/`.req` for manual review.
* **Blind injection / rate limits:** `--slow-ms 1500` and the `time` flag.
* **Evidence:** `rp send ... -o before.txt`, change something, `-o after.txt`,
  `rp diff before.txt after.txt --json report.json`.
* **CI / scripts:** `rp diff` and `rp fuzz --fail-on-interesting` exit `1` on
  findings; `--json -` keeps data clean (progress and diagnostics go to stderr).

Example GitHub Actions step:

```yaml
- name: Check authorization regression
  run: |
    pip install .
    # req.txt is your raw request containing the FUZZ marker
    rp fuzz req.txt --range 1-100 --fail-on-interesting --json idor.json
```

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | success; in `diff` the responses are identical; in `fuzz` nothing is flagged (or `--fail-on-interesting` is not set); `--dry-run` finished |
| `1` | `diff` found differences; `fuzz --fail-on-interesting` found anomalies; network failure in `send` / `diff` / `fuzz` (including pre-request or baseline failure) |
| `2` | usage, configuration or input error (marker not found, invalid regex, `--var` without `--pre`, missing file, ...) |

`argparse` errors (unknown option, ...) also exit with `2`.

---

## Limitations

* One TCP connection per request (no keep-alive pool across requests);
  `Transfer-Encoding: chunked` request bodies are passed through as-is (chunked
  responses, including in saved files, are decoded).
* No HTTP/2 on the wire (only importing textual pseudo-headers).
* No shared cookie jar across separate runs: cookies are updated under `--follow`
  (simplified: `Path`/`Domain` attributes are not enforced) and imported from
  `--pre` only with `--pre-cookies`.
* `--verify` is off by default — a deliberate choice for pentest labs; use
  `--verify` or `--cafile` for real targets.
* The `time` flag is a heuristic: network retries and a loaded target can also
  produce slow responses; tune `--slow-ms`.
* `--ignore-dynamic` can hide a real change that looks like a long
  hex/base64/UUID/timestamp value — use it deliberately (it is off by default).
* `reflect` can produce false positives for very short payloads (1–3 chars) in
  large bodies — check the saved responses.
* SOCKS proxies are not supported (HTTP proxy / CONNECT only).
* Windows is not tested in CI (Ubuntu is); the script itself only uses the
  standard library.

---

## Development and tests

```bash
# all 131 tests: unit + local HTTP/HTTPS servers + proxy (plain and CONNECT)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rp -v

# fast self-contained demo
./examples/demo.sh

# syntax check
python3 -m py_compile rp tests/test_rp.py
```

Tests need no external network: servers listen on `127.0.0.1`. TLS tests need
`openssl` in `PATH` (skipped otherwise); when `brotli` is installed, transparent
`Content-Encoding: br` decoding is tested too.

CI: `.github/workflows/ci.yml` — Python 3.9–3.14 matrix (tests + demo) and a
separate wheel/sdist build installed into a clean venv.

---

## Media kit / assets

| File | Suggested use |
|---|---|
| `assets/banner.png` (`.svg`) | wide banner at the top of README |
| `assets/demo.png` (`.svg`) | terminal demo in README / blog posts |
| `assets/workflow.png` (`.svg`) | explanation of the capture → replay → compare → prove loop |
| `assets/social-preview.png` (`.svg`) | GitHub **Settings → Social preview** (1280×640) |
| `assets/logo.png` (`.svg`) | repository avatar / organisation logo (512×512) |

---

## Repository layout

```
.
├── rp                      # the tool: one executable file, stdlib only
├── README.md               # English README
├── README.ru.md            # Russian README
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE                 # MIT
├── pyproject.toml          # pip/pipx install ., extras: brotli
├── Makefile                # make test | demo | install | check
├── assets/                 # banner, demo, workflow, social preview, logo (SVG + PNG)
├── examples/
│   ├── demo.sh             # self-contained local demo
│   ├── payloads.txt        # compact payload list
│   └── juice-shop/         # ready-to-run OWASP Juice Shop scenarios
├── tests/
│   └── test_rp.py          # 131 tests (unit + integration)
└── .github/
    ├── workflows/ci.yml
    └── ISSUE_TEMPLATE/
```

## Authorized use and license

`rp` is a security testing tool. Use it **only** against systems you own or have
explicit written permission to test. You are responsible for complying with the
law and with the scope rules of your target. See [SECURITY.md](SECURITY.md).

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 ShasReshu.
