# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/).

## Unreleased

## 1.2.0 - 2026-12-19

### Added

- **`--cafile FILE`** for `send`, `diff` and `fuzz`: verify TLS against a custom
  CA bundle (e.g. Burp or a corporate CA). Implies certificate verification.
- **English `--help` for every command**: `rp --help`, `rp send --help`,
  `rp diff --help`, `rp fuzz --help` now include full option descriptions,
  examples, input rules and exit codes.
- **GitHub presentation**: `assets/` with banner, terminal demo, workflow,
  social preview and logo (SVG + PNG); English `README.md` plus
  `README.ru.md`; repository metadata for `ShasReshu/rp-repeater`.
- **Juice Shop examples**: `examples/juice-shop/` with a read-only demo script
  and docs (`send`, `diff`, `fuzz`, optional `--pre`/`--var` login flow).
- Test suite expanded to 131 tests (CLI help/version, BOM JSON, custom CA,
  clean connection-setup errors, colourised `++`/`--` diff lines, ...).

### Fixed

- **JSON with a UTF-8 BOM** was not recognised by `--pretty` or the JSON diff
  mode (it fell back to plain text). BOM is now stripped before parsing.
- **Template variables were substituted sequentially**, so a value containing
  `{{other}}` was expanded again by a later variable. Substitution is now
  single-pass for text and binary bodies.
- **Added/removed diff lines starting with `++`/`--`** were coloured as file
  headers (`+++`/`---`) instead of green/red.
- **`similarity_ratio`** could report exactly 1.0 for different large bodies
  when the difference fell outside the sampled regions; it is now capped below
  1.0.
- **Connection setup errors** (invalid proxy port, missing/unreadable CA file)
  produced a Python traceback instead of a clean `rp: error: ...`; they are now
  wrapped as normal request errors (exit 1).
- **`--follow` hitting `--max-redirects`** now reports
  `maximum redirects reached` in stderr notes.
- `rp diff` ignores `Content-Encoding` and `Transfer-Encoding` by default
  (transport headers on already-decoded bodies).
- `--dry-run` with `--pre` prints a note that the pre-request is not sent and
  placeholders are left as-is.

## 1.1.0 - 2026-12-19

### Added

- **Pre-request variables (`--pre`, `--var NAME=REGEX`, `--pre-cookies`)** for all
  three commands: send a login/CSRF request first, extract values from its
  response (capture group 1, or the whole match) and substitute `{{NAME}}` in
  the target, headers and body of the real request. `--pre-cookies` merges
  `Set-Cookie` from the pre-response (including across `--follow` redirects)
  into the request's `Cookie` header. The pre-request is independent from
  `--path`/`-d`/`-H` overrides of the main request.
- **`rp diff --json FILE|-`**: machine-readable diff report (status, header
  changes, body mode, structural JSON changes, unified diff lines, similarity,
  source metadata, exit code). `-` prints only JSON to stdout.
- **Fuzz filters**: `--match-status`, `--filter-status` (lists/ranges like
  `200,301-302,403`), `--match-regex`, `--filter-regex` (on the decoded body).
  Filtered payloads are counted as `filtered` and omitted from results.
- **Fuzz automation**: `--fail-on-interesting` (exit code 1), `--dry-run`
  (prints planned requests without any network I/O), `--progress` (stderr).
- **`--save-requests`**: with `--save-dir`, saves the exact `.req` next to each
  saved `.resp`; saved requests can be replayed with `rp send` or compared with
  `rp diff`.
- **Packaging and repository**: `pyproject.toml` (`pip install .` installs the
  `rp` binary, Python 3.8+), `LICENSE` (MIT), GitHub Actions CI matrix,
  issue templates, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `Makefile`.
- `README.md` rewritten with the complete flag reference, CI examples and an
  authorized-use section. `examples/demo.sh` now also shows `--pre`/`--var`,
  filters and `--save-requests`.
- Test suite expanded from 90 to 120 tests (pre-request variables, diff JSON,
  fuzz filters/fail-on/dry-run/progress/save-requests, reflection-header and
  redirect-loop regressions).
- `examples/juice-shop/`: ready-to-run read-only `send`/`diff`/`fuzz` scenarios
  for OWASP Juice Shop, plus `AUTH=1` demo of `--pre`/`--var` (login → JWT →
  authorized `whoami` diff).

### Fixed

- **False `reflect:hdr` flags**: payloads such as `31` matched generated
  response headers (`Date`, `Content-Length`, `Server`, ...). Reflection
  detection now ignores those headers.
- **Pre-request cookies lost across redirects** with `--follow`; Set-Cookie
  headers from every hop are now collected.
- **Redirect loops** with `--follow` are detected and reported as a note instead
  of following until `--max-redirects`.
- **Worker crashes**: an unexpected exception while processing one payload
  aborts the whole fuzz run; now every payload is isolated and reported as an
  `error` row.
- **`parse_authority`** accepted `host:abc`, `:8080` and full URLs as "hosts";
  now rejected with a clear error.
- **Non-finite numeric options** (`--timeout nan`, `--slow-ms -5`, etc.) and
  excessive `--workers` values are validated.
- **Similarity sampling** truncated large bodies to the first 20 000 chars and
  missed changes at the end; it now samples head + middle + tail.
- **Fuzz + `--pre` ordering**: variable/cookie values were substituted before the
  payload marker, so a token that happened to contain `FUZZ` was rewritten per
  payload. Variables and cookies are now applied after marker substitution.
- **`--var` validation happened after sending the pre-request** (and only for
  `send`); invalid names/regexes are now rejected before any network I/O in all
  commands, including `--dry-run`. `--pre-cookies` without `--pre` is rejected.
- **`--var` regexes now use `re.M`** so anchored patterns like
  `^Set-Cookie: sid=([^;]+)` match header lines.
- **`--dry-run` ignored `--json`/`--csv`**: `--json -` and `--csv -` now emit a
  machine-readable plan (count + first 3 serialized requests) instead of the
  human preview.
- **Invalid chunked framing** in offline response files could silently produce
  an empty body; it is now left untouched.
- Output encoding errors on non-UTF-8 terminals no longer crash the tool.

### Changed

- `rp diff` now ignores `Content-Encoding` and `Transfer-Encoding` by default
  (like `Date`/`Content-Length`), since comparison happens on decoded bodies.
- `rp fuzz --json` summary now also contains `sent` and `filtered`; `results`
  only includes payloads that passed filters. Existing keys (`total`,
  `interesting`, `errors`, `saved`, `flags`) are unchanged when no filters are
  used.
- `rp diff` internals were refactored into a structured report
  (`compute_body_diff`, `build_diff_report`) shared by the human renderer and
  `--json`; human output is unchanged.

## 1.0.0 - 2026-12-19

### Added

- `rp send`: raw HTTP/1.x requests (Burp copy, URL, stdin), HTTP/2 pseudo-header
  text, request overrides, HTTP proxy (absolute-form and CONNECT), TLS without
  verification by default, redirects with cookie merging, gzip/deflate/brotli
  decoding, chunked response decoding, pretty/save/meta output.
- `rp diff`: JSON structural diff, HTML visible-text diff with raw fallback,
  unified text diff, binary comparison, `--ignore-dynamic`, `--ignore-key`,
  header ignore lists, exit codes 0/1/2.
- `rp fuzz`: marker substitution in path/headers/body, wordlists, inline
  payloads, numeric ranges with zero-padding, anomaly flags (`status`, `len`,
  `sim`, `time`, `reflect:body`, `reflect:hdr`, `error`), `--save-dir`,
  `--only-interesting`, JSON/CSV output.
- 90 tests covering unit, integration, TLS and proxy behaviour.

