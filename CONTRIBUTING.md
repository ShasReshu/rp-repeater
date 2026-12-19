# Contributing

Thanks for taking the time to improve `rp`! Bug reports, docs fixes and focused
pull requests are all welcome.

## Ground rules

- **Authorized testing only.** Do not use the tool or test fixtures against
  systems you do not own or have written permission to test.
- `rp` is a single self-contained file (`rp`, no `.py` extension) and must stay
  that way: **Python 3.8+, standard library only**. The only optional dependency
  is `brotli` for decoding `Content-Encoding: br`; everything must keep working
  without it.
- Keep the CLI backwards compatible when possible. New behaviour should be
  opt-in via flags, and the human output of existing commands should not change
  in a breaking way.

## Development

No build step is required.

```bash
git clone https://github.com/ShasReshu/rp-repeater.git
cd rp-repeater

# run the test suite (starts local HTTP/HTTPS servers and a tiny proxy)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rp -v

# run the self-contained demo
./examples/demo.sh

# syntax check
python3 -m py_compile rp tests/test_rp.py
```

`openssl` must be on `PATH` for the TLS tests (they are skipped otherwise).
The suite uses no network access beyond `127.0.0.1`.

## What a good change looks like

1. **Tests first / tests with it.** Add or extend tests in `tests/test_rp.py`.
   The test file embeds `Handler` — a small HTTP server with endpoints for JSON,
   HTML, gzip/chunked content, redirects, slow responses, etc. Add an endpoint
   there if you need one.
2. **Update the docs.** Mention new flags in `README.md` and add an entry to
   `CHANGELOG.md` under `Unreleased`.
3. **Small, explained diffs.** One logical change per pull request is ideal.
   Explain *why* the behaviour is useful for a real pentest workflow.
4. **Machine output matters.** New output fields for `--json`/`--csv` must keep
   existing keys stable; add new keys instead of renaming old ones.

## Code map (`rp`)

| Section | What lives there |
|---|---|
| HTTP model & parsing | `HttpRequest`, `parse_raw_request`, `request_from_url`, overrides, `--pre` variables |
| Sending | `finalize_headers`, `_send_once`, redirect handling, `send_request` |
| Response helpers | decoding/decompression, `parse_raw_response`, `format_response_raw`, `render_response` |
| Diff engine | `compute_body_diff`, `_JsonDiffer`, HTML text extraction, `build_diff_report`, `diff --json` |
| Fuzz engine | `collect_payloads`, `FuzzContext`, `_fuzz_one`, filters, flags, `cmd_fuzz` |
| CLI | `build_parser`, `cmd_send`, `cmd_diff`, `cmd_fuzz`, `main` |

## Reporting bugs

Open an issue using the bug report template. Please include:

- `rp --version` and `python3 --version`;
- the exact command and a **redacted** minimal raw request;
- actual vs expected output (and exit code).

For security issues in `rp` itself, follow `SECURITY.md` instead of opening a
public issue.
