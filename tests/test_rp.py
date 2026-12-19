#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Test suite for rp.

Runs a local HTTP server, an HTTPS server (self-signed, generated with openssl)
and a tiny HTTP proxy (plain + CONNECT) to exercise the tool end to end.
"""

import base64
import csv
import gzip
import html
import http.client
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import secrets
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
RP_PATH = HERE.parent / "rp"


def load_rp_module():
    loader = importlib.machinery.SourceFileLoader("rp_tool", str(RP_PATH))
    spec = importlib.util.spec_from_loader("rp_tool", loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["rp_tool"] = mod
    loader.exec_module(mod)
    return mod


rp = load_rp_module()


# --------------------------------------------------------------------------
# CLI helpers
# --------------------------------------------------------------------------


def run_rp(*args, input_bytes=None, timeout=90):
    env = os.environ.copy()
    env["NO_COLOR"] = "1"
    return subprocess.run(
        [sys.executable, str(RP_PATH)] + [str(a) for a in args],
        input=input_bytes,
        capture_output=True,
        env=env,
        timeout=timeout,
    )


def raw_request(method, target, host, headers=None, body=None, add_cl=True, protocol="HTTP/1.1"):
    lines = ["%s %s %s" % (method, target, protocol), "Host: %s" % host]
    for k, v in headers or []:
        lines.append("%s: %s" % (k, v))
    body_b = b""
    if body is not None:
        body_b = body.encode("utf-8") if isinstance(body, str) else body
        if add_cl and not any(k.lower() == "content-length" for k, _ in (headers or [])):
            lines.append("Content-Length: %d" % len(body_b))
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body_b


# --------------------------------------------------------------------------
# Test HTTP server
# --------------------------------------------------------------------------

NOT_FOUND_PAGE = (
    "<!doctype html><html><body><h1>Not found</h1>"
    "<p>Try another id.</p></body></html>"
)
ADMIN_PAGE = (
    "<!doctype html><html><body><h1>Admin panel</h1>"
    "<p>Welcome, administrator.</p><ul>"
    "<li>secret alpha</li><li>secret beta</li><li>secret gamma</li>"
    "<li>secret delta</li></ul></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=utf-8", headers=None, reason=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code, reason)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers or []:
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, code=200, headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8", headers)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        path = u.path
        qs = urllib.parse.parse_qs(u.query, keep_blank_values=True)

        def q(name, default=""):
            return qs.get(name, [default])[0]

        try:
            if path == "/hello":
                self._send(200, "hello world\n")
            elif path == "/utf8":
                self._send(200, "Привет, мир!\n", "text/plain; charset=utf-8")
            elif path == "/missing":
                self._send(404, "nope\n")
            elif path == "/api/user/1":
                self._json({"id": 1, "name": "alice", "role": "user", "email": "alice@example.com"})
            elif path == "/api/user/2":
                self._json({
                    "id": 2, "name": "bob", "role": "user", "email": "bob@example.com",
                    "debug": {"token": "a1b2c3d4e5f60718"},
                })
            elif path == "/api/bom":
                self._send(200, b'\xef\xbb\xbf{"bom": true, "x": 1}', "application/json; charset=utf-8")
            elif path == "/api/rand":
                self._json({
                    "request_id": str(uuid.uuid4()),
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "stable": "same-every-time",
                })
            elif path == "/api/token":
                self._json({"csrf": secrets.token_hex(4), "value": q("x")})
            elif path == "/api/arr":
                if q("v") == "1":
                    self._json({"items": [1, 2, 3], "flag": True, "n": 1, "nested": {"a": [{"x": 1}]}})
                else:
                    self._json({"items": [1, 20], "flag": 1, "n": 1.0, "nested": {"a": [{"x": 2}], "b": "new"}})
            elif path == "/html":
                user = html.escape(q("user", "alice"))
                token = secrets.token_hex(16)
                page = (
                    "<!doctype html>\n<html><head><title>Profile</title>"
                    "<style>.hidden{display:none}</style></head>\n<body>"
                    "<h1>Profile of %s</h1>\n<p>Role: user</p>\n"
                    '<form method="post"><input type="hidden" name="csrf" value="%s">'
                    '<input name="email" value="%s@example.com"><button>Save</button></form>\n'
                    '<script>var csrf="%s"; console.log("noise");</script>\n'
                    "</body></html>" % (user, token, user, token)
                )
                self._send(200, page, "text/html; charset=utf-8")
            elif path == "/enum":
                raw_id = q("id")
                try:
                    n = int(raw_id) if raw_id != "" else None
                except ValueError:
                    n = None
                if n == 42:
                    self._send(200, ADMIN_PAGE, "text/html; charset=utf-8")
                else:
                    self._send(200, NOT_FOUND_PAGE, "text/html; charset=utf-8")
            elif path == "/slow-enum":
                raw_id = q("id")
                if raw_id == "7":
                    time.sleep(0.3)
                    self._send(200, ADMIN_PAGE, "text/html; charset=utf-8")
                else:
                    self._send(200, NOT_FOUND_PAGE, "text/html; charset=utf-8")
            elif path == "/reflect":
                body = (
                    "<html><body><h1>Search</h1><p>Results for: " + q("q") + "</p></body></html>"
                )
                self._send(200, body, "text/html; charset=utf-8")
            elif path == "/delay":
                try:
                    ms = int(q("ms") or "0")
                except ValueError:
                    ms = 0
                ms = max(0, min(ms, 5000))
                time.sleep(ms / 1000.0)
                self._send(200, "slept %d\n" % ms)
            elif path == "/gzip":
                body = gzip.compress(b'{"gzipped": true, "text": "compressed hello"}')
                self._send(200, body, "application/json", headers=[("Content-Encoding", "gzip")])
            elif path == "/enc":
                self._json({"accept_encoding": self.headers.get("Accept-Encoding")})
            elif path == "/brotli":
                try:
                    import brotli as _b
                except Exception:
                    _b = None
                if _b is None:
                    self._send(500, "brotli module not available in server")
                else:
                    body = _b.compress(b'{"brotli": true, "text": "decoded hello"}')
                    self._send(200, body, "application/json", headers=[("Content-Encoding", "br")])
            elif path == "/redirect":
                self._send(302, "redirecting\n", headers=[("Location", "/hello")])
            elif path == "/loop":
                self._send(302, "loop\n", headers=[("Location", "/loop")])
            elif path == "/redir-307":
                self._send(307, "temporary\n", headers=[("Location", "/echo")])
            elif path == "/redir-303":
                self._send(303, "see other\n", headers=[("Location", "/echo")])
            elif path == "/redir-cookie":
                self._send(
                    302, "redirecting\n",
                    headers=[("Location", "/whoami"), ("Set-Cookie", "sid=abc123; Path=/")],
                )
            elif path == "/whoami":
                self._send(200, "cookie=" + (self.headers.get("Cookie") or ""))
            elif path == "/binary":
                self._send(200, bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0x02]),
                           "application/octet-stream")
            elif path == "/binary2":
                self._send(200, bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0x03]),
                           "application/octet-stream")
            elif path == "/role":
                role = self.headers.get("X-Role")
                extra = [("X-Role", role)] if role is not None else []
                self._send(200, "ok\n", headers=extra)
            elif path == "/pre-token":
                token = q("t", "tok_ABC123")
                page = (
                    '<html><body><form><input type="hidden" name="csrf" value="%s">'
                    "</form></body></html>" % token
                )
                self._send(
                    200, page, "text/html; charset=utf-8",
                    headers=[("Set-Cookie", "pre_sid=pre123; Path=/")],
                )
            elif path == "/status":
                if q("id") == "999":
                    self._send(404, "missing\n")
                else:
                    self._send(200, "fine\n")
            elif path == "/echo":
                hdrs = {}
                for k, v in self.headers.items():
                    hdrs[k.lower()] = v
                self._json({
                    "method": "GET",
                    "path": path,
                    "query": u.query,
                    "headers": hdrs,
                    "body": "",
                })
            else:
                self._send(404, "unknown endpoint\n")
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_PUT(self):
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length else b""
        self._json({"method": "PUT", "body": body.decode("utf-8", "replace"), "length": len(body)})

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length else b""
        if u.path == "/redir-307":
            self._send(307, "temporary\n", headers=[("Location", "/echo")])
        elif u.path == "/redir-303":
            self._send(303, "see other\n", headers=[("Location", "/echo")])
        elif u.path == "/login":
            self._json({
                "method": "POST",
                "body": body.decode("utf-8", "replace"),
                "content_type": self.headers.get("Content-Type"),
                "length": len(body),
                "x_custom": self.headers.get("X-Custom"),
            })
        elif u.path == "/echo":
            hdrs = {}
            for k, v in self.headers.items():
                hdrs[k.lower()] = v
            self._json({
                "method": "POST",
                "path": u.path,
                "query": u.query,
                "headers": hdrs,
                "body": body.decode("utf-8", "replace"),
            })
        else:
            self._send(404, "unknown endpoint\n")


# --------------------------------------------------------------------------
# Tiny forwarding proxy (plain HTTP + CONNECT tunnel)
# --------------------------------------------------------------------------


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen_requests = []
    seen_connects = []

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        ProxyHandler.seen_requests.append((self.path, self.headers.get("Proxy-Authorization")))
        u = urllib.parse.urlsplit(self.path)
        if not u.hostname:
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=5)
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        hdrs = {
            k: v for k, v in self.headers.items()
            if k.lower() not in ("proxy-connection", "proxy-authorization", "host")
        }
        hdrs["Host"] = u.netloc
        conn.request("GET", path, headers=hdrs)
        r = conn.getresponse()
        body = r.read()
        conn.close()
        self.send_response(r.status, r.reason)
        for k, v in r.getheaders():
            if k.lower() in ("transfer-encoding", "connection", "content-length", "server", "date"):
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_CONNECT(self):
        ProxyHandler.seen_connects.append((self.path, self.headers.get("Proxy-Authorization")))
        host, _, port = self.path.rpartition(":")
        host = host.strip("[]")
        try:
            upstream = socket.create_connection((host, int(port)), timeout=5)
        except OSError:
            self.send_error(502)
            return
        self.send_response_only(200, "Connection Established")
        self.end_headers()
        self.close_connection = True
        client = self.connection
        socks = [client, upstream]
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 10)
                if not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (upstream if s is client else client).sendall(data)
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass


# --------------------------------------------------------------------------
# Unit tests (no network)
# --------------------------------------------------------------------------


class TestUnits(unittest.TestCase):
    def test_parse_raw_request_crlf(self):
        data = (
            b"POST /api/login?x=1 HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 13\r\n"
            b"\r\n"
            b'{"user":"a"}'
        )
        r = rp.parse_raw_request(data)
        self.assertEqual(r.method, "POST")
        self.assertEqual(r.target, "/api/login?x=1")
        self.assertEqual(r.connect_host, "example.com")
        self.assertIsNone(r.connect_port)
        self.assertEqual(r.scheme, "https")
        self.assertEqual(r.body, b'{"user":"a"}')
        self.assertEqual(r.header("content-type"), "application/json")

    def test_parse_raw_request_lf_absolute_url(self):
        data = b"GET http://example.com:8080/a?b=1 HTTP/1.1\nHost: ignored\n\n"
        r = rp.parse_raw_request(data)
        self.assertEqual(r.scheme, "http")
        self.assertEqual(r.connect_host, "example.com")
        self.assertEqual(r.connect_port, 8080)
        self.assertEqual(r.target, "/a?b=1")

    def test_parse_raw_request_host_port_implies_scheme(self):
        r80 = rp.parse_raw_request(b"GET / HTTP/1.1\r\nHost: h:80\r\n\r\n")
        self.assertEqual(r80.scheme, "http")
        self.assertEqual(r80.connect_port, 80)
        r443 = rp.parse_raw_request(b"GET / HTTP/1.1\r\nHost: h:443\r\n\r\n")
        self.assertEqual(r443.scheme, "https")
        r_other = rp.parse_raw_request(b"GET / HTTP/1.1\r\nHost: h:8443\r\n\r\n")
        self.assertEqual(r_other.scheme, "https")
        self.assertEqual(r_other.connect_port, 8443)
        self.assertEqual(r_other.connect_host, "h")

    def test_parse_raw_request_http2_pseudo_headers(self):
        data = (
            b":method: POST\n:path: /api/x?y=1\n:authority: api.example.com\n"
            b":scheme: https\ncontent-type: application/json\n\n{\"a\":1}"
        )
        r = rp.parse_raw_request(data)
        self.assertEqual(r.method, "POST")
        self.assertEqual(r.target, "/api/x?y=1")
        self.assertEqual(r.connect_host, "api.example.com")
        self.assertEqual(r.scheme, "https")
        self.assertEqual(r.body, b'{"a":1}')
        self.assertEqual(r.header("Host"), "api.example.com")

    def test_parse_raw_request_folded_header(self):
        data = b"GET / HTTP/1.1\r\nHost: h\r\nX-Long: a\r\n  b\r\n\r\n"
        r = rp.parse_raw_request(data)
        self.assertEqual(r.header("X-Long"), "a b")

    def test_parse_raw_request_body_preserved_with_blank_lines(self):
        data = b"POST / HTTP/1.1\r\nHost: h\r\n\r\nline1\n\nline2\r\n"
        r = rp.parse_raw_request(data)
        self.assertEqual(r.body, b"line1\n\nline2\r\n")

    def test_parse_invalid_inputs_raise(self):
        with self.assertRaises(rp.RpError):
            rp.parse_raw_request(b"")
        with self.assertRaises(rp.RpError):
            rp.parse_raw_request(b"hello world\n")
        with self.assertRaises(rp.RpError):
            rp.parse_raw_request(b"GET / HTTP/1.1\r\nHost: h\r\nBadHeaderLine\r\n\r\n")
        with self.assertRaises(rp.RpError):
            rp.parse_raw_request(b"GET / HTTP/1.1\r\n:bad\r\n\r\n")

    def test_parse_authority(self):
        self.assertEqual(rp.parse_authority("example.com"), ("example.com", None))
        self.assertEqual(rp.parse_authority("example.com:8080"), ("example.com", 8080))
        self.assertEqual(rp.parse_authority("[::1]:8080"), ("::1", 8080))
        self.assertEqual(rp.parse_authority("[::1]"), ("::1", None))
        self.assertEqual(rp.parse_authority("::1"), ("::1", None))
        with self.assertRaises(rp.RpError):
            rp.parse_authority("[::1")

    def test_format_authority(self):
        self.assertEqual(rp.format_authority("example.com", 443, "https"), "example.com")
        self.assertEqual(rp.format_authority("example.com", 80, "http"), "example.com")
        self.assertEqual(rp.format_authority("example.com", 8080, "http"), "example.com:8080")
        self.assertEqual(rp.format_authority("::1", 8080, "http"), "[::1]:8080")
        self.assertEqual(rp.format_authority("", 80, "http"), "")

    def test_finalize_headers_content_length(self):
        r = rp.HttpRequest(
            method="POST", target="/", body=b"abcdef",
            headers=[("Host", "h"), ("Content-Length", "1"), ("Content-Length", "2"), ("X", "y")],
            connect_host="h", connect_port=80, scheme="http",
        )
        h = rp.finalize_headers(r)
        self.assertEqual([v for k, v in h if k.lower() == "content-length"], ["6"])
        self.assertEqual(h[2], ("X", "y"))  # original position kept
        # GET without body drops Content-Length
        r2 = rp.HttpRequest(method="GET", headers=[("Host", "h"), ("Content-Length", "10")],
                            connect_host="h", connect_port=80, scheme="http")
        self.assertFalse(any(k.lower() == "content-length" for k, _ in rp.finalize_headers(r2)))
        # Transfer-Encoding: chunked is left alone
        r3 = rp.HttpRequest(method="POST", body=b"5\r\nhello\r\n0\r\n\r\n",
                            headers=[("Host", "h"), ("Transfer-Encoding", "chunked")],
                            connect_host="h", connect_port=80, scheme="http")
        h3 = rp.finalize_headers(r3)
        self.assertFalse(any(k.lower() == "content-length" for k, _ in h3))
        self.assertTrue(any(k.lower() == "transfer-encoding" for k, _ in h3))
        # Host auto-added when missing
        r4 = rp.HttpRequest(headers=[], connect_host="auto.test", connect_port=8080, scheme="http")
        self.assertEqual(rp.finalize_headers(r4)[0], ("Host", "auto.test:8080"))

    def test_finalize_headers_accept_encoding_filtering(self):
        def run(value):
            r = rp.HttpRequest(headers=[("Host", "h"), ("Accept-Encoding", value)],
                               connect_host="h", connect_port=80, scheme="http")
            return [v for k, v in rp.finalize_headers(r) if k.lower() == "accept-encoding"]

        self.assertEqual(run("gzip, deflate, zstd"), ["gzip, deflate"])
        self.assertEqual(run("gzip;q=1.0, deflate"), ["gzip;q=1.0, deflate"])
        self.assertEqual(run("br"), [] if rp._brotli is None else ["br"])
        # simulate an environment without the optional brotli module
        saved = rp._brotli
        try:
            rp._brotli = None
            self.assertEqual(run("gzip, deflate, br"), ["gzip, deflate"])
            self.assertEqual(run("br"), [])
        finally:
            rp._brotli = saved

    def test_parse_raw_response_and_roundtrip(self):
        gz = gzip.compress(b'{"a": 1}')
        data = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Encoding: gzip\r\nContent-Length: " + str(len(gz)).encode() + b"\r\n\r\n" + gz
        )
        resp = rp.parse_raw_response(data)
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.reason, "OK")
        self.assertEqual(resp.text, '{"a": 1}')
        raw = rp.format_response_raw(resp)
        self.assertNotIn(b"Content-Encoding", raw)
        self.assertNotIn(b"gzip", raw.split(b"\r\n\r\n")[0])
        self.assertIn(b"Content-Length: 8", raw)
        resp2 = rp.parse_raw_response(raw)
        self.assertEqual(resp2.body, b'{"a": 1}')
        self.assertEqual(resp2.header("Content-Type"), "application/json")

    def test_parse_raw_response_chunked(self):
        data = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n"
        )
        resp = rp.parse_raw_response(data)
        self.assertEqual(resp.text, "hello world")
        # chunked + gzip
        gz = gzip.compress(b"chunked and gzipped")
        chunked_gz = b"%x\r\n" % len(gz) + gz + b"\r\n0\r\n\r\n"
        data2 = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
            b"Content-Encoding: gzip\r\n\r\n" + chunked_gz
        )
        self.assertEqual(rp.parse_raw_response(data2).text, "chunked and gzipped")
        # invalid framing is left untouched
        bad = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nnot-chunked-at-all"
        self.assertEqual(rp.parse_raw_response(bad).body, b"not-chunked-at-all")

    def test_parse_raw_response_invalid(self):
        with self.assertRaises(rp.RpError):
            rp.parse_raw_response(b"GET / HTTP/1.1\r\n\r\n")
        with self.assertRaises(rp.RpError):
            rp.parse_raw_response(b"")

    def test_substitute_marker_preserves_destination(self):
        req = rp.HttpRequest(
            method="GET", target="/u/FUZZ?x=FUZZ",
            headers=[("Host", "FUZZ.example.com"), ("X-FUZZ", "v-FUZZ")],
            body=b"body-FUZZ", scheme="https", connect_host="10.0.0.1", connect_port=443,
        )
        r = rp.substitute_marker(req, "FUZZ", "admin")
        self.assertEqual(r.target, "/u/admin?x=admin")
        self.assertEqual(r.header("Host"), "admin.example.com")
        self.assertEqual(r.header("X-admin"), "v-admin")
        self.assertEqual(r.body, b"body-admin")
        # template untouched, connection destination untouched
        self.assertEqual(req.target, "/u/FUZZ?x=FUZZ")
        self.assertEqual(r.connect_host, "10.0.0.1")
        self.assertTrue(rp._template_contains(req, "FUZZ"))
        self.assertFalse(rp._template_contains(rp.substitute_marker(req, "FUZZ", "x"), "FUZZ"))

    def test_collect_payloads_combinations(self):
        class A:
            pass
        a = A()
        a.wordlist = None
        a.payload = []
        a.range = None
        tmp = tempfile.NamedTemporaryFile("wb", delete=False, suffix=".txt")
        tmp.write("\ufeffline1\n\nline two \nline3\n".encode("utf-8"))
        tmp.close()
        try:
            a.wordlist = tmp.name
            self.assertEqual(rp.collect_payloads(a), ["line1", "line two ", "line3"])
        finally:
            os.unlink(tmp.name)
        a.wordlist = None
        a.payload = ["p1", "p2"]
        a.range = "8-11"
        self.assertEqual(rp.collect_payloads(a), ["p1", "p2", "8", "9", "10", "11"])
        a.payload = []
        a.range = "009-007"
        self.assertEqual(rp.collect_payloads(a), ["009", "008", "007"])
        a.range = "001-003"
        self.assertEqual(rp.collect_payloads(a), ["001", "002", "003"])
        a.range = "-2-1"
        self.assertEqual(rp.collect_payloads(a), ["-2", "-1", "0", "1"])
        a.range = "bad"
        with self.assertRaises(rp.RpError):
            rp.collect_payloads(a)
        a.range = None
        self.assertEqual(rp.collect_payloads(a), [])

    def test_normalize_dynamic(self):
        s1 = "id=550e8400-e29b-41d4-a716-446655440000 t=2024-01-02T03:04:05.123Z h=0123456789abcdef0123 b=QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        s2 = "id=11111111-2222-3333-4444-555555555555 t=2025-12-31 23:59:59 h=fedcba9876543210ffff b=YW5vdGhlciBzZWNyZXQgdG9rZW4gdmFsdWU="
        self.assertEqual(rp.normalize_dynamic(s1), rp.normalize_dynamic(s2))
        self.assertEqual(rp.normalize_dynamic("short abc123"), "short abc123")

    def test_check_reflection(self):
        self.assertEqual(rp.check_reflection("<script>alert(1)</script>", "x <script>alert(1)</script> y", "", "", ""), "body")
        # html-escaped reflection
        payload = '"><img src=x onerror=alert(1)>'
        escaped = html.escape(payload, quote=True)
        self.assertEqual(rp.check_reflection(payload, "value='" + escaped + "'", "", "", ""), "body")
        # url-encoded reflection in a header
        payload2 = "a b&c=d"
        enc = urllib.parse.quote_plus(payload2)
        self.assertEqual(rp.check_reflection(payload2, "", "Location: /x?q=" + enc, "", ""), "hdr")
        # already in baseline -> not a reflection
        self.assertEqual(rp.check_reflection("Results", "Results for: x", "", "Results for: ", ""), "")
        self.assertEqual(rp.check_reflection("", "anything", "", "", ""), "")
        self.assertEqual(rp.check_reflection("zzz", "nope", "X: nope", "nope", "nope"), "")

    def test_json_differ_units(self):
        ignored_keys = {"csrf"}
        d = rp._JsonDiffer(lambda k: k in ignored_keys, False)
        a = {"a": 1, "b": True, "csrf": "x", "list": [1, 2, 3], "obj": {"k": "v"}, "same": [1, {"x": None}]}
        b = {"a": 1.0, "b": 1, "csrf": "y", "list": [1, 20], "obj": {"k": "v2", "new": "n"}, "same": [1, {"x": None}]}
        d.walk(a, b)
        ops = [(c.op, c.path) for c in d.changes]
        self.assertEqual(ops, [
            ("~", "$.b"),
            ("~", "$.list[1]"),
            ("-", "$.list[2]"),
            ("~", "$.obj.k"),
            ("+", "$.obj.new"),
        ])
        self.assertEqual(d.ignored, 1)  # csrf starting with same letter was also +? no: key ignored, counted
        # dynamic-only string change is skipped when requested
        d2 = rp._JsonDiffer(lambda k: False, True)
        d2.walk({"id": "550e8400-e29b-41d4-a716-446655440000"}, {"id": "11111111-2222-3333-4444-555555555555"})
        self.assertEqual(d2.changes, [])
        self.assertEqual(d2.ignored, 1)

    def test_html_text_extraction(self):
        page = (
            "<html><head><title>T</title><style>x{}</style><script>var a='<b>';</script></head>"
            "<body><h1>Hello &amp; welcome</h1><p>line   one</p><p>line<br>two</p>"
            "<input type='hidden' value='secret'><script>noise()</script></body></html>"
        )
        lines = rp.extract_text_lines(page)
        self.assertEqual(lines, ["T", "Hello & welcome", "line one", "line", "two"])
        self.assertEqual(rp.extract_text_lines("plain text\n\nsecond"), ["plain text", "second"])

    def test_similarity_ratio(self):
        self.assertEqual(rp.similarity_ratio("abc", "abc"), 1.0)
        self.assertEqual(rp.similarity_ratio("", "x"), 0.0)
        self.assertGreater(rp.similarity_ratio("hello world", "hello brave world"), 0.7)
        self.assertLess(rp.similarity_ratio("hello world", "completely different"), 0.5)
        # capped comparison still equal for identical long strings
        big = "x" * 100000
        self.assertEqual(rp.similarity_ratio(big, big), 1.0)

    def test_merge_cookies(self):
        self.assertEqual(rp._merge_cookies("a=1; b=2", ["b=3; Path=/", "c=4"]), "a=1; b=3; c=4")
        self.assertEqual(rp._merge_cookies("", ["sid=abc; HttpOnly"]), "sid=abc")
        self.assertEqual(rp._merge_cookies("a=1", []), "a=1")

    def test_build_redirect_request(self):
        req = rp.HttpRequest(
            method="POST", target="/login", body=b"a=1",
            headers=[("Host", "example.com"), ("Cookie", "sid=old"), ("Authorization", "Bearer t"),
                     ("Content-Type", "application/x-www-form-urlencoded"), ("Content-Length", "3")],
            scheme="https", connect_host="example.com", connect_port=443,
        )
        resp = rp.Response(
            status=302, reason="Found",
            headers=[("Location", "/next"), ("Set-Cookie", "sid=new; Path=/")],
            body=b"", elapsed=0.01, url="https://example.com/login",
        )
        opts = rp.NetOptions()
        n1 = rp._build_redirect_request(req, resp, "/next", opts)
        self.assertEqual(n1.method, "GET")
        self.assertEqual(n1.body, b"")
        self.assertEqual(n1.target, "/next")
        self.assertEqual(n1.header("Cookie"), "sid=new")
        self.assertIsNone(n1.header("Content-Type"))
        self.assertIsNone(n1.header("Content-Length"))
        self.assertEqual(n1.header("Authorization"), "Bearer t")

        # 307 keeps method and body
        resp307 = rp.Response(status=307, reason="Temporary Redirect", headers=[("Location", "/next")],
                              body=b"", elapsed=0.01, url="https://example.com/login")
        n2 = rp._build_redirect_request(req, resp307, "/next", opts)
        self.assertEqual(n2.method, "POST")
        self.assertEqual(n2.body, b"a=1")
        self.assertEqual(n2.header("Cookie"), "sid=old")

        # cross-origin drops credentials, absolute Location
        resp_x = rp.Response(status=302, reason="Found",
                             headers=[("Location", "http://other.test/x?y=1"), ("Set-Cookie", "sid=evil")],
                             body=b"", elapsed=0.01, url="https://example.com/login")
        n3 = rp._build_redirect_request(req, resp_x, "http://other.test/x?y=1", opts)
        self.assertEqual(n3.scheme, "http")
        self.assertEqual(n3.connect_host, "other.test")
        self.assertEqual(n3.connect_port, 80)
        self.assertEqual(n3.target, "/x?y=1")
        self.assertEqual(n3.header("Host"), "other.test")
        self.assertIsNone(n3.header("Cookie"))
        self.assertIsNone(n3.header("Authorization"))
        self.assertEqual(n3.method, "GET")

        # 303 keeps HEAD as HEAD
        head_req = req.copy()
        head_req.method = "HEAD"
        resp303 = rp.Response(status=303, reason="See Other", headers=[("Location", "/next")],
                              body=b"", elapsed=0.01, url="https://example.com/login")
        n4 = rp._build_redirect_request(head_req, resp303, "/next", opts)
        self.assertEqual(n4.method, "HEAD")

    def test_bad_redirect_location(self):
        req = rp.HttpRequest(method="GET", target="/", headers=[("Host", "h")],
                             scheme="http", connect_host="h", connect_port=80)
        resp = rp.Response(status=302, reason="Found", headers=[("Location", "ftp://x/y")],
                           body=b"", elapsed=0.0, url="http://h/")
        with self.assertRaises(rp.RequestError):
            rp._build_redirect_request(req, resp, "ftp://x/y", rp.NetOptions())


    def test_parse_status_ranges(self):
        self.assertEqual(
            rp.parse_status_ranges("200,301-302,403", "--match-status"),
            [(200, 200), (301, 302), (403, 403)],
        )
        self.assertTrue(rp.status_in_ranges(302, [(301, 302)]))
        self.assertFalse(rp.status_in_ranges(200, [(301, 302)]))
        for bad in ("", "abc", "500-400", "20", "200-30", "200,abc"):
            with self.assertRaises(rp.RpError):
                rp.parse_status_ranges(bad, "--match-status")

    def test_parse_authority_rejects_bad_values(self):
        for bad in ("http://host", "https://host:8443", "host:abc", ":8080"):
            with self.assertRaises(rp.RpError):
                rp.parse_authority(bad)

    def test_apply_template_vars(self):
        req = rp.HttpRequest(
            method="POST", target="/x?t={{tok}}",
            headers=[("Host", "h"), ("X-{{hname}}", "{{tok}}")],
            body=b"a={{tok}}&b={{tok}}", scheme="http", connect_host="h", connect_port=80,
        )
        rp.apply_template_vars(req, {"tok": "A B", "hname": "Val"}, ["sid=1"], import_cookies=True)
        self.assertEqual(req.target, "/x?t=A B")
        self.assertEqual(req.header("X-Val"), "A B")
        self.assertEqual(req.body, b"a=A B&b=A B")
        self.assertEqual(req.header("Cookie"), "sid=1")
        # existing cookies are merged, not replaced
        req2 = rp.HttpRequest(headers=[("Host", "h"), ("Cookie", "a=1")],
                              connect_host="h", connect_port=80, scheme="http")
        rp.apply_template_vars(req2, {}, ["sid=2", "a=3"], import_cookies=True)
        self.assertEqual(req2.header("Cookie"), "a=3; sid=2")
        # cookies are not imported unless asked
        req3 = rp.HttpRequest(headers=[("Host", "h")], connect_host="h", connect_port=80, scheme="http")
        rp.apply_template_vars(req3, {}, ["sid=2"], import_cookies=False)
        self.assertIsNone(req3.header("Cookie"))

    def test_serialize_request_roundtrip(self):
        req = rp.HttpRequest(
            method="POST", target="/p?x=1",
            headers=[("Host", "h"), ("Content-Length", "1"), ("X", "y")],
            body=b"abc", scheme="http", connect_host="h", connect_port=80,
        )
        raw = rp.serialize_request(req)
        parsed = rp.parse_raw_request(raw)
        self.assertEqual(parsed.method, "POST")
        self.assertEqual(parsed.target, "/p?x=1")
        self.assertEqual(parsed.body, b"abc")
        self.assertEqual(parsed.header("Content-Length"), "3")
        self.assertEqual(parsed.header("X"), "y")

    def test_reflection_ignores_generated_headers(self):
        resp = rp.Response(
            status=200, reason="OK",
            headers=[("Date", "Sat, 31 Dec 2026 23:59:31 GMT"), ("Content-Length", "31"),
                     ("Server", "x/31"), ("X-Trace", "trace-31")],
            body=b"ok", elapsed=0.0,
        )
        text = rp._headers_text(resp, rp._REFLECTION_IGNORED_HEADERS)
        self.assertNotIn("Date", text)
        self.assertNotIn("Content-Length", text)
        self.assertNotIn("Server", text)
        self.assertIn("X-Trace: trace-31", text)
        self.assertEqual(rp.check_reflection("31", "ok", text, "ok", text), "")
        self.assertEqual(rp.check_reflection("trace-31", "ok", text, "ok", ""), "hdr")

    def test_similarity_samples_tail(self):
        a = "x" * 50000 + "END_A"
        b = "x" * 50000 + "END_B"
        self.assertLess(rp.similarity_ratio(a, b), 1.0)
        self.assertEqual(rp.similarity_ratio(a, a), 1.0)
        self.assertGreater(rp.similarity_ratio(a, b), 0.9)
        # a difference outside the sampled regions still must not report 1.0
        pos = 20000
        c = "y" * pos + "A" + "y" * (100000 - pos - 1)
        d = "y" * pos + "B" + "y" * (100000 - pos - 1)
        self.assertLess(rp.similarity_ratio(c, d), 1.0)
        self.assertGreater(rp.similarity_ratio(c, d), 0.99)

    def test_json_bom_parsing(self):
        ok, obj = rp._try_parse_json('\ufeff{"a": 1}')
        self.assertTrue(ok)
        self.assertEqual(obj, {"a": 1})
        pretty = rp._pretty_json_text('\ufeff{"b": 2}')
        self.assertIsNotNone(pretty)
        self.assertEqual(json.loads(pretty), {"b": 2})
        self.assertFalse(rp._try_parse_json("not json")[0])

    def test_apply_template_vars_single_pass(self):
        req = rp.HttpRequest(
            method="POST", target="/{{a}}/{{unknown}}",
            headers=[("Host", "h"), ("X-A", "{{a}}"), ("X-B", "{{b}}")],
            body=b"{{a}}|{{b}}|{{unknown}}|\xff{{b}}",
            scheme="http", connect_host="h", connect_port=80,
        )
        rp.apply_template_vars(req, {"a": "{{b}}", "b": "X"})
        # the value of "a" looks like a placeholder but must not be expanded
        self.assertEqual(req.target, "/{{b}}/{{unknown}}")
        self.assertEqual(req.header("X-A"), "{{b}}")
        self.assertEqual(req.header("X-B"), "X")
        self.assertEqual(req.body, b"{{b}}|X|{{unknown}}|\xffX")
        # non-ASCII variable values in a binary body
        req2 = rp.HttpRequest(method="POST", target="/", headers=[("Host", "h")],
                              body=b"\x00{{who}}\xff", scheme="http",
                              connect_host="h", connect_port=80)
        rp.apply_template_vars(req2, {"who": "привет"})
        self.assertEqual(req2.body, b"\x00" + "привет".encode("utf-8") + b"\xff")

    def test_colorize_diff_lines(self):
        saved = rp._COLOR
        try:
            rp.set_color("always")
            self.assertEqual(rp._colorize_diff_line("--- A"), "\x1b[2m--- A\x1b[0m")
            self.assertEqual(rp._colorize_diff_line("+++ B"), "\x1b[2m+++ B\x1b[0m")
            # content lines that merely start with ++ / -- keep their add/del colour
            self.assertTrue(rp._colorize_diff_line("+++plus").startswith("\x1b[32m"))
            self.assertTrue(rp._colorize_diff_line("---minus").startswith("\x1b[31m"))
        finally:
            rp._COLOR = saved


class TestCli(unittest.TestCase):
    def test_version(self):
        res = run_rp("--version")
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.decode().strip(), "rp " + rp.VERSION)

    def test_help_main_and_subcommands(self):
        res = run_rp("--help")
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        out = res.stdout.decode()
        for needle in ("usage: rp", "send", "diff", "fuzz", "--version", "exit codes",
                       "pre-request variables", "markers"):
            self.assertIn(needle, out)
        checks = {
            "send": ("--pre", "--var", "--pre-cookies", "--proxy", "--cafile",
                     "--connect-to", "--follow", "examples:", "input:"),
            "diff": ("--mode", "--ignore-dynamic", "--ignore-key", "--json",
                     "--all-headers", "examples:", "inputs:"),
            "fuzz": ("--range", "--marker", "--baseline", "--match-status",
                     "--filter-status", "--match-regex", "--filter-regex",
                     "--save-requests", "--fail-on-interesting", "--dry-run",
                     "--progress", "--json", "--csv", "examples:", "marker:",
                     "exit codes:"),
        }
        for cmd, needles in checks.items():
            res = run_rp(cmd, "--help")
            self.assertEqual(res.returncode, 0, res.stderr.decode())
            out = res.stdout.decode()
            self.assertIn("usage: rp " + cmd, out)
            for needle in needles:
                self.assertIn(needle, out, "%s --help is missing %r" % (cmd, needle))

    def test_no_command_shows_help_and_exit_code_2(self):
        res = run_rp()
        self.assertEqual(res.returncode, 2)
        self.assertIn("usage: rp", res.stdout.decode())

    def test_unknown_command_exit_code_2(self):
        res = run_rp("nope")
        self.assertEqual(res.returncode, 2)


# --------------------------------------------------------------------------
# Integration base
# --------------------------------------------------------------------------


class TestHTTPServer(ThreadingHTTPServer):
    # the default listen backlog (5) drops SYNs when 8+ workers connect at once,
    # causing ~1s retransmit hits that look like slow responses
    request_queue_size = 128
    daemon_threads = True


class ServerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = TestHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.tmp = tempfile.mkdtemp(prefix="rp-test-")

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def url(self, path):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    @property
    def host(self):
        return "127.0.0.1:%d" % self.port

    def write(self, name, data):
        path = os.path.join(self.tmp, name)
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(path, mode) as f:
            f.write(data)
        return path

    def write_req(self, name, method, target, headers=None, body=None, host=None, add_cl=True):
        data = raw_request(method, target, host or self.host, headers=headers, body=body, add_cl=add_cl)
        return self.write(name, data)

    def assertExit(self, res, code):
        if res.returncode != code:
            self.fail(
                "expected exit %d, got %d\nSTDOUT:\n%s\nSTDERR:\n%s"
                % (code, res.returncode, res.stdout.decode("utf-8", "replace"),
                   res.stderr.decode("utf-8", "replace"))
            )

    def assertInOut(self, res, needle):
        out = res.stdout.decode("utf-8", "replace")
        self.assertIn(needle, out, "missing %r in output:\n%s" % (needle, out))

    def assertNotInOut(self, res, needle):
        out = res.stdout.decode("utf-8", "replace")
        self.assertNotIn(needle, out, "unexpected %r in output:\n%s" % (needle, out))


# --------------------------------------------------------------------------
# send
# --------------------------------------------------------------------------


class TestSend(ServerTestCase):
    def test_send_url_basic(self):
        res = run_rp("send", self.url("/hello"))
        self.assertExit(res, 0)
        self.assertInOut(res, "HTTP/1.1 200 OK")
        self.assertInOut(res, "hello world")
        self.assertInOut(res, "Content-Type: text/plain")

    def test_send_headers_only_and_body_only(self):
        res = run_rp("send", self.url("/hello"), "--headers-only")
        self.assertExit(res, 0)
        self.assertInOut(res, "HTTP/1.1 200 OK")
        self.assertNotInOut(res, "hello world")
        res = run_rp("send", self.url("/hello"), "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout.decode(), "hello world\n")

    def test_send_pretty_json_with_bom(self):
        res = run_rp("send", self.url("/api/bom"), "--pretty", "--body-only")
        self.assertExit(res, 0)
        text = res.stdout.decode("utf-8")
        self.assertIn('\n  "bom": true', text)
        self.assertEqual(json.loads(text), {"bom": True, "x": 1})

    def test_send_pretty_json(self):
        res = run_rp("send", self.url("/api/user/1"), "--pretty", "--body-only")
        self.assertExit(res, 0)
        text = res.stdout.decode()
        self.assertIn('\n  "name": "alice"', text)
        self.assertEqual(json.loads(text)["email"], "alice@example.com")
        # invalid JSON stays as is
        res = run_rp("send", self.url("/hello"), "--pretty", "--body-only")
        self.assertEqual(res.stdout.decode(), "hello world\n")

    def test_send_raw_file_with_overrides(self):
        req = self.write_req(
            "login.req", "POST", "/login",
            headers=[("Content-Type", "application/x-www-form-urlencoded"),
                     ("X-Custom", "old"), ("X-Remove", "1")],
            body="user=old&pass=old",
        )
        res = run_rp("send", req, "--scheme", "http",
                     "-d", "user=new&pass=new", "-H", "X-Custom: new",
                     "--rm-header", "X-Remove", "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["method"], "POST")
        self.assertEqual(obj["body"], "user=new&pass=new")
        self.assertEqual(obj["length"], len("user=new&pass=new"))
        self.assertEqual(obj["content_type"], "application/x-www-form-urlencoded")
        self.assertEqual(obj["x_custom"], "new")

    def test_send_data_switches_get_to_post_and_method_override(self):
        req = self.write_req("get.req", "GET", "/login")
        res = run_rp("send", req, "--scheme", "http", "-d", "a=1", "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["method"], "POST")
        self.assertEqual(obj["body"], "a=1")
        res = run_rp("send", req, "--scheme", "http", "-d", "a=1", "-X", "PUT", "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["method"], "PUT")
        self.assertEqual(obj["body"], "a=1")
        self.assertEqual(obj["length"], 3)

    def test_send_raw_absolute_url_infers_http(self):
        data = ("GET %s HTTP/1.1\r\nHost: ignored\r\n\r\n" % self.url("/hello")).encode()
        req = self.write("abs.req", data)
        res = run_rp("send", req, "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout.decode(), "hello world\n")

    def test_send_stdin(self):
        data = raw_request("GET", "/echo?x=1", self.host, headers=[("X-Test", "stdin")])
        res = run_rp("send", "-", "--scheme", "http", "--body-only", input_bytes=data)
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["headers"]["x-test"], "stdin")
        self.assertEqual(obj["query"], "x=1")

    def test_send_path_and_method_overrides(self):
        req = self.write_req("hello.req", "GET", "/hello")
        res = run_rp("send", req, "--scheme", "http", "-X", "POST", "--path", "/echo?a=b",
                     "-d", "body1", "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["method"], "POST")
        self.assertEqual(obj["path"], "/echo")
        self.assertEqual(obj["query"], "a=b")
        self.assertEqual(obj["body"], "body1")

    def test_send_host_and_connect_to(self):
        req = self.write_req("echo.req", "GET", "/echo", host="original.test")
        # --host changes both destination and Host header
        res = run_rp("send", req, "--scheme", "http", "--host", self.host, "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["headers"]["host"], self.host)
        # -H Host also updates destination
        res = run_rp("send", req, "--scheme", "http", "-H", "Host: " + self.host, "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(json.loads(res.stdout.decode())["headers"]["host"], self.host)
        # --connect-to keeps Host header, only moves the connection
        req2 = self.write_req("echo2.req", "GET", "/echo", host="virtual.test")
        res = run_rp("send", req2, "--scheme", "http", "--connect-to", self.host, "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["headers"]["host"], "virtual.test")

    def test_send_cookie_override(self):
        req = self.write_req("echo.req", "GET", "/echo", headers=[("Cookie", "a=1")])
        res = run_rp("send", req, "--scheme", "http", "--cookie", "sid=xyz", "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(json.loads(res.stdout.decode())["headers"]["cookie"], "sid=xyz")

    def test_send_gzip_decoded(self):
        req = self.write_req("gzip.req", "GET", "/gzip", headers=[("Accept-Encoding", "gzip")])
        res = run_rp("send", req, "--scheme", "http")
        self.assertExit(res, 0)
        self.assertInOut(res, "Content-Encoding: gzip")
        self.assertInOut(res, '"gzipped": true')
        self.assertInOut(res, "compressed hello")

    def test_send_accept_encoding_tokens(self):
        req = self.write_req("enc.req", "GET", "/enc", headers=[("Accept-Encoding", "gzip, br, zstd")])
        res = run_rp("send", req, "--scheme", "http", "--body-only")
        self.assertExit(res, 0)
        expected = "gzip, br" if rp._brotli is not None else "gzip"
        self.assertEqual(json.loads(res.stdout.decode())["accept_encoding"], expected)

    def test_send_brotli_decoded_when_available(self):
        if rp._brotli is None:
            self.skipTest("brotli module is not installed")
        req = self.write_req("br.req", "GET", "/brotli", headers=[("Accept-Encoding", "br")])
        res = run_rp("send", req, "--scheme", "http")
        self.assertExit(res, 0)
        self.assertInOut(res, "Content-Encoding: br")
        self.assertInOut(res, '"brotli": true')
        self.assertInOut(res, "decoded hello")

    def test_send_redirects_and_cookies(self):
        res = run_rp("send", self.url("/redirect"))
        self.assertExit(res, 0)
        self.assertInOut(res, "HTTP/1.1 302 Found")
        self.assertInOut(res, "Location: /hello")
        res = run_rp("send", self.url("/redirect"), "--follow")
        self.assertExit(res, 0)
        self.assertInOut(res, "HTTP/1.1 200 OK")
        self.assertInOut(res, "hello world")

        res = run_rp("send", self.url("/redir-cookie"), "--follow", "--body-only")
        self.assertExit(res, 0)
        self.assertInOut(res, "cookie=sid=abc123")

        # limit to 0 redirects
        res = run_rp("send", self.url("/redirect"), "--follow", "--max-redirects", "0")
        self.assertExit(res, 0)
        self.assertInOut(res, "HTTP/1.1 302 Found")
        self.assertIn("maximum redirects reached", res.stderr.decode())

    def test_send_save_meta_and_quiet(self):
        out_file = os.path.join(self.tmp, "saved.resp")
        res = run_rp("send", self.url("/hello"), "-o", out_file, "-q", "--meta")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout, b"")
        self.assertIn("200 OK", res.stderr.decode())
        self.assertIn("ms", res.stderr.decode())
        with open(out_file, "rb") as f:
            saved = f.read()
        self.assertTrue(saved.startswith(b"HTTP/1.1 200 OK\r\n"))
        parsed = rp.parse_raw_response(saved)
        self.assertEqual(parsed.text, "hello world\n")

    def test_send_save_gzip_adjusts_headers(self):
        out_file = os.path.join(self.tmp, "saved_gzip.resp")
        res = run_rp("send", self.url("/gzip"), "-o", out_file, "-q")
        self.assertExit(res, 0)
        with open(out_file, "rb") as f:
            saved = f.read()
        head = saved.split(b"\r\n\r\n", 1)[0]
        self.assertNotIn(b"Content-Encoding", head)
        parsed = rp.parse_raw_response(saved)
        self.assertIn("compressed hello", parsed.text)

    def test_send_binary(self):
        out_file = os.path.join(self.tmp, "bin.resp")
        res = run_rp("send", self.url("/binary"), "-o", out_file)
        self.assertExit(res, 0)
        self.assertInOut(res, "[binary body: 11 bytes")
        with open(out_file, "rb") as f:
            saved = f.read()
        parsed = rp.parse_raw_response(saved)
        self.assertEqual(parsed.body, bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0x02]))

    def test_send_utf8_charset(self):
        res = run_rp("send", self.url("/utf8"), "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout.decode("utf-8"), "Привет, мир!\n")

    def test_send_http2_pseudo_request(self):
        req = self.write(
            "h2.req",
            (":method: GET\n:path: /hello\n:authority: %s\n:scheme: http\n\n" % self.host).encode(),
        )
        res = run_rp("send", req, "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout.decode(), "hello world\n")

    def test_send_color_always(self):
        res = run_rp("send", self.url("/hello"), "--color", "always")
        self.assertExit(res, 0)
        self.assertIn(b"\x1b[", res.stdout)

    def test_send_errors(self):
        res = run_rp("send", self.url("/delay?ms=400"), "--timeout", "0.05")
        self.assertExit(res, 1)
        self.assertIn("timed out", res.stderr.decode())
        # connection refused: grab a port and close it
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]
        s.close()
        res = run_rp("send", "http://127.0.0.1:%d/" % free_port, "--timeout", "2")
        self.assertExit(res, 1)
        self.assertTrue(res.stderr.decode().strip())
        # usage / input errors -> exit 2
        res = run_rp("send", self.url("/hello"), "-H", "NoColonHere")
        self.assertExit(res, 2)
        res = run_rp("send", os.path.join(self.tmp, "does-not-exist.req"))
        self.assertExit(res, 2)
        res = run_rp("send", "127.0.0.1:%d/hello" % self.port)
        self.assertExit(res, 2)

    def test_send_307_keeps_method_and_body_303_switches_to_get(self):
        req = self.write_req("redir307.req", "POST", "/redir-307",
                             headers=[("Content-Type", "application/x-www-form-urlencoded")],
                             body="a=1&b=2")
        res = run_rp("send", req, "--scheme", "http", "--follow", "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["method"], "POST")
        self.assertEqual(obj["body"], "a=1&b=2")
        self.assertEqual(obj["path"], "/echo")

        req = self.write_req("redir303.req", "POST", "/redir-303",
                             headers=[("Content-Type", "application/x-www-form-urlencoded")],
                             body="a=1")
        res = run_rp("send", req, "--scheme", "http", "--follow", "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["method"], "GET")
        self.assertEqual(obj["body"], "")
        self.assertEqual(obj["path"], "/echo")

    def test_send_redirect_loop_detected(self):
        res = run_rp("send", self.url("/loop"), "--follow")
        self.assertExit(res, 0)
        self.assertInOut(res, "HTTP/1.1 302 Found")
        self.assertIn("redirect loop detected", res.stderr.decode())

    def test_send_reports_brotli_note_or_decodes(self):
        # not needed if brotli missing; just make sure /gzip note is never printed
        res = run_rp("send", self.url("/gzip"))
        self.assertExit(res, 0)
        self.assertNotIn("note:", res.stderr.decode())


# --------------------------------------------------------------------------
# pre-request variables (--pre / --var / --pre-cookies)
# --------------------------------------------------------------------------


class TestPreRequest(ServerTestCase):
    def pre_file(self, name="pre.req", target="/pre-token"):
        return self.write_req(name, "GET", target)

    def test_pre_vars_and_cookies_are_applied(self):
        pre = self.pre_file()
        main = self.write_req(
            "pre_main.req", "GET", "/echo",
            headers=[("X-Token", "{{csrf}}"), ("Cookie", "main=1")],
        )
        res = run_rp("send", main, "--scheme", "http", "--pre", pre,
                     "--var", 'csrf=name="csrf" value="([^"]+)"',
                     "--pre-cookies", "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["headers"]["x-token"], "tok_ABC123")
        self.assertEqual(obj["headers"]["cookie"], "main=1; pre_sid=pre123")

    def test_pre_ignores_main_request_overrides_but_uses_scheme(self):
        pre = self.pre_file()
        main = self.write_req("pre_main2.req", "GET", "/echo",
                              headers=[("X-Token", "{{csrf}}")])
        res = run_rp("send", main, "--scheme", "http", "--pre", pre,
                     "--var", 'csrf=name="csrf" value="([^"]+)"',
                     "--path", "/echo?from=main", "-d", "x=1", "-H", "X-Main: 1",
                     "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["method"], "POST")
        self.assertEqual(obj["path"], "/echo")
        self.assertEqual(obj["query"], "from=main")
        self.assertEqual(obj["body"], "x=1")
        self.assertEqual(obj["headers"]["x-token"], "tok_ABC123")
        self.assertEqual(obj["headers"]["x-main"], "1")

    def test_pre_url_follow_imports_redirect_cookie(self):
        main = self.write_req("pre_url_main.req", "GET", "/echo")
        res = run_rp("send", main, "--scheme", "http", "--pre", self.url("/redir-cookie"),
                     "--follow", "--pre-cookies", "--body-only")
        self.assertExit(res, 0)
        obj = json.loads(res.stdout.decode())
        self.assertEqual(obj["headers"]["cookie"], "sid=abc123")

    def test_pre_var_group_zero(self):
        pre = self.pre_file()
        main = self.write_req("pre_g0.req", "GET", "/echo", headers=[("X-Token", "{{csrf}}")])
        res = run_rp("send", main, "--scheme", "http", "--pre", pre,
                     "--var", "csrf=tok_[A-Za-z0-9]+", "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(json.loads(res.stdout.decode())["headers"]["x-token"], "tok_ABC123")

    def test_pre_var_from_anchored_header_line(self):
        pre = self.pre_file()
        main = self.write_req("pre_hdr.req", "GET", "/echo", headers=[("X-Sid", "{{sid}}")])
        res = run_rp("send", main, "--scheme", "http", "--pre", pre,
                     "--var", "sid=^Set-Cookie: pre_sid=([^;]+)", "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(json.loads(res.stdout.decode())["headers"]["x-sid"], "pre123")

    def test_pre_diff(self):
        req_a = self.write_req("pre_diff_a.req", "GET", "/echo",
                               headers=[("X-Token", "{{csrf}}")])
        req_b = self.write_req("pre_diff_b.req", "GET", "/echo",
                               headers=[("X-Token", "tok_ABC123")])
        pre = self.pre_file()
        res = run_rp("diff", req_a, req_b, "--scheme", "http")
        self.assertExit(res, 1)
        res = run_rp("diff", req_a, req_b, "--scheme", "http", "--pre", pre,
                     "--var", 'csrf=name="csrf" value="([^"]+)"')
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")

    def test_pre_fuzz(self):
        pre = self.pre_file()
        template = self.write_req("pre_fuzz.req", "GET", "/echo?q=FUZZ",
                                  headers=[("X-Token", "{{csrf}}")])
        save_dir = os.path.join(self.tmp, "pre_fuzz_out")
        res = run_rp("fuzz", template, "--scheme", "http", "--pre", pre,
                     "--var", 'csrf=name="csrf" value="([^"]+)"',
                     "--range", "1-2", "--save-dir", save_dir, "--save-all", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual(doc["summary"]["total"], 2)
        for r in doc["results"]:
            self.assertTrue(r["saved"])
            with open(r["saved"], "rb") as f:
                obj = json.loads(rp.parse_raw_response(f.read()).text)
            self.assertEqual(obj["headers"]["x-token"], "tok_ABC123")

    def test_pre_fuzz_token_containing_marker_is_not_rewritten(self):
        pre = self.write_req("pre_marker.req", "GET", "/pre-token?t=tok_FUZZ_X")
        template = self.write_req("pre_marker_fuzz.req", "GET", "/echo?q=FUZZ",
                                  headers=[("X-Token", "{{csrf}}")])
        save_dir = os.path.join(self.tmp, "pre_marker_out")
        res = run_rp("fuzz", template, "--scheme", "http", "--pre", pre,
                     "--var", 'csrf=value="([^"]+)"',
                     "-p", "admin", "--save-dir", save_dir, "--save-all", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertTrue(doc["results"][0]["saved"])
        with open(doc["results"][0]["saved"], "rb") as f:
            obj = json.loads(rp.parse_raw_response(f.read()).text)
        self.assertEqual(obj["headers"]["x-token"], "tok_FUZZ_X")
        self.assertEqual(obj["query"], "q=admin")

    def test_pre_errors(self):
        pre = self.pre_file()
        main = self.write_req("pre_err.req", "GET", "/echo")
        res = run_rp("send", main, "--scheme", "http", "--var", "x=abc")
        self.assertExit(res, 2)
        self.assertIn("requires --pre", res.stderr.decode())
        res = run_rp("send", main, "--scheme", "http", "--pre", pre,
                     "--var", "x=ZZZ([0-9]+)")
        self.assertExit(res, 2)
        self.assertIn("not found", res.stderr.decode())
        res = run_rp("send", main, "--scheme", "http", "--pre", pre,
                     "--var", "1x=abc")
        self.assertExit(res, 2)
        res = run_rp("send", main, "--scheme", "http", "--pre", pre,
                     "--var", "x=([")
        self.assertExit(res, 2)
        self.assertIn("invalid --var regex", res.stderr.decode())
        res = run_rp("send", main, "--scheme", "http", "--pre-cookies")
        self.assertExit(res, 2)
        self.assertIn("requires --pre", res.stderr.decode())
        # --var is validated before any network I/O
        res = run_rp("send", main, "--pre", "http://127.0.0.1:1/login", "--var", "x=([")
        self.assertExit(res, 2)
        self.assertIn("invalid --var regex", res.stderr.decode())
        res = run_rp("fuzz", "http://127.0.0.1:1/echo?q=FUZZ", "--range", "1-2",
                     "--dry-run", "--pre", pre, "--var", "x=([")
        self.assertExit(res, 2)
        self.assertIn("invalid --var regex", res.stderr.decode())
        res = run_rp("send", main, "--scheme", "http", "--pre",
                     os.path.join(self.tmp, "nope.req"))
        self.assertExit(res, 2)
        # network failure in the pre-request -> exit 1
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        res = run_rp("send", main, "--pre", "http://127.0.0.1:%d/login" % port, "--timeout", "2")
        self.assertExit(res, 1)
        self.assertIn("pre-request failed", res.stderr.decode())

    def test_pre_stdin_conflicts(self):
        data = raw_request("GET", "/hello", self.host)
        res = run_rp("send", "-", "--scheme", "http", "--pre", "-", input_bytes=data)
        self.assertExit(res, 2)
        self.assertIn("stdin", res.stderr.decode())


# --------------------------------------------------------------------------
# diff
# --------------------------------------------------------------------------


class TestDiff(ServerTestCase):
    def resp_file(self, name, body, status="200 OK", headers=None, ctype="text/plain"):
        hdrs = [("Content-Type", ctype), ("Content-Length", str(len(body.encode("utf-8"))))]
        hdrs += headers or []
        text = "HTTP/1.1 %s\r\n" % status + "".join("%s: %s\r\n" % kv for kv in hdrs) + "\r\n" + body
        return self.write(name, text)

    def test_diff_json_requests(self):
        res = run_rp("diff", self.url("/api/user/1"), self.url("/api/user/2"))
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("DIFFERENT", out)
        self.assertIn("JSON", out)
        self.assertIn("$.name", out)
        self.assertIn('"alice" -> "bob"', out)
        self.assertIn("$.email", out)
        self.assertIn("+ $.debug: {", out)
        self.assertIn("added", out)

    def test_diff_identical_urls(self):
        res = run_rp("diff", self.url("/hello"), self.url("/hello"))
        self.assertExit(res, 0)
        out = res.stdout.decode()
        self.assertIn("IDENTICAL", out)
        self.assertIn("no differences", out)
        self.assertNotIn("Date", out)
        # URL was sent with the HEAD-like display
        self.assertIn("GET http://127.0.0.1:%d/hello" % self.port, out)

    def test_diff_status_difference(self):
        res = run_rp("diff", self.url("/hello"), self.url("/missing"))
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("200 OK -> 404 Not Found", out)
        self.assertIn("status", out)

    def test_diff_html_visible_text(self):
        res = run_rp("diff", self.url("/html?user=alice"), self.url("/html?user=bob"))
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("HTML (visible text)", out)
        self.assertIn("-Profile of alice", out)
        self.assertIn("+Profile of bob", out)
        self.assertNotIn("csrf", out.lower())
        self.assertNotIn("console.log", out)

    def test_diff_html_markup_only_and_ignore_dynamic(self):
        # csrf token is random 32-hex on every request; visible text is identical
        res = run_rp("diff", self.url("/html?user=alice"), self.url("/html?user=alice"))
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("visible text unchanged", out)
        self.assertIn("markup differs", out)
        self.assertIn("raw markup diff", out)
        # with --ignore-dynamic the 32-hex csrf tokens are normalized -> identical
        res = run_rp("diff", self.url("/html?user=alice"), self.url("/html?user=alice"), "--ignore-dynamic")
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")

    def test_diff_json_dynamic_and_ignore_key(self):
        res = run_rp("diff", self.url("/api/rand"), self.url("/api/rand"))
        self.assertExit(res, 1)
        res = run_rp("diff", self.url("/api/rand"), self.url("/api/rand"), "--ignore-dynamic")
        self.assertExit(res, 0)
        out = res.stdout.decode()
        self.assertIn("IDENTICAL", out)
        self.assertIn("skipped", out)
        res = run_rp("diff", self.url("/api/rand"), self.url("/api/rand"),
                     "--ignore-key", "request_id", "--ignore-key", "ts")
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")
        # only one ignored key is not enough: ts or request_id still differ
        res = run_rp("diff", self.url("/api/rand"), self.url("/api/rand"), "--ignore-key", "request_id")
        self.assertExit(res, 1)

    def test_diff_html_mode_forced_on_text(self):
        a = self.resp_file("a.html", "<html><body><p>Hello <b>world</b></p></body></html>", ctype="text/plain")
        b = self.resp_file("b.html", "<html><body><p>Hello <b>there</b></p></body></html>", ctype="text/plain")
        res = run_rp("diff", a, b, "--mode", "html")
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("-Hello world", out)
        self.assertIn("+Hello there", out)

    def test_diff_json_arrays_types_and_formatting(self):
        a = self.resp_file("a.json", '{"items":[1,2,3],"flag":true,"n":1,"nested":{"a":[{"x":1}]}}', ctype="application/json")
        b = self.resp_file("b.json", '{\n  "n": 1.0,\n  "flag": 1,\n  "items": [1, 20],\n  "nested": {"a": [{"x": 2}], "b": "new"}\n}', ctype="application/json")
        res = run_rp("diff", a, b)
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("~ $.flag: true -> 1", out)
        self.assertIn("~ $.items[1]: 2 -> 20", out)
        self.assertIn("- $.items[2]: 3", out)
        self.assertIn("~ $.nested.a[0].x: 1 -> 2", out)
        self.assertIn('+ $.nested.b: "new"', out)
        self.assertNotIn("$.n: 1", out)  # 1 == 1.0, no change
        # formatting-only differences are semantically identical
        c = self.resp_file("c.json", '{ "b": 2, "a": [1, 2] }', ctype="application/json")
        d = self.resp_file("d.json", '{"a":[1,2],"b":2}', ctype="application/json")
        res = run_rp("diff", c, d)
        self.assertExit(res, 0)
        self.assertInOut(res, "raw bytes differ only in formatting")

    def test_diff_forced_json_error(self):
        a = self.resp_file("t1.txt", "hello")
        b = self.resp_file("t2.txt", "world")
        res = run_rp("diff", a, b, "--mode", "json")
        self.assertExit(res, 2)
        self.assertIn("not valid JSON", res.stderr.decode())

    def test_diff_text_unified_context_and_limits(self):
        a = self.resp_file("t1.txt", "line1\nline2\nline3\nline4\nline5\nline6\nline7\n")
        b = self.resp_file("t2.txt", "line1\nline2\nline3\nCHANGED4\nline5\nline6\nline7\n")
        res = run_rp("diff", a, b)
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("--- A", out)
        self.assertIn("+++ B", out)
        self.assertIn("@@", out)
        self.assertIn("-line4", out)
        self.assertIn("+CHANGED4", out)
        self.assertIn(" line2", out)  # context line
        res = run_rp("diff", a, b, "--context", "0")
        self.assertExit(res, 1)
        out0 = res.stdout.decode()
        self.assertNotIn(" line2", out0)
        self.assertIn("line4", out0)

        # max-lines suppresses output
        a2 = self.resp_file("t3.txt", "\n".join("old %d" % i for i in range(30)))
        b2 = self.resp_file("t4.txt", "\n".join("new %d" % i for i in range(30)))
        res = run_rp("diff", a2, b2, "--max-lines", "4", "--context", "0")
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("more diff lines suppressed", out)
        # line-width truncates long lines
        a3 = self.resp_file("long1.txt", "A" * 100)
        b3 = self.resp_file("long2.txt", "B" * 100)
        res = run_rp("diff", a3, b3, "--line-width", "20")
        self.assertExit(res, 1)
        self.assertIn("[+81 chars]", res.stdout.decode())

    def test_diff_added_lines_starting_with_plus_or_minus_keep_colour(self):
        a = self.resp_file("plus_a.txt", "start\n--minus\nend\n")
        b = self.resp_file("plus_b.txt", "start\n++plus\nend\n", )
        res = run_rp("diff", a, b, "--color", "always")
        self.assertExit(res, 1)
        out = res.stdout.decode()
        # file headers are dim; real added/removed content stays green/red
        self.assertIn("\x1b[2m--- A\x1b[0m", out)
        self.assertIn("\x1b[32m+++plus\x1b[0m", out)
        self.assertIn("\x1b[31m---minus\x1b[0m", out)

    def test_diff_text_trailing_newline_only(self):
        a = self.resp_file("n1.txt", "same")
        b = self.resp_file("n2.txt", "same\n")
        res = run_rp("diff", a, b, "--mode", "text")
        self.assertExit(res, 1)
        self.assertInOut(res, "line endings")

    def test_diff_text_ignore_dynamic(self):
        a = self.resp_file("d1.txt", "request 550e8400-e29b-41d4-a716-446655440000 done\n")
        b = self.resp_file("d2.txt", "request 11111111-2222-3333-4444-555555555555 done\n")
        res = run_rp("diff", a, b)
        self.assertExit(res, 1)
        res = run_rp("diff", a, b, "--ignore-dynamic")
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")

    def test_diff_headers_and_all_headers(self):
        a = self.resp_file("h1.txt", "ok", headers=[("Date", "Mon, 01 Jan 2024 00:00:00 GMT"), ("X-Role", "user")])
        b = self.resp_file("h2.txt", "ok", headers=[("Date", "Tue, 02 Jan 2024 00:00:00 GMT"), ("X-Role", "admin")])
        res = run_rp("diff", a, b)
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("~ X-Role: user -> admin", out)
        self.assertNotIn("Date", out)
        res = run_rp("diff", a, b, "--all-headers")
        self.assertExit(res, 1)
        self.assertIn("Date", res.stdout.decode())
        self.assertIn("X-Role", res.stdout.decode())
        res = run_rp("diff", a, b, "--ignore-header", "X-Role")
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")
        # header only differs in one side
        c = self.resp_file("h3.txt", "ok", headers=[("X-Only-A", "1")])
        res = run_rp("diff", c, b)
        self.assertExit(res, 1)
        self.assertIn("- X-Only-A: 1", res.stdout.decode())
        self.assertIn("+ X-Role: admin", res.stdout.decode())
        # transport headers do not create noise after body decoding
        enc = self.resp_file("enc.txt", "ok", headers=[("Content-Encoding", "identity")])
        plain = self.resp_file("plain.txt", "ok")
        res = run_rp("diff", enc, plain)
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")
        res = run_rp("diff", enc, plain, "--all-headers")
        self.assertExit(res, 1)
        self.assertIn("Content-Encoding", res.stdout.decode())

    def test_diff_live_header_difference(self):
        req_a = self.write_req("role_a.req", "GET", "/role", headers=[("X-Role", "user")])
        req_b = self.write_req("role_b.req", "GET", "/role", headers=[("X-Role", "admin")])
        res = run_rp("diff", req_a, req_b, "--scheme", "http")
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("~ X-Role: user -> admin", out)
        self.assertIn("req", out)
        self.assertIn("1 header(s)", out)

    def test_diff_binary(self):
        a = self.write("bin1.resp", format_response_raw_status(200, b"\x89PNG\r\n\x1a\n\x00\x01"))
        b = self.write("bin2.resp", format_response_raw_status(200, b"\x89PNG\r\n\x1a\n\x00\x02"))
        res = run_rp("diff", a, b)
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("binary", out)
        self.assertIn("sha256", out)
        res = run_rp("diff", a, a)
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")

    def test_diff_saved_responses_roundtrip_and_mixed(self):
        saved_a = os.path.join(self.tmp, "rt_a.resp")
        saved_b = os.path.join(self.tmp, "rt_b.resp")
        self.assertExit(run_rp("send", self.url("/hello"), "-o", saved_a, "-q"), 0)
        self.assertExit(run_rp("send", self.url("/hello"), "-o", saved_b, "-q"), 0)
        res = run_rp("diff", saved_a, saved_b)
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")
        # mixed: saved response vs live URL
        res = run_rp("diff", saved_a, self.url("/hello"))
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")
        # modify saved copy (same length) -> text diff
        with open(saved_b, "rb") as f:
            data = f.read().replace(b"hello world", b"hello there")
        saved_c = self.write("rt_c.resp", data)
        res = run_rp("diff", saved_a, saved_c)
        self.assertExit(res, 1)
        out = res.stdout.decode()
        self.assertIn("-hello world", out)
        self.assertIn("+hello there", out)

    def test_diff_stdin_and_invalid_inputs(self):
        live = run_rp("send", self.url("/hello"), "-q", "-o", os.path.join(self.tmp, "stdin_src.resp"))
        self.assertExit(live, 0)
        with open(os.path.join(self.tmp, "stdin_src.resp"), "rb") as f:
            saved = f.read()
        res = run_rp("diff", "-", self.url("/hello"), input_bytes=saved)
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")
        res = run_rp("diff", "-", "-", input_bytes=saved)
        self.assertExit(res, 2)
        junk = self.write("junk.txt", "just some text\n")
        res = run_rp("diff", junk, self.url("/hello"))
        self.assertExit(res, 2)
        res = run_rp("diff", os.path.join(self.tmp, "nope.txt"), self.url("/hello"))
        self.assertExit(res, 2)
        res = run_rp("diff", self.url("/hello"), self.url("/hello"), "--ignore-key", "([")
        self.assertExit(res, 2)

    def test_diff_network_failure(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        res = run_rp("diff", "http://127.0.0.1:%d/a" % port, "http://127.0.0.1:%d/b" % port, "--timeout", "2")
        self.assertExit(res, 1)
        self.assertIn("error", res.stderr.decode())


    def test_diff_json_stdout(self):
        res = run_rp("diff", self.url("/api/user/1"), self.url("/api/user/2"), "--json", "-")
        self.assertExit(res, 1)
        raw = res.stdout.decode()
        self.assertTrue(raw.lstrip().startswith("{"))
        doc = json.loads(raw)
        self.assertEqual(doc["tool"], "rp")
        self.assertEqual(doc["mode"], "diff")
        self.assertTrue(doc["different"])
        self.assertEqual(doc["exit_code"], 1)
        self.assertEqual(doc["a"]["status"], 200)
        self.assertEqual(doc["a"]["request"]["method"], "GET")
        self.assertIn("/api/user/1", doc["a"]["request"]["url"])
        self.assertIn("/api/user/2", doc["b"]["request"]["url"])
        self.assertTrue(doc["a"]["headers"])
        self.assertFalse(doc["status"]["different"])
        self.assertFalse(doc["headers"]["different"])
        self.assertEqual(doc["headers"]["changes"], [])
        self.assertEqual(doc["body"]["mode"], "json")
        self.assertTrue(doc["body"]["different"])
        self.assertLess(doc["body"]["similarity"], 1.0)
        changes = {c["path"]: c for c in doc["body"]["changes"]}
        self.assertEqual(
            changes["$.name"], {"op": "~", "path": "$.name", "a": "alice", "b": "bob"}
        )
        self.assertEqual(changes["$.debug"]["op"], "+")
        self.assertEqual(changes["$.debug"]["b"], {"token": "a1b2c3d4e5f60718"})

    def test_diff_json_file_and_identical(self):
        jf = os.path.join(self.tmp, "diff_out.json")
        res = run_rp("diff", self.url("/hello"), self.url("/hello"), "--json", jf)
        self.assertExit(res, 0)
        self.assertInOut(res, "IDENTICAL")
        with open(jf, encoding="utf-8") as f:
            doc = json.load(f)
        self.assertFalse(doc["different"])
        self.assertEqual(doc["exit_code"], 0)
        self.assertEqual(doc["body"]["mode"], "text")
        self.assertFalse(doc["body"]["different"])
        self.assertNotIn("changes", doc["body"])
        self.assertEqual(doc["a"]["request"]["url"], self.url("/hello"))

    def test_diff_json_html_and_text(self):
        res = run_rp("diff", self.url("/html?user=alice"), self.url("/html?user=bob"), "--json", "-")
        self.assertExit(res, 1)
        doc = json.loads(res.stdout.decode())
        self.assertEqual(doc["body"]["mode"], "html")
        self.assertFalse(doc["body"]["meta"]["visible_text_equal"])
        self.assertTrue(doc["body"]["meta"]["markup_different"])
        self.assertIn("-Profile of alice", doc["body"]["diff"])
        self.assertIn("+Profile of bob", doc["body"]["diff"])
        self.assertNotIn("changes", doc["body"])
        # text mode includes plain unified diff lines
        a = self.resp_file("j1.txt", "one\ntwo\n")
        b = self.resp_file("j2.txt", "one\nTWO\n")
        res = run_rp("diff", a, b, "--json", "-")
        self.assertExit(res, 1)
        doc = json.loads(res.stdout.decode())
        self.assertEqual(doc["body"]["mode"], "text")
        self.assertIn("-two", doc["body"]["diff"])
        self.assertIn("+TWO", doc["body"]["diff"])
        self.assertEqual(doc["a"]["label"], a)
        self.assertNotIn("request", doc["a"])

    def test_diff_json_header_change(self):
        req_a = self.write_req("jrole_a.req", "GET", "/role", headers=[("X-Role", "user")])
        req_b = self.write_req("jrole_b.req", "GET", "/role", headers=[("X-Role", "admin")])
        res = run_rp("diff", req_a, req_b, "--scheme", "http", "--json", "-")
        self.assertExit(res, 1)
        doc = json.loads(res.stdout.decode())
        self.assertTrue(doc["headers"]["different"])
        self.assertFalse(doc["body"]["different"])
        self.assertEqual(
            doc["headers"]["changes"],
            [{"op": "~", "name": "X-Role", "a": "user", "b": "admin"}],
        )

    def test_diff_json_unwritable_path(self):
        res = run_rp("diff", self.url("/hello"), self.url("/hello"), "--json",
                     os.path.join(self.tmp, "no_such_dir", "x.json"))
        self.assertExit(res, 2)
        self.assertIn("cannot write", res.stderr.decode())


def format_response_raw_status(status, body, reason="OK", headers=None):
    head = "HTTP/1.1 %d %s\r\n" % (status, reason)
    hs = [("Content-Type", "application/octet-stream"), ("Content-Length", str(len(body)))]
    hs += headers or []
    head += "".join("%s: %s\r\n" % kv for kv in hs) + "\r\n"
    return head.encode() + body


# --------------------------------------------------------------------------
# fuzz
# --------------------------------------------------------------------------


class TestFuzz(ServerTestCase):
    def enum_req(self, name="enum.req", target="/enum?id=FUZZ", headers=None):
        return self.write_req(name, "GET", target, headers=headers)

    def test_fuzz_range_json_and_order(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "1-50",
                     "--workers", "8", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual(doc["tool"], "rp")
        self.assertEqual(doc["baseline"]["status"], 200)
        self.assertEqual(doc["summary"]["total"], 50)
        self.assertEqual(doc["summary"]["interesting"], 1)
        results = doc["results"]
        self.assertEqual([r["index"] for r in results], list(range(1, 51)))
        self.assertEqual([r["payload"] for r in results], [str(i) for i in range(1, 51)])
        flagged = [r for r in results if r["flags"]]
        self.assertEqual(len(flagged), 1)
        f = flagged[0]
        self.assertEqual(f["payload"], "42")
        self.assertIn("len", f["flags"])
        self.assertIn("sim", f["flags"])
        self.assertNotIn("status", f["flags"])
        self.assertEqual(f["status"], 200)
        self.assertGreater(f["length"], doc["baseline"]["length"])
        self.assertEqual(f["delta"], f["length"] - doc["baseline"]["length"])
        self.assertLess(f["similarity"], 0.85)
        # non-flagged rows are identical to baseline
        plain = results[0]
        self.assertEqual(plain["flags"], [])
        self.assertEqual(plain["delta"], 0)
        self.assertEqual(plain["similarity"], 1.0)
        self.assertTrue(all(r["status"] == 200 for r in results))

    def test_fuzz_table_and_only_interesting(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "40-43")
        self.assertExit(res, 0)
        out = res.stdout.decode()
        self.assertIn("baseline: 200 OK", out)
        self.assertIn("PAYLOAD", out)
        self.assertIn("FLAGS", out)
        self.assertIn("len,sim", out)
        self.assertIn("42", out)
        self.assertIn("4 payload(s) · 1 interesting", out)
        self.assertIn("flags: len=1, sim=1", out)
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "40-43", "--only-interesting")
        self.assertExit(res, 0)
        out = res.stdout.decode()
        data_rows = [ln for ln in out.splitlines() if re.match(r"^\s+\d+\s", ln)]
        self.assertEqual(len(data_rows), 1, out)
        self.assertIn(" 42 ", data_rows[0])
        self.assertIn("PAYLOAD", out)  # header is still printed
        self.assertIn("4 payload(s) · 1 interesting", out)

    def test_fuzz_table_without_flags(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "1-3")
        self.assertExit(res, 0)
        out = res.stdout.decode()
        self.assertIn("3 payload(s) · 0 interesting", out)
        self.assertNotIn("flags:", out)

    def test_fuzz_reflection_and_baseline_dedup(self):
        req = self.write_req("reflect.req", "GET", "/reflect?q=FUZZ")
        wl = self.write("reflect_wl.txt", "<script>alert(1)</script>\nResults\nplainword\n")
        res = run_rp("fuzz", req, "--scheme", "http", "-w", wl, "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        by_payload = {r["payload"]: r for r in doc["results"]}
        xss = by_payload["<script>alert(1)</script>"]
        self.assertIn("reflect:body", xss["flags"])
        self.assertEqual(xss["reflection"], "body")
        # "Results" is already present in the baseline page -> not counted as a new reflection
        self.assertEqual(by_payload["Results"]["flags"], [])
        self.assertEqual(by_payload["plainword"]["reflection"], "body")
        self.assertIn("reflect:body", by_payload["plainword"]["flags"])

    def test_fuzz_header_reflection(self):
        req = self.write_req("role.req", "GET", "/role", headers=[("X-Role", "FUZZ")])
        res = run_rp("fuzz", req, "--scheme", "http", "-p", "superadmin123", "-p", "x", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        r = doc["results"][0]
        self.assertIn("reflect:hdr", r["flags"])
        self.assertEqual(r["reflection"], "hdr")
        self.assertEqual(r["delta"], 0)
        self.assertEqual(r["similarity"], 1.0)
        self.assertNotIn("reflect:body", r["flags"])

    def test_fuzz_status_flag(self):
        req = self.write_req("status.req", "GET", "/status?id=FUZZ")
        wl = self.write("status_wl.txt", "1\n2\n999\n")
        res = run_rp("fuzz", req, "--scheme", "http", "-w", wl, "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        r = doc["results"][2]
        self.assertEqual(r["payload"], "999")
        self.assertEqual(r["status"], 404)
        self.assertIn("status", r["flags"])
        self.assertEqual(r["flags"][0], "status")
        self.assertEqual(doc["summary"]["flags"]["status"], 1)

    def test_fuzz_time_flag(self):
        req = self.write_req("slow.req", "GET", "/slow-enum?id=FUZZ")
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "5-8",
                     "--slow-ms", "50", "--workers", "1", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        by_payload = {r["payload"]: r for r in doc["results"]}
        self.assertIn("time", by_payload["7"]["flags"])
        self.assertGreaterEqual(by_payload["7"]["elapsed_ms"], 250)
        self.assertNotIn("time", by_payload["5"]["flags"])
        self.assertNotIn("time", by_payload["6"]["flags"])
        self.assertIn("len", by_payload["7"]["flags"])

    def test_fuzz_error_flag(self):
        req = self.write_req("delay.req", "GET", "/delay?ms=FUZZ")
        wl = self.write("delay_wl.txt", "10\n400\n")
        res = run_rp("fuzz", req, "--scheme", "http", "-w", wl, "--timeout", "0.1",
                     "--workers", "1", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        r0, r1 = doc["results"]
        self.assertEqual(r0["status"], 200)
        self.assertIsNone(r0["error"])
        self.assertNotIn("error", r0["flags"])
        self.assertEqual(r1["flags"], ["error"])
        self.assertIsNone(r1["status"])
        self.assertIn("timed out", r1["error"])
        self.assertEqual(doc["summary"]["errors"], 1)
        # human table shows ERR and the error line
        res = run_rp("fuzz", req, "--scheme", "http", "-w", wl, "--timeout", "0.1",
                     "--workers", "1", "--only-interesting")
        self.assertExit(res, 0)
        out = res.stdout.decode()
        self.assertIn("ERR", out)
        self.assertIn("timed out", out)

    def test_fuzz_save_dir(self):
        req = self.enum_req()
        save_dir = os.path.join(self.tmp, "saved_enum")
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "40-43",
                     "--save-dir", save_dir, "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        saved = [r for r in doc["results"] if r["saved"]]
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["payload"], "42")
        self.assertTrue(os.path.basename(saved[0]["saved"]).startswith("003_42"))
        files = os.listdir(save_dir)
        self.assertEqual(len(files), 1)
        with open(os.path.join(save_dir, files[0]), "rb") as f:
            parsed = rp.parse_raw_response(f.read())
        self.assertEqual(parsed.status, 200)
        self.assertIn("Admin panel", parsed.text)
        self.assertEqual(doc["summary"]["saved"], 1)

        # saved file can be diffed / parsed by the tool itself
        save_all = os.path.join(self.tmp, "saved_all")
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "41-42",
                     "--save-dir", save_all, "--save-all", "--json", "-")
        self.assertExit(res, 0)
        self.assertEqual(len(os.listdir(save_all)), 2)
        doc = json.loads(res.stdout.decode())
        for r in doc["results"]:
            self.assertTrue(r["saved"])
            with open(r["saved"], "rb") as f:
                self.assertEqual(rp.parse_raw_response(f.read()).status, 200)

    def test_fuzz_custom_marker_and_inline_payloads(self):
        req = self.write_req("custom.req", "GET", "/echo?who={{X}}")
        res = run_rp("fuzz", req, "--scheme", "http", "--marker", "{{X}}",
                     "-p", "alice", "-p", "bob", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual([r["payload"] for r in doc["results"]], ["alice", "bob"])
        self.assertTrue(all(r["status"] == 200 for r in doc["results"]))

    def test_fuzz_wordlist_stdin_and_blank_lines(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "-w", "-", "--json", "-",
                     input_bytes=b"41\n\n42\n\n")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual([r["payload"] for r in doc["results"]], ["41", "42"])
        self.assertEqual(doc["summary"]["interesting"], 1)

    def test_fuzz_url_mode_and_padded_range(self):
        url = self.url("/enum?id=FUZZ")
        res = run_rp("fuzz", url, "--range", "040-043", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual([r["payload"] for r in doc["results"]], ["040", "041", "042", "043"])
        flagged = [r for r in doc["results"] if r["flags"]]
        self.assertEqual([r["payload"] for r in flagged], ["042"])
        self.assertEqual(doc["request"]["method"], "GET")
        self.assertIn("/enum?id=FUZZ", doc["request"]["url"])

    def test_fuzz_baseline_value_option(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "42-42",
                     "--baseline", "42", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual(doc["results"][0]["flags"], [])
        self.assertEqual(doc["baseline"]["value"], "42")
        self.assertEqual(doc["baseline"]["status"], 200)
        self.assertGreater(doc["baseline"]["length"], 150)

    def test_fuzz_body_marker_post(self):
        req = self.write_req(
            "post.req", "POST", "/login",
            headers=[("Content-Type", "application/x-www-form-urlencoded")],
            body="user=FUZZ&pass=x",
        )
        save_dir = os.path.join(self.tmp, "saved_post")
        res = run_rp("fuzz", req, "--scheme", "http", "-p", "admin", "-p", "guest",
                     "--save-dir", save_dir, "--save-all", "--save-requests", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertTrue(all(r["status"] == 200 for r in doc["results"]))
        resp_files = sorted(f for f in os.listdir(save_dir) if f.endswith(".resp"))
        req_files = sorted(f for f in os.listdir(save_dir) if f.endswith(".req"))
        self.assertEqual(resp_files, ["001_admin.resp", "002_guest.resp"])
        self.assertEqual(req_files, ["001_admin.req", "002_guest.req"])
        expected = {"001_admin.resp": ("user=admin&pass=x", "user=admin&pass=x"),
                    "002_guest.resp": ("user=guest&pass=x", "user=guest&pass=x")}
        for name, (body_value, req_body) in expected.items():
            with open(os.path.join(save_dir, name), "rb") as f:
                body = json.loads(rp.parse_raw_response(f.read()).text)
            self.assertEqual(body["body"], body_value)
            self.assertEqual(body["length"], len(body_value))
            req_name = name.replace(".resp", ".req")
            with open(os.path.join(save_dir, req_name), "rb") as f:
                parsed = rp.parse_raw_request(f.read())
            self.assertEqual(parsed.method, "POST")
            self.assertEqual(parsed.body.decode(), req_body)
            self.assertEqual(parsed.header("Content-Length"), str(len(req_body)))

    def test_fuzz_host_header_with_connect_to(self):
        req = self.write_req(
            "vhost.req", "GET", "/echo", host="FUZZ", add_cl=False
        )
        save_dir = os.path.join(self.tmp, "saved_vhost")
        res = run_rp("fuzz", req, "--scheme", "http", "--connect-to", self.host,
                     "-p", "alpha.test", "-p", "beta.test", "--baseline", "base.test",
                     "--save-dir", save_dir, "--save-all", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertTrue(all(r["status"] == 200 for r in doc["results"]))
        self.assertEqual(len(os.listdir(save_dir)), 2)
        hosts = []
        for r in doc["results"]:
            with open(r["saved"], "rb") as f:
                hosts.append(json.loads(rp.parse_raw_response(f.read()).text)["headers"]["host"])
        self.assertEqual(hosts, ["alpha.test", "beta.test"])

    def test_fuzz_json_and_csv_files(self):
        req = self.enum_req()
        jf = os.path.join(self.tmp, "out.json")
        cf = os.path.join(self.tmp, "out.csv")
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "41-42",
                     "--json", jf, "--csv", cf)
        self.assertExit(res, 0)
        self.assertIn("PAYLOAD", res.stdout.decode())
        with open(jf, encoding="utf-8") as f:
            doc = json.load(f)
        self.assertEqual(doc["summary"]["total"], 2)
        with open(cf, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["payload"], "42")
        self.assertEqual(rows[1]["status"], "200")
        self.assertIn("len", rows[1]["flags"])
        self.assertEqual(rows[0]["flags"], "")
        # csv to stdout suppresses the human table
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "42-42", "--csv", "-")
        self.assertExit(res, 0)
        rows = list(csv.DictReader(io.StringIO(res.stdout.decode())))
        self.assertEqual(rows[0]["payload"], "42")
        self.assertNotIn("PAYLOAD", res.stdout.decode())

    def test_fuzz_marker_missing_and_validation(self):
        req = self.write_req("nomarker.req", "GET", "/hello")
        res = run_rp("fuzz", req, "--scheme", "http", "-p", "x")
        self.assertExit(res, 2)
        self.assertIn("not found", res.stderr.decode())
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http")
        self.assertExit(res, 2)
        self.assertIn("no payloads", res.stderr.decode())
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "1-2", "--workers", "0")
        self.assertExit(res, 2)
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "1-2", "--sim-threshold", "2")
        self.assertExit(res, 2)
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "1-2", "--save-all")
        self.assertExit(res, 2)
        res = run_rp("fuzz", "-", "--scheme", "http", "-w", "-", "-p", "x", input_bytes=b"")
        self.assertExit(res, 2)
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "1-2", "--json", "-", "--csv", "-")
        self.assertExit(res, 2)

    def test_fuzz_baseline_failure(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        res = run_rp("fuzz", "http://127.0.0.1:%d/FUZZ" % port, "-p", "a", "--timeout", "2")
        self.assertExit(res, 1)
        self.assertIn("baseline request failed", res.stderr.decode())

    def test_fuzz_only_interesting_empty(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "1-3", "--only-interesting")
        self.assertExit(res, 0)
        self.assertIn("no payloads flagged", res.stdout.decode())

    def test_fuzz_colored_output(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "41-42", "--color", "always")
        self.assertExit(res, 0)
        self.assertIn(b"\x1b[", res.stdout)


    def test_fuzz_status_filters(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "40-43",
                     "--filter-status", "200", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual(doc["results"], [])
        self.assertEqual(doc["summary"]["sent"], 4)
        self.assertEqual(doc["summary"]["total"], 0)
        self.assertEqual(doc["summary"]["filtered"], 4)
        self.assertEqual(doc["summary"]["interesting"], 0)
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "40-43",
                     "--match-status", "200", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual(len(doc["results"]), 4)
        self.assertEqual(doc["summary"]["filtered"], 0)
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "40-43",
                     "--match-status", "404,500-599", "--json", "-")
        self.assertExit(res, 0)
        self.assertEqual(json.loads(res.stdout.decode())["results"], [])
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "40-43",
                     "--filter-status", "200")
        self.assertExit(res, 0)
        out = res.stdout.decode()
        self.assertIn("no payloads passed the filters", out)
        self.assertIn("filtered out: 4 payload(s) (sent 4)", out)
        self.assertIn("0 payload(s) · 0 interesting", out)

    def test_fuzz_regex_filters(self):
        req = self.write_req("rfilt.req", "GET", "/reflect?q=FUZZ")
        wl = self.write("rfilt_wl.txt", "safe-value\nevil-value\n")
        res = run_rp("fuzz", req, "--scheme", "http", "-w", wl,
                     "--match-regex", "safe", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual([r["payload"] for r in doc["results"]], ["safe-value"])
        self.assertEqual(doc["summary"]["sent"], 2)
        self.assertEqual(doc["summary"]["filtered"], 1)
        res = run_rp("fuzz", req, "--scheme", "http", "-w", wl,
                     "--filter-regex", "safe", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        self.assertEqual([r["payload"] for r in doc["results"]], ["evil-value"])

    def test_fuzz_dry_run_makes_no_requests(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        res = run_rp("fuzz", "http://127.0.0.1:%d/search?q=FUZZ" % port,
                     "--range", "1-2", "--dry-run")
        self.assertExit(res, 0)
        out = res.stdout.decode()
        self.assertIn("dry-run: 2 request(s) would be sent", out)
        self.assertIn("GET /search?q=1 HTTP/1.1", out)
        self.assertIn("payload='2'", out)
        self.assertEqual(res.stderr, b"")
        # machine-readable dry-run plan
        res = run_rp("fuzz", "http://127.0.0.1:%d/search?q=FUZZ" % port,
                     "--range", "1-2", "--dry-run", "--json", "-")
        self.assertExit(res, 0)
        plan = json.loads(res.stdout.decode())
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["count"], 2)
        self.assertEqual(len(plan["previews"]), 2)
        self.assertEqual(plan["previews"][0]["payload"], "1")
        self.assertIn("GET /search?q=1 HTTP/1.1", plan["previews"][0]["request"])
        self.assertEqual(res.stderr, b"")
        # csv to stdout is also supported for dry-run
        res = run_rp("fuzz", "http://127.0.0.1:%d/search?q=FUZZ" % port,
                     "--range", "1-2", "--dry-run", "--csv", "-")
        self.assertExit(res, 0)
        rows = list(csv.DictReader(io.StringIO(res.stdout.decode())))
        self.assertEqual([r["payload"] for r in rows], ["1", "2"])

    def test_fuzz_save_requests(self):
        req = self.enum_req()
        save_dir = os.path.join(self.tmp, "saved_req")
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "41-43",
                     "--save-dir", save_dir, "--save-requests", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        saved = [r for r in doc["results"] if r["saved"]]
        self.assertEqual([r["payload"] for r in saved], ["42"])
        self.assertEqual(sorted(os.listdir(save_dir)), ["002_42.req", "002_42.resp"])
        self.assertTrue(saved[0]["saved_request"].endswith("002_42.req"))
        with open(saved[0]["saved_request"], "rb") as f:
            raw_req = f.read()
        parsed = rp.parse_raw_request(raw_req)
        self.assertEqual(parsed.target, "/enum?id=42")
        self.assertEqual(parsed.header("Host"), self.host)
        self.assertEqual(parsed.method, "GET")
        # the saved request is replayable by rp itself
        res = run_rp("send", saved[0]["saved_request"], "--scheme", "http", "--body-only")
        self.assertExit(res, 0)
        self.assertInOut(res, "Admin panel")

    def test_fuzz_fail_on_interesting(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "40-43", "--fail-on-interesting")
        self.assertExit(res, 1)
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "1-3", "--fail-on-interesting")
        self.assertExit(res, 0)

    def test_fuzz_progress(self):
        req = self.enum_req()
        res = run_rp("fuzz", req, "--scheme", "http", "--range", "1-3",
                     "--progress", "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())  # stdout stays clean JSON
        self.assertEqual(doc["summary"]["total"], 3)
        self.assertIn("progress: 3/3 (100%)", res.stderr.decode())
        self.assertIn("progress: 1/3", res.stderr.decode())

    def test_fuzz_filter_and_param_validation(self):
        req = self.enum_req()
        base = ["fuzz", req, "--scheme", "http", "--range", "1-2"]
        res = run_rp(*(base + ["--match-status", "abc"]))
        self.assertExit(res, 2)
        res = run_rp(*(base + ["--filter-status", "500-400"]))
        self.assertExit(res, 2)
        res = run_rp(*(base + ["--filter-regex", "("]))
        self.assertExit(res, 2)
        self.assertIn("invalid --filter-regex", res.stderr.decode())
        res = run_rp(*(base + ["--workers", "300"]))
        self.assertExit(res, 2)
        res = run_rp(*(base + ["--timeout", "nan"]))
        self.assertExit(res, 2)
        self.assertIn("--timeout", res.stderr.decode())
        res = run_rp(*(base + ["--delay", "-1"]))
        self.assertExit(res, 2)
        res = run_rp(*(base + ["--save-requests"]))
        self.assertExit(res, 2)
        self.assertIn("--save-dir", res.stderr.decode())
        res = run_rp(*(base + ["--slow-ms", "-5"]))
        self.assertExit(res, 2)


# --------------------------------------------------------------------------
# HTTPS + proxy (Burp-style) integration
# --------------------------------------------------------------------------


def _openssl_available():
    return shutil.which("openssl") is not None


@unittest.skipUnless(_openssl_available(), "openssl CLI is required for TLS tests")
class TestTlsAndProxy(ServerTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.cert_dir = tempfile.mkdtemp(prefix="rp-cert-")
        cls.cert = os.path.join(cls.cert_dir, "cert.pem")
        cls.key = os.path.join(cls.cert_dir, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", cls.key,
             "-out", cls.cert, "-days", "1", "-nodes", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
            check=True, capture_output=True, timeout=60,
        )
        cls.tls_httpd = TestHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.cert, cls.key)
        cls.tls_httpd.socket = ctx.wrap_socket(cls.tls_httpd.socket, server_side=True)
        cls.tls_port = cls.tls_httpd.server_address[1]
        cls.tls_thread = threading.Thread(target=cls.tls_httpd.serve_forever, daemon=True)
        cls.tls_thread.start()

        cls.proxy_httpd = TestHTTPServer(("127.0.0.1", 0), ProxyHandler)
        cls.proxy_port = cls.proxy_httpd.server_address[1]
        cls.proxy_thread = threading.Thread(target=cls.proxy_httpd.serve_forever, daemon=True)
        cls.proxy_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.tls_httpd.shutdown()
        cls.tls_httpd.server_close()
        cls.proxy_httpd.shutdown()
        cls.proxy_httpd.server_close()
        shutil.rmtree(cls.cert_dir, ignore_errors=True)
        super().tearDownClass()

    def tls_url(self, path):
        return "https://127.0.0.1:%d%s" % (self.tls_port, path)

    def test_https_default_insecure_and_verify(self):
        res = run_rp("send", self.tls_url("/hello"))
        self.assertExit(res, 0)
        self.assertInOut(res, "hello world")
        res = run_rp("send", self.tls_url("/hello"), "--verify")
        self.assertExit(res, 1)
        self.assertIn("TLS", res.stderr.decode())

    def test_https_custom_ca_bundle(self):
        # the test certificate is self-signed; trusting it explicitly must work
        res = run_rp("send", self.tls_url("/hello"), "--cafile", self.cert, "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout.decode(), "hello world\n")
        # --cafile implies verification: a wrong CA must fail cleanly
        res = run_rp("send", self.tls_url("/hello"), "--cafile", os.path.join(self.cert_dir, "nope.pem"))
        self.assertExit(res, 1)
        self.assertIn("connection setup failed", res.stderr.decode())
        self.assertNotIn("Traceback", res.stderr.decode())

    def test_invalid_proxy_port_is_a_clean_error(self):
        res = run_rp("send", self.url("/hello"), "--proxy", "http://127.0.0.1:notaport")
        self.assertExit(res, 1)
        err = res.stderr.decode()
        self.assertIn("connection setup failed", err)
        self.assertNotIn("Traceback", err)

    def test_raw_request_defaults_to_https(self):
        # Host header with a non-80 port -> scheme defaults to https, works over TLS
        req = self.write_req("tls.req", "GET", "/hello", host="127.0.0.1:%d" % self.tls_port)
        res = run_rp("send", req, "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout.decode(), "hello world\n")
        # --scheme http against TLS port fails
        res = run_rp("send", req, "--scheme", "http", "--timeout", "3")
        self.assertExit(res, 1)

    def test_http_proxy_absolute_form_and_auth(self):
        ProxyHandler.seen_requests.clear()
        res = run_rp("send", self.url("/hello"), "--proxy", "http://127.0.0.1:%d" % self.proxy_port,
                     "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout.decode(), "hello world\n")
        self.assertEqual(ProxyHandler.seen_requests[-1][0], self.url("/hello"))
        self.assertIsNone(ProxyHandler.seen_requests[-1][1])
        # proxy basic auth from URL userinfo
        res = run_rp("send", self.url("/hello"), "--proxy",
                     "http://user:pass@127.0.0.1:%d" % self.proxy_port, "--body-only")
        self.assertExit(res, 0)
        expected = "Basic " + base64.b64encode(b"user:pass").decode()
        self.assertEqual(ProxyHandler.seen_requests[-1][1], expected)

    def test_https_via_connect_proxy(self):
        ProxyHandler.seen_connects.clear()
        res = run_rp("send", self.tls_url("/hello?via=tunnel"), "--proxy",
                     "http://user:pass@127.0.0.1:%d" % self.proxy_port, "--body-only", "--timeout", "10")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout.decode(), "hello world\n")
        target, auth = ProxyHandler.seen_connects[-1]
        self.assertEqual(target, "127.0.0.1:%d" % self.tls_port)
        expected = "Basic " + base64.b64encode(b"user:pass").decode()
        self.assertEqual(auth, expected)

    def test_send_through_proxy_with_retries_and_follow(self):
        res = run_rp("send", self.url("/redirect"), "--proxy",
                     "http://127.0.0.1:%d" % self.proxy_port, "--follow", "--body-only")
        self.assertExit(res, 0)
        self.assertEqual(res.stdout.decode(), "hello world\n")

    def test_fuzz_through_proxy_and_tls(self):
        req = self.write_req("tls_fuzz.req", "GET", "/api/user/FUZZ", host="127.0.0.1:%d" % self.tls_port)
        # /api/user/1 and /2 exist; anything else 404 unknown -> status flag
        res = run_rp("fuzz", req, "-p", "1", "-p", "2", "-p", "3", "--baseline", "1", "--proxy",
                     "http://127.0.0.1:%d" % self.proxy_port, "--json", "-")
        self.assertExit(res, 0)
        doc = json.loads(res.stdout.decode())
        by = {r["payload"]: r for r in doc["results"]}
        self.assertEqual(by["1"]["status"], 200)
        self.assertEqual(by["1"]["flags"], [])
        self.assertEqual(by["3"]["status"], 404)
        self.assertIn("status", by["3"]["flags"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
