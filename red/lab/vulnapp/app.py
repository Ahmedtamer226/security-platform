"""A deliberately vulnerable web app for the Red-only lab (local, isolated).

This exists ONLY so Red's recon and verification can run against something live on
the loopback / the internal Docker network. It is never exposed beyond 127.0.0.1 and
the lab bridge, holds only synthetic data, and must never run anywhere near production.

It mirrors the synthetic ``WebLab`` the unit tests use, so a live crawl of it yields the
same attack surface the offline engines are exercised against:

* ``GET  /``                 an HTML index linking the rest (so a crawler finds them);
* ``GET  /search?q=``        reflects ``q`` into an attribute (reflected XSS), and
                             returns a database error when ``q`` contains a quote
                             (error-based SQLi signal);
* ``GET  /profile``          reflects the ``Origin`` header into
                             ``Access-Control-Allow-Origin`` (open CORS) and sets no
                             anti-framing header (clickjacking);
* ``POST /rest/user/login``  returns a bearer token (any body: this is a stub);
* ``GET  /rest/products``    a benign authenticated 200 (the XSS PoC's control step);
* ``GET  /fetch?url=``       fetches ``url`` server-side (SSRF) so an out-of-band probe
                             to the lab's OOB listener is observable. Lab hosts only.

No response carries a security header, by design. Configuration is via environment:
``PORT`` (default 8099) and ``OOB_ALLOW`` (comma-separated host substrings the SSRF
fetch may reach; default the lab OOB listener), so the SSRF cannot be pointed outward.
"""

from __future__ import annotations

import html
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

TOKEN = "lab-synthetic-jwt.header.payload.sig"  # noqa: S105 - fake, lab-only stub token
MARK_SQL = "'"
_DEFAULT_OOB = "oob-listener.lab,127.0.0.1"
_OOB_RAW = os.environ.get("OOB_ALLOW", _DEFAULT_OOB)
OOB_ALLOW = tuple(h.strip() for h in _OOB_RAW.split(",") if h.strip())

INDEX = """<!doctype html><html><head><title>Vuln Lab</title></head><body>
<h1>Synthetic Lab</h1>
<ul>
  <li><a href="/search?q=widget">search</a></li>
  <li><a href="/profile">profile</a></li>
  <li><a href="/rest/products">products</a></li>
</ul>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "VulnLab/0.1"  # no real server banner

    def _send(self, status, body, *, ctype="text/html; charset=utf-8", headers=None):
        payload = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def log_message(self, *args):  # keep the lab quiet; access lines would be noise
        pass

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler's required name
        parsed = urlparse(self.path)
        route = parsed.path
        query = parse_qs(parsed.query)
        if route == "/":
            self._send(200, INDEX)
        elif route == "/search":
            self._search(query.get("q", [""])[0])
        elif route == "/profile":
            self._profile()
        elif route == "/rest/products":
            self._send(200, '{"products":[{"id":1,"name":"Widget"}]}', ctype="application/json")
        elif route == "/fetch":
            self._fetch(query.get("url", [""])[0])
        else:
            self._send(404, "not found")

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_POST(self):  # noqa: N802
        if urlparse(self.path).path == "/rest/user/login":
            length = int(self.headers.get("Content-Length", "0") or "0")
            self.rfile.read(length)  # ignore the body: any credentials "work" in the lab
            self._send(
                200,
                f'{{"authentication":{{"token":"{TOKEN}","umail":"synthetic.user@lab"}}}}',
                ctype="application/json",
            )
        else:
            self._send(404, "not found")

    def _search(self, q):
        if MARK_SQL in q:  # error-based SQLi: a quote breaks the "query"
            safe = html.escape(q)
            # a fake DB error string; the lab has no real database (so no real injection)
            error = (
                f"SQL error: SQLITE_ERROR: unrecognized token near {safe} "  # noqa: S608
                f"in SELECT * FROM products WHERE name = '{safe}'"
            )
            self._send(500, error)
            return
        # reflected XSS: q lands unescaped inside a double-quoted attribute
        self._send(200, f'<input type="text" name="q" value="{q}"><p>no results</p>')

    def _profile(self):
        origin = self.headers.get("Origin", "*")  # reflected unchanged -> open CORS
        self._send(
            200,
            '{"user":"synthetic.user@lab","role":"user"}',
            ctype="application/json",
            headers={
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
                # deliberately NO X-Frame-Options / Content-Security-Policy (clickjacking)
            },
        )

    def _fetch(self, url):
        """Server-side fetch (SSRF) restricted to the lab's own hosts, so it stays isolated."""
        host = urlparse(url).hostname or ""
        if not any(allowed in host for allowed in OOB_ALLOW):
            self._send(400, "fetch: host not in the lab allowlist")
            return
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:  # noqa: S310 - lab-only, allowlisted
                body = resp.read(2048)
            self._send(200, f"fetched {len(body)} bytes")
        except OSError as exc:
            self._send(502, f"fetch failed: {type(exc).__name__}")


def main():
    port = int(os.environ.get("PORT", "8099"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)  # noqa: S104 - lab, bound by Docker to loopback
    print(f"vuln-lab listening on :{port} (oob allow={OOB_ALLOW})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
