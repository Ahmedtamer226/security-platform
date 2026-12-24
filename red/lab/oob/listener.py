"""The Red lab's out-of-band (OOB) listener (local, isolated).

A real SSRF is confirmed out of band: the target is made to reach a host the attacker
controls, and the hit is observed there rather than in the target's response. This is
that host, for the lab only. It records every request whose path or Host carries a
correlation token and exposes the log so a probe can confirm its own callback arrived.

* ``GET /<token>...`` or any request to ``<token>.oob-listener.lab`` -> recorded as a hit;
* ``GET /__hits``      -> JSON ``{"hits": ["<token>", ...]}`` for the probe to read;
* ``GET /__hits/<t>``  -> ``{"seen": true|false}`` for one token.

It never makes outbound requests and stores nothing but the opaque tokens it is sent.
``PORT`` (default 8080) configures the listen port.
"""

from __future__ import annotations

import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

TOKEN_RE = re.compile(r"[a-z0-9]{8,}")  # correlation tokens are opaque lowercase hex-ish ids
_hits: set[str] = set()
_lock = threading.Lock()


def _tokens_in(path: str, host: str) -> set[str]:
    label = host.split(".", 1)[0] if "." in host else ""
    return set(TOKEN_RE.findall(path)) | set(TOKEN_RE.findall(label))


class Handler(BaseHTTPRequestHandler):
    server_version = "OobListener/0.1"

    def _json(self, status, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - required name
        route = urlparse(self.path).path
        if route == "/__hits":
            with _lock:
                self._json(200, {"hits": sorted(_hits)})
            return
        if route.startswith("/__hits/"):
            token = route[len("/__hits/") :]
            with _lock:
                self._json(200, {"seen": token in _hits})
            return
        found = _tokens_in(self.path, self.headers.get("Host", ""))
        if found:
            with _lock:
                _hits.update(found)
        self._json(200, {"ok": True})

    do_POST = do_GET  # noqa: N815 - BaseHTTPRequestHandler's required handler name


def main():
    port = int(os.environ.get("PORT", "8080"))
    # 0.0.0.0 inside the container (Docker binds it to loopback); run directly on a host,
    # set HOST=127.0.0.1 so the listener is never reachable from the network.
    host = os.environ.get("HOST", "0.0.0.0")  # noqa: S104 - see above
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"oob-listener listening on :{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
