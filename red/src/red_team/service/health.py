"""Red's ``GET /health`` endpoint (STD s.4 HEALTH): no token, ``{status, service, version,
mode}``. Compose and CI poll it to know the container is up.

It is a tiny stdlib WSGI app -- no web framework, no auth -- so it is testable in-process
without binding a socket. :func:`serve` runs it on ``127.0.0.1`` only, and is used by the
``python -m red_team.service.health`` entry point; the lab Compose binds that to localhost.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable, Iterable

from red_team import __version__

log = logging.getLogger(__name__)

HEALTH_PATH = "/health"
DEFAULT_PORT = 8911
_StartResponse = Callable[[str, list[tuple[str, str]]], object]


def health_payload(
    *, mode: str, version: str = __version__, service: str = "red"
) -> dict[str, str]:
    """The health document. ``mode`` is ``standalone`` or ``integrated``."""
    return {"status": "ok", "service": service, "version": version, "mode": mode}


def make_health_app(
    mode: str, *, version: str = __version__, service: str = "red"
) -> Callable[[dict, _StartResponse], Iterable[bytes]]:
    """A WSGI app answering only ``GET /health`` (no authentication, by contract)."""
    body = json.dumps(health_payload(mode=mode, version=version, service=service)).encode()

    def app(environ: dict, start_response: _StartResponse) -> Iterable[bytes]:
        if environ.get("PATH_INFO") != HEALTH_PATH:
            start_response("404 Not Found", [("Content-Type", "application/json")])
            return [b'{"error":{"code":"not_found"}}']
        if environ.get("REQUEST_METHOD") != "GET":
            start_response(
                "405 Method Not Allowed",
                [("Content-Type", "application/json"), ("Allow", "GET")],
            )
            return [b'{"error":{"code":"method_not_allowed"}}']
        start_response(
            "200 OK",
            [("Content-Type", "application/json"), ("Content-Length", str(len(body)))],
        )
        return [body]

    return app


def serve(
    mode: str, *, host: str = "127.0.0.1", port: int = DEFAULT_PORT
) -> None:  # pragma: no cover
    """Serve /health on localhost. Blocks; used by the module entry point, not by tests."""
    from wsgiref.simple_server import make_server

    with make_server(host, port, make_health_app(mode)) as httpd:
        log.info("red health endpoint on http://%s:%d%s (mode=%s)", host, port, HEALTH_PATH, mode)
        httpd.serve_forever()


def main() -> None:  # pragma: no cover - the live entry point
    mode = os.environ.get("MODE", "standalone")
    port = int(os.environ.get("RED_HEALTH_PORT", DEFAULT_PORT))
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    serve(mode, port=port)


__all__ = ["HEALTH_PATH", "DEFAULT_PORT", "health_payload", "make_health_app", "serve"]
