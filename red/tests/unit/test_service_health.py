"""Red's /health endpoint (STD s.4 HEALTH): no token, {status, service, version, mode}.
The WSGI app is exercised in-process, so no socket is bound. Offline."""

from __future__ import annotations

from red_team import __version__
from red_team.service.health import health_payload, make_health_app


class Captured:
    def __init__(self) -> None:
        self.status = ""
        self.headers: dict[str, str] = {}

    def __call__(self, status: str, headers: list[tuple[str, str]]) -> None:
        self.status = status
        self.headers = dict(headers)


def call(app, method: str, path: str) -> tuple[Captured, bytes]:
    captured = Captured()
    body = b"".join(app({"REQUEST_METHOD": method, "PATH_INFO": path}, captured))
    return captured, body


def test_health_payload_has_the_four_contract_fields() -> None:
    assert health_payload(mode="integrated") == {
        "status": "ok",
        "service": "red",
        "version": __version__,
        "mode": "integrated",
    }


def test_get_health_returns_200_json_without_any_token() -> None:
    import json

    captured, body = call(make_health_app("standalone"), "GET", "/health")
    assert captured.status == "200 OK"
    assert captured.headers["Content-Type"] == "application/json"
    assert json.loads(body) == {
        "status": "ok",
        "service": "red",
        "version": __version__,
        "mode": "standalone",
    }


def test_another_path_is_404() -> None:
    captured, body = call(make_health_app("standalone"), "GET", "/metrics")
    assert captured.status.startswith("404") and b"not_found" in body


def test_a_non_get_method_is_405_with_allow_get() -> None:
    captured, _ = call(make_health_app("standalone"), "POST", "/health")
    assert captured.status.startswith("405") and captured.headers["Allow"] == "GET"
