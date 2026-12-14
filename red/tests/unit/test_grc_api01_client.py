"""API-01 client against a mock GRC server (httpx.MockTransport; no sockets, no real waits).

The clock and sleep are injected: the fake clock drives the 500 ms deadline (also for
a server that trickles its body), and the recorded sleeps prove the 1 s / 3 s retries.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest

from red_team.grc import (
    API01_PATH,
    MAX_RESPONSE_BYTES,
    SERVICE_AUTH_HEADER,
    GrcClient,
    GrcError,
    GrcInvalidResponseError,
    GrcOriginTransport,
    GrcRejectedError,
    GrcSettings,
    GrcUnavailableError,
)
from red_team.scope import load_scope_config
from tests.conftest import SCOPE_CONFIG_PATH

TOKEN = "5ad1c0de" * 8  # synthetic, 64 hex characters
BASE = "http://grc:8000"
JUICE = "d8162aaf-6c70-42ed-8e96-7ffa40104d0e"
FLASK = "31e37c5f-5e9f-44e7-a337-0be9271ea6f0"
SCOPE = load_scope_config(SCOPE_CONFIG_PATH)

Handler = Callable[[httpx.Request], httpx.Response]


def _asset(asset_id: str = JUICE, **overrides: Any) -> dict[str, Any]:
    return {
        "asset_id": asset_id,
        "hostname": "juice-shop.lab",
        "ip_or_url": "http://juice-shop.lab:3000",
        "criticality_tier": 2,
        "mtd_minutes": 240,
        "rpo_minutes": 60,
        "applicable_standards": ["ISO-27001", "PCI-DSS"],
    } | overrides


def _ok(body: Any = None) -> httpx.Response:
    return httpx.Response(200, json=[_asset()] if body is None else body)


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class Server:
    """A scripted mock GRC: each request takes the next scripted reply."""

    def __init__(self, *replies: httpx.Response | Exception | Handler) -> None:
        self.replies = list(replies)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        if callable(reply) and not isinstance(reply, httpx.Response):
            return reply(request)
        return reply


class Harness:
    def __init__(self, server: Server) -> None:
        self.server = server
        self.clock = FakeClock()
        self.sleeps: list[float] = []
        self.client = GrcClient(
            GrcSettings(BASE, TOKEN),
            scope=SCOPE,
            transport=httpx.MockTransport(server),
            sleep=self.sleeps.append,
            clock=self.clock,
        )


def harness(*replies: httpx.Response | Exception | Handler) -> Harness:
    return Harness(Server(*replies))


class TrickleStream(httpx.SyncByteStream):
    """Yields the body in pieces and moves the fake clock forward on each one."""

    def __init__(self, body: bytes, clock: FakeClock, step_s: float, pieces: int = 4) -> None:
        self.body, self.clock, self.step, self.pieces = body, clock, step_s, pieces

    def __iter__(self) -> Iterator[bytes]:
        size = max(1, len(self.body) // self.pieces)
        for i in range(0, len(self.body), size):
            self.clock.now += self.step
            yield self.body[i : i + size]


# ---- success ----------------------------------------------------------------------------


def test_success_returns_validated_assets_with_one_request() -> None:
    h = harness(_ok([_asset(), _asset(FLASK, hostname="flask-lab.lab")]))
    assets = h.client.fetch_asset_profiles()
    assert [str(a.asset_id) for a in assets] == [JUICE, FLASK]
    assert len(h.server.requests) == 1 and h.sleeps == []


def test_request_carries_the_service_token_and_nothing_else_of_note() -> None:
    h = harness(_ok())
    h.client.fetch_asset_profiles()
    [req] = h.server.requests
    assert req.method == "GET"
    assert str(req.url) == f"{BASE}{API01_PATH}"
    assert req.headers[SERVICE_AUTH_HEADER] == TOKEN
    assert req.headers["accept"] == "application/json"
    assert req.headers["host"] == "grc:8000"
    # API-02 headers belong to attack traffic only, never to GRC calls.
    assert "x-exercise-run-id" not in req.headers and "x-attack-stage" not in req.headers


def test_asset_id_filter_is_sent_and_enforced() -> None:
    h = harness(_ok())
    assert [str(a.asset_id) for a in h.client.fetch_asset_profiles(JUICE)] == [JUICE]
    assert h.server.requests[0].url.params["asset_id"] == JUICE


def test_filtered_response_with_another_asset_is_invalid() -> None:
    h = harness(_ok([_asset(FLASK)]))
    with pytest.raises(GrcInvalidResponseError, match="other than the requested"):
        h.client.fetch_asset_profiles(JUICE)


@pytest.mark.parametrize("bad", [JUICE.upper(), "1", "", f"{JUICE}\n", 5])
def test_malformed_asset_id_is_refused_before_any_request(bad: Any) -> None:
    h = harness(_ok())
    with pytest.raises(ValueError, match="UUID"):
        h.client.fetch_asset_profiles(bad)
    assert h.server.requests == []


def test_empty_array_is_a_valid_answer() -> None:
    assert harness(_ok([])).client.fetch_asset_profiles() == []


def test_charset_parameter_on_json_is_accepted() -> None:
    reply = httpx.Response(
        200,
        content=json.dumps([_asset()]).encode(),
        headers={"content-type": "application/json; charset=utf-8"},
    )
    assert len(harness(reply).client.fetch_asset_profiles()) == 1


# ---- timeouts and retries ---------------------------------------------------------------


@pytest.mark.parametrize(
    "failure",
    [
        httpx.ConnectTimeout("connect"),
        httpx.ReadTimeout("read"),
        httpx.PoolTimeout("pool"),
        httpx.ConnectError("refused"),
        httpx.RemoteProtocolError("reset"),
    ],
    ids=lambda e: type(e).__name__,
)
def test_transient_failure_then_success_retries_after_one_second(failure: Exception) -> None:
    h = harness(failure, _ok())
    assert len(h.client.fetch_asset_profiles()) == 1
    assert h.sleeps == [1.0]
    assert len(h.server.requests) == 2


def test_two_failures_then_success_uses_one_then_three_seconds() -> None:
    h = harness(httpx.ReadTimeout("t"), httpx.Response(503), _ok())
    assert len(h.client.fetch_asset_profiles()) == 1
    assert h.sleeps == [1.0, 3.0]
    assert len(h.server.requests) == 3


@pytest.mark.parametrize("status", [500, 502, 503, 504])
def test_5xx_is_retried(status: int) -> None:
    h = harness(httpx.Response(status), _ok())
    assert len(h.client.fetch_asset_profiles()) == 1
    assert h.sleeps == [1.0]


def test_exhausted_retries_raise_unavailable_after_exactly_three_attempts() -> None:
    h = harness(httpx.ReadTimeout("t"), httpx.ConnectError("c"), httpx.Response(503))
    with pytest.raises(GrcUnavailableError) as exc:
        h.client.fetch_asset_profiles()
    assert exc.value.attempts == ("timeout", "transport_error:ConnectError", "http_503")
    assert h.sleeps == [1.0, 3.0]
    assert len(h.server.requests) == 3


def test_body_trickled_past_500_ms_counts_as_a_timeout_and_is_retried() -> None:
    server = Server()
    h = Harness(server)
    body = json.dumps([_asset()]).encode()
    slow = httpx.Response(
        200,
        headers={"content-type": "application/json"},
        stream=TrickleStream(body, h.clock, step_s=0.2),  # 4 x 0.2 s = 0.8 s
    )
    server.replies = [slow, _ok()]
    assert len(h.client.fetch_asset_profiles()) == 1
    assert h.sleeps == [1.0]
    assert len(server.requests) == 2


def test_body_within_500_ms_is_accepted() -> None:
    server = Server()
    h = Harness(server)
    body = json.dumps([_asset()]).encode()
    server.replies = [
        httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=TrickleStream(body, h.clock, step_s=0.1),  # 0.4 s in total
        )
    ]
    assert len(h.client.fetch_asset_profiles()) == 1
    assert h.sleeps == []


def test_slow_headers_past_the_deadline_are_retried() -> None:
    server = Server()
    h = Harness(server)

    def late(request: httpx.Request) -> httpx.Response:
        h.clock.now += 0.6
        return httpx.Response(200, content=b"[]", headers={"content-type": "application/json"})

    server.replies = [late, _ok()]
    assert len(h.client.fetch_asset_profiles()) == 1
    assert h.sleeps == [1.0]


def test_the_http_timeout_is_500_ms() -> None:
    h = harness(_ok())
    assert h.client._client.timeout == httpx.Timeout(0.5)  # noqa: SLF001


# ---- 4xx: not retried -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "code"),
    [(400, "bad_json"), (401, "unauthorized"), (403, "forbidden"), (404, "not_found")],
)
def test_4xx_is_rejected_at_once_with_the_error_code(status: int, code: str) -> None:
    h = harness(httpx.Response(status, json={"error": {"code": code, "message": "x"}}))
    with pytest.raises(GrcRejectedError) as exc:
        h.client.fetch_asset_profiles()
    assert (exc.value.status, exc.value.code) == (status, code)
    assert len(h.server.requests) == 1 and h.sleeps == []
    assert TOKEN not in str(exc.value)


@pytest.mark.parametrize(
    "body", [b"", b"not json", b'{"error": "flat"}', b'{"error": {"code": 7}}']
)
def test_4xx_without_a_standard_error_body_has_no_code(body: bytes) -> None:
    with pytest.raises(GrcRejectedError) as exc:
        harness(httpx.Response(401, content=body)).client.fetch_asset_profiles()
    assert exc.value.code is None


# ---- invalid responses: not retried -----------------------------------------------------

INVALID: dict[str, httpx.Response] = {
    "not_json_content_type": httpx.Response(200, text="[]"),
    "no_content_type": httpx.Response(200, content=b"[]"),
    "malformed_json": httpx.Response(
        200, content=b"[{", headers={"content-type": "application/json"}
    ),
    "nan_constant": httpx.Response(
        200, content=b"[NaN]", headers={"content-type": "application/json"}
    ),
    "object_not_array": httpx.Response(200, json=_asset()),
    "tier_out_of_range": httpx.Response(200, json=[_asset(criticality_tier=9)]),
    "tier_as_string": httpx.Response(200, json=[_asset(criticality_tier="2")]),
    "unknown_field": httpx.Response(200, json=[_asset(owner="x")]),
    "missing_field": httpx.Response(
        200, json=[{k: v for k, v in _asset().items() if k != "hostname"}]
    ),
    "uppercase_uuid": httpx.Response(200, json=[_asset(JUICE.upper())]),
    "duplicate_asset_id": httpx.Response(200, json=[_asset(), _asset()]),
    "status_201": httpx.Response(201, json=[_asset()]),
    "status_204": httpx.Response(204),
    "redirect_not_followed": httpx.Response(302, headers={"Location": "http://grc:8000/x"}),
    "too_large": httpx.Response(
        200,
        content=b"[" + b" " * MAX_RESPONSE_BYTES + b"]",
        headers={"content-type": "application/json"},
    ),
}


@pytest.mark.parametrize("case", list(INVALID))
def test_invalid_response_is_refused_without_retry(case: str) -> None:
    h = harness(INVALID[case])
    with pytest.raises(GrcInvalidResponseError):
        h.client.fetch_asset_profiles()
    assert len(h.server.requests) == 1 and h.sleeps == []


def test_contract_error_names_fields_not_values() -> None:
    h = harness(httpx.Response(200, json=[_asset(hostname="", criticality_tier=9)]))
    with pytest.raises(GrcInvalidResponseError) as exc:
        h.client.fetch_asset_profiles()
    assert "0.criticality_tier" in str(exc.value) and "0.hostname" in str(exc.value)


# ---- security controls ------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://juice-shop.lab:3000/api/v1/assets/profile",  # a lab target
        "http://grc:8001/api/v1/assets/profile",  # same host, another port
        "https://grc:8000/api/v1/assets/profile",  # another scheme
        "http://grc.evil:8000/",
    ],
)
def test_origin_lock_refuses_other_destinations(url: str) -> None:
    server = Server(_ok())
    transport = GrcOriginTransport(GrcSettings(BASE, TOKEN), httpx.MockTransport(server))
    with pytest.raises(GrcError, match="GRC origin"):
        transport.handle_request(httpx.Request("GET", url))
    assert server.requests == []


def test_origin_lock_refuses_a_host_header_override() -> None:
    server = Server(_ok())
    transport = GrcOriginTransport(GrcSettings(BASE, TOKEN), httpx.MockTransport(server))
    request = httpx.Request("GET", f"{BASE}{API01_PATH}", headers={"Host": "juice-shop.lab"})
    with pytest.raises(GrcError, match="Host header"):
        transport.handle_request(request)
    assert server.requests == []


def test_origin_lock_accepts_only_safe_inner_transports() -> None:
    with pytest.raises(ValueError, match="inner transport"):
        GrcOriginTransport(GrcSettings(BASE, TOKEN), object())  # type: ignore[arg-type]
    GrcOriginTransport(GrcSettings(BASE, TOKEN)).close()  # default: plain HTTPTransport


@pytest.mark.parametrize(
    "base",
    [
        "http://juice-shop.lab:3000",
        "http://flask-lab.lab:5000",
        "http://localhost:8000",
        "http://172.20.0.20:8000",  # lab network IP literal
        "http://[::1]:8000",
    ],
)
def test_token_is_never_sent_to_a_lab_target(base: str) -> None:
    with pytest.raises(ValueError, match="refusing to send the token"):
        GrcClient(GrcSettings(base, TOKEN), scope=SCOPE)


def test_client_ignores_proxy_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://198.51.100.7:3128")
    h = harness(_ok())
    assert h.client._client.trust_env is False  # noqa: SLF001
    assert h.client._client.follow_redirects is False  # noqa: SLF001
    assert len(h.client.fetch_asset_profiles()) == 1


def test_token_never_reaches_logs_or_repr(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    h = harness(httpx.ReadTimeout("t"), httpx.Response(401))
    with pytest.raises(GrcRejectedError):
        h.client.fetch_asset_profiles()
    assert TOKEN not in caplog.text
    assert TOKEN not in repr(GrcSettings(BASE, TOKEN))


def test_context_manager_closes_the_client() -> None:
    h = harness(_ok())
    with h.client as client:
        client.fetch_asset_profiles()
    assert h.client._client.is_closed  # noqa: SLF001


# ---- settings ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "token", ["", "5ad1c0de" * 7, TOKEN.upper(), "g" * 64, TOKEN + "0", f"{TOKEN}\n", None]
)
def test_bad_token_is_refused(token: Any) -> None:
    with pytest.raises(ValueError, match="RED_SERVICE_TOKEN"):
        GrcSettings(BASE, token)


@pytest.mark.parametrize(
    "base",
    [
        "grc:8000",
        "ftp://grc:8000",
        "http://",
        "http://user:pw@grc:8000",
        "http://grc:8000/api",
        "http://grc:8000?x=1",
        "http://grc:8000#f",
        "http://grc:notaport",
    ],
)
def test_bad_base_url_is_refused(base: str) -> None:
    with pytest.raises(ValueError, match="GRC_BASE_URL"):
        GrcSettings(base, TOKEN)


def test_settings_from_env() -> None:
    s = GrcSettings.from_env({"GRC_BASE_URL": BASE, "RED_SERVICE_TOKEN": TOKEN})
    assert (s.base_url, s.origin) == (BASE, ("http", "grc", 8000))
    assert GrcSettings("https://grc.core/", TOKEN).origin == ("https", "grc.core", 443)


@pytest.mark.parametrize("env", [{}, {"GRC_BASE_URL": BASE}, {"RED_SERVICE_TOKEN": TOKEN}])
def test_settings_from_env_requires_both_values(env: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="missing environment"):
        GrcSettings.from_env(env)


def test_late_reply_with_an_empty_body_is_still_a_timeout() -> None:
    server = Server()
    h = Harness(server)

    def late_empty(request: httpx.Request) -> httpx.Response:
        h.clock.now += 0.6
        return httpx.Response(404)  # no body chunks at all

    server.replies = [late_empty, _ok()]
    assert len(h.client.fetch_asset_profiles()) == 1
    assert h.sleeps == [1.0]
