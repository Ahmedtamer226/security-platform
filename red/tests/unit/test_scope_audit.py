"""Regression tests from the pre-crawler Scope Guard audit (M04-01, before M02 recon traffic).

Audited: is the socket guaranteed to go to the exact IP that was validated?

* Connect-time pinning (``pinned_backend.py``): yes. Covered in
  ``test_scope_pinning.py``; the cases below add connection reuse, a rebinding
  answer that arrives *after* a pooled connection exists, and IPv6 literals.
* Virtual-host routing: a fix. The lab proxy routes by hostname (STD s.8), so the
  ``Host`` header must equal the checked URL's authority.

No real sockets or DNS: scripted resolvers, httpcore mock streams, httpx.MockTransport.
"""

from __future__ import annotations

import httpx
import pytest

from red_team.scope import (
    AsyncScopeGuardedTransport,
    CorrelationContext,
    OutOfScopeError,
    ScopeGuard,
    ScopeGuardedTransport,
    ScopeReason,
    build_scoped_client,
)
from tests.unit.test_scope_pinning import (
    LAB_IP,
    PUBLIC_IP,
    RecordingBackend,
    http_response,
    pinned_client,
    scripted_guard,
)
from tests.unit.test_scope_transport import Recorder, _run_without_event_loop

# ---- pinning: the validated IP is the connected IP ---------------------------------


def test_reused_connection_keeps_the_vetted_ip_and_never_re_resolves() -> None:
    """Lookups: URL check 1, connect 1, URL check 2 -> lab IP; any further lookup -> public.
    Request 2 reuses the pooled socket to the vetted IP: no connect-time lookup."""
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP], [LAB_IP], [LAB_IP], [PUBLIC_IP]]})
    backend = RecordingBackend([http_response() + http_response()])
    with pinned_client(guard, backend) as client:
        assert client.get("http://juice-shop.lab:3000/a").status_code == 200
        assert client.get("http://juice-shop.lab:3000/b").status_code == 200
    assert backend.connected == [(LAB_IP, 3000)]


def test_rebinding_seen_by_a_later_url_check_refuses_despite_a_pooled_connection() -> None:
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP], [LAB_IP], [PUBLIC_IP]]})
    backend = RecordingBackend([http_response() + http_response()])
    with pinned_client(guard, backend) as client:
        assert client.get("http://juice-shop.lab:3000/a").status_code == 200
        # The URL check of request 2 sees the public answer and refuses before any reuse.
        with pytest.raises(OutOfScopeError) as exc:
            client.get("http://juice-shop.lab:3000/b")
    assert exc.value.decision.reason is ScopeReason.IP_NOT_IN_ALLOWED_NETWORK
    assert backend.connected == [(LAB_IP, 3000)]


def test_every_new_connection_is_vetted_again() -> None:
    """A second origin gets its own connect-time vetting and its own vetted IP."""
    guard = scripted_guard(
        {"juice-shop.lab": [[LAB_IP]], "flask-lab.lab": [["172.20.0.11"], [PUBLIC_IP]]}
    )
    backend = RecordingBackend([http_response(), http_response()])
    with pinned_client(guard, backend) as client:
        assert client.get("http://juice-shop.lab:3000/").status_code == 200
        # flask-lab: URL check sees the lab IP, connect time sees a public IP -> refused.
        with pytest.raises(OutOfScopeError):
            client.get("http://flask-lab.lab:5000/")
    assert backend.connected == [(LAB_IP, 3000)]


def test_ipv6_literal_is_pinned_to_that_literal(guard: ScopeGuard) -> None:
    backend = RecordingBackend([http_response()])
    with pinned_client(guard, backend) as client:
        assert client.get("http://[::1]:8080/").status_code == 200
    assert backend.connected == [("::1", 8080)]


# ---- Host header: the checked site is the routed site ------------------------------


def _client(guard: ScopeGuard, correlation: CorrelationContext, net: Recorder, **kw):
    return build_scoped_client(guard, httpx.MockTransport(net), correlation=correlation, **kw)


@pytest.mark.parametrize(
    "host",
    [
        "flask-lab.lab:5000",  # another allowlisted site behind the same proxy
        "lab-backend-only:9200",  # a backend the guard never vetted
        "juice-shop.lab",  # same name, wrong port
        "juice-shop.lab:3000 ",  # trailing space
        "169.254.169.254",
    ],
)
def test_host_header_override_is_refused_before_sending(
    guard: ScopeGuard, correlation: CorrelationContext, host: str
) -> None:
    net = Recorder()
    with _client(guard, correlation, net) as client, pytest.raises(OutOfScopeError) as exc:
        client.get("http://juice-shop.lab:3000/", headers={"Host": host})
    assert exc.value.decision.reason is ScopeReason.HOST_HEADER_MISMATCH
    assert net.seen == []


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("http://juice-shop.lab:3000/", None),  # httpx default
        ("http://juice-shop.lab:3000/", "JUICE-SHOP.lab:3000"),  # hostnames are case-insensitive
        ("http://localhost/", None),  # default port: no port in Host
        ("http://[::1]:8080/", None),
    ],
)
def test_host_header_matching_the_url_passes(
    guard: ScopeGuard, correlation: CorrelationContext, url: str, host: str | None
) -> None:
    net = Recorder()
    headers = {"Host": host} if host else {}
    with _client(guard, correlation, net) as client:
        assert client.get(url, headers=headers).status_code == 200
    assert net.seen == [url]


def test_duplicate_host_headers_are_refused(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    net = Recorder()
    transport = ScopeGuardedTransport(guard, httpx.MockTransport(net), correlation=correlation)
    request = httpx.Request(
        "GET",
        "http://juice-shop.lab:3000/",
        headers=[("Host", "juice-shop.lab:3000"), ("Host", "flask-lab.lab:5000")],
    )
    with pytest.raises(OutOfScopeError) as exc:
        transport.handle_request(request)
    assert exc.value.decision.reason is ScopeReason.HOST_HEADER_MISMATCH
    assert net.seen == []


def test_redirect_to_another_in_scope_host_gets_its_own_host_header(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    """httpx rewrites Host on each hop, so a legitimate cross-host redirect still works."""
    a = "http://juice-shop.lab:3000/go"
    b = "http://flask-lab.lab:5000/landing"
    hosts: list[str] = []

    def net(request: httpx.Request) -> httpx.Response:
        hosts.append(request.headers["host"])
        if str(request.url) == a:
            return httpx.Response(302, headers={"Location": b})
        return httpx.Response(200)

    with build_scoped_client(
        guard, httpx.MockTransport(net), correlation=correlation, follow_redirects=True
    ) as client:
        assert client.get(a).status_code == 200
    assert hosts == ["juice-shop.lab:3000", "flask-lab.lab:5000"]


def test_host_header_check_also_runs_in_the_async_transport(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    net = Recorder()

    async def run() -> None:
        transport = AsyncScopeGuardedTransport(
            guard, httpx.MockTransport(net), correlation=correlation
        )
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            with pytest.raises(OutOfScopeError):
                await client.get("http://juice-shop.lab:3000/", headers={"Host": "other.lab"})

    _run_without_event_loop(run())
    assert net.seen == []


def test_mismatch_error_message_does_not_carry_the_query(
    guard: ScopeGuard, correlation: CorrelationContext
) -> None:
    with _client(guard, correlation, Recorder()) as client, pytest.raises(OutOfScopeError) as exc:
        client.get("http://juice-shop.lab:3000/?token=secret", headers={"Host": "x.lab"})
    assert "secret" not in str(exc.value)


# ---- log-safe URLs: token-shaped path segments are masked (CLI milestone review) ----------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "http://juice-shop.lab:3000/rest/user/login?pw=x#f",
            "http://juice-shop.lab/rest/user/login",
        ),
        ("http://u:p@juice-shop.lab/a", "http://juice-shop.lab/a"),
        (
            "http://juice-shop.lab/reset/eyJhbGciOiJIUzI1NiJ9.eyJzIjoxfQ.c2ln/done",
            "http://juice-shop.lab/reset/{token}/done",
        ),
        ("http://juice-shop.lab/k/" + "0f" * 16, "http://juice-shop.lab/k/{token}"),
        ("http://juice-shop.lab/k/" + "0f" * 15, "http://juice-shop.lab/k/" + "0f" * 15),
        (
            "http://juice-shop.lab/o/123e4567-e89b-42d3-a456-426614174000",
            "http://juice-shop.lab/o/123e4567-e89b-42d3-a456-426614174000",
        ),
        (5, "<non-string url>"),
        ("http://[bad", "<unparseable>"),
    ],
)
def test_safe_url_for_log_masks_token_segments(url: object, expected: str) -> None:
    from red_team.scope.errors import safe_url_for_log

    assert safe_url_for_log(url) == expected
