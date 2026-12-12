"""M04-01 scope guard tests.

The first block is the exact list the team plan requires (p.14):
public IP + public hostname, hostname resolving outside the lab, off-scope
redirect, cloud metadata SSRF target, and a valid in-scope lab target.
"""

from __future__ import annotations

import socket

import pytest

from red_team.scope import (
    OutOfScopeError,
    ScopeConfig,
    ScopeGuard,
    ScopeReason,
    StaticResolver,
)
from red_team.scope.resolver import ResolutionError, SystemResolver

# ---------------------------------------------------------------------------
# Required by the team plan
# ---------------------------------------------------------------------------


def test_rejects_public_ip(guard: ScopeGuard) -> None:
    d = guard.check("http://8.8.8.8/")
    assert not d.allowed
    assert d.reason is ScopeReason.IP_HARD_DENIED


def test_rejects_public_hostname(guard: ScopeGuard) -> None:
    d = guard.check("https://public.example/login")
    assert not d.allowed
    assert d.reason is ScopeReason.HOST_NOT_ALLOWLISTED


def test_rejects_hostname_resolving_outside_lab(
    guard: ScopeGuard, resolver: StaticResolver
) -> None:
    # Even an allowlisted *name* is refused when its answer points outside the lab.
    resolver.set("juice-shop.lab", ["203.0.113.66"])
    d = guard.check("http://juice-shop.lab:3000/")
    assert not d.allowed
    assert d.reason is ScopeReason.IP_NOT_IN_ALLOWED_NETWORK


def test_rejects_redirect_to_out_of_scope_host(guard: ScopeGuard) -> None:
    current = "http://juice-shop.lab:3000/redirect"
    assert guard.check(current).allowed
    d = guard.check_redirect(current, "http://8.8.8.8/steal")
    assert not d.allowed
    assert d.reason is ScopeReason.IP_HARD_DENIED


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/",
        "http://metadata.lab/",  # allowlisted? no - and resolves to metadata anyway
    ],
)
def test_blocks_ssrf_to_cloud_metadata(guard: ScopeGuard, url: str) -> None:
    assert not guard.is_in_scope(url)


def test_metadata_blocked_even_if_hostname_listed(resolver: StaticResolver) -> None:
    cfg = ScopeConfig(allowed_hosts=["metadata.lab"], allowed_networks=["172.20.0.0/16"])
    d = ScopeGuard(cfg, resolver).check("http://metadata.lab/")
    assert d.reason is ScopeReason.IP_HARD_DENIED


@pytest.mark.parametrize(
    "url",
    [
        "http://juice-shop.lab:3000/rest/products",
        "https://flask-lab.lab:5000/api/chat",
        "http://localhost:8080/",
        "http://127.0.0.1:3000/",
        "http://[::1]:3000/",
        "http://172.20.0.42/",
        "http://JUICE-SHOP.LAB:3000/",  # host matching is case-insensitive
        "http://juice-shop.lab.:3000/",  # trailing-dot FQDN form
    ],
)
def test_allows_valid_lab_targets(guard: ScopeGuard, url: str) -> None:
    d = guard.check(url)
    assert d.allowed, d
    assert d.reason is ScopeReason.ALLOWED
    assert d.resolved_ips  # the decision records what was checked (for IP pinning)


# ---------------------------------------------------------------------------
# DNS-based bypass attempts
# ---------------------------------------------------------------------------


def test_dns_rebinding_between_checks(guard: ScopeGuard, resolver: StaticResolver) -> None:
    url = "http://juice-shop.lab:3000/"
    assert guard.is_in_scope(url)
    resolver.set("juice-shop.lab", ["8.8.8.8"])  # attacker flips the record
    assert not guard.is_in_scope(url)  # re-resolved on every check, never cached


def test_any_bad_address_rejects_the_whole_name(
    guard: ScopeGuard, resolver: StaticResolver
) -> None:
    # Split-horizon: one lab A-record, one public. Must not pass on the "good" one.
    resolver.set("juice-shop.lab", ["172.20.0.10", "198.51.100.7"])
    assert not guard.is_in_scope("http://juice-shop.lab:3000/")


def test_unresolvable_host_fails_closed(guard: ScopeGuard, resolver: StaticResolver) -> None:
    resolver.set("juice-shop.lab", [])
    d = guard.check("http://juice-shop.lab:3000/")
    assert d.reason is ScopeReason.RESOLUTION_FAILED


def test_resolver_crash_fails_closed(guard: ScopeGuard) -> None:
    class Boom:
        def resolve(self, hostname: str):
            raise RuntimeError("resolver exploded")

    g = ScopeGuard(guard.config, Boom())
    d = g.check("http://juice-shop.lab:3000/")
    assert not d.allowed
    assert d.reason is ScopeReason.RESOLUTION_FAILED


def test_unlisted_host_in_lab_subnet_denied_in_strict_mode(guard: ScopeGuard) -> None:
    # unlisted.lab resolves into 172.20.0.0/16 but nobody approved it (rule 7).
    d = guard.check("http://unlisted.lab/")
    assert d.reason is ScopeReason.HOST_NOT_ALLOWLISTED


def test_unlisted_host_admitted_when_subnet_admission_enabled(resolver: StaticResolver) -> None:
    cfg = ScopeConfig(
        allowed_networks=["172.20.0.0/16"], admit_unlisted_hosts_in_allowed_networks=True
    )
    g = ScopeGuard(cfg, resolver)
    assert g.is_in_scope("http://unlisted.lab/")
    assert not g.is_in_scope("http://public.example/")  # still checked by IP


# ---------------------------------------------------------------------------
# URL-parsing tricks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://localhost@8.8.8.8/", ScopeReason.CREDENTIALS_IN_URL),
        ("http://user:pw@juice-shop.lab/", ScopeReason.CREDENTIALS_IN_URL),
        ("ftp://juice-shop.lab/", ScopeReason.SCHEME_NOT_ALLOWED),
        ("file:///etc/passwd", ScopeReason.SCHEME_NOT_ALLOWED),
        ("gopher://127.0.0.1:6379/", ScopeReason.SCHEME_NOT_ALLOWED),
        ("javascript:alert(1)", ScopeReason.SCHEME_NOT_ALLOWED),
        ("//juice-shop.lab/", ScopeReason.SCHEME_NOT_ALLOWED),
        ("http:///nohost", ScopeReason.MISSING_HOST),
        ("http://juice-shop.lab:99999/", ScopeReason.MALFORMED_URL),
        ("http://juice-shop.lab/\r\nHost: evil", ScopeReason.MALFORMED_URL),
        ("", ScopeReason.MALFORMED_URL),
        ("http://[::1/", ScopeReason.MALFORMED_URL),
        # Non-canonical IPv4 encodings are treated as hostnames -> not allowlisted.
        ("http://2130706433/", ScopeReason.HOST_NOT_ALLOWLISTED),
        ("http://0x7f.0.0.1/", ScopeReason.HOST_NOT_ALLOWLISTED),
        ("http://0177.0.0.1/", ScopeReason.HOST_NOT_ALLOWLISTED),
        ("http://127.1/", ScopeReason.HOST_NOT_ALLOWLISTED),
        # Wrong network even though private.
        ("http://10.0.0.5/", ScopeReason.IP_NOT_IN_ALLOWED_NETWORK),
        ("http://192.168.1.1/", ScopeReason.IP_NOT_IN_ALLOWED_NETWORK),
        ("http://127.0.0.2/", ScopeReason.IP_NOT_IN_ALLOWED_NETWORK),
        # Hard floor.
        ("http://0.0.0.0/", ScopeReason.IP_HARD_DENIED),
        ("http://[::]/", ScopeReason.IP_HARD_DENIED),
        ("http://[::ffff:8.8.8.8]/", ScopeReason.IP_HARD_DENIED),
        ("http://255.255.255.255/", ScopeReason.IP_HARD_DENIED),
        ("http://224.0.0.1/", ScopeReason.IP_HARD_DENIED),
    ],
)
def test_rejects_parsing_tricks(guard: ScopeGuard, url: str, reason: ScopeReason) -> None:
    d = guard.check(url)
    assert not d.allowed
    assert d.reason is reason, d


def test_non_string_input_is_denied_not_raised(guard: ScopeGuard) -> None:
    assert guard.check(None).reason is ScopeReason.MALFORMED_URL  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Redirects and raising API
# ---------------------------------------------------------------------------


def test_relative_redirect_stays_in_scope(guard: ScopeGuard) -> None:
    d = guard.check_redirect("http://juice-shop.lab:3000/a/b", "../profile")
    assert d.allowed
    assert d.url == "http://juice-shop.lab:3000/profile"


def test_protocol_relative_redirect_off_scope(guard: ScopeGuard) -> None:
    assert not guard.check_redirect("http://juice-shop.lab:3000/", "//public.example/x").allowed


def test_redirect_to_metadata(guard: ScopeGuard) -> None:
    d = guard.check_redirect("http://flask-lab.lab:5000/fetch", "http://169.254.169.254/")
    assert d.reason is ScopeReason.IP_HARD_DENIED


def test_ensure_in_scope_raises_with_decision(guard: ScopeGuard) -> None:
    with pytest.raises(OutOfScopeError) as exc:
        guard.ensure_in_scope("http://8.8.8.8/")
    assert exc.value.decision.reason is ScopeReason.IP_HARD_DENIED
    assert guard.ensure_in_scope("http://localhost/").allowed


def test_decision_is_truthy_only_when_allowed(guard: ScopeGuard) -> None:
    assert guard.check("http://localhost/")
    assert not guard.check("http://8.8.8.8/")


def test_query_string_is_not_logged(guard: ScopeGuard, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO", logger="red_team.scope")
    guard.check("http://juice-shop.lab:3000/x?token=SECRET123")
    assert "SECRET123" not in caplog.text
    assert "scope_decision allowed=True" in caplog.text


# ---------------------------------------------------------------------------
# Resolvers
# ---------------------------------------------------------------------------


def test_system_resolver_returns_all_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.20.0.10", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%eth0", 0, 0, 2)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.20.0.10", 0)),
    ]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: fake)
    ips = SystemResolver().resolve("juice-shop.lab")
    assert [str(i) for i in ips] == ["172.20.0.10", "fe80::1"]


def test_system_resolver_wraps_dns_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def nx(*_a, **_k):
        raise socket.gaierror("NXDOMAIN")

    monkeypatch.setattr(socket, "getaddrinfo", nx)
    with pytest.raises(ResolutionError):
        SystemResolver().resolve("nope.lab")


def test_system_resolver_used_through_guard_rejects_link_local(
    monkeypatch: pytest.MonkeyPatch, guard: ScopeGuard
) -> None:
    fake = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%eth0", 0, 0, 2))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: fake)
    g = ScopeGuard(guard.config, SystemResolver())
    assert g.check("http://juice-shop.lab/").reason is ScopeReason.IP_HARD_DENIED


# ---------------------------------------------------------------------------
# No secrets in error messages or decision reprs (plan p.14)
# ---------------------------------------------------------------------------

SECRET_URLS = [
    "http://8.8.8.8/api?token=SEKRET-QS#frag-SEKRET",
    "http://admin:SEKRET-PW@juice-shop.lab:3000/login?session=SEKRET-QS",
    "http://public.example/reset?key=SEKRET-QS",
]


@pytest.mark.parametrize("url", SECRET_URLS)
def test_out_of_scope_error_message_is_redacted(guard: ScopeGuard, url: str) -> None:
    with pytest.raises(OutOfScopeError) as exc:
        guard.ensure_in_scope(url)
    message = str(exc.value)
    assert "SEKRET" not in message
    assert exc.value.decision.reason.value in message  # still diagnosable
    assert exc.value.decision.url == url  # full value kept for callers


@pytest.mark.parametrize("url", SECRET_URLS)
def test_decision_repr_has_no_url_secrets(guard: ScopeGuard, url: str) -> None:
    assert "SEKRET" not in repr(guard.check(url))


def test_scope_log_lines_are_redacted(guard: ScopeGuard, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("INFO", logger="red_team.scope"):
        for url in SECRET_URLS:
            guard.check(url)
    assert caplog.records
    assert "SEKRET" not in caplog.text


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("http://u:p@juice-shop.lab:3000/a/b?x=1#y", "http://juice-shop.lab/a/b"),
        (None, "<non-string url>"),
        ("http://[::1/", "<unparseable>"),
    ],
)
def test_safe_url_for_log(value: object, expected: str) -> None:
    from red_team.scope.errors import safe_url_for_log

    assert safe_url_for_log(value) == expected


# ---------------------------------------------------------------------------
# vet_host: the connect-time entry point used by the pinned backend
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "reason"),
    [
        ("juice-shop.lab", ScopeReason.ALLOWED),
        ("JUICE-SHOP.LAB.", ScopeReason.ALLOWED),
        ("172.20.0.10", ScopeReason.ALLOWED),
        ("::1", ScopeReason.ALLOWED),
        ("8.8.8.8", ScopeReason.IP_HARD_DENIED),
        ("169.254.169.254", ScopeReason.IP_HARD_DENIED),
        ("unlisted.lab", ScopeReason.HOST_NOT_ALLOWLISTED),
        ("split-horizon.lab", ScopeReason.HOST_NOT_ALLOWLISTED),
        ("nxdomain.lab", ScopeReason.HOST_NOT_ALLOWLISTED),
        ("2130706433", ScopeReason.HOST_NOT_ALLOWLISTED),
    ],
)
def test_vet_host_matches_url_rules(guard: ScopeGuard, host: str, reason: ScopeReason) -> None:
    d = guard.vet_host(host)
    assert d.reason is reason
    assert d.allowed is (reason is ScopeReason.ALLOWED)
    if d.allowed:
        assert d.resolved_ips  # the pinned backend connects only to these


@pytest.mark.parametrize("host", ["", " ", "a b", "x\r\n", "user@juice-shop.lab", "a/b", None, 5])
def test_vet_host_rejects_malformed_input(guard: ScopeGuard, host: object) -> None:
    d = guard.vet_host(host)  # type: ignore[arg-type]
    assert not d.allowed
    assert d.reason is ScopeReason.MALFORMED_URL


def test_vet_host_returns_the_ips_it_checked(resolver: StaticResolver, guard: ScopeGuard) -> None:
    resolver.set("juice-shop.lab", ["172.20.0.10", "172.20.0.14"])
    assert [str(i) for i in guard.vet_host("juice-shop.lab").resolved_ips] == [
        "172.20.0.10",
        "172.20.0.14",
    ]
    resolver.set("juice-shop.lab", ["172.20.0.10", "203.0.113.66"])
    assert not guard.vet_host("juice-shop.lab").allowed


def test_network_kill_switch_is_active() -> None:
    """Meta-test: proves conftest blocks real sockets/DNS in every test."""
    from tests.conftest import NetworkAccessError

    with pytest.raises(NetworkAccessError):
        socket.getaddrinfo("example.com", 80)
    with pytest.raises(NetworkAccessError):
        socket.create_connection(("127.0.0.1", 9))
