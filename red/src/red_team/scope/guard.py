"""M04-01 Hard-Coded Target Allowlist Guardrail.

``ScopeGuard.check(url)`` is the single decision point the team plan asks for
("one is_in_scope(url) function, used everywhere"). Every outbound path -
the HTTP client, redirects, Playwright navigation (M04-02) and SSRF payload
destinations - must call it before a socket opens.

Decision order (first failure wins, everything fails closed):

1. URL parses, scheme is allowed, a host is present, no credentials in the URL.
2. Host is an IP literal  -> that IP is checked.
   Host is a DNS name     -> it must be explicitly allowlisted (strict default),
                             then it is resolved and *every* returned IP is checked.
3. Each IP: not in the hard-coded deny floor, and inside an allowlisted network.

The host-and-IP half of that decision is also exposed as :meth:`ScopeGuard.vet_host`.
The connect-time backend (``pinned_backend.py``) calls it inside the network layer
and connects only to the IPs that same call vetted, which closes the
resolve-then-connect DNS-rebinding (TOCTOU) gap.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urljoin, urlsplit

from red_team.scope.config import IPAddress, ScopeConfig, is_hard_denied, normalize_ip
from red_team.scope.errors import OutOfScopeError, safe_url_for_log
from red_team.scope.resolver import ResolutionError, Resolver, SystemResolver

logger = logging.getLogger("red_team.scope")


class ScopeReason(StrEnum):
    """Machine-readable reason codes, stable for logs and tests."""

    ALLOWED = "allowed"
    MALFORMED_URL = "malformed_url"
    SCHEME_NOT_ALLOWED = "scheme_not_allowed"
    MISSING_HOST = "missing_host"
    CREDENTIALS_IN_URL = "credentials_in_url"
    HOST_NOT_ALLOWLISTED = "host_not_allowlisted"
    RESOLUTION_FAILED = "resolution_failed"
    IP_HARD_DENIED = "ip_hard_denied"
    IP_NOT_IN_ALLOWED_NETWORK = "ip_not_in_allowed_network"
    #: Transport level: the Host header names another site than the checked URL.
    HOST_HEADER_MISMATCH = "host_header_mismatch"
    #: Live lab mode only: the destination port is not in the live port allowlist.
    PORT_NOT_ALLOWED = "port_not_allowed"


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    # repr=False: a logged/printed decision must not leak query-string tokens or
    # userinfo; the full value stays available as ``decision.url``.
    url: str = field(repr=False)
    allowed: bool
    reason: ScopeReason
    detail: str = ""
    host: str | None = None
    resolved_ips: tuple[IPAddress, ...] = field(default_factory=tuple)

    def __bool__(self) -> bool:  # lets callers write `if guard.check(url):`
        return self.allowed


class ScopeGuard:
    """Strict allowlist enforcement. Stateless apart from its config and resolver."""

    def __init__(self, config: ScopeConfig, resolver: Resolver | None = None) -> None:
        self._config = config
        self._resolver: Resolver = resolver or SystemResolver()

    @property
    def config(self) -> ScopeConfig:
        return self._config

    # ---- public API --------------------------------------------------------

    def check(self, url: str) -> ScopeDecision:
        """Return a decision for ``url``. Never raises for bad input; never connects."""
        decision = self._decide(url)
        log = logger.info if decision.allowed else logger.warning
        log(
            "scope_decision allowed=%s reason=%s host=%s ips=%s url=%s",
            decision.allowed,
            decision.reason.value,
            decision.host,
            ",".join(str(i) for i in decision.resolved_ips),
            safe_url_for_log(url),
        )
        return decision

    def is_in_scope(self, url: str) -> bool:
        return self.check(url).allowed

    def ensure_in_scope(self, url: str) -> ScopeDecision:
        """Like :meth:`check` but raises :class:`OutOfScopeError` on denial."""
        decision = self.check(url)
        if not decision.allowed:
            raise OutOfScopeError(decision)
        return decision

    def vet_host(self, host: str) -> ScopeDecision:
        """Check a bare host (DNS name or IP literal) without a URL around it.

        Used at connect time by the pinned network backend: the returned
        ``resolved_ips`` are the *only* addresses the caller may connect to.
        Applies the same allowlist, resolution and per-IP rules as :meth:`check`.
        """
        if not isinstance(host, str) or not host or any(c in host for c in " \r\n\t\x00/@"):
            decision = ScopeDecision(
                repr(host), False, ScopeReason.MALFORMED_URL, "invalid host for connect"
            )
        else:
            decision = self._vet(host, host.lower())
        log = logger.info if decision.allowed else logger.warning
        log(
            "scope_connect allowed=%s reason=%s host=%s ips=%s",
            decision.allowed,
            decision.reason.value,
            decision.host,
            ",".join(str(i) for i in decision.resolved_ips),
        )
        return decision

    def check_redirect(self, current_url: str, location: str) -> ScopeDecision:
        """Re-check a 3xx ``Location`` (absolute or relative) before following it.

        Plan rule 5: every redirect is re-resolved and re-checked; an
        off-scope redirect is dropped.
        """
        return self.check(urljoin(current_url, location))

    # ---- internals ---------------------------------------------------------

    def _decide(self, url: str) -> ScopeDecision:
        def deny(
            reason: ScopeReason,
            detail: str,
            host: str | None = None,
            ips: tuple[IPAddress, ...] = (),
        ) -> ScopeDecision:
            return ScopeDecision(url, False, reason, detail, host, ips)

        if not isinstance(url, str) or not url or any(c in url for c in "\r\n\t\x00"):
            return deny(ScopeReason.MALFORMED_URL, "empty, non-string or contains control chars")
        try:
            parts = urlsplit(url.strip())
            host = parts.hostname  # lower-cased, brackets stripped for IPv6
            _ = parts.port  # raises ValueError on a non-numeric/out-of-range port
        except ValueError as exc:
            return deny(ScopeReason.MALFORMED_URL, str(exc))

        scheme = parts.scheme.lower()
        if scheme not in self._config.allowed_schemes:
            return deny(ScopeReason.SCHEME_NOT_ALLOWED, f"scheme {scheme!r} not allowed")
        if not host:
            return deny(ScopeReason.MISSING_HOST, "URL has no host")
        if parts.username is not None or parts.password is not None:
            # "http://localhost@evil.example" style confusion is refused outright.
            return deny(ScopeReason.CREDENTIALS_IN_URL, "userinfo in URL is not allowed", host)

        return self._vet(url, host)

    def _vet(self, url: str, host: str) -> ScopeDecision:
        """Steps 2-3 of the decision: resolve ``host`` (if needed) and check every IP."""

        def deny(
            reason: ScopeReason,
            detail: str,
            host: str | None = None,
            ips: tuple[IPAddress, ...] = (),
        ) -> ScopeDecision:
            return ScopeDecision(url, False, reason, detail, host, ips)

        host = host.rstrip(".")
        ip_literal = _parse_ip_literal(host)
        if ip_literal is not None:
            ips: tuple[IPAddress, ...] = (ip_literal,)
        else:
            listed = host in self._config.allowed_hosts
            if not listed and not self._config.admit_unlisted_hosts_in_allowed_networks:
                return deny(
                    ScopeReason.HOST_NOT_ALLOWLISTED,
                    f"hostname {host!r} is not in allowed_hosts",
                    host,
                )
            try:
                ips = tuple(normalize_ip(ip) for ip in self._resolver.resolve(host))
            except ResolutionError as exc:
                return deny(ScopeReason.RESOLUTION_FAILED, str(exc), host)
            except Exception as exc:  # noqa: BLE001 - any resolver failure must fail closed
                return deny(ScopeReason.RESOLUTION_FAILED, f"resolver error: {exc!r}", host)
            if not ips:
                return deny(ScopeReason.RESOLUTION_FAILED, "no addresses", host)

        # Every address must pass; one bad A-record rejects the whole name.
        for ip in ips:
            if is_hard_denied(ip):
                return deny(
                    ScopeReason.IP_HARD_DENIED,
                    f"{ip} is in the hard-coded deny floor (public/metadata/reserved)",
                    host,
                    ips,
                )
            if not any(
                ip in net for net in self._config.allowed_networks if net.version == ip.version
            ):
                return deny(
                    ScopeReason.IP_NOT_IN_ALLOWED_NETWORK,
                    f"{ip} is not inside any allowed network",
                    host,
                    ips,
                )

        return ScopeDecision(url, True, ScopeReason.ALLOWED, "", host, ips)


_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def _effective_port(url: str) -> int | None:
    """The port a URL targets: its explicit port, else the scheme default."""
    parts = urlsplit(url.strip())
    if parts.port is not None:
        return parts.port
    return _DEFAULT_PORTS.get(parts.scheme.lower())


class PortRestrictedGuard(ScopeGuard):
    """A ``ScopeGuard`` that also restricts the destination *port* (live lab mode).

    The base allowlist admits ``localhost`` / ``127.0.0.1``, which on an operator's own
    machine would otherwise let a live run reach any local service (an LLM server, the
    Docker API, another app). The live lab path uses this guard to pin the destination to
    the lab's own ports and nothing else. The port is checked at the same chokepoint as the
    host -- :meth:`check`, which :meth:`ensure_in_scope`, :meth:`is_in_scope` and
    :meth:`check_redirect` all delegate to -- so an off-port target is refused before a
    socket opens. The port comes from the URL and cannot change after the check (unlike the
    resolved IP, which is re-vetted at connect), so a URL-level check is sufficient.
    """

    def __init__(
        self,
        config: ScopeConfig,
        resolver: Resolver | None = None,
        *,
        allowed_ports: Iterable[int],
    ) -> None:
        super().__init__(config, resolver)
        self._allowed_ports = frozenset(allowed_ports)
        if not self._allowed_ports:
            raise ValueError("PortRestrictedGuard needs at least one allowed port")

    @property
    def allowed_ports(self) -> frozenset[int]:
        return self._allowed_ports

    def check(self, url: str) -> ScopeDecision:
        decision = super().check(url)
        if not decision.allowed:
            return decision
        port = _effective_port(url)
        if port in self._allowed_ports:
            return decision
        logger.warning(
            "scope_decision allowed=False reason=port_not_allowed host=%s port=%s",
            decision.host,
            port,
        )
        return ScopeDecision(
            url,
            False,
            ScopeReason.PORT_NOT_ALLOWED,
            f"port {port} is not in the live port allowlist",
            decision.host,
            decision.resolved_ips,
        )


def _parse_ip_literal(host: str) -> IPAddress | None:
    """Parse a canonical IP literal; return None for DNS names.

    Only canonical dotted-quad / RFC 4291 forms count as IPs. Odd encodings
    such as ``2130706433`` or ``0x7f.1`` are treated as *hostnames*, which in
    strict mode are not allowlisted and therefore denied.
    """
    try:
        return normalize_ip(ipaddress.ip_address(host))
    except ValueError:
        return None
