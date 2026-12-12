"""Hostname resolution for the scope guard.

The guard checks the IP addresses a hostname *resolves to*, not the hostname
string. Resolution sits behind a small protocol so that:

* unit tests inject :class:`StaticResolver` and never touch real DNS;
* a later milestone can plug in a resolver that reads Docker's embedded DNS.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Mapping, Sequence
from typing import Protocol

from red_team.scope.config import IPAddress


class ResolutionError(Exception):
    """The hostname could not be resolved. The guard treats this as a denial."""


class Resolver(Protocol):
    def resolve(self, hostname: str) -> list[IPAddress]:
        """Return every address ``hostname`` resolves to, or raise ResolutionError."""
        ...


class SystemResolver:
    """Resolves through the operating system (``getaddrinfo``).

    Returns *all* addresses, so a name with one lab A-record and one public
    A-record is rejected as a whole instead of passing on the "good" one.
    """

    def resolve(self, hostname: str) -> list[IPAddress]:
        try:
            infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, UnicodeError, OSError) as exc:
            raise ResolutionError(f"cannot resolve {hostname!r}: {exc}") from exc
        addrs: list[IPAddress] = []
        for _family, _type, _proto, _canon, sockaddr in infos:
            # IPv6 sockaddr may carry a zone id ("fe80::1%eth0"); strip it.
            host = str(sockaddr[0]).split("%", 1)[0]
            ip = ipaddress.ip_address(host)
            if ip not in addrs:
                addrs.append(ip)
        if not addrs:
            raise ResolutionError(f"{hostname!r} resolved to no addresses")
        return addrs


class StaticResolver:
    """Deterministic in-memory resolver for tests and Standalone Mode (A-04).

    Unknown names raise ResolutionError, mirroring NXDOMAIN.
    """

    def __init__(self, table: Mapping[str, Sequence[str]]) -> None:
        self._table = {
            name.lower().rstrip("."): [ipaddress.ip_address(a) for a in addrs]
            for name, addrs in table.items()
        }

    def set(self, hostname: str, addrs: Sequence[str]) -> None:
        """Change a record at runtime - used to simulate DNS rebinding in tests."""
        self._table[hostname.lower().rstrip(".")] = [ipaddress.ip_address(a) for a in addrs]

    def resolve(self, hostname: str) -> list[IPAddress]:
        try:
            addrs = self._table[hostname.lower().rstrip(".")]
        except KeyError:
            raise ResolutionError(f"NXDOMAIN (static): {hostname!r}") from None
        if not addrs:
            raise ResolutionError(f"{hostname!r} resolved to no addresses")
        return list(addrs)
