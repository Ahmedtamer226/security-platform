"""M07-01 vendor-neutral containment intents.

An intent says *what* to do ("block this IP"), never *how* (FortiGate API call,
iptables rule, nginx deny). Drivers translate intents into vendor actions, so adding a
new firewall means adding one driver, not touching playbooks.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import StrEnum


class Action(StrEnum):
    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"
    DISABLE_USER = "disable_user"
    VIRTUAL_PATCH = "virtual_patch"
    NONE = "none"


class TargetKind(StrEnum):
    IP = "ip"
    HOST = "host"
    USER = "user"
    WEB_PATH = "web_path"


_USER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,252}$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$")


class IntentError(ValueError):
    pass


@dataclass(frozen=True)
class ContainmentIntent:
    action: Action
    kind: TargetKind
    value: str                 # IP, host name, account name, or "host|/path"
    target_tier: int
    confidence: float
    incident_id: str
    alert_id: str
    reason: str
    tags: tuple[str, ...] = field(default=())
    registered: bool = True    # False: unknown asset, so a human must approve (M07-02)

    def __post_init__(self) -> None:
        # Strict validation: values end up inside firewall rules, shell commands and nginx
        # config, so anything unexpected is refused here (no injection through log data).
        v = self.value
        if self.kind is TargetKind.IP:
            ipaddress.ip_address(v)
        elif self.kind is TargetKind.HOST and not _HOST_RE.match(v):
            raise IntentError(f"invalid host name: {v!r}")
        elif self.kind is TargetKind.USER and not _USER_RE.match(v):
            raise IntentError(f"invalid account name: {v!r}")
        elif self.kind is TargetKind.WEB_PATH:
            host, _, path = v.partition("|")
            if not _HOST_RE.match(host) or not _PATH_RE.match(path):
                raise IntentError(f"invalid virtual-patch target: {v!r}")

    def describe(self) -> str:
        return f"{self.action.value} {self.kind.value}={self.value}"
