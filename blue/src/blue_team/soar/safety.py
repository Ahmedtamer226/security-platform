"""M07-02 tiered autonomy + M07-03 self-DoS guard.

Decision order (first match wins):

1. **Protected infrastructure** (domain controller, gateway, SIEM/GRC, lab proxy,
   admin accounts) -> ``refused``. No playbook, no human click and no LLM can contain
   these through Blue: cutting them would be a self-inflicted denial of service.
2. **Unregistered asset** (target or affected asset not in the GRC registry)
   -> ``pending_approval``: an unknown asset is never assumed to be low-risk.
3. **Low confidence** (E02: unfamiliar pattern or score just over the threshold)
   -> ``pending_approval``: escalate instead of guessing.
4. **Tier 1/2 target** -> ``pending_approval``: the XAI rationale is shown and a
   named analyst must approve before anything happens.
5. **Tier 3/4 target with confidence >= min** -> ``auto_execute``.
6. Anything else -> ``pending_approval``.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import StrEnum

from blue_team.integration.assets import AssetRegistry
from blue_team.soar.intents import ContainmentIntent, TargetKind


class Decision(StrEnum):
    AUTO_EXECUTE = "auto_execute"
    PENDING_APPROVAL = "pending_approval"
    REFUSED = "refused"


@dataclass(frozen=True)
class GateResult:
    decision: Decision
    reason: str


class SafetyGate:
    def __init__(self, soar_cfg: dict, assets: AssetRegistry | None = None):
        self.assets = assets
        prot = soar_cfg.get("protected", {})
        self.protected_nets = [ipaddress.ip_network(x, strict=False) for x in prot.get("ips", [])]
        self.protected_hosts = {h.lower() for h in prot.get("hostnames", [])}
        self.protected_users = {u.lower() for u in prot.get("users", [])}
        self.auto_tiers = set(soar_cfg.get("auto_execute_tiers", [3, 4]))
        self.approval_tiers = set(soar_cfg.get("approval_required_tiers", [1, 2]))
        self.min_conf = float(soar_cfg.get("auto_execute_min_confidence", 0.8))

    def _protected_address(self, key: str) -> str | None:
        """Why this IP or host name is protected, under any name or address it is known by."""
        names, addresses = {key}, {key}
        asset = self.assets.find(key) if self.assets else None
        if asset:
            names.add(asset.hostname.lower())
            addresses.add(asset.ip or "")
        for address in addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                continue
            for net in self.protected_nets:
                if ip in net:
                    return f"{key} is protected infrastructure ({net})"
        for name in names:
            if name.split(".")[0] in self.protected_hosts:
                return f"{key} is protected infrastructure"
        return None

    def is_protected(self, intent: ContainmentIntent) -> str | None:
        v = intent.value.lower()
        if intent.kind is TargetKind.USER:
            return f"account {v} is a protected account" if v in self.protected_users else None
        return self._protected_address(v.split("|")[0])

    def decide(self, intent: ContainmentIntent, *, low_confidence: bool) -> GateResult:
        why = self.is_protected(intent)
        if why:
            return GateResult(Decision.REFUSED, f"self-DoS guard: {why}")
        if not intent.registered:
            return GateResult(Decision.PENDING_APPROVAL,
                              "unregistered asset: it is not assumed to be low-risk, human approval required")
        if low_confidence:
            return GateResult(Decision.PENDING_APPROVAL, "low confidence / unfamiliar pattern: human review (E02)")
        if intent.target_tier in self.approval_tiers:
            return GateResult(Decision.PENDING_APPROVAL,
                              f"target is a tier-{intent.target_tier} critical asset: human approval required")
        if intent.target_tier in self.auto_tiers and intent.confidence >= self.min_conf:
            return GateResult(Decision.AUTO_EXECUTE,
                              f"tier-{intent.target_tier} target and confidence {intent.confidence:.2f} >= {self.min_conf}")
        return GateResult(Decision.PENDING_APPROVAL,
                          f"confidence {intent.confidence:.2f} below auto threshold {self.min_conf}")
