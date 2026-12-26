"""Playbooks: alert -> containment intent (which action, against which target).

The mapping rule -> action lives in ``config/blue.yaml``. This module only knows how to
pick the *target* from the alert evidence:

* ``src_ip``       - the alert's source entity (must be an IP)
* ``host``         - the affected host (resolved to its IP by the lab-proxy driver)
* ``user``         - the account seen in the evidence (``m.saleh@CORP.LAB`` -> ``m.saleh``)
* ``ids_attacker`` - the attacker IP an IDS reported (ARP spoofing). Falls back to the
  alert entity, which the self-DoS guard will refuse if it is the gateway
* ``web_path``     - the attacked path of the web asset (``host|/path``), payload mode
"""

from __future__ import annotations

import ipaddress
from collections import Counter

from blue_team.detection.engine import Alert
from blue_team.detection.rules import payload_kind
from blue_team.events import SourceType
from blue_team.integration.assets import AssetRegistry
from blue_team.soar.intents import Action, ContainmentIntent, IntentError, TargetKind


def _is_ip(v: str | None) -> bool:
    try:
        ipaddress.ip_address(v or "")
        return True
    except ValueError:
        return False


def plan_intent(alert: Alert, incident_id: str, playbooks: dict, assets: AssetRegistry,
                unknown_tier: int = 1) -> tuple[ContainmentIntent | None, str]:
    pb = playbooks.get(alert.source) or playbooks.get("ML")
    if not pb:
        return None, "no playbook for this detection"
    action = Action(pb["action"])
    target = pb["target"]
    try:
        if target == "src_ip":
            if not _is_ip(alert.entity):
                return None, f"source {alert.entity} is not an IP address"
            kind, value = TargetKind.IP, alert.entity
            tier = assets.tier_of(value, unknown_tier)
            if action is Action.ISOLATE_HOST and assets.find(value):
                kind, value = TargetKind.HOST, assets.find(value).hostname  # type: ignore[union-attr]
        elif target == "host":
            host = alert.host_id or alert.entity
            kind, value = TargetKind.HOST, host
            tier = assets.tier_of(host, unknown_tier)
        elif target == "user":
            users = [e.user for e in alert.evidence if e.user]
            if not users:
                return None, "no account in the evidence"
            kind, value = TargetKind.USER, Counter(users).most_common(1)[0][0].split("@")[0].lower()
            tier = alert.asset_tier  # the directory the account lives in
        elif target == "ids_attacker":
            ids = [e.src_ip for e in alert.evidence if e.source_type is SourceType.SURICATA
                   and e.src_ip and e.src_ip != alert.entity]
            kind, value = TargetKind.IP, (ids[0] if ids else alert.entity)
            tier = assets.tier_of(value, unknown_tier)
        elif target == "web_path":
            paths = [e.url_path.split("?")[0] for e in alert.evidence
                     if e.source_type is SourceType.LAB_PROXY and e.url_path and payload_kind(e.url_path)]
            host = alert.asset_hostname or alert.host_id
            if not paths or not host:
                return None, "no attacked web path in the evidence"
            kind, value = TargetKind.WEB_PATH, f"{host}|{Counter(paths).most_common(1)[0][0]}"
            tier = alert.asset_tier
        else:
            return None, f"unknown target selector {target}"
        # The gate uses the MORE critical of (containment target, affected asset): isolating a
        # tier-4 workstation to protect a tier-1 domain controller still needs a human, and
        # GRC requires approved_by for executed containment on tier 1-2 assets (STD s.6.3).
        tier = min(tier, alert.asset_tier)
        # The thing being contained, and the asset the alert is about, must both be in the
        # registry before anything may happen without a human.
        target_key = value.split("|")[0] if kind is TargetKind.WEB_PATH else value
        registered = bool(alert.asset_id) and (kind is TargetKind.USER or assets.find(target_key) is not None)
        intent = ContainmentIntent(action, kind, value, tier, alert.confidence, incident_id, alert.alert_id,
                                   reason=f"{alert.name} ({', '.join(alert.mitre_ids)})",
                                   tags=("payload",) if action is Action.VIRTUAL_PATCH else (),
                                   registered=registered)
        return intent, "planned"
    except (IntentError, ValueError) as e:
        return None, f"target refused by validation: {e}"
