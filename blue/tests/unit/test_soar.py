"""M07-01 drivers, M07-02 tiered autonomy, M07-03 self-DoS guard, virtual-patch rules."""

from __future__ import annotations

import json

import pytest
import yaml

from blue_team.config import DEFAULT_CONFIG
from blue_team.soar.drivers.lab_proxy import LabProxyDriver
from blue_team.soar.drivers.vendors import ActiveDirectoryDriver, FortiGateDriver, IptablesDriver
from blue_team.soar.intents import Action, ContainmentIntent, IntentError, TargetKind
from blue_team.soar.safety import Decision, SafetyGate
from blue_team.soar.vpatch import blocked, render_nginx

IID = "a3bb189e-8bf9-4888-9912-ace4e6543002"
AID = "b3bb189e-8bf9-4888-9912-ace4e6543003"
SOAR = yaml.safe_load(DEFAULT_CONFIG.read_text())["soar"]


def intent(action=Action.BLOCK_IP, kind=TargetKind.IP, value="172.20.0.10", tier=4, conf=0.95, tags=()):
    return ContainmentIntent(action, kind, value, tier, conf, IID, AID, "test", tags)


@pytest.mark.parametrize("bad", ["1.2.3.4; rm -rf /", "$(id)", "172.20.0.10 -j ACCEPT"])
def test_ip_targets_are_strictly_validated(bad):
    with pytest.raises(ValueError):
        intent(value=bad)


@pytest.mark.parametrize("kind,bad", [(TargetKind.USER, "bob; Disable-ADAccount admin"), (TargetKind.USER, "a`id`"),
                                      (TargetKind.HOST, "web01 && reboot"), (TargetKind.WEB_PATH, "h.lab|/a;b"),
                                      (TargetKind.WEB_PATH, "h.lab|/a\"; return 200; #")])
def test_other_targets_refuse_injection(kind, bad):
    with pytest.raises(IntentError):
        intent(Action.DISABLE_USER if kind is TargetKind.USER else Action.ISOLATE_HOST, kind, bad)


@pytest.mark.parametrize("kind,value", [(TargetKind.IP, "172.22.0.1"), (TargetKind.IP, "172.22.0.40"),
                                        (TargetKind.IP, "172.21.0.5"), (TargetKind.HOST, "dc01"),
                                        (TargetKind.USER, "krbtgt"), (TargetKind.USER, "administrator")])
def test_protected_infrastructure_is_always_refused(kind, value):
    gate = SafetyGate(SOAR)
    act = {TargetKind.IP: Action.BLOCK_IP, TargetKind.HOST: Action.ISOLATE_HOST, TargetKind.USER: Action.DISABLE_USER}[kind]
    res = gate.decide(intent(act, kind, value, tier=4, conf=1.0), low_confidence=False)
    assert res.decision is Decision.REFUSED and "self-DoS" in res.reason


def test_tier_policy():
    gate = SafetyGate(SOAR)
    assert gate.decide(intent(tier=1), low_confidence=False).decision is Decision.PENDING_APPROVAL
    assert gate.decide(intent(tier=2), low_confidence=False).decision is Decision.PENDING_APPROVAL
    assert gate.decide(intent(tier=3), low_confidence=False).decision is Decision.AUTO_EXECUTE
    assert gate.decide(intent(tier=4, conf=0.6), low_confidence=False).decision is Decision.PENDING_APPROVAL
    assert gate.decide(intent(tier=4), low_confidence=True).decision is Decision.PENDING_APPROVAL


def test_lab_proxy_driver_writes_atomically_and_idempotently(tmp_path):
    drv = LabProxyDriver(tmp_path / "c.json", resolve_host=lambda h: "172.22.0.51" if h == "web01" else None)
    r1 = drv.execute(intent())
    r2 = drv.execute(intent())
    doc = json.loads((tmp_path / "c.json").read_text())
    assert r1.status == r2.status == "executed" and doc["revision"] == 1 and len(doc["rules"]) == 1
    r3 = drv.execute(intent(Action.ISOLATE_HOST, TargetKind.HOST, "web01"))
    assert r3.command["value"] == "172.22.0.51"
    drv.rollback(r1)
    doc = drv.read()
    assert doc["revision"] == 3 and [r["value"] for r in doc["rules"]] == ["172.22.0.51"]
    assert not list(tmp_path.glob(".containment.*"))  # no temp files left behind


def test_lab_proxy_unresolvable_host_fails(tmp_path):
    assert LabProxyDriver(tmp_path / "c.json").execute(intent(Action.ISOLATE_HOST, TargetKind.HOST, "ghost")).status == "failed"


def test_iptables_builds_argv_and_runs_only_when_live():
    calls = []
    drv = IptablesDriver(runner=lambda argv: calls.append(argv) or 0)
    dry = drv.execute(intent(), dry_run=True)
    assert dry.status == "simulated" and "iptables -I FORWARD -s 172.20.0.10 -j DROP" in dry.command and not calls
    live = drv.execute(intent(Action.ISOLATE_HOST), dry_run=False)
    assert live.status == "executed" and len(calls) == 2 and all(isinstance(c, list) for c in calls)
    undo = drv.rollback(live, dry_run=False)
    assert undo.status == "rolled_back" and " -D " in undo.command


def test_fortigate_and_ad_drivers_build_real_requests():
    fg = FortiGateDriver().execute(intent())
    assert fg.status == "simulated" and fg.command["json"]["ip_addresses"] == ["172.20.0.10"]
    assert "/api/v2/monitor/user/banned/add_users" in fg.command["url"]
    sent = FortiGateDriver(sender=lambda req: 200).execute(intent(), dry_run=False)
    assert sent.status == "executed"
    ad = ActiveDirectoryDriver().execute(intent(Action.DISABLE_USER, TargetKind.USER, "m.saleh"))
    assert ad.status == "simulated" and ad.command.endswith("Disable-ADAccount -Identity m.saleh")


def test_virtual_patch_matching_payload_and_exact_modes():
    rules = [{"rule_id": "p", "action": "virtual_patch", "value": "juice-shop.lab|/rest/products/search", "mode": "payload"},
             {"rule_id": "e", "action": "virtual_patch", "value": "juice-shop.lab|/rest/basket/2", "mode": "exact"},
             {"rule_id": "b", "action": "block_ip", "value": "172.20.0.10"}]
    hit = lambda uri, src="172.20.0.11", host="juice-shop.lab": blocked(rules, src_ip=src, host=host, request_uri=uri)  # noqa: E731
    assert hit("/rest/products/search?q=%27%20OR%201=1--") == "p"
    assert hit("/rest/products/search?q=<script>") == "p"
    assert hit("/rest/products/search?q=apple") is None          # benign request still works
    assert hit("/rest/basket/2") == "e" and hit("/rest/basket/1") is None
    assert hit("/", src="172.20.0.10") == "b"
    assert hit("/rest/basket/2", host="flask-lab.lab") is None


def test_nginx_render_contains_every_rule():
    conf = render_nginx({"revision": 7, "rules": [
        {"rule_id": "b", "action": "block_ip", "value": "172.20.0.10", "incident_id": IID},
        {"rule_id": "e", "action": "virtual_patch", "value": "juice-shop.lab|/rest/basket/2", "mode": "exact"},
        {"rule_id": "bad", "action": "block_ip", "value": "1.1.1.1; deny all"}]})
    assert "revision 7" in conf and "172.20.0.10 1;" in conf and "basket" in conf
    assert "deny all" not in conf  # invalid values are dropped, never rendered
