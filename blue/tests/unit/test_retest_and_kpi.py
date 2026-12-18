"""M07-04 PoC retest (shared outcome table) and KPI/incident rules."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from blue_team.integration.incident import Incident, kpis
from blue_team.integration.retest import LabTwinReplayer, attack_paths, decide

T0 = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)


@pytest.mark.parametrize("success,failure,control,expected", [
    ([True], [False], True, "vulnerable"),
    ([False], [True], True, "patched"),
    ([False], [False], True, "patched"),
    ([True], [True], True, "inconclusive"),   # contradictory
    ([False], [True], False, "inconclusive"),  # never "patched" without a healthy control check
    ([None], [False], True, "inconclusive"),
])
def test_shared_outcome_table(success, failure, control, expected):
    assert decide(success, failure, control)[0] == expected


@pytest.mark.parametrize("name", ["poc_reflected_xss", "poc_chain_idor"])
def test_virtual_patch_turns_vulnerable_into_patched(poc, name):
    rules: list[dict] = []
    twin = LabTwinReplayer(lambda: rules)
    p = poc(name)
    assert twin.replay(p, exercise_run_id=p["exercise_run_id"]).result == "vulnerable"
    for host, path in attack_paths(p):
        rules.append({"rule_id": "x", "action": "virtual_patch", "value": f"{host}|{path}", "mode": "exact"})
    out = twin.replay(p, exercise_run_id=p["exercise_run_id"])
    assert (out.result, out.control_check) == ("patched", "passed")


def test_blocking_only_the_attacker_does_not_fix_the_bug(poc):
    rules = [{"rule_id": "b", "action": "block_ip", "value": "172.20.0.10"}]
    assert LabTwinReplayer(lambda: rules).replay(poc("poc_chain_idor"), exercise_run_id="x").result == "vulnerable"


def test_blocking_the_login_is_inconclusive_not_patched(poc):
    rules = [{"rule_id": "l", "action": "virtual_patch", "value": "juice-shop.lab|/rest/user/login", "mode": "exact"}]
    out = LabTwinReplayer(lambda: rules).replay(poc("poc_reflected_xss"), exercise_run_id="x")
    assert out.result == "inconclusive" and out.reason == "auth_failed"


def test_kpi_definitions():
    k = kpis(T0, T0 + timedelta(seconds=30), T0 + timedelta(seconds=90), T0 + timedelta(seconds=600))
    assert k == {"mttd_sec": 30, "mttc_sec": 60, "mttr_sec": 570}
    assert kpis(None, T0, None, None) == {"mttd_sec": None, "mttc_sec": None, "mttr_sec": None}


def _incident(**over):
    base = dict(incident_id="a3bb189e-8bf9-4888-9912-ace4e6543002", exercise_run_id="66f67171-8704-4437-9b92-de4f9b4715af",
                asset_id="d8162aaf-6c70-42ed-8e96-7ffa40104d0e", revision=1,
                alert_ids=["b3bb189e-8bf9-4888-9912-ace4e6543003"], mitre_ids=["T1190"],
                xai_explanation={"model": "m", "score": 0.9, "top_features": [{"feature": "f", "value": 1, "shap": 0.2}],
                                 "summary": "s"},
                containment_action="virtual_patch", containment_status="executed", approved_by="soc-analyst-01",
                attack_started_at=T0, detected_at=T0 + timedelta(seconds=10), contained_at=T0 + timedelta(seconds=70),
                resolved_at=None, mttd_sec=10, mttc_sec=60, mttr_sec=None, related_finding_ids=[], poc_retests=[])
    base.update(over)
    return Incident(**base)


def test_incident_cross_field_rules():
    inc = _incident()
    inc.validate_tier_rule(2)
    assert inc.payload()["detected_at"] == "2026-12-15T10:00:10Z"
    with pytest.raises(ValueError, match="mttc_sec"):
        _incident(mttc_sec=5)
    with pytest.raises(ValueError, match="approved_by"):
        _incident(approved_by=None).validate_tier_rule(1)
    with pytest.raises(ValueError):
        _incident(poc_retests=[{"poc_id": "a3bb189e-8bf9-4888-9912-ace4e6543002", "finding_id": "a3bb189e-8bf9-4888-9912-ace4e6543002",
                                "result": "patched", "control_check": "failed", "retested_at": T0}])
    with pytest.raises(ValueError):
        _incident(mitre_ids=["T1190", "T1190"])
    with pytest.raises(ValueError):
        _incident(extra_field=1)
