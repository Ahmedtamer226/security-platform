"""M07-02: unknown assets are never contained automatically; approval needs a verified human."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest
import yaml

from blue_team.auth import Authenticator, AuthError
from blue_team.config import load_settings
from blue_team.integration.assets import AssetRegistry
from blue_team.samples import generate_scenario, write_scenario
from blue_team.service import BlueService
from blue_team.soar.safety import Decision


def _settings(tmp_path, **env):
    return load_settings(env={"MODE": "standalone", "BLUE_STATE_DIR": str(tmp_path / "s"), **env})


def _integrated(tmp_path):
    return load_settings(env={"MODE": "integrated", "BLUE_STATE_DIR": str(tmp_path / "s"),
                              "GRC_BASE_URL": "http://grc.test", "BLUE_SERVICE_TOKEN": "svc"})


class _EmptyRegistry:
    """A GRC that knows none of the hosts in the logs."""

    def assets(self):
        return []

    def active_exercise(self):
        return None

    def findings(self, *_a, **_k):
        return []

    def post_incident(self, payload):
        raise AssertionError("an unregistered asset is never posted")


def test_nothing_runs_automatically_when_assets_are_unknown(tmp_path, model):
    logs = tmp_path / "logs"
    write_scenario(generate_scenario(7), logs)
    svc = BlueService(_settings(tmp_path, BLUE_LOG_DIR=str(logs)), model, grc=_EmptyRegistry())
    assert svc.assets.assets == AssetRegistry([]).assets
    recs = svc.process_directory()
    planned = [r for r in recs if r.intent is not None]
    assert planned, "the scenario must still produce containment plans"
    for r in planned:
        assert r.status in ("pending_approval", "failed"), (r.primary.name, r.status)
        assert r.gate.decision in (Decision.PENDING_APPROVAL, Decision.REFUSED)
        assert not r.driver_results and r.contained_at is None
    assert not svc.lab_proxy.read()["rules"]


def test_known_low_tier_assets_still_run_automatically(tmp_path, model):
    logs = tmp_path / "logs"
    write_scenario(generate_scenario(7), logs)
    svc = BlueService(_settings(tmp_path, BLUE_LOG_DIR=str(logs)), model)
    recs = svc.process_directory()
    assert any(r.status == "executed" and r.approved_by is None for r in recs)


def test_standalone_fails_closed_without_a_configured_token(tmp_path):
    auth = Authenticator(_settings(tmp_path), analyst_token=None)
    for supplied in (None, "", "anything"):
        with pytest.raises(AuthError) as e:
            auth.verify("Bearer x", supplied)
        assert e.value.status == 503


def test_standalone_token_must_match(tmp_path):
    auth = Authenticator(_settings(tmp_path), analyst_token="right")
    assert auth.verify(None, "right") is None
    for supplied in (None, "wrong"):
        with pytest.raises(AuthError) as e:
            auth.verify(None, supplied)
        assert e.value.status == 401


def _grc(answer):
    def opener(req, timeout):
        assert req.full_url == "http://grc.test/api/v1/auth/me"
        if isinstance(answer, int):
            raise urllib.error.HTTPError(req.full_url, answer, "no", {}, io.BytesIO(b""))
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(json.dumps(answer).encode())
    return opener


def _who(role, kind="human"):
    return {"actor": "user:mona", "role": role, "kind": kind, "user_id": "u1"}


@pytest.mark.parametrize("answer,status", [
    (_who("red_operator"), 403), (_who("admin"), 403), (_who("blue_service", "service"), 403),
    (401, 401), (500, 503), (urllib.error.URLError("down"), 503)])
def test_integrated_denies_anything_but_a_verified_approver(tmp_path, answer, status):
    auth = Authenticator(_integrated(tmp_path), analyst_token="shared", opener=_grc(answer))
    with pytest.raises(AuthError) as e:
        auth.verify("Bearer session", "shared")
    assert e.value.status == status


def test_integrated_needs_a_session_and_uses_the_grc_user_name(tmp_path):
    auth = Authenticator(_integrated(tmp_path), analyst_token="shared", opener=_grc(_who("soc_analyst")))
    with pytest.raises(AuthError) as e:
        auth.verify(None, "shared")  # the shared token is not a human identity
    assert e.value.status == 401
    assert auth.verify("Bearer session", None) == "mona"


def test_api_refuses_every_state_change_without_identity(tmp_path, model):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from blue_team.api import create_app

    logs = tmp_path / "logs"
    write_scenario(generate_scenario(7), logs)
    svc = BlueService(_settings(tmp_path, BLUE_LOG_DIR=str(logs)), model)
    recs = svc.process_directory()
    pending = next(r for r in recs if r.status == "pending_approval")
    client = TestClient(create_app(svc, Authenticator(svc.s, analyst_token=None)))
    body = {"analyst_id": "soc-analyst-01"}
    for action in ("approve", "reject", "rollback", "resolve", "retest"):
        res = client.post(f"/api/v1/blue/incidents/{pending.incident_id}/{action}", json=body)
        assert res.status_code == 503, action
    assert client.post("/api/v1/blue/ingest").status_code == 503
    assert pending.status == "pending_approval" and pending.approved_by is None and not pending.driver_results


def test_dry_run_only_containment_is_never_reported_as_executed(tmp_path, model):
    logs = tmp_path / "logs"
    write_scenario(generate_scenario(7), logs)
    svc = BlueService(_settings(tmp_path, BLUE_LOG_DIR=str(logs)), model)
    recs = svc.process_directory()
    ad = next(r for r in recs if r.action == "disable_user")  # only the dry-run AD driver
    svc.approve(ad.incident_id, "soc-analyst-01")
    assert ad.status == "simulated" and ad.contained_at is None
    assert ad.to_incident().payload()["containment_status"] == "simulated"
    with pytest.raises(ValueError):
        svc.rollback(ad.incident_id, "soc-analyst-01")  # nothing was enforced


@pytest.mark.parametrize("key", ["10.10.0.1", "fw01", "fw01.corp.lab", "172.22.0.40", "dc01.corp.lab"])
def test_protected_asset_is_refused_under_every_name(assets, key):
    from blue_team.config import DEFAULT_CONFIG
    from blue_team.soar.intents import Action, ContainmentIntent, TargetKind
    from blue_team.soar.safety import SafetyGate

    soar = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8"))["soar"]
    kind = TargetKind.IP if key[0].isdigit() else TargetKind.HOST
    intent = ContainmentIntent(Action.ISOLATE_HOST, kind, key, 4, 1.0, "i", "a", "t")
    assert SafetyGate(soar, assets).decide(intent, low_confidence=False).decision is Decision.REFUSED


def test_protected_address_behind_an_unlisted_name_is_refused():
    from blue_team.soar.intents import Action, ContainmentIntent, TargetKind
    from blue_team.soar.safety import SafetyGate

    registry = AssetRegistry.from_payload([{"asset_id": "a3bb189e-8bf9-4888-9912-ace4e6543002",
                                            "hostname": "helper", "ip_or_url": "172.21.0.9",
                                            "criticality_tier": 4, "mtd_minutes": 1, "rpo_minutes": 1}])
    gate = SafetyGate({"protected": {"ips": ["172.21.0.0/24"]}}, registry)
    intent = ContainmentIntent(Action.ISOLATE_HOST, TargetKind.HOST, "helper", 4, 1.0, "i", "a", "t")
    assert gate.decide(intent, low_confidence=False).decision is Decision.REFUSED


def test_incident_data_is_not_readable_anonymously_or_cross_origin(tmp_path, model):
    from fastapi.testclient import TestClient

    from blue_team.api import create_app

    service = BlueService(_settings(tmp_path), model)
    client = TestClient(create_app(service, Authenticator(service.s, analyst_token="t0ken")))
    for path in ("incidents", "incidents/x", "alerts", "containment"):
        assert client.get(f"/api/v1/blue/{path}").status_code == 401, path
    ok = client.get("/api/v1/blue/incidents", headers={"X-Analyst-Token": "t0ken", "Origin": "http://localhost:8090"})
    assert ok.status_code == 200 and ok.headers["access-control-allow-origin"] == "http://localhost:8090"
    other = client.get("/health", headers={"Origin": "https://attacker.example"})
    assert "access-control-allow-origin" not in other.headers


def test_admin_may_read_but_not_change(tmp_path):
    auth = Authenticator(_integrated(tmp_path), analyst_token=None, opener=_grc(_who("admin")))
    assert auth.verify("Bearer s", None, read=True)
    with pytest.raises(AuthError) as e:
        auth.verify("Bearer s", None)
    assert e.value.status == 403


def test_a_post_grc_refuses_is_dead_lettered_not_lost(tmp_path):
    from blue_team.integration.grc_client import HttpGrc

    grc = HttpGrc("http://grc.test", "t", tmp_path / "outbox.jsonl")
    grc._with_retry = lambda *a, **k: (422, {})
    result = grc.post_incident({"incident_id": "a", "revision": 1})
    assert result.dead_lettered and not result.queued and result.status == 422
    assert grc.flush_outbox() == 0 and '"incident_id": "a"' in grc.dead_letters.read_text()
    grc._with_retry = lambda *a, **k: (201, {})  # GRC upgraded: an operator requeues
    assert grc.requeue_dead_letters() == 1 and grc.flush_outbox() == 1
    assert not (tmp_path / "outbox.jsonl").exists() and list(tmp_path.glob("outbox.dead.requeued-*.jsonl"))
