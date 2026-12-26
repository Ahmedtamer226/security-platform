"""Phase 2 API: methodologies, comparison, dashboard, STRIDE, SPOF, register edits."""

from __future__ import annotations

from tests import factories
from tests.conftest import BLUE, RED
from tests.test_api_gateway import _human, _login


def _admin(client) -> dict:
    return {"Authorization": f"Bearer {_login(client)}"}


def _post_finding(client) -> dict:
    payload = factories.finding()
    assert client.post("/api/v1/findings", headers=RED, json=payload).status_code == 201
    return payload


def _risk_for(client, finding_id: str) -> dict:
    items = client.get("/api/v1/risks", headers=_admin(client)).json()["items"]
    return next(r for r in items if r["finding_id"] == finding_id)


def test_methodologies_listed_with_active_default(app_client) -> None:
    body = app_client.get("/api/v1/risk-methodologies", headers=_admin(app_client)).json()
    assert body["active"] == "iso27005_inspired_v1"
    assert len(body["items"]) == 6 and sum(i["active"] for i in body["items"]) == 1
    assert "not the official formulas" in body["note"]


def test_compare_returns_all_three_with_explanations(app_client) -> None:
    finding = _post_finding(app_client)
    risk = _risk_for(app_client, finding["finding_id"])
    body = app_client.get(
        f"/api/v1/risks/{risk['risk_id']}/compare", headers=_admin(app_client)
    ).json()
    by_id = {a["methodology"]: a for a in body["assessments"]}
    assert by_id["iso27005_inspired_v1"]["score"] == 16
    assert by_id["nist800_30_inspired_v1"]["rating"] == "high"
    assert by_id["octave_allegro_inspired_v1"]["explanation"]["relative_risk_score"] == 40
    assert body["stored_methodology"] == "iso27005_inspired_v1"


def test_configured_methodology_is_used_and_stored(app_factory) -> None:
    client = app_factory(GRC_RISK_METHODOLOGY="octave_allegro_inspired_v1")
    finding = _post_finding(client)
    risk = _risk_for(client, finding["finding_id"])
    assert risk["methodology"] == "octave_allegro_inspired_v1"
    assert risk["inherent"] == {"likelihood": 3, "impact": 5, "score": 15, "rating": "high"}
    history = client.get(f"/api/v1/risks/{risk['risk_id']}/history", headers=_admin(client)).json()
    assert history["events"][0]["rationale"]["methodology"] == "octave_allegro_inspired_v1"


def test_dashboard_before_and_after_containment(app_client) -> None:
    headers = _admin(app_client)
    empty = app_client.get("/api/v1/dashboard/risk", headers=headers).json()
    assert empty["summary"]["total_assets"] == 15 and empty["summary"]["tier1_assets"] == 5
    assert empty["summary"]["total_risks"] == 0 and empty["trend"] == []

    finding = _post_finding(app_client)
    after_finding = app_client.get("/api/v1/dashboard/risk", headers=headers).json()
    summary = after_finding["summary"]
    assert (summary["total_risks"], summary["high_risks"], summary["residual_total"]) == (1, 1, 16)
    assert summary["open_findings"] == 1
    assert after_finding["risk_by_asset"][0]["hostname"] == "juice-shop.lab"
    frameworks = {f["framework"]: f["residual_total"] for f in after_finding["risk_by_framework"]}
    assert frameworks["PCI-DSS"] == 16 and frameworks["GDPR"] == 16
    assert after_finding["risk_by_department"][0]["department"] == "Sales"
    assert after_finding["stride"]["tampering"] == 1
    assert after_finding["trend"][-1]["residual_total"] == 16

    incident = factories.incident(related=[finding["finding_id"]])
    assert app_client.post("/api/v1/incidents", headers=BLUE, json=incident).status_code == 201
    after = app_client.get("/api/v1/dashboard/risk", headers=headers).json()
    assert after["summary"]["residual_total"] == 8 and after["summary"]["inherent_total"] == 16
    assert [p["residual_total"] for p in after["trend"]] == [16, 8]
    assert after["recent_containments"][0]["residual_after"] == 8
    assert after["latest_incidents"][0]["containment_status"] == "executed"


def test_stride_view(app_client) -> None:
    _post_finding(app_client)
    rows = app_client.get("/api/v1/risk-analysis/stride", headers=_admin(app_client)).json()
    juice = next(r for r in rows if r["hostname"] == "juice-shop.lab")
    assert juice["categories"]["tampering"] == {"count": 1, "max_residual": 16}
    assert juice["categories"]["spoofing"]["count"] == 0


def test_spof_report(app_client) -> None:
    body = app_client.get("/api/v1/risk-analysis/spof", headers=_admin(app_client)).json()
    top = body["items"][0]
    assert top["hostname"] == "core-sw01.corp.lab" and top["transitive_dependent_count"] == 13
    assert "Redundancy is not modeled" in body["note"]


def test_register_edits_permissions_and_closing(app_client) -> None:
    finding = _post_finding(app_client)
    risk_id = _risk_for(app_client, finding["finding_id"])["risk_id"]
    soc = _human(app_client, "soc_analyst")
    assert app_client.patch(f"/api/v1/risks/{risk_id}", headers=soc, json={}).status_code == 403
    ciso = _human(app_client, "ciso")
    edited = app_client.patch(
        f"/api/v1/risks/{risk_id}",
        headers=ciso,
        json={"risk_owner": "Head of E-commerce (synthetic)", "existing_controls": ["WAF rule"]},
    )
    assert edited.status_code == 200 and edited.json()["existing_controls"] == ["WAF rule"]
    assert edited.json()["inherent"]["score"] == 16  # edits never change scores
    no_reason = app_client.patch(
        f"/api/v1/risks/{risk_id}", headers=ciso, json={"status": "closed"}
    )
    assert no_reason.status_code == 422
    closed = app_client.patch(
        f"/api/v1/risks/{risk_id}",
        headers=ciso,
        json={"status": "closed", "closure_reason": "Fixed in release 1.2 and retested"},
    )
    assert closed.json()["status"] == "closed"
    dash = app_client.get("/api/v1/dashboard/risk", headers=_admin(app_client)).json()
    assert dash["summary"]["total_risks"] == 0
    events = app_client.get("/api/v1/audit-events?action=risk.updated", headers=_admin(app_client))
    assert len(events.json()) == 2


def test_red_cannot_read_dashboard(app_client) -> None:
    assert app_client.get("/api/v1/dashboard/risk", headers=RED).status_code == 403


def test_a_user_selects_the_methodology_of_a_risk(app_client) -> None:
    finding = _post_finding(app_client)
    risk = _risk_for(app_client, finding["finding_id"])
    url = f"/api/v1/risks/{risk['risk_id']}/methodology"
    admin = _admin(app_client)
    body = {"methodology": "octave_allegro_inspired_v1"}
    assert app_client.put(url, headers=RED, json=body).status_code == 403
    assert app_client.put(url, headers=admin, json={"methodology": "nope"}).status_code == 422
    for _ in range(2):  # selecting the same method again changes nothing
        changed = app_client.put(url, headers=admin, json=body).json()
    assert changed["methodology"] == body["methodology"]
    assert changed["inherent"] == changed["residual"]
    events = app_client.get(f"/api/v1/risks/{risk['risk_id']}/history", headers=admin).json()
    assert [e["source_type"] for e in events["events"]] == ["finding", "methodology"]

