"""Gate 2 closed loop in one process: exercise -> API-01 -> API-03 -> API-03R -> API-04.

Verifies one exercise_run_id end to end, risk up after the finding, down after the
containment, and no 422 on valid fixtures. The AAR/CISO steps join in Phase 6.
"""

from __future__ import annotations

from tests import factories
from tests.conftest import ADMIN, BLUE, RED


def test_closed_loop_single_exercise(app_client) -> None:
    # 1-2. End the standalone fixture run, start a fresh exercise (GRC creates the ID).
    app_client.post(f"/api/v1/exercises/{factories.STANDALONE_EXERCISE}/end", headers=ADMIN)
    started = app_client.post("/api/v1/exercises", headers=ADMIN, json={"name": "Purple demo"})
    assert started.status_code == 201
    run_id = started.json()["exercise_run_id"]
    assert (
        app_client.get("/api/v1/exercises/active", headers=RED).json()["exercise_run_id"] == run_id
    )

    # 3-4. Red and Blue read asset profiles.
    red_assets = app_client.get("/api/v1/assets/profile", headers=RED).json()
    assert app_client.get("/api/v1/assets/profile", headers=BLUE).json() == red_assets
    target = next(a for a in red_assets if a["hostname"] == "juice-shop.lab")

    # 5-6. Red submits a verified finding; inherent risk rises.
    finding = factories.finding(asset_id=target["asset_id"], exercise_run_id=run_id)
    accepted = app_client.post("/api/v1/findings", headers=RED, json=finding)
    assert accepted.status_code == 201, accepted.text
    assert accepted.json()["exercise_run_id"] == run_id

    # 7. Blue reads it back through API-03R.
    listed = app_client.get(f"/api/v1/findings?exercise_run_id={run_id}", headers=BLUE).json()
    assert [i["finding_id"] for i in listed["items"]] == [finding["finding_id"]]

    # 8-9. Blue contains and reports; residual risk falls.
    incident = factories.incident(
        asset_id=target["asset_id"], exercise_run_id=run_id, related=[finding["finding_id"]]
    )
    incident["poc_retests"] = [
        {
            "poc_id": finding["poc"]["poc_id"],
            "finding_id": finding["finding_id"],
            "result": "patched",
            "control_check": "passed",
            "retested_at": "2026-12-14T09:06:00Z",
        }
    ]
    reported = app_client.post("/api/v1/incidents", headers=BLUE, json=incident)
    assert reported.status_code == 201, reported.text
    assert reported.json()["residual_risk_updated"] is True

    # 10. End the exercise: AAR requested.
    ended = app_client.post(f"/api/v1/exercises/{run_id}/end", headers=ADMIN).json()
    assert ended["aar_status"] == "pending"

    # Risk history shows up then down, all tied to the same exercise.
    from tests.test_api_gateway import _login

    human = {"Authorization": f"Bearer {_login(app_client)}"}
    risks = app_client.get(f"/api/v1/risks?asset_id={target['asset_id']}", headers=human).json()
    risk = next(r for r in risks["items"] if r["finding_id"] == finding["finding_id"])
    assert risk["exercise_run_id"] == run_id
    assert risk["inherent"]["score"] == 16
    assert risk["residual"]["score"] == 4  # virtual_patch -2, patched retest -1: 4 -> 1
    history = app_client.get(f"/api/v1/risks/{risk['risk_id']}/history", headers=human).json()
    assert [e["source_type"] for e in history["events"]] == ["finding", "incident"]
    audit = app_client.get(f"/api/v1/audit-events?exercise_run_id={run_id}", headers=human).json()
    actions = {e["action"] for e in audit}
    assert {
        "exercise.created",
        "finding.submitted",
        "risk.inherent_increased",
        "incident.received",
        "risk.residual_decreased",
        "exercise.ended",
        "aar.requested",
    } <= actions
    assert "finding.rejected" not in actions and "incident.rejected" not in actions
