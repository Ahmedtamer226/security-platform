"""API-01, exercises, API-03/03R, API-04 against a real app and a temporary SQLite DB.

Skipped automatically when FastAPI / SQLAlchemy / httpx aren't installed.
"""

from __future__ import annotations

import time

from tests import factories
from tests.conftest import ADMIN, ADMIN_PASSWORD, BLUE, RED


def _risk_scores(client, asset_id: str) -> tuple[int, int]:
    token = _login(client)
    body = client.get(
        f"/api/v1/assets/{asset_id}/risk-profile", headers={"Authorization": f"Bearer {token}"}
    ).json()
    return body["inherent_total"], body["exposure"]


def _login(client, username: str = "admin", password: str = ADMIN_PASSWORD) -> str:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _human(client, role: str) -> dict:
    admin = {"Authorization": f"Bearer {_login(client)}"}
    username = f"{role.replace('_', '')}{int(time.time() * 1000) % 100000}"
    created = client.post(
        "/api/v1/users",
        headers=admin,
        json={
            "username": username,
            "display_name": role,
            "role": role,
            "password": "synthetic-pass-000",
        },
    )
    assert created.status_code == 201, created.text
    return {"Authorization": f"Bearer {_login(client, username, 'synthetic-pass-000')}"}


# ------------------------------------------------------------------ health / API-01


def test_health_needs_no_token(app_client) -> None:
    response = app_client.get("/health")
    assert response.json() == {
        "status": "ok",
        "service": "grc",
        "version": "1.0.0",
        "mode": "standalone",
    }


def test_api01_returns_fixture_profiles_fast(app_client) -> None:
    started = time.perf_counter()
    response = app_client.get("/api/v1/assets/profile", headers=RED)
    elapsed_ms = (time.perf_counter() - started) * 1000
    assert response.status_code == 200
    items = response.json()
    assert 10 <= len(items) <= 15
    assert set(items[0]) == {
        "asset_id",
        "hostname",
        "ip_or_url",
        "criticality_tier",
        "mtd_minutes",
        "rpo_minutes",
        "applicable_standards",
    }
    assert items[0]["criticality_tier"] == 1  # most critical first
    assert elapsed_ms < 500


def test_api01_filter_and_404(app_client) -> None:
    one = app_client.get(f"/api/v1/assets/profile?asset_id={factories.JUICE_SHOP}", headers=BLUE)
    assert one.status_code == 200 and one.json()[0]["hostname"] == "juice-shop.lab"
    missing = app_client.get(f"/api/v1/assets/profile?asset_id={factories.new_id()}", headers=BLUE)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"


def test_bad_token_401_and_wrong_caller_403(app_client) -> None:
    assert app_client.get("/api/v1/assets/profile").status_code == 401
    bad = app_client.get("/api/v1/assets/profile", headers={"X-Service-Token": "f" * 64})
    assert bad.status_code == 401 and bad.json()["error"]["code"] == "unauthorized"
    # Red cannot read findings (API-03R is Blue's); Blue cannot submit findings.
    assert app_client.get("/api/v1/findings", headers=RED).status_code == 403
    assert (
        app_client.post("/api/v1/findings", headers=BLUE, json=factories.finding()).status_code
        == 403
    )


# ------------------------------------------------------------------ exercises


def test_standalone_exercise_is_active(app_client) -> None:
    response = app_client.get("/api/v1/exercises/active", headers=RED)
    assert response.status_code == 200
    assert response.json()["exercise_run_id"] == factories.STANDALONE_EXERCISE


def test_only_one_active_exercise_and_end_flow(app_client) -> None:
    second = app_client.post("/api/v1/exercises", headers=ADMIN, json={"name": "Second run"})
    assert second.status_code == 409
    assert (
        app_client.post("/api/v1/exercises", headers=RED, json={"name": "nope"}).status_code == 403
    )
    ended = app_client.post(f"/api/v1/exercises/{factories.STANDALONE_EXERCISE}/end", headers=ADMIN)
    assert ended.status_code == 200
    assert ended.json()["status"] == "ended" and ended.json()["aar_status"] == "pending"
    assert app_client.get("/api/v1/exercises/active", headers=RED).status_code == 404
    new = app_client.post("/api/v1/exercises", headers=ADMIN, json={"name": "Run two"})
    assert new.status_code == 201
    assert new.json()["exercise_run_id"] != factories.STANDALONE_EXERCISE
    assert (
        app_client.post(f"/api/v1/exercises/{factories.new_id()}/end", headers=ADMIN).status_code
        == 404
    )


# ------------------------------------------------------------------ API-03 / API-03R


def test_valid_finding_201_and_raises_inherent_risk(app_client) -> None:
    before = _risk_scores(app_client, factories.JUICE_SHOP)
    payload = factories.finding()
    response = app_client.post("/api/v1/findings", headers=RED, json=payload)
    assert response.status_code == 201, response.text
    assert response.json() == {
        "finding_id": payload["finding_id"],
        "exercise_run_id": factories.STANDALONE_EXERCISE,
        "status": "accepted",
        "inherent_risk_updated": True,
    }
    after = _risk_scores(app_client, factories.JUICE_SHOP)
    assert after[0] == before[0] + 16  # tier 2, CVSS 6.1 network -> 4 x 4


def test_duplicate_finding_409_without_double_count(app_client) -> None:
    payload = factories.finding()
    assert app_client.post("/api/v1/findings", headers=RED, json=payload).status_code == 201
    once = _risk_scores(app_client, factories.JUICE_SHOP)
    again = app_client.post("/api/v1/findings", headers=RED, json=payload)
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "duplicate"
    assert again.json()["record"]["finding_id"] == payload["finding_id"]
    assert _risk_scores(app_client, factories.JUICE_SHOP) == once


def test_unverified_finding_422(app_client) -> None:
    payload = factories.finding()
    payload["verified"] = False
    response = app_client.post("/api/v1/findings", headers=RED, json=payload)
    assert response.status_code == 422
    assert response.json()["error"] == {
        "code": "not_verified",
        "message": "verified must be true",
        "field": "/verified",
    }


def test_malformed_finding_422_with_field(app_client) -> None:
    payload = factories.finding()
    payload["cvss_score"] = "high"
    response = app_client.post("/api/v1/findings", headers=RED, json=payload)
    assert response.status_code == 422
    assert response.json()["error"]["field"] == "/cvss_score"


def test_invalid_json_400(app_client) -> None:
    response = app_client.post(
        "/api/v1/findings",
        headers={**RED, "Content-Type": "application/json"},
        content=b"{not json",
    )
    assert response.status_code == 400 and response.json()["error"]["code"] == "bad_json"


def test_unknown_asset_and_exercise_404(app_client) -> None:
    assert (
        app_client.post(
            "/api/v1/findings", headers=RED, json=factories.finding(asset_id=factories.new_id())
        ).status_code
        == 404
    )
    response = app_client.post(
        "/api/v1/findings", headers=RED, json=factories.finding(exercise_run_id=factories.new_id())
    )
    assert response.status_code == 404
    assert response.json()["error"]["field"] == "/exercise_run_id"


def test_ended_exercise_rejects_new_findings(app_client) -> None:
    app_client.post(f"/api/v1/exercises/{factories.STANDALONE_EXERCISE}/end", headers=ADMIN)
    response = app_client.post("/api/v1/findings", headers=RED, json=factories.finding())
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "exercise_ended"


def test_blue_reads_findings_list_and_detail(app_client) -> None:
    first, second = factories.finding(), factories.finding()
    app_client.post("/api/v1/findings", headers=RED, json=first)
    app_client.post("/api/v1/findings", headers=RED, json=second)
    page = app_client.get(
        f"/api/v1/findings?exercise_run_id={factories.STANDALONE_EXERCISE}&limit=1", headers=BLUE
    ).json()
    assert page["count"] == 1 and "sarif" not in page["items"][0]
    assert page["items"][0]["finding_id"] == first["finding_id"]  # oldest first
    rest = app_client.get(f"/api/v1/findings?since={page['next_since']}", headers=BLUE).json()
    assert [i["finding_id"] for i in rest["items"]] == [second["finding_id"]]
    detail = app_client.get(f"/api/v1/findings/{first['finding_id']}", headers=BLUE).json()
    assert detail["sarif"]["version"] == "2.1.0"
    assert detail["poc"] == first["poc"]  # stored unchanged


# ------------------------------------------------------------------ API-04


def _post_finding(client, asset_id: str = factories.JUICE_SHOP) -> dict:
    payload = factories.finding(asset_id=asset_id)
    assert client.post("/api/v1/findings", headers=RED, json=payload).status_code == 201
    return payload


def test_executed_containment_lowers_residual_once(app_client) -> None:
    finding = _post_finding(app_client)
    inherent, exposure_before = _risk_scores(app_client, factories.JUICE_SHOP)
    incident = factories.incident(related=[finding["finding_id"]])
    first = app_client.post("/api/v1/incidents", headers=BLUE, json=incident)
    assert first.status_code == 201, first.text
    assert first.json()["status"] == "accepted" and first.json()["residual_risk_updated"]
    _, exposure_after = _risk_scores(app_client, factories.JUICE_SHOP)
    assert exposure_after == exposure_before - 8  # likelihood 4 -> 2, impact 4

    duplicate = app_client.post("/api/v1/incidents", headers=BLUE, json=incident)
    assert duplicate.status_code == 409 and duplicate.json()["error"]["code"] == "duplicate"

    incident["revision"] = 2
    incident["resolved_at"] = "2026-12-14T09:20:00Z"
    incident["mttr_sec"] = 1110
    revised = app_client.post("/api/v1/incidents", headers=BLUE, json=incident)
    assert revised.status_code == 200
    assert revised.json()["status"] == "updated"
    assert revised.json()["residual_risk_updated"] is False  # applied once only
    assert _risk_scores(app_client, factories.JUICE_SHOP) == (inherent, exposure_after)

    incident["revision"] = 1
    stale = app_client.post("/api/v1/incidents", headers=BLUE, json=incident)
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "stale_revision"


def test_unexecuted_containment_does_not_lower_risk(app_client) -> None:
    finding = _post_finding(app_client)
    before = _risk_scores(app_client, factories.JUICE_SHOP)
    incident = factories.incident(status="failed", related=[finding["finding_id"]])
    response = app_client.post("/api/v1/incidents", headers=BLUE, json=incident)
    assert response.status_code == 201 and response.json()["residual_risk_updated"] is False
    assert _risk_scores(app_client, factories.JUICE_SHOP) == before


def test_pending_then_executed_revision_applies_on_execution(app_client) -> None:
    finding = _post_finding(app_client)
    _, before = _risk_scores(app_client, factories.JUICE_SHOP)
    incident = factories.incident(
        status="pending_approval", related=[finding["finding_id"]], approved_by=None
    )
    assert app_client.post("/api/v1/incidents", headers=BLUE, json=incident).status_code == 201
    assert _risk_scores(app_client, factories.JUICE_SHOP)[1] == before
    executed = factories.incident(
        incident_id=incident["incident_id"], revision=2, related=[finding["finding_id"]]
    )
    executed["alert_ids"] = incident["alert_ids"]
    response = app_client.post("/api/v1/incidents", headers=BLUE, json=executed)
    assert response.status_code == 200 and response.json()["residual_risk_updated"] is True


def test_tier1_execution_requires_approval(app_client) -> None:
    incident = factories.incident(asset_id=factories.PAYMENTS, approved_by=None)
    response = app_client.post("/api/v1/incidents", headers=BLUE, json=incident)
    assert response.status_code == 422 and response.json()["error"]["field"] == "/approved_by"
    tier4 = factories.incident(asset_id=factories.WIKI, approved_by=None)
    assert app_client.post("/api/v1/incidents", headers=BLUE, json=tier4).status_code == 201


def test_incident_errors(app_client) -> None:
    assert (
        app_client.post(
            "/api/v1/incidents", headers=BLUE, json=factories.incident(asset_id=factories.new_id())
        ).status_code
        == 404
    )
    assert (
        app_client.post(
            "/api/v1/incidents",
            headers=BLUE,
            json=factories.incident(exercise_run_id=factories.new_id()),
        ).status_code
        == 404
    )
    bad = factories.incident()
    bad["containment_status"] = "done"
    assert app_client.post("/api/v1/incidents", headers=BLUE, json=bad).status_code == 422
    assert (
        app_client.post("/api/v1/incidents", headers=RED, json=factories.incident()).status_code
        == 403
    )


def test_incident_revision_accepted_after_exercise_ends(app_client) -> None:
    incident = factories.incident(asset_id=factories.WIKI)
    assert app_client.post("/api/v1/incidents", headers=BLUE, json=incident).status_code == 201
    app_client.post(f"/api/v1/exercises/{factories.STANDALONE_EXERCISE}/end", headers=ADMIN)
    incident["revision"] = 2
    assert app_client.post("/api/v1/incidents", headers=BLUE, json=incident).status_code == 200


# ------------------------------------------------------------------ humans, RBAC, audit


def test_human_roles_enforced_in_backend(app_client) -> None:
    soc = _human(app_client, "soc_analyst")
    assert app_client.get("/api/v1/findings", headers=soc).status_code == 200
    assert app_client.post("/api/v1/assets", headers=soc, json={}).status_code == 403
    assert app_client.get("/api/v1/audit-events", headers=soc).status_code == 403
    red_op = _human(app_client, "red_operator")
    assert app_client.get("/api/v1/risks", headers=red_op).status_code == 403


def test_failed_login_is_rejected_and_rate_limited(app_client) -> None:
    for _ in range(5):
        assert (
            app_client.post(
                "/api/v1/auth/login", json={"username": "admin", "password": "wrong-password-1"}
            ).status_code
            == 401
        )
    assert (
        app_client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
        ).status_code
        == 429
    )


def test_logout_revokes_session(app_client) -> None:
    token = _login(app_client)
    headers = {"Authorization": f"Bearer {token}"}
    assert app_client.get("/api/v1/auth/me", headers=headers).status_code == 200
    assert app_client.post("/api/v1/auth/logout", headers=headers).status_code == 204
    assert app_client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_asset_crud_and_audit(app_client) -> None:
    admin = {"Authorization": f"Bearer {_login(app_client)}"}
    created = app_client.post(
        "/api/v1/assets",
        headers=admin,
        json={
            "hostname": "new-api.corp.lab",
            "ip_or_url": "http://new-api.corp.lab",
            "asset_type": "rest_api",
            "business_owner": "Owner (synthetic)",
            "department": "Engineering",
            "criticality_tier": 3,
            "mtd_minutes": 600,
            "rpo_minutes": 60,
            "applicable_standards": ["ISO-27001"],
        },
    )
    assert created.status_code == 201, created.text
    asset_id = created.json()["asset_id"]
    patched = app_client.patch(
        f"/api/v1/assets/{asset_id}", headers=admin, json={"criticality_tier": 2}
    )
    assert patched.json()["criticality_tier"] == 2
    tier2 = app_client.get("/api/v1/assets?tier=2&standard=ISO-27001", headers=admin).json()
    assert asset_id in [a["asset_id"] for a in tier2["items"]]
    assert (
        app_client.delete(f"/api/v1/assets/{asset_id}", headers=admin).json()["status"]
        == "inactive"
    )
    profile = app_client.get(f"/api/v1/assets/profile?asset_id={asset_id}", headers=RED)
    assert profile.status_code == 404  # inactive assets are not offered to Red/Blue
    events = app_client.get("/api/v1/audit-events?resource_type=asset", headers=admin).json()
    assert {"asset.created", "asset.updated", "asset.deactivated"} <= {e["action"] for e in events}


def test_rejected_finding_is_audited_without_secrets(app_client) -> None:
    payload = factories.finding()
    payload["verified"] = False
    app_client.post("/api/v1/findings", headers=RED, json=payload)
    admin = {"Authorization": f"Bearer {_login(app_client)}"}
    bad_token = app_client.get("/api/v1/assets/profile", headers={"X-Service-Token": "e" * 64})
    assert bad_token.status_code == 401
    events = app_client.get("/api/v1/audit-events?action=auth.failed", headers=admin).json()
    assert events and "e" * 64 not in str(events)
