"""M09-03 / M09-04: a new exploit flags drift and appears in the traceability graph."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

from tests import factories
from tests.conftest import ADMIN_PASSWORD, BLUE, RED


def test_new_finding_drifts_an_implemented_control(app_client) -> None:
    token = app_client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
    ).json()["access_token"]
    human = {"Authorization": f"Bearer {token}"}
    target = next(
        a
        for a in app_client.get("/api/v1/assets/profile", headers=BLUE).json()
        if a["hostname"] == "juice-shop.lab"
    )
    framework = target["applicable_standards"][0]
    clause = {"ISO-27001": "A.8.8", "PCI-DSS": "6.3", "GDPR": "Art. 32", "NIST-800-53": "RA-5"}[
        framework
    ]
    made = app_client.post(
        "/api/v1/compliance/requirements",
        headers=human,
        json={
            "framework_id": framework,
            "clause_id": clause,
            "title": "Vulnerability management",
            "text": "Find, assess and treat technical vulnerabilities.",
            "source_note": "synthetic test text",
        },
    ).json()

    def gaps() -> list:
        body = app_client.get("/api/v1/compliance/gap-analysis", headers=human).json()
        return next(f for f in body["frameworks"] if f["framework_id"] == framework)["drift"]

    finding = factories.finding(
        asset_id=target["asset_id"], exercise_run_id=factories.STANDALONE_EXERCISE
    )
    assert app_client.post("/api/v1/findings", headers=RED, json=finding).status_code == 201
    assert gaps() == []  # nothing claims to be met yet

    status = app_client.put(
        f"/api/v1/compliance/requirements/{made['requirement_id']}/status",
        headers=human,
        json={
            "implementation_status": "partial",
            "status_note": "Scanning runs monthly; treatment is manual.",
            "evidence": [{"type": "document", "note": "Monthly scan report"}],
        },
    )
    assert status.status_code == 200, status.text
    (flag,) = gaps()
    assert flag["finding_id"] == finding["finding_id"]

    graph = app_client.get(
        f"/api/v1/compliance/traceability?requirement_id={made['requirement_id']}", headers=human
    ).json()
    kinds = {n["type"] for n in graph["nodes"]}
    assert {"control", "finding", "risk"} <= kinds
    assert any(e["relation"] == "affected_by" for e in graph["edges"])
