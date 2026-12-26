"""M10-01: all named methods with visible weights. M10-02: threats without any finding."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

from app.modules.risk_engine import methodologies
from tests.conftest import ADMIN_PASSWORD


def test_every_method_scores_within_range_and_explains() -> None:
    worst = methodologies.RiskContext(
        1, 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", applicable_standards=("GDPR",)
    )
    mild = methodologies.RiskContext(4, 2.0, "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    assert len(methodologies.REGISTRY) == 6
    for m in methodologies.REGISTRY.values():
        high, low = m.assess(worst), m.assess(mild)
        assert 1 <= low.score < high.score <= 25, m.id
        assert high.rating in ("high", "critical") and low.rating in ("low", "medium"), m.id
        assert m.weights


def test_threat_model_covers_assets_with_no_findings(app_client) -> None:
    token = app_client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
    ).json()["access_token"]
    app_client.headers["Authorization"] = f"Bearer {token}"
    assets = app_client.get("/api/v1/threat-model").json()["assets"]
    assert assets and all(a["threats"] for a in assets)
    assert any(a["spof"] and a["dependents"] for a in assets)
    reply = app_client.post(f"/api/v1/threat-model/{assets[0]['asset_id']}/ai-suggestions")
    assert reply.status_code in (200, 503), reply.text
    if reply.status_code == 200:
        assert reply.json()["ai_generated"] is True
