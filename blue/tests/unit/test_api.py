"""HTTP API smoke test (runs where the ``service`` extras are installed)."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient

from blue_team.api import create_app
from blue_team.auth import Authenticator
from blue_team.config import load_settings
from blue_team.samples import generate_scenario, write_scenario
from blue_team.service import BlueService


def test_health_ingest_approve(tmp_path, model):
    logs = tmp_path / "logs"
    write_scenario(generate_scenario(7), logs)
    settings = load_settings(env={"MODE": "standalone", "BLUE_STATE_DIR": str(tmp_path / "s"), "BLUE_LOG_DIR": str(logs)})
    service = BlueService(settings, model)
    client = TestClient(create_app(service, Authenticator(service.s, analyst_token="t0ken")),
                        headers={"X-Analyst-Token": "t0ken"})
    assert client.get("/health").json()["status"] == "ok"
    assert "SOC XAI Triage Workbench" in client.get("/").text
    assert client.post("/api/v1/blue/ingest").status_code == 200
    incs = client.get("/api/v1/blue/incidents").json()
    pending = next(i for i in incs if i["status"] == "pending_approval")
    bad = client.post(f"/api/v1/blue/incidents/{pending['incident_id']}/approve", json={"analyst_id": "x"})
    assert bad.status_code == 422
    ok = client.post(f"/api/v1/blue/incidents/{pending['incident_id']}/approve", json={"analyst_id": "soc-analyst-01"})
    assert ok.status_code == 200 and ok.json()["status"] == "executed"
    again = client.post(f"/api/v1/blue/incidents/{pending['incident_id']}/approve", json={"analyst_id": "soc-analyst-01"})
    assert again.status_code == 409
    assert client.get("/api/v1/blue/incidents/a3bb189e-8bf9-4888-9912-ace4e6543002").status_code == 404
