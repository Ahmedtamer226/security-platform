"""M08-01: all seven baselines are indexed on a fresh install, once."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("sqlalchemy")

from app.modules.regulatory_rag import baselines, catalog
from tests.conftest import make_env


def test_every_framework_has_a_well_formed_baseline() -> None:
    for framework in catalog.FRAMEWORKS:
        title, clauses = baselines.parse(
            baselines.BASELINE_DIR / f"{framework.framework_id}.txt"
        )
        ids = [c[0] for c in clauses]
        assert title and len(ids) >= 12, framework.framework_id
        assert len(ids) == len(set(ids)), framework.framework_id
        assert all(short and text for _, short, text in clauses)
    annex = [c for c, _, _ in baselines.parse(baselines.BASELINE_DIR / "ISO-27001.txt")[1]]
    assert sum(c.startswith("A.") for c in annex) == 93


def _start(tmp_path):
    from fastapi.testclient import TestClient

    from app.config import load_settings
    from app.main import create_app

    app = create_app(load_settings({**make_env(tmp_path), "GRC_SEED_BASELINES": "true"}))
    client = TestClient(app)
    client.__enter__()
    app.state.baseline_loader.join(timeout=60)
    token = client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": make_env(tmp_path)["GRC_BOOTSTRAP_ADMIN_PASSWORD"]},
    ).json()["access_token"]
    client.headers["Authorization"] = f"Bearer {token}"
    return client


def _frameworks(client):
    body = client.get("/api/v1/regulations/frameworks").json()
    rows = body["frameworks"] if isinstance(body, dict) else body
    return {r["framework_id"]: r for r in rows}


def test_fresh_install_has_all_seven_indexed_and_restart_adds_nothing(tmp_path) -> None:
    client = _start(tmp_path)
    first = _frameworks(client)
    assert {f.framework_id for f in catalog.FRAMEWORKS} == set(first)
    assert {r["status"] for r in first.values()} == {"available"}
    requirements = client.get("/api/v1/compliance/requirements").json()
    client.__exit__(None, None, None)

    again = _start(tmp_path)
    second = _frameworks(again)
    assert {k: len(v["documents"]) for k, v in second.items()} == {k: 1 for k in second}
    assert len(again.get("/api/v1/compliance/requirements").json()) == len(requirements)
    doc = second["GDPR"]["documents"][0]
    assert "Not the official text" in doc["source_note"]
    assert again.get(doc["file_url"]).status_code == 200
    answer = again.post(
        "/api/v1/regulations/ask",
        json={"question": "breach notification to supervisory authority within 72 hours"},
    ).json()
    assert any(c["clause_id"] == "Art. 33" for c in answer["regulatory_text"]), answer
    again.__exit__(None, None, None)
