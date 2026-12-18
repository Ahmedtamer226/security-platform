"""Shared pytest fixtures for the Blue service.

``_no_network`` is autouse: every test runs with sockets and DNS disabled, so nothing can
leave the machine (same safety net as the Red service). Network code is tested with fakes.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest

from blue_team.detection.dataset import scenario_events
from blue_team.detection.ml import DetectorModel
from blue_team.integration.assets import AssetRegistry
from blue_team.model_store import train_and_save
from blue_team.samples import Scenario, generate_scenario

BLUE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = BLUE_ROOT.parent
SCHEMA_DIR = REPO_ROOT / "shared" / "contracts" / "schemas"
SHARED_FIXTURES = REPO_ROOT / "shared" / "fixtures"
FIXTURE_EXERCISE_RUN_ID = "66f67171-8704-4437-9b92-de4f9b4715af"


class NetworkAccessError(RuntimeError):
    pass


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(*_a: Any, **_k: Any) -> None:
        raise NetworkAccessError("network access attempted during a unit test")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


@pytest.fixture(scope="session")
def model(tmp_path_factory) -> DetectorModel:
    return train_and_save(tmp_path_factory.mktemp("model") / "m.joblib", n_scenarios=12)


@pytest.fixture(scope="session")
def scenario() -> Scenario:
    return generate_scenario(7)


@pytest.fixture(scope="session")
def events(scenario):
    return scenario_events(scenario)


@pytest.fixture(scope="session")
def assets() -> AssetRegistry:
    return AssetRegistry.from_file(BLUE_ROOT / "fixtures" / "api01_assets.json")


@pytest.fixture(scope="session")
def schemas() -> dict[str, Any]:
    return {"incident": json.loads((SCHEMA_DIR / "incident.schema.json").read_text()),
            "event": json.loads((BLUE_ROOT / "contracts" / "normalized_event.schema.json").read_text())}


@pytest.fixture
def poc():
    def _load(name: str) -> dict:
        return json.loads((SHARED_FIXTURES / "red" / f"{name}.json").read_text())

    return _load
