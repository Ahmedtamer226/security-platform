"""Shared pytest fixtures for the Blue service.

``_no_network`` is autouse: every test runs with sockets and DNS disabled, so nothing can
leave the machine (same safety net as the Red service). Network code is tested with fakes.

On Windows, every asyncio event loop (selector or proactor) opens its own wakeup
self-pipe by connecting a loopback TCP socket pair (``socket.socketpair`` has no native
support on Windows). FastAPI's ``TestClient`` spins up such a loop to drive the ASGI app
in-process, so that purely-internal, loopback-only connect would otherwise be refused by
``NetworkAccessError`` before a single request is ever sent. The block below allows a
connect only when its destination is a loopback address (127.0.0.0/8 or ::1); anything
else -- any real host -- is still refused exactly as before.
"""

from __future__ import annotations

import ipaddress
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


def _is_loopback_address(address: object) -> bool:
    """True only for a loopback host (127.0.0.0/8 or ::1), e.g. an asyncio self-pipe."""
    host = address[0] if isinstance(address, tuple) and address else None
    if not isinstance(host, str):
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def blocked(*_a: Any, **_k: Any) -> None:
        raise NetworkAccessError("network access attempted during a unit test")

    def guarded_connect(self: socket.socket, address: object, *a: Any, **kw: Any) -> Any:
        if _is_loopback_address(address):
            return real_connect(self, address, *a, **kw)
        return blocked()

    def guarded_connect_ex(self: socket.socket, address: object, *a: Any, **kw: Any) -> Any:
        if _is_loopback_address(address):
            return real_connect_ex(self, address, *a, **kw)
        return blocked()

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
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
