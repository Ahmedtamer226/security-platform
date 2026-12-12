"""Shared pytest fixtures.

Safety net: ``_no_network`` is autouse, so *every* test runs with real
sockets and real DNS disabled. A test that accidentally tries to reach a
host fails loudly instead of sending a packet. This enforces the
"synthetic data and mock APIs only" boundary mechanically.
"""

from __future__ import annotations

import copy
import json
import socket
from pathlib import Path
from typing import Any

import pytest

from red_team.scope import (
    AttackStage,
    CorrelationContext,
    ScopeGuard,
    StaticResolver,
    load_scope_config,
)

RED_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = RED_ROOT.parent
SCOPE_CONFIG_PATH = RED_ROOT / "config" / "scope.yaml"
SCHEMA_DIR = REPO_ROOT / "shared" / "contracts" / "schemas"
FIXTURE_DIR = REPO_ROOT / "shared" / "fixtures" / "red"
#: Red-internal fixtures that never cross a service boundary (e.g. unverified candidates, A1).
RED_FIXTURE_DIR = RED_ROOT / "tests" / "fixtures"
#: The standalone-mode exercise ID already used by every Red fixture.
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


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def dns_table() -> dict[str, list[str]]:
    table = load_json(FIXTURE_DIR / "scope_dns_table.json")
    table.pop("_comment", None)
    return table


@pytest.fixture
def resolver(dns_table: dict[str, list[str]]) -> StaticResolver:
    return StaticResolver(dns_table)


@pytest.fixture
def guard(resolver: StaticResolver) -> ScopeGuard:
    """The guard exactly as the service will run it: real config file, fake DNS."""
    return ScopeGuard(load_scope_config(SCOPE_CONFIG_PATH), resolver)


@pytest.fixture
def correlation() -> CorrelationContext:
    """A fresh API-02 correlation context (fixture exercise ID, recon stage)."""
    return CorrelationContext(FIXTURE_EXERCISE_RUN_ID, AttackStage.RECON)


@pytest.fixture(scope="session")
def _fixture_cache() -> dict[str, Any]:
    shared = {p.stem: load_json(p) for p in FIXTURE_DIR.glob("*.json")}
    internal = {p.stem: load_json(p) for p in RED_FIXTURE_DIR.glob("*.json")}
    assert not shared.keys() & internal.keys(), "fixture names must be unique"
    return shared | internal


@pytest.fixture
def fixture_doc(_fixture_cache: dict[str, Any]):
    """Return a deep copy of a named fixture, safe to mutate in a test."""

    def _get(name: str) -> Any:
        return copy.deepcopy(_fixture_cache[name])

    return _get


@pytest.fixture(scope="session")
def schemas() -> dict[str, Any]:
    return {
        "asm": load_json(SCHEMA_DIR / "attack_surface_map.schema.json"),
        "poc": load_json(SCHEMA_DIR / "poc_replay.schema.json"),
    }
