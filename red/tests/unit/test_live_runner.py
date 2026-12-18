"""Unit tests for the live lab-attack wiring (``red_team.live_runner``).

The live ``run_one`` opens real sockets to the Red-only lab, so it is proven by the lab run
(``red/lab/live_attack.py``), not here. These cover the offline-testable parts: port
derivation from the recon'd surface, the port-restricted guard it builds, the fail-closed
OOB listener client, the synthetic-endpoint seeding, and the CLI ``--live`` factory.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from red_team.cli import CampaignTarget, _live_runner_factory
from red_team.live_runner import (
    LiveOobListener,
    _seed_probe_endpoints,
    asm_ports,
    build_live_guard,
    build_live_runner,
)
from red_team.models.asm import AttackSurfaceMap
from red_team.orchestrator.hypotheses import ProbeKit, plan_hypotheses
from red_team.orchestrator.memory import MemoryStore, MemoryStoreError
from red_team.reporting.secrets import SecretStore
from red_team.scope import ScopeReason, load_scope_config
from tests.conftest import FIXTURE_DIR, FIXTURE_EXERCISE_RUN_ID, SCOPE_CONFIG_PATH, load_json

ASSET_ID = "a1b2c3d4-0000-4000-8000-000000000001"


@pytest.fixture
def scope() -> Any:
    return load_scope_config(SCOPE_CONFIG_PATH)


@pytest.fixture
def rich_asm() -> AttackSurfaceMap:
    """The all-families sample surface (business logic, web, api/mobile, llm)."""
    return AttackSurfaceMap.model_validate(load_json(FIXTURE_DIR / "asm_sample.json"))


def _asm(
    target: str, urls: list[str], *, session: dict[str, Any] | None = None
) -> AttackSurfaceMap:
    return AttackSurfaceMap.model_validate(
        {
            "asm_version": "1.0",
            "exercise_run_id": FIXTURE_EXERCISE_RUN_ID,
            "target": target,
            "in_scope": True,
            "generated_at": "2026-12-15T00:00:00Z",
            "endpoints": [
                {"id": f"ep-{i:03d}", "url": u, "method": "GET", "source": "crawl"}
                for i, u in enumerate(urls, 1)
            ],
            "forms": [],
            "cookies": [],
            "session": session,
            "sources_used": ["crawl"],
        }
    )


# ---- asm_ports ----------------------------------------------------------------------------


def test_asm_ports_collects_target_and_endpoint_ports() -> None:
    asm = _asm(
        "http://juice-shop.lab:3000",
        ["http://juice-shop.lab:3000/a", "http://juice-shop.lab:8080/b"],
    )
    assert asm_ports(asm) == frozenset({3000, 8080})


def test_asm_ports_uses_scheme_default_when_no_explicit_port() -> None:
    asm = _asm("http://juice-shop.lab:3000", ["http://juice-shop.lab/plain"])
    assert asm_ports(asm) == frozenset({3000, 80})


# ---- build_live_guard ---------------------------------------------------------------------


@pytest.fixture
def pinned_dns(resolver: Any, monkeypatch: Any) -> None:
    """build_live_guard builds its own SystemResolver; the unit harness blocks real DNS, so
    swap in the fixture's StaticResolver (juice-shop.lab -> the lab subnet)."""
    monkeypatch.setattr("red_team.live_runner.SystemResolver", lambda: resolver)


def test_build_live_guard_pins_to_recon_ports(scope: Any, pinned_dns: None) -> None:
    guard = build_live_guard(
        _asm("http://juice-shop.lab:8099", ["http://juice-shop.lab:8099/x"]), scope
    )
    assert guard.allowed_ports == frozenset({8099})
    assert guard.check("http://juice-shop.lab:8099/x").allowed is True


def test_build_live_guard_refuses_another_port(scope: Any, pinned_dns: None) -> None:
    guard = build_live_guard(
        _asm("http://juice-shop.lab:8099", ["http://juice-shop.lab:8099/x"]), scope
    )
    decision = guard.check("http://juice-shop.lab:11435/")  # e.g. a local LLM server -- not the lab
    assert decision.allowed is False
    assert decision.reason == ScopeReason.PORT_NOT_ALLOWED


def test_build_live_guard_admits_extra_ports(scope: Any, pinned_dns: None) -> None:
    guard = build_live_guard(
        _asm("http://juice-shop.lab:8099", ["http://juice-shop.lab:8099/x"]),
        scope,
        extra_ports=[18080],
    )
    assert guard.allowed_ports == frozenset({8099, 18080})
    assert guard.check("http://juice-shop.lab:18080/token").allowed is True


def test_build_live_guard_raises_without_a_usable_port(scope: Any, monkeypatch: Any) -> None:
    monkeypatch.setattr("red_team.live_runner.asm_ports", lambda _asm: frozenset())
    with pytest.raises(ValueError, match="no usable target port"):
        build_live_guard(_asm("http://juice-shop.lab:8099", []), scope)


# ---- LiveOobListener (fail-closed loopback client) ----------------------------------------


def test_live_oob_listener_fails_closed_when_unreachable() -> None:
    # nothing listens on this port: a connect error must read as "not seen", never a guess
    listener = LiveOobListener("http://127.0.0.1:1", timeout_s=0.5)
    assert listener.seen("deadbeef") is False


def test_live_oob_listener_reports_a_recorded_token(monkeypatch: Any) -> None:
    seen_tokens = {"abc123": True, "nope99": False}

    def fake_get(url: str, **_kw: Any) -> httpx.Response:
        token = url.rsplit("/", 1)[-1]
        return httpx.Response(200, json={"seen": seen_tokens.get(token, False)})

    monkeypatch.setattr(httpx, "get", fake_get)
    listener = LiveOobListener("http://localhost:18080")
    assert listener.seen("abc123") is True
    assert listener.seen("nope99") is False


def test_live_oob_listener_fails_closed_on_non_200(monkeypatch: Any) -> None:
    monkeypatch.setattr(httpx, "get", lambda *_a, **_k: httpx.Response(404))
    assert LiveOobListener("http://localhost:18080").seen("abc123") is False


# ---- _seed_probe_endpoints ----------------------------------------------------------------


def test_seed_registers_synthetic_probe_endpoints(rich_asm: AttackSurfaceMap) -> None:
    secrets = SecretStore()
    kit = ProbeKit()
    plan = plan_hypotheses(rich_asm, ASSET_ID, kit)
    surface = {(e.method, e.url) for e in rich_asm.endpoints}
    planned = [
        h.endpoint
        for family in (plan.business_logic, plan.web_session, plan.api_mobile, plan.llm)
        for h in family
        if getattr(h, "endpoint", None) is not None
    ]
    synthetic = next(e for e in planned if (e.method, e.url) not in surface)

    memory = MemoryStore(FIXTURE_EXERCISE_RUN_ID, secrets)
    memory.add_surface(rich_asm)
    with pytest.raises(MemoryStoreError):  # unknown until seeded -> the governor would reject it
        memory.has_tried(synthetic, None)

    _seed_probe_endpoints(memory, plan)
    assert memory.has_tried(synthetic, None) is False  # now known, and not yet attempted


def test_seed_is_idempotent(rich_asm: AttackSurfaceMap) -> None:
    secrets = SecretStore()
    plan = plan_hypotheses(rich_asm, ASSET_ID, ProbeKit())
    memory = MemoryStore(FIXTURE_EXERCISE_RUN_ID, secrets)
    memory.add_surface(rich_asm)
    _seed_probe_endpoints(memory, plan)
    count = len(memory.endpoints())
    _seed_probe_endpoints(memory, plan)
    assert len(memory.endpoints()) == count


# ---- build_live_runner / CLI --live factory (construction only; no sockets opened) --------


def test_build_live_runner_returns_a_callable(rich_asm: AttackSurfaceMap, scope: Any) -> None:
    run_one = build_live_runner(
        rich_asm,
        asset_id=ASSET_ID,
        scope=scope,
        secrets=SecretStore(),
        exercise_run_id=FIXTURE_EXERCISE_RUN_ID,
        oob_listener=LiveOobListener("http://localhost:18080"),
    )
    assert callable(run_one)


def test_live_runner_factory_builds_a_per_asset_runner(
    rich_asm: AttackSurfaceMap, scope: Any
) -> None:
    factory = _live_runner_factory(
        [CampaignTarget(ASSET_ID, rich_asm)],
        scope=scope,
        secrets=SecretStore(),
        exercise_run_id=FIXTURE_EXERCISE_RUN_ID,
        kit=ProbeKit(),
    )
    run_one, submit = factory(ASSET_ID)
    assert callable(run_one)
    assert submit(b"{}") is None  # the factory's submit is a placeholder main() replaces
