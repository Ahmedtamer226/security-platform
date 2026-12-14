"""Run mode and asset source (SRS A-04): explicit mode, no silent fallback, isolated fixtures.

Fixture directories are built in ``tmp_path`` from the synthetic API-01 fixture. GRC is a
scripted httpx.MockTransport; the autouse kill-switch blocks every real socket.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from red_team.grc import GrcClient, GrcRejectedError, GrcSettings, GrcUnavailableError
from red_team.recon import TargetSkipReason
from red_team.run_mode import (
    ASSETS_FIXTURE,
    STANDALONE_EXERCISE_RUN_ID,
    FixtureAssetSource,
    FixtureInvalidError,
    FixtureMissingError,
    GrcAssetSource,
    IntegratedSettings,
    RunMode,
    RunModeError,
    StandaloneSettings,
    StandaloneTargetError,
    load_run_settings,
    open_asset_source,
    plan_targets,
)
from red_team.run_mode import __name__ as run_mode_logger
from red_team.scope import ScopeReason, load_scope_config
from tests.conftest import FIXTURE_EXERCISE_RUN_ID, SCOPE_CONFIG_PATH

TOKEN = "5ad1c0de" * 8  # synthetic
JUICE = "d8162aaf-6c70-42ed-8e96-7ffa40104d0e"
FLASK = "31e37c5f-5e9f-44e7-a337-0be9271ea6f0"
LOCAL = "c8cbf0cb-6544-4b4d-8837-0d7dffb125ff"
LAB_IP = "ac6588b1-426e-437c-bf57-621a1ae1c122"
UNLISTED = "9b897702-3027-46cf-a354-f5391ade7d51"
PUBLIC = "707a9bfd-6c6b-4938-a1bb-161a418fdb09"
METADATA = "70744956-b4c4-489e-a245-685a588b61c3"
LAB_ONLY = (JUICE, FLASK, LOCAL, LAB_IP)


@pytest.fixture
def assets(fixture_doc) -> list[dict[str, Any]]:
    return fixture_doc("api01_assets")


def _fixtures_dir(tmp_path: Path, content: Any) -> Path:
    root = tmp_path / "fixtures"
    (root / "grc").mkdir(parents=True)
    data = content if isinstance(content, bytes) else json.dumps(content).encode()
    (root / ASSETS_FIXTURE).write_bytes(data)
    return root


def _lab_only(assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [a for a in assets if a["asset_id"] in LAB_ONLY]


def _standalone(root: Path) -> FixtureAssetSource:
    return FixtureAssetSource(StandaloneSettings(root))


def _env(**kw: str) -> dict[str, str]:
    return {k: v for k, v in kw.items()}


# ---- explicit mode -------------------------------------------------------------------------


def test_standalone_settings_read_only_their_own_variables(tmp_path: Path) -> None:
    settings = load_run_settings(
        _env(
            MODE="standalone",
            FIXTURES_DIR=str(tmp_path),
            EXERCISE_RUN_ID=FIXTURE_EXERCISE_RUN_ID,
            GRC_BASE_URL="not even a url",
            RED_SERVICE_TOKEN=TOKEN[:3],  # invalid, and never read
        )
    )
    assert settings == StandaloneSettings(tmp_path, STANDALONE_EXERCISE_RUN_ID)
    assert settings.mode is RunMode.STANDALONE


def test_integrated_settings_read_grc_and_ignore_fixtures() -> None:
    settings = load_run_settings(
        _env(
            MODE="integrated",
            GRC_BASE_URL="http://grc:8000",
            RED_SERVICE_TOKEN=TOKEN,
            FIXTURES_DIR="/shared/fixtures",
            EXERCISE_RUN_ID="not-used",
        )
    )
    assert isinstance(settings, IntegratedSettings) and settings.mode is RunMode.INTEGRATED
    assert settings.grc.base_url == "http://grc:8000"


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"MODE": ""},
        {"MODE": "Standalone"},
        {"MODE": " standalone"},
        {"MODE": "auto"},
        {"MODE": "fixtures"},
    ],
)
def test_mode_must_be_explicit_and_exact(env: dict[str, str], tmp_path: Path) -> None:
    env = {**env, "FIXTURES_DIR": str(tmp_path), "EXERCISE_RUN_ID": FIXTURE_EXERCISE_RUN_ID}
    with pytest.raises(RunModeError, match="MODE"):
        load_run_settings(env)


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"EXERCISE_RUN_ID": FIXTURE_EXERCISE_RUN_ID}, "FIXTURES_DIR"),
        ({"FIXTURES_DIR": "", "EXERCISE_RUN_ID": FIXTURE_EXERCISE_RUN_ID}, "FIXTURES_DIR"),
        ({"FIXTURES_DIR": "x"}, "EXERCISE_RUN_ID"),
        (
            {"FIXTURES_DIR": "x", "EXERCISE_RUN_ID": "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b"},
            "fixture exercise",
        ),
        (
            {"FIXTURES_DIR": "x", "EXERCISE_RUN_ID": FIXTURE_EXERCISE_RUN_ID.upper()},
            "fixture exercise",
        ),
    ],
)
def test_standalone_needs_fixtures_dir_and_the_fixture_exercise(
    env: dict[str, str], message: str
) -> None:
    with pytest.raises(RunModeError, match=message):
        load_run_settings({"MODE": "standalone", **env})


def test_integrated_needs_valid_grc_settings() -> None:
    with pytest.raises(ValueError, match="missing environment"):
        load_run_settings({"MODE": "integrated", "FIXTURES_DIR": "/shared/fixtures"})


def test_the_constant_matches_the_shared_fixture_exercise() -> None:
    assert STANDALONE_EXERCISE_RUN_ID == FIXTURE_EXERCISE_RUN_ID


# ---- standalone: fixtures through the API-01 validation path -----------------------------


def test_explicit_standalone_plan(tmp_path: Path, assets, guard) -> None:
    source = open_asset_source(
        StandaloneSettings(_fixtures_dir(tmp_path, _lab_only(assets))),
        scope=load_scope_config(SCOPE_CONFIG_PATH),
    )
    assert isinstance(source, FixtureAssetSource) and source.mode is RunMode.STANDALONE
    plan = plan_targets(source, guard)
    source.close()
    assert [str(t.asset.asset_id) for t in plan.targets] == [FLASK, JUICE, LOCAL]
    assert [(str(s.asset.asset_id), s.reason) for s in plan.skipped] == [
        (LAB_IP, TargetSkipReason.NO_TARGET_URL)  # bare value: no URL, nothing contacted
    ]


def test_standalone_never_builds_a_grc_client(tmp_path: Path, assets, guard, monkeypatch) -> None:
    def no_grc(*_a: Any, **_k: Any) -> None:
        raise AssertionError("GRC client built in standalone mode")

    monkeypatch.setattr(GrcClient, "__init__", no_grc)
    source = open_asset_source(
        load_run_settings(
            {
                "MODE": "standalone",
                "FIXTURES_DIR": str(_fixtures_dir(tmp_path, _lab_only(assets))),
                "EXERCISE_RUN_ID": FIXTURE_EXERCISE_RUN_ID,
            }
        ),
        scope=load_scope_config(SCOPE_CONFIG_PATH),
    )
    assert len(plan_targets(source, guard).targets) == 3


def test_standalone_refuses_a_grc_transport(tmp_path: Path) -> None:
    with pytest.raises(RunModeError, match="never talks to GRC"):
        open_asset_source(
            StandaloneSettings(tmp_path),
            scope=load_scope_config(SCOPE_CONFIG_PATH),
            grc_transport=httpx.MockTransport(lambda r: httpx.Response(200)),
        )


def test_fixture_source_needs_standalone_settings() -> None:
    with pytest.raises(TypeError):
        FixtureAssetSource(IntegratedSettings(GrcSettings("http://grc:8000", TOKEN)))  # type: ignore[arg-type]


def test_missing_fixtures_dir(tmp_path: Path) -> None:
    with pytest.raises(FixtureMissingError, match="FIXTURES_DIR is not a directory"):
        _standalone(tmp_path / "absent").load()
    (tmp_path / "file").write_text("x", encoding="utf-8")
    with pytest.raises(FixtureMissingError, match="FIXTURES_DIR is not a directory"):
        _standalone(tmp_path / "file").load()


def test_missing_assets_fixture(tmp_path: Path) -> None:
    (tmp_path / "grc").mkdir()
    with pytest.raises(FixtureMissingError, match="missing fixture grc/assets.json"):
        _standalone(tmp_path).load()


def test_assets_fixture_that_is_a_directory(tmp_path: Path) -> None:
    (tmp_path / "grc" / "assets.json").mkdir(parents=True)
    with pytest.raises(FixtureInvalidError, match="not a regular file"):
        _standalone(tmp_path).load()


def test_assets_fixture_outside_fixtures_dir_is_refused(tmp_path: Path, assets) -> None:
    outside = _fixtures_dir(tmp_path / "elsewhere", _lab_only(assets)) / ASSETS_FIXTURE
    root = tmp_path / "fixtures"
    (root / "grc").mkdir(parents=True)
    try:
        os.symlink(outside, root / ASSETS_FIXTURE)
    except OSError:
        pytest.skip("creating symlinks needs extra rights on this machine")
    with pytest.raises(FixtureInvalidError, match="outside FIXTURES_DIR"):
        _standalone(root).load()


def test_assets_fixture_resolving_outside_is_refused_without_symlink_rights(
    tmp_path: Path, assets, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same check as above, simulated: the file resolves outside FIXTURES_DIR."""
    root = _fixtures_dir(tmp_path, _lab_only(assets))
    real_resolve = Path.resolve
    target = root / ASSETS_FIXTURE

    def fake_resolve(self: Path, strict: bool = False) -> Path:
        if self == target:
            return real_resolve(tmp_path / "elsewhere" / "assets.json")
        return real_resolve(self, strict)

    monkeypatch.setattr(Path, "resolve", fake_resolve)
    with pytest.raises(FixtureInvalidError, match="outside FIXTURES_DIR"):
        _standalone(root).load()


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"[{", "is not valid JSON"),
        (b"\xff\xfe[]", "is not valid JSON"),
        (b'[{"criticality_tier": NaN}]', "is not valid JSON"),
        (b"", "is not valid JSON"),
        (b'{"assets": []}', "breaks the API-01 contract at: "),
        (b"[1]", "breaks the API-01 contract at: 0"),
    ],
)
def test_malformed_fixture(tmp_path: Path, content: bytes, message: str) -> None:
    with pytest.raises(FixtureInvalidError, match=f"^grc/assets.json {message}"):
        _standalone(_fixtures_dir(tmp_path, content)).load()


def test_fixture_item_breaking_the_contract_names_fields_not_values(tmp_path: Path, assets) -> None:
    bad = _lab_only(assets)
    bad[1]["criticality_tier"] = 9
    bad[2]["hostname"] = "synthetic-secret-host-value" * 20
    with pytest.raises(FixtureInvalidError) as exc:
        _standalone(_fixtures_dir(tmp_path, bad)).load()
    assert "1.criticality_tier" in str(exc.value) and "2.hostname" in str(exc.value)
    assert "synthetic-secret-host-value" not in str(exc.value)


def test_duplicate_asset_ids_in_the_fixture(tmp_path: Path, assets) -> None:
    dup = _lab_only(assets)
    dup.append({**dup[0], "hostname": "other.lab"})
    with pytest.raises(FixtureInvalidError, match=f"duplicate asset_id {JUICE}"):
        _standalone(_fixtures_dir(tmp_path, dup)).load()


def test_oversized_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import red_team.run_mode as rm

    monkeypatch.setattr(rm, "MAX_FIXTURE_BYTES", 8)
    with pytest.raises(FixtureInvalidError, match="larger than 8 bytes"):
        _standalone(_fixtures_dir(tmp_path, b"[" + b" " * 20 + b"]")).load()


def test_empty_fixture_list_is_a_valid_empty_plan(tmp_path: Path, guard) -> None:
    plan = plan_targets(_standalone(_fixtures_dir(tmp_path, [])), guard)
    assert plan.targets == () and plan.skipped == ()


# ---- standalone: fixtures may name lab targets only ---------------------------------------


@pytest.mark.parametrize(
    ("asset_id", "reason"),
    [
        (PUBLIC, ScopeReason.HOST_NOT_ALLOWLISTED),
        (UNLISTED, ScopeReason.HOST_NOT_ALLOWLISTED),
        (METADATA, ScopeReason.IP_HARD_DENIED),
    ],
)
def test_fixture_naming_a_real_or_unapproved_target_refuses_the_plan(
    tmp_path: Path, assets, guard, asset_id: str, reason: ScopeReason
) -> None:
    content = _lab_only(assets) + [a for a in assets if a["asset_id"] == asset_id]
    with pytest.raises(StandaloneTargetError) as exc:
        plan_targets(_standalone(_fixtures_dir(tmp_path, content)), guard)
    assert exc.value.refused == ((asset_id, reason.value),)


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://8.8.8.8/", ScopeReason.IP_HARD_DENIED),
        ("https://203.0.113.10:8443/", ScopeReason.IP_NOT_IN_ALLOWED_NETWORK),
        ("http://172.21.0.5/", ScopeReason.IP_NOT_IN_ALLOWED_NETWORK),  # core network
        ("http://grc:8000/", ScopeReason.HOST_NOT_ALLOWLISTED),
        ("ftp://juice-shop.lab/", ScopeReason.SCHEME_NOT_ALLOWED),
        ("http://user:pw@juice-shop.lab:3000/", ScopeReason.CREDENTIALS_IN_URL),
        ("http://rebind.lab/", None),
    ],
)
def test_any_guard_refusal_in_fixtures_is_fatal(
    tmp_path: Path, assets, guard, url: str, reason: ScopeReason | None
) -> None:
    content = _lab_only(assets)
    content[0]["ip_or_url"] = url
    with pytest.raises(StandaloneTargetError) as exc:
        plan_targets(_standalone(_fixtures_dir(tmp_path, content)), guard)
    [(asset_id, code)] = exc.value.refused
    assert asset_id == JUICE
    if reason is not None:
        assert code == reason.value
    assert "user:pw" not in str(exc.value) and url not in str(exc.value)  # ids and codes only


def test_the_full_mixed_fixture_lists_every_refusal(tmp_path: Path, assets, guard) -> None:
    with pytest.raises(StandaloneTargetError) as exc:
        plan_targets(_standalone(_fixtures_dir(tmp_path, assets)), guard)
    assert sorted(exc.value.refused) == sorted(
        [
            (UNLISTED, "host_not_allowlisted"),
            (PUBLIC, "host_not_allowlisted"),
            (METADATA, "ip_hard_denied"),
        ]
    )


# ---- integrated: GRC, and no silent fallback ----------------------------------------------


class _Grc:
    def __init__(self, *responses: httpx.Response | Exception) -> None:
        self.responses = list(responses)
        self.calls = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, Exception):
            raise item
        return item


def _grc_source(server: _Grc, sleeps: list[float] | None = None) -> GrcAssetSource:
    client = GrcClient(
        GrcSettings("http://grc:8000", TOKEN),
        scope=load_scope_config(SCOPE_CONFIG_PATH),
        transport=httpx.MockTransport(server),
        sleep=(sleeps if sleeps is not None else []).append,
    )
    return GrcAssetSource(client)


def test_integrated_plan_from_grc(assets, guard) -> None:
    server = _Grc(httpx.Response(200, json=_lab_only(assets)))
    source = _grc_source(server)
    assert source.mode is RunMode.INTEGRATED
    plan = plan_targets(source, guard)
    source.close()
    assert [str(t.asset.asset_id) for t in plan.targets] == [FLASK, JUICE, LOCAL]


def test_integrated_keeps_refused_targets_as_skipped_not_fatal(assets, guard) -> None:
    """GRC may register non-lab assets: the guard skips them (the fixture rule is standalone)."""
    plan = plan_targets(_grc_source(_Grc(httpx.Response(200, json=assets))), guard)
    assert {str(s.asset.asset_id) for s in plan.skipped} == {LAB_IP, UNLISTED, PUBLIC, METADATA}


def test_grc_unavailable_is_raised_and_fixtures_are_not_read(
    tmp_path: Path, assets, guard, monkeypatch
) -> None:
    _fixtures_dir(tmp_path, _lab_only(assets))  # valid fixtures exist, but must not be used

    def no_fixtures(_self: Any) -> None:
        raise AssertionError("fixtures read in integrated mode")

    monkeypatch.setattr(FixtureAssetSource, "load", no_fixtures)
    sleeps: list[float] = []
    server = _Grc(httpx.ConnectError("grc down"))
    with pytest.raises(GrcUnavailableError):
        plan_targets(_grc_source(server, sleeps), guard)
    assert server.calls == 3 and sleeps == [1.0, 3.0]  # the STD retries, then the error


def test_grc_rejection_is_raised_through_open_asset_source(guard) -> None:
    settings = load_run_settings(
        {"MODE": "integrated", "GRC_BASE_URL": "http://grc:8000", "RED_SERVICE_TOKEN": TOKEN}
    )
    body = {"error": {"code": "invalid_token", "message": "no"}}
    source = open_asset_source(
        settings,
        scope=load_scope_config(SCOPE_CONFIG_PATH),
        grc_transport=httpx.MockTransport(lambda r: httpx.Response(401, json=body)),
    )
    assert isinstance(source, GrcAssetSource)
    with pytest.raises(GrcRejectedError):
        plan_targets(source, guard)
    source.close()


# ---- logging -------------------------------------------------------------------------------


def test_logs_name_the_mode_and_counts_only(tmp_path: Path, assets, guard, caplog) -> None:
    caplog.set_level(logging.INFO, logger=run_mode_logger)
    plan_targets(_standalone(_fixtures_dir(tmp_path, _lab_only(assets))), guard)
    with pytest.raises(StandaloneTargetError):
        plan_targets(_standalone(_fixtures_dir(tmp_path / "b", assets)), guard)
    messages = [r.getMessage() for r in caplog.records if r.name == run_mode_logger]
    assert messages == [
        "asset_source mode=standalone assets=4 targets=3 skipped=1",
        "standalone_fixture_refused count=3",
    ]
