"""The campaign CLI (``python -m red_team``), fully offline. A synthetic lab verifies the
XSS and a mock GRC receives the POST; the engine runner and the GRC client are injected,
so the command drives the real recon-dir -> hypotheses -> gate -> Finding -> GRC chain
without a socket. Standalone queues findings; integrated posts them (EX-01 + API-03)."""

from __future__ import annotations

import json
import logging

import httpx
import pytest

from red_team.cli import (
    EXIT_CONFIG,
    EXIT_FINDING_ISSUES,
    EXIT_GRC,
    EXIT_INTERNAL,
    EXIT_INTERRUPTED,
    EXIT_IO,
    EXIT_OK,
    EXIT_USAGE,
    CampaignTarget,
    ReconDirError,
    campaign_exit_code,
    load_recon_targets,
    main,
    resolve_exercise_run_id,
)
from red_team.grc import (
    ActiveExercise,
    GrcClient,
    GrcSettings,
    GrcUnavailableError,
    NoActiveExerciseError,
)
from red_team.orchestrator.engine import EngineRun, run_engine
from red_team.orchestrator.hypotheses import ProbeKit
from red_team.orchestrator.memory import MemoryStore
from red_team.reporting.secrets import SecretStore
from red_team.run_mode import STANDALONE_EXERCISE_RUN_ID, IntegratedSettings, StandaloneSettings
from tests.conftest import SCOPE_CONFIG_PATH
from tests.unit.test_campaign import ASSET, grc_201, web_asm
from tests.unit.test_grc_api01_client import BASE, SCOPE, TOKEN, FakeClock
from tests.unit.test_orchestrator_web_session import HOST, MARK, WebLab, session_for
from tests.unit.test_replay_engine import StubProbe


@pytest.fixture(autouse=True)
def _isolate_logging():
    """main() configures global logging; snapshot and restore it so other tests are unaffected."""
    root = logging.getLogger()
    red = logging.getLogger("red_team")
    saved = (root.level, red.level, list(root.handlers))
    try:
        yield
    finally:
        root.setLevel(saved[0])
        red.setLevel(saved[1])
        root.handlers[:] = saved[2]


SCOPE_YAML = str(SCOPE_CONFIG_PATH)  # the approved allowlist that ships with the repo

# the lab-tuned probe kit the engine suite uses: the reflection canary so the breakout
# probe reflects, a benign authed 200 as the XSS control step, and no synthetic debug paths.
LAB_KIT = ProbeKit(
    marker=MARK, control_url=f"{HOST}/rest/products", debug_paths=(), forged_tokens={}
)


def _write_recon_dir(root, *, asset_id=ASSET, status="completed", asm=True):
    """Lay out a recon output directory exactly as red_team.recon writes it."""
    if asm:
        (root / asset_id).mkdir(parents=True, exist_ok=True)
        (root / asset_id / "attack_surface_map.json").write_text(
            json.dumps(web_asm().model_dump(mode="json")), encoding="utf-8"
        )
    (root / "recon_run.json").write_text(
        json.dumps(
            {
                "mode": "standalone",
                "exercise_run_id": STANDALONE_EXERCISE_RUN_ID,
                "generated_at": "2026-12-17T00:00:00Z",
                "targets": [
                    {
                        "rank": 1,
                        "asset_id": asset_id,
                        "status": status,
                        "error": None,
                        "endpoints": 2,
                    }
                ],
                "skipped": [],
            }
        ),
        encoding="utf-8",
    )
    return root


def _runner_factory(guard, correlation):
    """Build the injected (run_one, submit) pair. run_one drives the engine against the
    synthetic lab with a stubbed browser; main supplies the real submit (queue or GRC)."""

    def factory(asset_id):
        memory = MemoryStore(STANDALONE_EXERCISE_RUN_ID, SecretStore())
        memory.add_surface(web_asm())

        def run_one(engine):
            session = session_for(memory, guard, correlation, WebLab())
            return run_engine(
                engine, session, verify_transport=WebLab().transport, probe=StubProbe()
            )

        return run_one, None  # main ignores this submit and supplies its own

    return factory


def _standalone_env(tmp_path):
    (tmp_path / "fixtures").mkdir(exist_ok=True)
    return {
        "MODE": "standalone",
        "FIXTURES_DIR": str(tmp_path / "fixtures"),
        "EXERCISE_RUN_ID": STANDALONE_EXERCISE_RUN_ID,
        "LOG_LEVEL": "WARNING",
    }


def _mock_grc(tmp_path, handler=grc_201):
    """A GRC client on a mock transport, recording the API-03 POSTs it receives."""
    requests: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return handler(request)

    client = GrcClient(
        GrcSettings(BASE, TOKEN),
        scope=SCOPE,
        transport=httpx.MockTransport(record),
        sleep=lambda _s: None,
        clock=FakeClock(),
    )
    return client, requests


# ---- the pure helpers ---------------------------------------------------------------------


def test_load_recon_targets_reads_the_completed_targets(tmp_path):
    _write_recon_dir(tmp_path)
    targets = load_recon_targets(tmp_path)
    assert len(targets) == 1
    assert isinstance(targets[0], CampaignTarget) and targets[0].asset_id == ASSET
    assert len(targets[0].asm.endpoints) == 2


def test_load_recon_targets_filters_and_rejects_unknown_assets(tmp_path):
    _write_recon_dir(tmp_path)
    assert [t.asset_id for t in load_recon_targets(tmp_path, only=[ASSET])] == [ASSET]
    with pytest.raises(ReconDirError, match="no completed target"):
        load_recon_targets(tmp_path, only=["00000000-0000-4000-8000-000000000000"])


def test_load_recon_targets_errors_on_missing_summary_and_asm(tmp_path):
    with pytest.raises(ReconDirError, match="no recon_run.json"):
        load_recon_targets(tmp_path)
    _write_recon_dir(tmp_path, asm=False)  # summary says completed but the ASM file is absent
    with pytest.raises(ReconDirError, match="no attack_surface_map.json"):
        load_recon_targets(tmp_path)


def test_load_recon_targets_errors_when_nothing_completed(tmp_path):
    _write_recon_dir(tmp_path, status="failed")
    with pytest.raises(ReconDirError, match="completed no targets"):
        load_recon_targets(tmp_path)


def test_resolve_exercise_run_id_by_mode(tmp_path):
    standalone = StandaloneSettings(tmp_path)
    assert resolve_exercise_run_id(standalone, active_exercise=None) == STANDALONE_EXERCISE_RUN_ID
    active = ActiveExercise(
        exercise_run_id="11111111-1111-4111-8111-111111111111",
        name="Q4 exercise",
        status="active",
        started_at="2026-12-17T00:00:00Z",
    )
    integrated = IntegratedSettings(GrcSettings(BASE, TOKEN))
    assert (
        resolve_exercise_run_id(integrated, active_exercise=lambda: active)
        == active.exercise_run_id
    )


def test_campaign_exit_code_maps_outcomes():
    from red_team.campaign import CampaignResult

    clean = CampaignResult(asset_id=ASSET, exercise_run_id=STANDALONE_EXERCISE_RUN_ID, posted=1)
    issue = CampaignResult(asset_id=ASSET, exercise_run_id=STANDALONE_EXERCISE_RUN_ID, queued=1)
    assert campaign_exit_code([clean]) == EXIT_OK
    assert campaign_exit_code([clean, issue]) == EXIT_FINDING_ISSUES


# ---- main(), end to end -------------------------------------------------------------------


def test_main_standalone_queues_the_finding(tmp_path, guard, correlation, capsys):
    recon = _write_recon_dir(tmp_path / "recon")
    out = tmp_path / "out"
    code = main(
        ["--scope", SCOPE_YAML, "--recon-dir", str(recon), "--output", str(out), "--no-llm"],
        env=_standalone_env(tmp_path),
        runner_factory=_runner_factory(guard, correlation),
        kit=LAB_KIT,
    )
    # standalone has no GRC, so the one verified XSS is queued, not posted -> exit 1
    assert code == EXIT_FINDING_ISSUES
    run_doc = json.loads((out / "campaign_run.json").read_text(encoding="utf-8"))
    assert (
        run_doc["mode"] == "standalone" and run_doc["exercise_run_id"] == STANDALONE_EXERCISE_RUN_ID
    )
    (asset,) = run_doc["assets"]
    assert asset["verified"] == 1 and asset["queued"] == 1 and asset["posted"] == 0
    assert list((out / "queue").glob("*.json"))  # the finding was written for a later flush
    assert (out / "audit" / "red.jsonl").read_text(encoding="utf-8").strip()  # audit trail written
    assert "posted=0 queued=1" in capsys.readouterr().out


def test_main_integrated_posts_the_finding(tmp_path, guard, correlation):
    recon = _write_recon_dir(tmp_path / "recon")
    out = tmp_path / "out"
    client, grc_requests = _mock_grc(tmp_path)
    active = ActiveExercise(
        exercise_run_id=STANDALONE_EXERCISE_RUN_ID, name="ex", status="active", started_at="t"
    )
    env = {
        "MODE": "integrated",
        "GRC_BASE_URL": BASE,
        "RED_SERVICE_TOKEN": TOKEN,
        "LOG_LEVEL": "WARNING",
    }
    code = main(
        ["--scope", SCOPE_YAML, "--recon-dir", str(recon), "--output", str(out), "--no-llm"],
        env=env,
        runner_factory=_runner_factory(guard, correlation),
        active_exercise=lambda: active,
        grc_client=client,
        kit=LAB_KIT,
    )
    assert code == EXIT_OK
    asset = json.loads((out / "campaign_run.json").read_text(encoding="utf-8"))["assets"][0]
    assert asset["posted"] == 1 and asset["queued"] == 0
    assert len(grc_requests) == 1  # exactly one API-03 POST reached the mock GRC


def test_main_reports_no_active_exercise(tmp_path, guard, correlation):
    recon = _write_recon_dir(tmp_path / "recon")

    def no_active():
        raise NoActiveExerciseError()

    env = {
        "MODE": "integrated",
        "GRC_BASE_URL": BASE,
        "RED_SERVICE_TOKEN": TOKEN,
        "LOG_LEVEL": "WARNING",
    }
    client, _ = _mock_grc(tmp_path)
    code = main(
        ["--scope", SCOPE_YAML, "--recon-dir", str(recon), "--output", str(tmp_path / "out")],
        env=env,
        runner_factory=_runner_factory(guard, correlation),
        active_exercise=no_active,
        grc_client=client,
        kit=LAB_KIT,
    )
    assert code == EXIT_GRC


def test_main_rejects_a_bad_recon_dir(tmp_path, guard, correlation):
    code = main(
        [
            "--scope",
            SCOPE_YAML,
            "--recon-dir",
            str(tmp_path / "empty"),
            "--output",
            str(tmp_path / "o"),
        ],
        env=_standalone_env(tmp_path),
        runner_factory=_runner_factory(guard, correlation),
        kit=LAB_KIT,
    )
    assert code == EXIT_CONFIG


def test_main_without_a_runner_is_a_config_error(tmp_path):
    recon = _write_recon_dir(tmp_path / "recon")
    code = main(
        ["--scope", SCOPE_YAML, "--recon-dir", str(recon), "--output", str(tmp_path / "out")],
        env=_standalone_env(tmp_path),
    )
    assert code == EXIT_CONFIG  # the live engine transport is a separately approved step


def test_main_usage_error_on_missing_args():
    assert main(["--scope", SCOPE_YAML]) == EXIT_USAGE


# ---- error paths ---------------------------------------------------------------------------


def _raising_runner(exc):
    """A runner whose run_one raises, to exercise main's exception mapping."""

    def factory(asset_id):
        def run_one(engine):
            raise exc

        return run_one, None

    return factory


def _empty_runner():
    """A runner that verifies nothing, so no finding is built or submitted."""

    empty = EngineRun(
        engine="none", verified=(), rejected=(), stopped=None, steps=0, requests=0, attempts=0
    )

    def factory(asset_id):
        return (lambda engine: empty), None

    return factory


def test_main_bad_log_level_is_a_config_error(tmp_path, guard, correlation):
    recon = _write_recon_dir(tmp_path / "recon")
    env = _standalone_env(tmp_path) | {"LOG_LEVEL": "LOUD"}
    code = main(
        ["--scope", SCOPE_YAML, "--recon-dir", str(recon), "--output", str(tmp_path / "o")],
        env=env,
        runner_factory=_runner_factory(guard, correlation),
        kit=LAB_KIT,
    )
    assert code == EXIT_CONFIG


def test_main_malformed_scope_is_a_config_error(tmp_path, guard, correlation):
    bad = tmp_path / "bad.yaml"
    bad.write_text("this: is: not: valid: yaml: :\n", encoding="utf-8")
    recon = _write_recon_dir(tmp_path / "recon")
    code = main(
        ["--scope", str(bad), "--recon-dir", str(recon), "--output", str(tmp_path / "o")],
        env=_standalone_env(tmp_path),
        runner_factory=_runner_factory(guard, correlation),
        kit=LAB_KIT,
    )
    assert code == EXIT_CONFIG


def test_main_invalid_scope_schema_is_a_config_error(tmp_path, guard, correlation, capsys):
    bad = tmp_path / "schema.yaml"
    bad.write_text("not_a_scope_field: true\n", encoding="utf-8")  # valid YAML, forbidden field
    recon = _write_recon_dir(tmp_path / "recon")
    code = main(
        [
            "--scope",
            str(bad),
            "--recon-dir",
            str(recon),
            "--output",
            str(tmp_path / "o"),
            "--no-llm",
        ],
        env=_standalone_env(tmp_path),
        runner_factory=_runner_factory(guard, correlation),
        kit=LAB_KIT,
    )
    assert code == EXIT_CONFIG
    assert "invalid fields" in capsys.readouterr().err  # field locations, never values


def test_load_recon_targets_rejects_a_non_summary(tmp_path):
    (tmp_path / "recon_run.json").write_text("[1, 2, 3]", encoding="utf-8")  # a list, not a summary
    with pytest.raises(ReconDirError, match="not a recon run summary"):
        load_recon_targets(tmp_path)


def test_load_recon_targets_rejects_an_unreadable_summary(tmp_path):
    (tmp_path / "recon_run.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ReconDirError, match="recon_run.json is unreadable"):
        load_recon_targets(tmp_path)


def test_load_recon_targets_rejects_a_malformed_asm(tmp_path):
    _write_recon_dir(tmp_path)
    (tmp_path / ASSET / "attack_surface_map.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ReconDirError, match="unreadable"):
        load_recon_targets(tmp_path)


def test_load_recon_targets_rejects_an_invalid_asm(tmp_path):
    _write_recon_dir(tmp_path)
    (tmp_path / ASSET / "attack_surface_map.json").write_text('{"nope": true}', encoding="utf-8")
    with pytest.raises(ReconDirError, match="not a valid Attack Surface Map"):
        load_recon_targets(tmp_path)


def test_main_grc_unavailable_reading_the_exercise(tmp_path, guard, correlation):
    recon = _write_recon_dir(tmp_path / "recon")

    def unavailable():
        raise GrcUnavailableError(("timeout", "timeout"))

    env = {"MODE": "integrated", "GRC_BASE_URL": BASE, "RED_SERVICE_TOKEN": TOKEN}
    client, _ = _mock_grc(tmp_path)
    code = main(
        [
            "--scope",
            SCOPE_YAML,
            "--recon-dir",
            str(recon),
            "--output",
            str(tmp_path / "o"),
            "--no-llm",
        ],
        env=env,
        runner_factory=_runner_factory(guard, correlation),
        active_exercise=unavailable,
        grc_client=client,
        kit=LAB_KIT,
    )
    assert code == EXIT_GRC


def test_main_builds_its_own_grc_client_when_none_injected(tmp_path, guard, correlation):
    recon = _write_recon_dir(tmp_path / "recon")
    active = ActiveExercise(
        exercise_run_id=STANDALONE_EXERCISE_RUN_ID, name="ex", status="active", started_at="t"
    )
    env = {"MODE": "integrated", "GRC_BASE_URL": BASE, "RED_SERVICE_TOKEN": TOKEN}
    # a runner that verifies nothing: no finding is posted, so the built client never reaches out
    code = main(
        [
            "--scope",
            SCOPE_YAML,
            "--recon-dir",
            str(recon),
            "--output",
            str(tmp_path / "o"),
            "--no-llm",
        ],
        env=env,
        runner_factory=_empty_runner(),
        active_exercise=lambda: active,
        kit=LAB_KIT,
    )
    assert code == EXIT_OK


def test_main_maps_runner_exceptions(tmp_path, guard, correlation):
    recon = _write_recon_dir(tmp_path / "recon")

    def run(exc):
        return main(
            [
                "--scope",
                SCOPE_YAML,
                "--recon-dir",
                str(recon),
                "--output",
                str(tmp_path / "o"),
                "--no-llm",
            ],
            env=_standalone_env(tmp_path),
            runner_factory=_raising_runner(exc),
            kit=LAB_KIT,
        )

    assert run(ValueError("bad")) == EXIT_CONFIG
    assert run(OSError("disk")) == EXIT_IO
    assert run(RuntimeError("boom")) == EXIT_INTERNAL
    assert run(KeyboardInterrupt()) == EXIT_INTERRUPTED


# --- compose settings: the planner model and the lab OOB listener come from the environment ----


def test_planner_model_and_url_come_from_the_environment(tmp_path) -> None:  # noqa: ANN001
    from red_team.cli import _build_planner
    from red_team.orchestrator.planner import DEFAULT_BASE_URL, DEFAULT_MODEL

    default = _build_planner(tmp_path, enabled=True)
    assert default._settings.model == DEFAULT_MODEL
    assert default._settings.base_url == DEFAULT_BASE_URL
    set_ = _build_planner(
        tmp_path,
        enabled=False,
        base_url="http://ollama:11434/",
        model=" qwen2.5:3b-instruct-q4_K_M ",
    )
    assert set_._settings.model == "qwen2.5:3b-instruct-q4_K_M"
    assert set_._settings.base_url == "http://ollama:11434"
    assert set_._settings.enabled is False  # still advisory and still switchable off


def test_live_runner_factory_uses_the_given_oob_listener(monkeypatch: pytest.MonkeyPatch) -> None:
    from red_team import cli as cli_mod

    seen: list[str] = []

    class _Oob:
        def __init__(self, base_url: str) -> None:
            seen.append(base_url)

    monkeypatch.setattr(cli_mod, "LiveOobListener", _Oob)
    monkeypatch.setattr(cli_mod, "build_live_runner", lambda *_a, **_k: object())

    class _Target:
        asset_id = "a"
        asm = object()

    for kwargs, want in (
        ({}, cli_mod.LAB_OOB_URL),
        ({"oob_url": "http://oob-listener.lab:8080"}, "http://oob-listener.lab:8080"),
    ):
        factory = cli_mod._live_runner_factory(
            [_Target()],  # type: ignore[list-item]
            scope=object(),  # type: ignore[arg-type]
            secrets=object(),  # type: ignore[arg-type]
            exercise_run_id="x",
            kit=None,
            **kwargs,
        )
        factory("a")
        assert seen[-1] == want
