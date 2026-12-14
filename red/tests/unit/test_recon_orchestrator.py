"""M02 recon orchestrator: settings -> asset source -> plan -> per-target recon -> emitted maps.

Everything is local and synthetic: fixture folders in ``tmp_path``, lab sites served by
httpx.MockTransport *behind* the scoped client, GRC as a scripted MockTransport. The
autouse kill-switch blocks every real socket.
"""

from __future__ import annotations

import json
import logging
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator

import red_team.recon.orchestrator as orch
from red_team.grc import GrcUnavailableError
from red_team.recon import CrawlLimits
from red_team.recon.orchestrator import (
    ASM_FILE,
    REPORT_FILE,
    RUN_FILE,
    ReconRunError,
    TargetStatus,
    run_recon,
)
from red_team.run_mode import (
    ASSETS_FIXTURE,
    FixtureAssetSource,
    FixtureInvalidError,
    RunModeError,
    StandaloneTargetError,
)
from red_team.scope import PinnedHTTPTransport, ScopeGuard
from tests.conftest import FIXTURE_EXERCISE_RUN_ID, SCHEMA_DIR, load_json

JUICE = "d8162aaf-6c70-42ed-8e96-7ffa40104d0e"
FLASK = "31e37c5f-5e9f-44e7-a337-0be9271ea6f0"
LOCAL = "c8cbf0cb-6544-4b4d-8837-0d7dffb125ff"
LAB_IP = "ac6588b1-426e-437c-bf57-621a1ae1c122"
PUBLIC = "707a9bfd-6c6b-4938-a1bb-161a418fdb09"
LAB_ONLY = (JUICE, FLASK, LOCAL, LAB_IP)
TOKEN = "5ad1c0de" * 8  # synthetic
INTEGRATED_RUN = "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b"
NOW = datetime(2026, 12, 14, 9, 0, 0, tzinfo=UTC)
FAST = CrawlLimits(min_interval_s=0.0)
H = {"content-type": "text/html"}


class Lab:
    """The mock lab behind the scoped client: one synthetic site per origin."""

    def __init__(self, fixture_doc, *, down: set[str] = frozenset(), on_request=None) -> None:
        self.sites = {
            ("juice-shop.lab", 3000): fixture_doc("lab_spa_site")["pages"],
            ("flask-lab.lab", 5000): fixture_doc("lab_site")["pages"],
            ("localhost", 8080): {"/": {"status": 200, "headers": H, "body": "<p>local lab</p>"}},
        }
        self.down = down
        self.on_request = on_request
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.on_request is not None:
            self.on_request(request)
        if request.url.host in self.down:
            raise httpx.ConnectError("lab container down")
        pages = self.sites[(request.url.host, request.url.port)]
        page = pages.get(request.url.path)
        if page is None:
            return httpx.Response(404, headers=H, text="missing")
        return httpx.Response(
            page["status"], headers=page["headers"], content=page["body"].encode()
        )

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


@pytest.fixture
def assets(fixture_doc) -> list[dict[str, Any]]:
    return fixture_doc("api01_assets")


@pytest.fixture
def fixtures_dir(tmp_path: Path, assets) -> Path:
    root = tmp_path / "fixtures"
    (root / "grc").mkdir(parents=True)
    lab_only = [a for a in assets if a["asset_id"] in LAB_ONLY]
    (root / ASSETS_FIXTURE).write_text(json.dumps(lab_only), encoding="utf-8")
    return root


def _env(fixtures_dir: Path) -> dict[str, str]:
    return {
        "MODE": "standalone",
        "FIXTURES_DIR": str(fixtures_dir),
        "EXERCISE_RUN_ID": FIXTURE_EXERCISE_RUN_ID,
    }


def _run(guard: ScopeGuard, env: dict[str, str], out: Path, lab: Lab | None = None, **kw: Any):
    return run_recon(
        env,
        guard=guard,
        output_dir=out,
        limits=FAST,
        crawl_transport=lab.transport if lab is not None else None,
        sleep=lambda _s: None,
        now=NOW,
        **kw,
    )


def _inputs(tmp_path: Path, fixture_doc, asset_id: str = JUICE) -> Path:
    root = tmp_path / "inputs"
    (root / asset_id).mkdir(parents=True)
    (root / asset_id / "openapi.json").write_text(
        json.dumps(fixture_doc("lab_openapi")), encoding="utf-8"
    )
    (root / asset_id / "capture.har").write_text(
        json.dumps(fixture_doc("lab_capture_har")), encoding="utf-8"
    )
    return root


def _files(out: Path) -> dict[str, bytes]:
    return {
        p.relative_to(out).as_posix(): p.read_bytes() for p in sorted(out.rglob("*")) if p.is_file()
    }


# ---- standalone, end to end ---------------------------------------------------------------


def test_standalone_run_produces_one_validated_map_per_target(
    guard, fixture_doc, fixtures_dir, tmp_path
) -> None:
    lab = Lab(fixture_doc)
    out = tmp_path / "out"
    run = _run(guard, _env(fixtures_dir), out, lab, inputs_dir=_inputs(tmp_path, fixture_doc))

    assert [(o.rank, o.asset_id, o.status) for o in run.outcomes] == [
        (1, FLASK, TargetStatus.COMPLETED),
        (2, JUICE, TargetStatus.COMPLETED),
        (3, LOCAL, TargetStatus.COMPLETED),
    ]
    assert [(str(s.asset.asset_id), s.reason.value) for s in run.skipped] == [
        (LAB_IP, "no_target_url")
    ]
    schema = Draft202012Validator(load_json(SCHEMA_DIR / "attack_surface_map.schema.json"))
    for asset_id in (FLASK, JUICE, LOCAL):
        doc = json.loads((out / asset_id / ASM_FILE).read_text(encoding="utf-8"))
        assert list(schema.iter_errors(doc)) == []
        assert doc["exercise_run_id"] == FIXTURE_EXERCISE_RUN_ID
        assert doc["generated_at"] == "2026-12-14T09:00:00Z"

    juice = json.loads((out / JUICE / ASM_FILE).read_text(encoding="utf-8"))
    assert juice["sources_used"] == ["crawl", "js", "openapi", "har"]
    assert juice["session"]["auth_type"] == "jwt"
    flask = json.loads((out / FLASK / ASM_FILE).read_text(encoding="utf-8"))
    assert flask["sources_used"] == ["crawl"]  # no inputs placed for this asset

    summary = json.loads((out / RUN_FILE).read_text(encoding="utf-8"))
    assert summary["mode"] == "standalone"
    assert [(t["asset_id"], t["status"]) for t in summary["targets"]] == [
        (FLASK, "completed"),
        (JUICE, "completed"),
        (LOCAL, "completed"),
    ]
    assert summary["skipped"] == [{"asset_id": LAB_IP, "reason": "no_target_url"}]

    report = json.loads((out / JUICE / REPORT_FILE).read_text(encoding="utf-8"))
    assert report["status"] == "completed" and report["error"] is None
    assert report["crawl"]["fetched"] == 3 and report["endpoints"] == len(juice["endpoints"])
    assert {d["code"] for d in report["diagnostics"]} >= {"unsupported_method", "invalid_entry"}
    assert report["session"]["login_candidates"]


def test_every_request_goes_through_the_scoped_transport(
    guard, fixture_doc, fixtures_dir, tmp_path
) -> None:
    lab = Lab(fixture_doc)
    _run(guard, _env(fixtures_dir), tmp_path / "out", lab)
    assert lab.requests
    allowed = {("juice-shop.lab", 3000), ("flask-lab.lab", 5000), ("localhost", 8080)}
    for request in lab.requests:
        assert (request.url.host, request.url.port) in allowed
        assert request.method == "GET"
        assert request.headers["x-attack-stage"] == "recon"
        assert request.headers["x-exercise-run-id"] == FIXTURE_EXERCISE_RUN_ID
        assert request.headers["host"] == f"{request.url.host}:{request.url.port}"


def test_targets_run_in_rank_order_one_at_a_time(
    guard, fixture_doc, fixtures_dir, tmp_path
) -> None:
    lab = Lab(fixture_doc)
    _run(guard, _env(fixtures_dir), tmp_path / "out", lab)
    hosts = [r.url.host for r in lab.requests]
    order = list(dict.fromkeys(hosts))
    assert order == ["flask-lab.lab", "juice-shop.lab", "localhost"]
    assert hosts == sorted(hosts, key=order.index)  # never interleaved


def test_runs_are_deterministic(guard, fixture_doc, fixtures_dir, tmp_path) -> None:
    inputs = _inputs(tmp_path, fixture_doc)
    _run(guard, _env(fixtures_dir), tmp_path / "a", Lab(fixture_doc), inputs_dir=inputs)
    _run(guard, _env(fixtures_dir), tmp_path / "b", Lab(fixture_doc), inputs_dir=inputs)
    a, b = _files(tmp_path / "a"), _files(tmp_path / "b")
    assert a == b and len(a) == 7  # 3 maps + 3 reports + run summary
    assert not any(name.endswith(".tmp") for name in a)


def test_outputs_carry_no_secret_values(guard, fixture_doc, fixtures_dir, tmp_path, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    out = tmp_path / "out"
    _run(
        guard, _env(fixtures_dir), out, Lab(fixture_doc), inputs_dir=_inputs(tmp_path, fixture_doc)
    )
    text = "".join(b.decode("utf-8") for b in _files(out).values()) + caplog.text
    har = fixture_doc("lab_capture_har")
    jwt = har["log"]["entries"][1]["request"]["headers"][0]["value"].split(" ", 1)[1]
    for secret in (
        jwt,
        jwt.split(".")[2],
        "synthetic-password",
        "lab-user@lab.invalid",
        "synthetic-session-value",
        "synthetic-csrf",
    ):
        assert secret not in text


# ---- per-target isolation -----------------------------------------------------------------


def test_an_unreachable_target_fails_alone(guard, fixture_doc, fixtures_dir, tmp_path) -> None:
    out = tmp_path / "out"
    run = _run(guard, _env(fixtures_dir), out, Lab(fixture_doc, down={"flask-lab.lab"}))
    assert [(o.asset_id, o.status, o.error) for o in run.outcomes] == [
        (FLASK, TargetStatus.FAILED, "seed_unreachable:ConnectError"),
        (JUICE, TargetStatus.COMPLETED, None),
        (LOCAL, TargetStatus.COMPLETED, None),
    ]
    assert not (out / FLASK / ASM_FILE).exists()  # no empty "no surface" map
    assert json.loads((out / FLASK / REPORT_FILE).read_text())["crawl"]["failed"] == 1
    assert (out / JUICE / ASM_FILE).exists() and (out / LOCAL / ASM_FILE).exists()


def test_an_unexpected_error_in_one_target_does_not_reach_the_others(
    guard, fixture_doc, fixtures_dir, tmp_path, monkeypatch
) -> None:
    real = orch._add_local_inputs

    def broken(builder, inputs_dir, asset_id, target):
        if asset_id == JUICE:
            raise RuntimeError("synthetic fault with a secret-looking value tok_123")
        return real(builder, inputs_dir, asset_id, target)

    monkeypatch.setattr(orch, "_add_local_inputs", broken)
    out = tmp_path / "out"
    run = _run(guard, _env(fixtures_dir), out, Lab(fixture_doc))
    assert [(o.asset_id, o.status, o.error) for o in run.outcomes] == [
        (FLASK, TargetStatus.COMPLETED, None),
        (JUICE, TargetStatus.FAILED, "RuntimeError"),  # the type only, never the message
        (LOCAL, TargetStatus.COMPLETED, None),
    ]
    assert "tok_123" not in "".join(b.decode() for b in _files(out).values())
    clean = tmp_path / "clean"
    monkeypatch.setattr(orch, "_add_local_inputs", real)
    _run(guard, _env(fixtures_dir), clean, Lab(fixture_doc))
    for asset_id in (FLASK, LOCAL):  # the other targets' maps are exactly as in a clean run
        assert (out / asset_id / ASM_FILE).read_bytes() == (
            clean / asset_id / ASM_FILE
        ).read_bytes()


def test_invalid_operator_input_fails_only_that_target(
    guard, fixture_doc, fixtures_dir, tmp_path
) -> None:
    inputs = _inputs(tmp_path, fixture_doc)
    (inputs / JUICE / "openapi.json").write_text(
        '{"swagger": "2.0", "paths": {}}', encoding="utf-8"
    )
    run = _run(guard, _env(fixtures_dir), tmp_path / "out", Lab(fixture_doc), inputs_dir=inputs)
    status = {o.asset_id: (o.status, o.error) for o in run.outcomes}
    assert status[JUICE] == (
        TargetStatus.INPUT_INVALID,
        "Swagger 2.0 is not supported; convert to OpenAPI 3",
    )
    assert status[FLASK][0] is status[LOCAL][0] is TargetStatus.COMPLETED


@pytest.mark.parametrize(
    ("files", "error"),
    [
        (
            {"openapi.json": "{}", "openapi.yaml": "{}"},
            "more than one OpenAPI document for this asset",
        ),
        ({"broken.har": "{not json"}, "HAR file is not valid JSON"),
        ({"openapi.yml": "openapi: 3.0.0\n"}, "OpenAPI document has no 'paths' object"),
    ],
)
def test_input_errors(
    guard, fixture_doc, fixtures_dir, tmp_path, files: dict[str, str], error: str
) -> None:
    inputs = tmp_path / "inputs"
    (inputs / LOCAL).mkdir(parents=True)
    for name, content in files.items():
        (inputs / LOCAL / name).write_text(content, encoding="utf-8")
    run = _run(guard, _env(fixtures_dir), tmp_path / "out", Lab(fixture_doc), inputs_dir=inputs)
    assert {o.asset_id: (o.status, o.error) for o in run.outcomes}[LOCAL] == (
        TargetStatus.INPUT_INVALID,
        error,
    )


def test_an_input_that_is_a_directory_is_refused(
    guard, fixture_doc, fixtures_dir, tmp_path
) -> None:
    inputs = tmp_path / "inputs"
    (inputs / LOCAL / "trap.har").mkdir(parents=True)
    run = _run(guard, _env(fixtures_dir), tmp_path / "out", Lab(fixture_doc), inputs_dir=inputs)
    assert {o.asset_id: o.status for o in run.outcomes}[LOCAL] is TargetStatus.INPUT_INVALID


# ---- scope: fail closed per target --------------------------------------------------------


def test_dns_rebinding_mid_crawl_is_a_scope_violation_without_a_map(
    guard, resolver, fixture_doc, fixtures_dir, tmp_path
) -> None:
    def rebind(request: httpx.Request) -> None:
        if request.url.host == "juice-shop.lab":
            resolver.set("juice-shop.lab", ["203.0.113.66"])  # public address after 1st page

    lab = Lab(fixture_doc, on_request=rebind)
    out = tmp_path / "out"
    run = _run(guard, _env(fixtures_dir), out, lab)
    status = {o.asset_id: (o.status, o.error) for o in run.outcomes}
    assert status[JUICE] == (TargetStatus.SCOPE_VIOLATION, "ip_not_in_allowed_network")
    assert not (out / JUICE / ASM_FILE).exists()
    report = json.loads((out / JUICE / REPORT_FILE).read_text())
    assert report["status"] == "scope_violation" and "endpoints" not in report
    assert [r.url.host for r in lab.requests].count("juice-shop.lab") == 1  # refused ones unsent
    assert status[FLASK][0] is status[LOCAL][0] is TargetStatus.COMPLETED


def test_a_seed_that_stops_resolving_is_a_scope_violation(
    guard, resolver, fixture_doc, fixtures_dir, tmp_path
) -> None:
    def drop_local(request: httpx.Request) -> None:
        if request.url.host == "juice-shop.lab":
            resolver.set("localhost", ["169.254.169.254"])  # hard-denied before LOCAL's turn

    run = _run(guard, _env(fixtures_dir), tmp_path / "out", Lab(fixture_doc, on_request=drop_local))
    status = {o.asset_id: (o.status, o.error) for o in run.outcomes}
    assert status[LOCAL] == (TargetStatus.SCOPE_VIOLATION, "ip_hard_denied")


def test_a_bad_link_shape_is_recorded_without_failing_the_target(
    guard, fixture_doc, fixtures_dir, tmp_path
) -> None:
    lab = Lab(fixture_doc)
    lab.sites[("localhost", 8080)]["/"] = {
        "status": 200,
        "headers": H,
        "body": '<a href="http://someone@localhost:8080/x">odd</a>',
    }
    out = tmp_path / "out"
    run = _run(guard, _env(fixtures_dir), out, lab)
    local = {o.asset_id: o for o in run.outcomes}[LOCAL]
    assert local.status is TargetStatus.COMPLETED
    assert local.crawl["refused"] == {"credentials_in_url": 1}
    assert not any(r.url.path == "/x" for r in lab.requests)


# ---- fail closed before any request -------------------------------------------------------


def _assert_nothing_happened(lab: Lab, out: Path) -> None:
    assert lab.requests == []
    assert not out.exists()


@pytest.mark.parametrize(
    ("env_patch", "error"),
    [
        ({"MODE": ""}, RunModeError),
        ({"MODE": "auto"}, RunModeError),
        ({"EXERCISE_RUN_ID": INTEGRATED_RUN}, RunModeError),
    ],
)
def test_bad_settings_stop_the_run(
    guard, fixture_doc, fixtures_dir, tmp_path, env_patch, error
) -> None:
    lab, out = Lab(fixture_doc), tmp_path / "out"
    with pytest.raises(error):
        _run(guard, {**_env(fixtures_dir), **env_patch}, out, lab)
    _assert_nothing_happened(lab, out)


def test_a_fixture_naming_a_real_target_stops_the_run(
    guard, fixture_doc, fixtures_dir, tmp_path, assets
) -> None:
    content = json.loads((fixtures_dir / ASSETS_FIXTURE).read_text())
    content += [a for a in assets if a["asset_id"] == PUBLIC]
    (fixtures_dir / ASSETS_FIXTURE).write_text(json.dumps(content), encoding="utf-8")
    lab, out = Lab(fixture_doc), tmp_path / "out"
    with pytest.raises(StandaloneTargetError):
        _run(guard, _env(fixtures_dir), out, lab)
    _assert_nothing_happened(lab, out)


def test_a_malformed_fixture_stops_the_run(guard, fixture_doc, fixtures_dir, tmp_path) -> None:
    (fixtures_dir / ASSETS_FIXTURE).write_text("[{", encoding="utf-8")
    lab, out = Lab(fixture_doc), tmp_path / "out"
    with pytest.raises(FixtureInvalidError):
        _run(guard, _env(fixtures_dir), out, lab)
    _assert_nothing_happened(lab, out)


def test_standalone_refuses_another_exercise_id(guard, fixture_doc, fixtures_dir, tmp_path) -> None:
    lab, out = Lab(fixture_doc), tmp_path / "out"
    with pytest.raises(ReconRunError, match="fixture exercise"):
        _run(guard, _env(fixtures_dir), out, lab, exercise_run_id=INTEGRATED_RUN)
    _assert_nothing_happened(lab, out)


@pytest.mark.parametrize("setup", ["file", "non_empty", "inside_fixtures", "fixtures_inside"])
def test_unsafe_output_dir_stops_the_run(
    guard, fixture_doc, fixtures_dir, tmp_path, setup: str
) -> None:
    out = {
        "file": tmp_path / "out.json",
        "non_empty": tmp_path / "used",
        "inside_fixtures": fixtures_dir / "red-out",
        "fixtures_inside": tmp_path,
    }[setup]
    if setup == "file":
        out.write_text("x", encoding="utf-8")
    if setup == "non_empty":
        (out / "old").mkdir(parents=True)
    before = sorted(p.name for p in tmp_path.rglob("*"))
    lab = Lab(fixture_doc)
    with pytest.raises(ReconRunError, match="output_dir"):
        _run(guard, _env(fixtures_dir), out, lab)
    assert lab.requests == [] and sorted(p.name for p in tmp_path.rglob("*")) == before


def test_unsafe_inputs_dir_stops_the_run(guard, fixture_doc, fixtures_dir, tmp_path) -> None:
    lab = Lab(fixture_doc)
    with pytest.raises(ReconRunError, match="inputs_dir is not a directory"):
        _run(guard, _env(fixtures_dir), tmp_path / "out", lab, inputs_dir=tmp_path / "absent")
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    with pytest.raises(ReconRunError, match="must not overlap"):
        _run(guard, _env(fixtures_dir), inputs / "out", lab, inputs_dir=inputs)
    assert lab.requests == []


def test_an_unpinned_crawl_transport_stops_the_run(guard, fixtures_dir, tmp_path) -> None:
    out = tmp_path / "out"
    with pytest.raises(ReconRunError, match="pinned transport"):
        run_recon(
            _env(fixtures_dir), guard=guard, output_dir=out, crawl_transport=httpx.HTTPTransport()
        )
    assert not out.exists()


def test_the_default_crawl_transport_is_pinned(guard) -> None:
    from red_team.recon import Crawler
    from red_team.scope import CorrelationContext

    with Crawler(guard, CorrelationContext(FIXTURE_EXERCISE_RUN_ID)) as crawler:
        inner = crawler._client._transport._inner  # the scoped transport's inner transport
        assert isinstance(inner, PinnedHTTPTransport)
    assert run_recon.__kwdefaults__["crawl_transport"] is None


# ---- integrated mode ----------------------------------------------------------------------


def _integrated_env() -> dict[str, str]:
    return {"MODE": "integrated", "GRC_BASE_URL": "http://grc:8000", "RED_SERVICE_TOKEN": TOKEN}


def test_integrated_run_uses_grc_and_the_given_exercise(
    guard, fixture_doc, assets, tmp_path
) -> None:
    lab_only = [a for a in assets if a["asset_id"] in LAB_ONLY]
    grc = httpx.MockTransport(lambda r: httpx.Response(200, json=lab_only))
    lab, out = Lab(fixture_doc), tmp_path / "out"
    run = _run(
        guard, _integrated_env(), out, lab, grc_transport=grc, exercise_run_id=INTEGRATED_RUN
    )
    assert [o.status for o in run.outcomes] == [TargetStatus.COMPLETED] * 3
    assert {r.headers["x-exercise-run-id"] for r in lab.requests} == {INTEGRATED_RUN}
    assert json.loads((out / RUN_FILE).read_text())["mode"] == "integrated"


@pytest.mark.parametrize("run_id", [None, "not-a-uuid", INTEGRATED_RUN.upper()])
def test_integrated_needs_a_valid_exercise_id(guard, fixture_doc, tmp_path, run_id) -> None:
    lab, out = Lab(fixture_doc), tmp_path / "out"
    with pytest.raises(ReconRunError, match="exercise_run_id"):
        _run(guard, _integrated_env(), out, lab, exercise_run_id=run_id)
    _assert_nothing_happened(lab, out)


def test_grc_unavailable_stops_the_run_without_fixture_fallback(
    guard, fixture_doc, fixtures_dir, tmp_path, monkeypatch
) -> None:
    def no_fixtures(_self: Any) -> None:
        raise AssertionError("fixtures read in integrated mode")

    monkeypatch.setattr(FixtureAssetSource, "load", no_fixtures)
    calls: list[httpx.Request] = []

    def down(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise httpx.ConnectError("grc down")

    sleeps: list[float] = []
    lab, out = Lab(fixture_doc), tmp_path / "out"
    env = {**_integrated_env(), "FIXTURES_DIR": str(fixtures_dir)}
    with pytest.raises(GrcUnavailableError):
        run_recon(
            env,
            guard=guard,
            output_dir=out,
            crawl_transport=lab.transport,
            grc_transport=httpx.MockTransport(down),
            sleep=sleeps.append,
            exercise_run_id=INTEGRATED_RUN,
        )
    assert len(calls) == 3 and sleeps == [1.0, 3.0]
    _assert_nothing_happened(lab, out)


# ---- logging ------------------------------------------------------------------------------


def test_logs_one_line_per_target_with_codes_only(
    guard, fixture_doc, fixtures_dir, tmp_path, caplog
) -> None:
    caplog.set_level(logging.INFO, logger=orch.__name__)
    _run(guard, _env(fixtures_dir), tmp_path / "out", Lab(fixture_doc, down={"localhost"}))
    lines = [r.getMessage() for r in caplog.records if r.name == orch.__name__]
    assert lines == [
        f"recon_target rank=1 asset_id={FLASK} status=completed error=None",
        f"recon_target rank=2 asset_id={JUICE} status=completed error=None",
        f"recon_target rank=3 asset_id={LOCAL} status=failed error=seed_unreachable:ConnectError",
    ]


def test_fixture_folder_is_never_written(guard, fixture_doc, fixtures_dir, tmp_path) -> None:
    before = {p: p.read_bytes() for p in fixtures_dir.rglob("*") if p.is_file()}
    _run(guard, _env(fixtures_dir), tmp_path / "out", Lab(fixture_doc))
    assert {p: p.read_bytes() for p in fixtures_dir.rglob("*") if p.is_file()} == before
    shutil.rmtree(tmp_path / "out")
