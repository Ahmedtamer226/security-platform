"""CLI entry point (``python -m red_team.recon``): exit codes, safe output, pinned transport.

Synthetic only: fixture folders in ``tmp_path``, the synthetic DNS table, the mock lab
behind the scoped client, a mock GRC. The autouse kill-switch blocks every real socket
and DNS lookup in-process; the two subprocess tests only print help/usage.
"""

from __future__ import annotations

import io
import json
import logging
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpcore
import httpx
import pytest

import red_team.recon.cli as cli
from red_team.recon.cli import (
    EXIT_CONFIG,
    EXIT_GRC,
    EXIT_INTERNAL,
    EXIT_INTERRUPTED,
    EXIT_IO,
    EXIT_OK,
    EXIT_SCOPE,
    EXIT_TARGET_FAILURES,
    EXIT_USAGE,
    main,
)
from red_team.run_mode import ASSETS_FIXTURE
from red_team.scope import StaticResolver
from tests.conftest import FIXTURE_EXERCISE_RUN_ID, RED_ROOT, SCOPE_CONFIG_PATH
from tests.unit.test_recon_orchestrator import (
    FLASK,
    INTEGRATED_RUN,
    JUICE,
    LAB_IP,
    LAB_ONLY,
    LOCAL,
    PUBLIC,
    TOKEN,
    Lab,
)

H = {"content-type": "text/html"}

PLANTED = "synthetic-secret-marker-7f3a"


@pytest.fixture
def fixtures_dir(tmp_path: Path, fixture_doc) -> Path:
    root = tmp_path / "fixtures"
    (root / "grc").mkdir(parents=True)
    assets = [a for a in fixture_doc("api01_assets") if a["asset_id"] in LAB_ONLY]
    (root / ASSETS_FIXTURE).write_text(json.dumps(assets), encoding="utf-8")
    return root


def _standalone(fixtures_dir: Path) -> dict[str, str]:
    return {
        "MODE": "standalone",
        "FIXTURES_DIR": str(fixtures_dir),
        "EXERCISE_RUN_ID": FIXTURE_EXERCISE_RUN_ID,
    }


def _integrated(**extra: str) -> dict[str, str]:
    return {
        "MODE": "integrated",
        "GRC_BASE_URL": "http://grc:8000",
        "RED_SERVICE_TOKEN": TOKEN,
        **extra,
    }


class Result:
    def __init__(self, code: int, out: str, err: str) -> None:
        self.code, self.out, self.err = code, out, err

    @property
    def text(self) -> str:
        return self.out + self.err


def _cli(args: list[str], env: dict[str, str], resolver: StaticResolver, **kw: Any) -> Result:
    out, err = io.StringIO(), io.StringIO()
    code = main(
        args, env=env, resolver=resolver, sleep=lambda _s: None, stdout=out, stderr=err, **kw
    )
    return Result(code, out.getvalue(), err.getvalue())


def _args(tmp_path: Path, *extra: str, scope: Path = SCOPE_CONFIG_PATH) -> list[str]:
    return ["--scope", str(scope), "--output", str(tmp_path / "out"), "--min-interval", "0", *extra]


def _assert_safe(result: Result) -> None:
    for forbidden in ("http://", "https://", TOKEN, PLANTED, "Traceback"):
        assert forbidden not in result.text


# ---- help and usage -----------------------------------------------------------------------


def test_help(capsys) -> None:
    assert main(["--help"]) == EXIT_OK
    text = capsys.readouterr().out
    for word in (
        "--scope",
        "--output",
        "--inputs",
        "--exercise-run-id",
        "MODE",
        "exit codes",
        "GRC failure",
        "scope violation",
    ):
        assert word in text


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--scope", "s.yaml"],
        ["--output", "o"],
        ["--scope", "s", "--output", "o", "--max-pages", "0"],
        ["--scope", "s", "--output", "o", "--max-pages", "x"],
        ["--scope", "s", "--output", "o", "--max-depth", "-1"],
        ["--scope", "s", "--output", "o", "--min-interval", "-1"],
        ["--scope", "s", "--output", "o", "--min-interval", "nan"],
        ["--scope", "s", "--output", "o", "--min-interval", "inf"],
        ["--scope", "s", "--output", "o", "--min-interval", "x"],
        ["--scope", "s", "--output", "o", "--min-interval=-1"],
        ["--scope", "s", "--output", "o", "--proxy", "http://x"],  # no bypass option exists
    ],
)
def test_usage_errors(argv: list[str], capsys) -> None:
    assert main(argv) == EXIT_USAGE
    assert "usage:" in capsys.readouterr().err


def test_module_entry_point_runs_as_a_program() -> None:
    env = {
        "PATH": "",
        "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", ""),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    helped = subprocess.run(  # noqa: S603 - fixed interpreter and arguments, help only
        [sys.executable, "-m", "red_team.recon", "--help"],
        capture_output=True,
        text=True,
        cwd=RED_ROOT,
        env=env,
        timeout=60,
        check=False,
    )
    assert helped.returncode == EXIT_OK and "exit codes" in helped.stdout
    missing = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "red_team.recon"],
        capture_output=True,
        text=True,
        cwd=RED_ROOT,
        env=env,
        timeout=60,
        check=False,
    )
    assert missing.returncode == EXIT_USAGE and "--scope" in missing.stderr


# ---- configuration errors (3) -------------------------------------------------------------


def test_missing_scope_file(tmp_path, resolver, fixtures_dir) -> None:
    result = _cli(
        _args(tmp_path, scope=tmp_path / "absent.yaml"), _standalone(fixtures_dir), resolver
    )
    assert result.code == EXIT_CONFIG
    assert "[config]: scope config not found" in result.err
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (f"allowed_hosts: [a\n  bad: {PLANTED}: [", "not valid YAML"),
        ("- just\n- a list\n", "must be a mapping"),
        ("allowed_hosts: [juice-shop.lab]\nallowed_networks: [0.0.0.0/0]\n", "invalid fields:"),
        (
            f"allowed_hosts: [{PLANTED}.lab]\nallowed_networks: [8.8.8.0/24]\n",
            "invalid fields:",
        ),
        ("allowed_hosts: []\nallowed_networks: []\nunknown_option: true\n", "invalid fields:"),
    ],
)
def test_invalid_scope_config(
    tmp_path, resolver, fixtures_dir, content: str, expected: str
) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text(content, encoding="utf-8")
    result = _cli(_args(tmp_path, scope=scope), _standalone(fixtures_dir), resolver)
    assert result.code == EXIT_CONFIG
    assert expected in result.err
    _assert_safe(result)  # validation errors list fields, never the values
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    ("env_patch", "expected"),
    [
        ({"MODE": ""}, "MODE must be set"),
        ({"MODE": "Standalone"}, "MODE must be exactly"),
        ({"FIXTURES_DIR": ""}, "needs FIXTURES_DIR"),
        ({"EXERCISE_RUN_ID": INTEGRATED_RUN}, "fixture exercise"),
        ({"LOG_LEVEL": "LOUD"}, "LOG_LEVEL must be one of"),
    ],
)
def test_invalid_settings(tmp_path, resolver, fixtures_dir, env_patch, expected) -> None:
    result = _cli(_args(tmp_path), {**_standalone(fixtures_dir), **env_patch}, resolver)
    assert result.code == EXIT_CONFIG and expected in result.err
    assert not (tmp_path / "out").exists()


def test_missing_and_malformed_fixtures(tmp_path, resolver, fixtures_dir) -> None:
    (fixtures_dir / ASSETS_FIXTURE).write_text(f'[{{"asset_id": "{PLANTED}"}}]', encoding="utf-8")
    result = _cli(_args(tmp_path), _standalone(fixtures_dir), resolver)
    assert result.code == EXIT_CONFIG and "grc/assets.json breaks the API-01 contract" in result.err
    _assert_safe(result)
    (fixtures_dir / ASSETS_FIXTURE).unlink()
    result = _cli(_args(tmp_path), _standalone(fixtures_dir), resolver)
    assert result.code == EXIT_CONFIG and "missing fixture grc/assets.json" in result.err


def test_unsafe_output_folder(tmp_path, resolver, fixtures_dir) -> None:
    (tmp_path / "out" / "old").mkdir(parents=True)
    result = _cli(_args(tmp_path), _standalone(fixtures_dir), resolver)
    assert (
        result.code == EXIT_CONFIG
        and "output_dir must be absent or an empty directory" in result.err
    )


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        (_integrated(RED_SERVICE_TOKEN=PLANTED), "RED_SERVICE_TOKEN must be 64"),
        (
            _integrated(GRC_BASE_URL=f"http://red:{PLANTED}@grc:8000"),
            "must not contain credentials",
        ),
        (_integrated(GRC_BASE_URL="http://juice-shop.lab:3000"), "refusing to send the token"),
        ({"MODE": "integrated"}, "missing environment variables"),
    ],
)
def test_invalid_integrated_settings_never_echo_values(tmp_path, resolver, env, expected) -> None:
    result = _cli(_args(tmp_path, "--exercise-run-id", INTEGRATED_RUN), env, resolver)
    assert result.code == EXIT_CONFIG and expected in result.err
    _assert_safe(result)


def test_integrated_needs_an_exercise_id(tmp_path, resolver) -> None:
    result = _cli(_args(tmp_path), _integrated(), resolver)
    assert result.code == EXIT_CONFIG and "exercise_run_id" in result.err


def test_an_unpinned_crawl_transport_is_refused(tmp_path, resolver, fixtures_dir) -> None:
    result = _cli(
        _args(tmp_path), _standalone(fixtures_dir), resolver, crawl_transport=httpx.HTTPTransport()
    )
    assert result.code == EXIT_CONFIG and "pinned transport" in result.err


# ---- GRC failures (4) ---------------------------------------------------------------------


def test_grc_unavailable(tmp_path, resolver, fixture_doc, fixtures_dir) -> None:
    lab = Lab(fixture_doc)

    def down(_r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("grc down")

    env = _integrated(FIXTURES_DIR=str(fixtures_dir))  # present, and must not be used
    result = _cli(
        _args(tmp_path, "--exercise-run-id", INTEGRATED_RUN),
        env,
        resolver,
        crawl_transport=lab.transport,
        grc_transport=httpx.MockTransport(down),
    )
    assert result.code == EXIT_GRC
    assert "[grc]: GrcUnavailableError" in result.err
    assert lab.requests == [] and not (tmp_path / "out").exists()
    _assert_safe(result)


@pytest.mark.parametrize(
    ("response", "kind"),
    [
        (
            httpx.Response(401, json={"error": {"code": "invalid_token", "message": "no"}}),
            "GrcRejectedError",
        ),
        (httpx.Response(200, json=[{"asset_id": PLANTED}]), "GrcInvalidResponseError"),
    ],
)
def test_grc_rejection_and_invalid_response(
    tmp_path, resolver, fixture_doc, response, kind
) -> None:
    result = _cli(
        _args(tmp_path, "--exercise-run-id", INTEGRATED_RUN),
        _integrated(),
        resolver,
        crawl_transport=Lab(fixture_doc).transport,
        grc_transport=httpx.MockTransport(lambda _r: response),
    )
    assert result.code == EXIT_GRC and f"[grc]: {kind}" in result.err
    _assert_safe(result)


# ---- scope violations (5) -----------------------------------------------------------------


def test_fixture_naming_a_real_target(tmp_path, resolver, fixture_doc, fixtures_dir) -> None:
    content = json.loads((fixtures_dir / ASSETS_FIXTURE).read_text())
    content += [a for a in fixture_doc("api01_assets") if a["asset_id"] == PUBLIC]
    (fixtures_dir / ASSETS_FIXTURE).write_text(json.dumps(content), encoding="utf-8")
    lab = Lab(fixture_doc)
    result = _cli(
        _args(tmp_path), _standalone(fixtures_dir), resolver, crawl_transport=lab.transport
    )
    assert result.code == EXIT_SCOPE
    assert "[scope]: standalone fixtures must name lab targets only" in result.err
    assert f"{PUBLIC} (host_not_allowlisted)" in result.err
    assert "public.example" not in result.text
    assert lab.requests == [] and not (tmp_path / "out").exists()


def test_scope_violation_during_the_run(tmp_path, resolver, fixture_doc, fixtures_dir) -> None:
    def rebind(request: httpx.Request) -> None:
        if request.url.host == "juice-shop.lab":
            resolver.set("juice-shop.lab", ["203.0.113.66"])

    lab = Lab(fixture_doc, on_request=rebind)
    result = _cli(
        _args(tmp_path), _standalone(fixtures_dir), resolver, crawl_transport=lab.transport
    )
    assert result.code == EXIT_SCOPE
    assert f"target 2 {JUICE} scope_violation error=ip_not_in_allowed_network" in result.out
    assert f"target 1 {FLASK} completed" in result.out  # the others still ran
    _assert_safe(result)


def test_scope_violation_outranks_target_failures(
    tmp_path, resolver, fixture_doc, fixtures_dir
) -> None:
    def rebind(request: httpx.Request) -> None:
        if request.url.host == "juice-shop.lab":
            resolver.set("juice-shop.lab", ["203.0.113.66"])

    lab = Lab(fixture_doc, down={"localhost"}, on_request=rebind)
    result = _cli(
        _args(tmp_path), _standalone(fixtures_dir), resolver, crawl_transport=lab.transport
    )
    assert result.code == EXIT_SCOPE


# ---- completed runs (0, 1) ----------------------------------------------------------------


def test_standalone_success(tmp_path, resolver, fixture_doc, fixtures_dir) -> None:
    lab = Lab(fixture_doc)
    result = _cli(
        _args(tmp_path), _standalone(fixtures_dir), resolver, crawl_transport=lab.transport
    )
    assert result.code == EXIT_OK, result.err
    lines = result.out.splitlines()
    assert lines[0].startswith(
        f"recon run: mode=standalone exercise={FIXTURE_EXERCISE_RUN_ID} targets=3 skipped=1"
    )
    assert [line.split()[:4] for line in lines[1:4]] == [
        ["target", "1", FLASK, "completed"],
        ["target", "2", JUICE, "completed"],
        ["target", "3", LOCAL, "completed"],
    ]
    assert lines[4] == f"  skipped {LAB_IP} no_target_url"
    assert (tmp_path / "out" / "recon_run.json").exists()
    assert result.err == ""
    _assert_safe(result)


def test_integrated_success(tmp_path, resolver, fixture_doc) -> None:
    assets = [a for a in fixture_doc("api01_assets") if a["asset_id"] in LAB_ONLY]
    lab = Lab(fixture_doc)
    result = _cli(
        _args(tmp_path, "--exercise-run-id", INTEGRATED_RUN),
        _integrated(),
        resolver,
        crawl_transport=lab.transport,
        grc_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=assets)),
    )
    assert result.code == EXIT_OK
    assert result.out.startswith(f"recon run: mode=integrated exercise={INTEGRATED_RUN}")
    assert {r.headers["x-exercise-run-id"] for r in lab.requests} == {INTEGRATED_RUN}
    _assert_safe(result)


def test_crawl_limits_reach_the_crawler(tmp_path, resolver, fixture_doc, fixtures_dir) -> None:
    lab = Lab(fixture_doc)
    result = _cli(
        _args(tmp_path, "--max-pages", "1", "--no-openapi-discovery"),
        _standalone(fixtures_dir),
        resolver,
        crawl_transport=lab.transport,
    )
    assert result.code == EXIT_OK
    assert len(lab.requests) == 3  # one page per target


def test_target_failures_exit_1(tmp_path, resolver, fixture_doc, fixtures_dir) -> None:
    lab = Lab(fixture_doc, down={"flask-lab.lab"})
    result = _cli(
        _args(tmp_path), _standalone(fixtures_dir), resolver, crawl_transport=lab.transport
    )
    assert result.code == EXIT_TARGET_FAILURES
    assert f"target 1 {FLASK} failed error=seed_unreachable:ConnectError" in result.out


def test_input_invalid_exits_1(tmp_path, resolver, fixture_doc, fixtures_dir) -> None:
    inputs = tmp_path / "inputs"
    (inputs / JUICE).mkdir(parents=True)
    (inputs / JUICE / "capture.har").write_text(PLANTED, encoding="utf-8")
    result = _cli(
        _args(tmp_path, "--inputs", str(inputs)),
        _standalone(fixtures_dir),
        resolver,
        crawl_transport=Lab(fixture_doc).transport,
    )
    assert result.code == EXIT_TARGET_FAILURES
    assert f"{JUICE} input_invalid error=HAR file is not valid JSON" in result.out
    _assert_safe(result)


# ---- the pinned transport and no real target ----------------------------------------------


def test_default_run_connects_only_to_vetted_addresses_through_the_pinned_backend(
    tmp_path, resolver, fixtures_dir, monkeypatch
) -> None:
    """No transport injected: the CLI's own path. The socket layer below the pinned
    backend records what it is asked for and refuses, so nothing is ever sent."""
    asked: list[tuple[str, int]] = []

    def socket_layer(self: Any, host: str, port: int, *a: Any, **k: Any) -> Any:
        asked.append((host, port))
        raise httpcore.ConnectError("synthetic: no real sockets in tests")

    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", socket_layer)
    result = _cli(_args(tmp_path), _standalone(fixtures_dir), resolver)
    assert result.code == EXIT_TARGET_FAILURES  # every seed unreachable, by design
    # IP literals the guard vetted (localhost has two), never a hostname
    assert sorted(set(asked)) == [
        ("127.0.0.1", 8080),
        ("172.20.0.10", 3000),
        ("172.20.0.11", 5000),
        ("::1", 8080),
    ]
    assert "seed_unreachable:ConnectError" in result.out


def test_kill_switch_also_holds_without_the_hook(tmp_path, resolver, fixtures_dir) -> None:
    result = _cli(_args(tmp_path), _standalone(fixtures_dir), resolver)
    assert result.code == EXIT_TARGET_FAILURES
    # the autouse kill-switch raised at the socket layer for every target: no packet sent
    assert result.out.count("failed error=NetworkAccessError") == 3


def test_the_system_resolver_is_the_default(tmp_path, fixtures_dir, monkeypatch) -> None:
    built: list[Any] = []
    real = cli.ScopeGuard

    def spy(config: Any, resolver: Any = None) -> Any:
        built.append(resolver)
        return real(config, resolver)

    monkeypatch.setattr(cli, "ScopeGuard", spy)
    out, err = io.StringIO(), io.StringIO()
    main(
        _args(tmp_path),
        env=_standalone(fixtures_dir),
        sleep=lambda _s: None,
        stdout=out,
        stderr=err,
    )
    assert len(built) == 1 and isinstance(built[0], cli.SystemResolver)


# ---- internal, I/O, interrupt -------------------------------------------------------------


@pytest.mark.parametrize(
    ("raised", "code", "message"),
    [
        (RuntimeError(f"boom {PLANTED}"), EXIT_INTERNAL, "[internal]: RuntimeError"),
        (
            PermissionError(13, "Permission denied", f"/{PLANTED}"),
            EXIT_IO,
            "[io]: Permission denied",
        ),
        (KeyboardInterrupt(), EXIT_INTERRUPTED, "[interrupted]"),
    ],
)
def test_unexpected_failures(
    tmp_path, resolver, fixtures_dir, monkeypatch, raised, code, message
) -> None:
    def explode(*_a: Any, **_k: Any) -> None:
        raise raised

    monkeypatch.setattr(cli, "run_recon", explode)
    result = _cli(_args(tmp_path), _standalone(fixtures_dir), resolver)
    assert result.code == code and message in result.err
    _assert_safe(result)


def test_info_logs_carry_no_urls(tmp_path, resolver, fixture_doc, fixtures_dir, caplog) -> None:
    caplog.set_level(logging.INFO)
    lab = Lab(fixture_doc)
    result = _cli(
        _args(tmp_path), _standalone(fixtures_dir), resolver, crawl_transport=lab.transport
    )
    assert result.code == EXIT_OK
    red_logs = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("red_team"))
    assert "recon_target rank=1" in red_logs
    # the guard's audit lines name scheme://host/path only: no query, fragment or userinfo
    urls = re.findall(r"https?://\S+", red_logs)
    assert urls and not any(c in u for u in urls for c in "?#@")


def test_token_bearing_links_are_masked_in_logs(
    tmp_path, resolver, fixture_doc, fixtures_dir, caplog
) -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJl"
    hexkey = "ab12" * 10
    lab = Lab(fixture_doc)
    lab.sites[("localhost", 8080)]["/"] = {
        "status": 200,
        "headers": H,
        "body": f'<a href="/reset/{jwt}">r</a><a href="/k/{hexkey}?sig={PLANTED}">k</a>',
    }
    caplog.set_level(logging.DEBUG)
    result = _cli(
        _args(tmp_path), _standalone(fixtures_dir), resolver, crawl_transport=lab.transport
    )
    assert result.code == EXIT_OK
    logs = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("red_team"))
    assert "url=http://localhost/reset/{token}" in logs and "url=http://localhost/k/{token}" in logs
    for secret in (jwt, jwt.split(".")[2], hexkey, PLANTED):
        assert secret not in logs and secret not in result.text


def test_debug_logs_carry_no_queries_or_secrets(
    tmp_path, resolver, fixture_doc, fixtures_dir, caplog
) -> None:
    caplog.set_level(logging.DEBUG)
    inputs = tmp_path / "inputs"
    (inputs / JUICE).mkdir(parents=True)
    (inputs / JUICE / "capture.har").write_text(
        json.dumps(fixture_doc("lab_capture_har")), encoding="utf-8"
    )
    env = {**_standalone(fixtures_dir), "LOG_LEVEL": "DEBUG"}
    result = _cli(
        _args(tmp_path, "--inputs", str(inputs)),
        env,
        resolver,
        crawl_transport=Lab(fixture_doc).transport,
    )
    assert result.code == EXIT_OK
    red_logs = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("red_team"))
    assert "recon_target rank=1" in red_logs
    # audit lines carry scheme://host/path: never a query, fragment or userinfo
    urls = re.findall(r"https?://\S+", red_logs)
    assert urls and not any(c in u for u in urls for c in "?#@")
    for forbidden in ("synthetic-password", "lab-user@lab.invalid", "/rest/", TOKEN):
        assert forbidden not in red_logs
    assert logging.getLogger("httpx").level == logging.WARNING  # request lines carry full URLs


def test_a_scope_refusal_escaping_the_run_exits_5(
    tmp_path, resolver, fixtures_dir, monkeypatch
) -> None:
    from red_team.scope import OutOfScopeError, ScopeDecision, ScopeReason

    decision = ScopeDecision(f"http://x.lab/a?k={PLANTED}", False, ScopeReason.IP_HARD_DENIED)

    def refuse(*_a: Any, **_k: Any) -> None:
        raise OutOfScopeError(decision)

    monkeypatch.setattr(cli, "run_recon", refuse)
    result = _cli(_args(tmp_path), _standalone(fixtures_dir), resolver)
    assert result.code == EXIT_SCOPE and "refused by the scope guard: ip_hard_denied" in result.err
    _assert_safe(result)
