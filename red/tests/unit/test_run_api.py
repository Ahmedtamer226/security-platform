"""The run-trigger API's read routes, run history from disk, and the live-only rule.

Everything runs against a temporary ``runs/`` tree and a WSGI call in-process: no server,
no lab, no Ollama (the services check is given a closed port, so it must report "down").
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from red_team.service import run_api
from red_team.service.run_api import RunStore, load_runs_from_disk, make_app

ASSET = "a1b2c3d4-0000-4000-8000-000000000001"
RED_ROOT = Path(__file__).resolve().parents[2]
SCOPE = RED_ROOT / "config" / "scope.yaml"
FINDING = RED_ROOT.parent / "shared" / "fixtures" / "red" / "findings_sample.json"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """The developer's shell must not leak a token or a lab list into these tests."""
    for name in ("ADMIN_SERVICE_TOKEN", "RED_LAB_SERVICES", "RED_CORS_ORIGINS"):
        monkeypatch.delenv(name, raising=False)


def _call_full(
    app,
    method: str,
    path: str,
    body: dict | None = None,
    origin: str | None = None,
    token: str | None = None,
    raw: bytes | None = None,
) -> tuple[int, dict[str, str], Any]:
    if raw is None:
        raw = json.dumps(body).encode() if body is not None else b""
    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "CONTENT_LENGTH": str(len(raw)),
        "wsgi.input": io.BytesIO(raw),
    }
    if origin is not None:
        environ["HTTP_ORIGIN"] = origin
    if token is not None:
        environ["HTTP_X_SERVICE_TOKEN"] = token
    seen: list[tuple[str, list[tuple[str, str]]]] = []
    chunks = app(environ, lambda s, h, *_: seen.append((s, h)))
    status, headers = seen[0]
    return int(status.split()[0]), dict(headers), json.loads(b"".join(chunks) or b"null")


def _call(app, method: str, path: str, body: dict | None = None) -> tuple[int, Any]:
    code, _, payload = _call_full(app, method, path, body)
    return code, payload


def _write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def runs(tmp_path: Path) -> Path:
    """One finished run (with a queued finding) and one that stopped after recon."""
    done = tmp_path / "aaaaaaaaaaaa"
    _write(
        done / "recon" / "recon_run.json",
        {
            "mode": "standalone",
            "generated_at": "2026-12-21T10:00:00Z",
            "targets": [{"rank": 1, "asset_id": ASSET, "status": "completed", "endpoints": 1}],
        },
    )
    _write(
        done / "recon" / ASSET / "attack_surface_map.json", {"asm_version": "1.0", "endpoints": []}
    )
    _write(done / "recon" / ASSET / "recon_report.json", {"asset_id": ASSET, "endpoints": 1})
    _write(
        done / "out" / "campaign_run.json",
        {
            "mode": "standalone",
            "exercise_run_id": "x",
            "assets": [
                {
                    "asset_id": ASSET,
                    "plan_source": "llm",
                    "verified": 1,
                    "weaknesses": 0,
                    "posted": 0,
                    "queued": 1,
                    "rejected": 0,
                    "errors": 0,
                }
            ],
        },
    )
    (done / "out" / "audit").mkdir(parents=True)
    (done / "out" / "audit" / "red.jsonl").write_text(
        json.dumps({"action": "engine.run", "result": "ok"}) + "\n{not json\n", encoding="utf-8"
    )
    finding = json.loads(FINDING.read_text(encoding="utf-8"))
    finding = finding[0] if isinstance(finding, list) else finding
    _write(done / "out" / "queue" / "f.json", finding)

    stopped = tmp_path / "bbbbbbbbbbbb"
    _write(stopped / "recon" / "recon_run.json", {"targets": []})
    (tmp_path / "not-a-run").mkdir()
    return tmp_path


def test_history_is_loaded_from_disk(runs: Path) -> None:
    store = RunStore()
    assert load_runs_from_disk(runs, store) == 2  # the odd folder name is ignored
    done, stopped = store.get("aaaaaaaaaaaa"), store.get("bbbbbbbbbbbb")
    assert done.status == "done" and done.source == "disk" and done.live and not done.no_llm
    assert done.started_at == "2026-12-21T10:00:00Z"
    assert done.audit == [{"action": "engine.run", "result": "ok"}]  # bad line skipped
    assert stopped.status == "error" and stopped.campaign_run is None


def test_runs_listing_includes_disk_runs(runs: Path) -> None:
    code, body = _call(make_app(scope=SCOPE, runs_dir=runs), "GET", "/api/v1/red/runs")
    assert code == 200
    assert {r["run_id"] for r in body} == {"aaaaaaaaaaaa", "bbbbbbbbbbbb"}


def test_recon_view(runs: Path) -> None:
    code, body = _call(
        make_app(scope=SCOPE, runs_dir=runs), "GET", "/api/v1/red/runs/aaaaaaaaaaaa/recon"
    )
    assert code == 200
    assert body["summary"]["mode"] == "standalone"
    (asset,) = body["assets"]
    assert asset["asset_id"] == ASSET and asset["asm"]["asm_version"] == "1.0"
    assert asset["report"]["endpoints"] == 1


def test_findings_view_serves_the_queue(runs: Path) -> None:
    code, body = _call(
        make_app(scope=SCOPE, runs_dir=runs), "GET", "/api/v1/red/runs/aaaaaaaaaaaa/findings"
    )
    assert code == 200
    (finding,) = body["queued"]
    assert finding["verified"] is True and body["rejected"] == []


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/red/runs/../../etc/findings",
        "/api/v1/red/runs/AAAAAAAAAAAA/recon",  # wrong shape
        "/api/v1/red/runs/cccccccccccc/recon",  # well formed but unknown
        "/api/v1/red/runs/aaaaaaaaaaaa/audit",  # not a served view
    ],
)
def test_bad_run_paths_are_404(runs: Path, path: str) -> None:
    code, body = _call(make_app(scope=SCOPE, runs_dir=runs), "GET", path)
    assert code == 404 and body["error"]["code"] == "not_found"


@pytest.fixture
def no_execute(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Replace the run worker so a POST records its arguments instead of running recon."""
    calls: list[Any] = []
    monkeypatch.setattr(run_api, "_execute", lambda rec, **kw: calls.append(rec))
    return calls


def test_post_keeps_the_original_contract_live_defaults_to_false(runs: Path, no_execute) -> None:
    store = RunStore()
    app = make_app(scope=SCOPE, runs_dir=runs, store=store)
    code, body = _call(app, "POST", "/api/v1/red/runs", {})
    assert code == 202
    rec = store.get(body["run_id"])
    assert rec is not None and rec.live is False and rec.no_llm is True


CONSOLE = "http://127.0.0.1:5173"


def test_allowed_origin_gets_its_own_cors_header(runs: Path) -> None:
    app = make_app(scope=SCOPE, runs_dir=runs, origins=frozenset({CONSOLE}))
    code, headers, _ = _call_full(app, "GET", "/api/v1/red/runs", origin=CONSOLE)
    assert code == 200
    assert headers["Access-Control-Allow-Origin"] == CONSOLE and headers["Vary"] == "Origin"


@pytest.mark.parametrize("origin", ["https://evil.example", "null", "http://127.0.0.1:5174"])
def test_foreign_origin_is_refused_and_starts_nothing(runs: Path, no_execute, origin: str) -> None:
    store = RunStore()
    app = make_app(scope=SCOPE, runs_dir=runs, store=store, origins=frozenset({CONSOLE}))
    code, headers, body = _call_full(app, "POST", "/api/v1/red/runs", {"live": True}, origin=origin)
    assert code == 403 and body["error"]["code"] == "origin_not_allowed"
    assert "Access-Control-Allow-Origin" not in headers
    assert store.list() == [] and no_execute == []
    code, headers, _ = _call_full(app, "GET", "/api/v1/red/scope", origin=origin)
    assert code == 403 and "Access-Control-Allow-Origin" not in headers


def test_preflight_from_a_console_is_answered(runs: Path) -> None:
    app = make_app(scope=SCOPE, runs_dir=runs, origins=frozenset({CONSOLE}))
    code, headers, _ = _call_full(app, "OPTIONS", "/api/v1/red/runs", origin=CONSOLE)
    assert code == 204 and headers["Access-Control-Allow-Origin"] == CONSOLE


def test_no_origin_header_is_served_without_cors_headers(runs: Path) -> None:
    code, headers, _ = _call_full(make_app(scope=SCOPE, runs_dir=runs), "GET", "/api/v1/red/runs")
    assert code == 200 and "Access-Control-Allow-Origin" not in headers


def test_cors_origins_come_from_the_environment() -> None:
    assert run_api.allowed_origins({}) == frozenset(run_api.DEFAULT_CORS_ORIGINS)
    assert "*" not in run_api.allowed_origins({})
    env = {"RED_CORS_ORIGINS": " http://a:1/ , http://b:2,"}
    assert run_api.allowed_origins(env) == frozenset({"http://a:1", "http://b:2"})


def test_non_object_body_is_400(runs: Path) -> None:
    code, _ = _call(make_app(scope=SCOPE, runs_dir=runs), "POST", "/api/v1/red/runs", [1])  # type: ignore[arg-type]
    assert code == 400


def test_scope_view(runs: Path) -> None:
    code, body = _call(make_app(scope=SCOPE, runs_dir=runs), "GET", "/api/v1/red/scope")
    assert code == 200 and body["valid"] is True
    assert "127.0.0.1/32" in body["allowed_networks"] and body["strict_hosts"] is True


def test_scope_view_reports_an_invalid_file(tmp_path: Path) -> None:
    bad = tmp_path / "scope.yaml"
    bad.write_text("allowed_networks: [8.8.8.0/24]\n", encoding="utf-8")
    assert run_api.scope_view(bad)["valid"] is False


def _refused(*_a: Any, **_k: Any) -> None:
    raise ConnectionRefusedError


def test_services_report_down_when_nothing_listens(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run_api, "LAB_SERVICES", (("lab-x", "127.0.0.1", 9),))
    monkeypatch.setattr(run_api.urllib.request, "urlopen", _refused)
    monkeypatch.setattr(run_api.socket, "create_connection", _refused)
    rows = run_api.services_view({"OLLAMA_BASE_URL": "http://127.0.0.1:9/"})
    assert [r["name"] for r in rows] == ["ollama", "lab-x"]
    assert all(r["up"] is False for r in rows)
    assert rows[0]["endpoint"] == "http://127.0.0.1:9"
    assert rows[1]["error"] == "ConnectionRefusedError"


def test_services_report_up_with_ollama_models(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Resp(io.BytesIO):
        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    seen: list[str] = []

    def fake_urlopen(url: str, timeout: float) -> _Resp:
        seen.append(url)
        return _Resp(json.dumps({"models": [{"name": "qwen2.5:3b"}]}).encode())

    class _Sock:
        def __enter__(self) -> _Sock:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

    monkeypatch.setattr(run_api, "LAB_SERVICES", (("lab-x", "127.0.0.1", 8099),))
    monkeypatch.setattr(run_api.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(run_api.socket, "create_connection", lambda *_a, **_k: _Sock())
    ollama, lab = run_api.services_view({"OLLAMA_BASE_URL": "http://127.0.0.1:11435"})
    assert seen == ["http://127.0.0.1:11435/api/tags"]
    assert ollama["up"] is True and ollama["models"] == ["qwen2.5:3b"]
    assert lab["up"] is True and lab["endpoint"] == "127.0.0.1:8099"


def test_ollama_url_defaults_to_the_planner_default() -> None:
    from red_team.orchestrator.planner import DEFAULT_BASE_URL

    assert run_api.ollama_base_url({}) == DEFAULT_BASE_URL


# --- service token (STD s.4), limits, and the compose settings ------------------------------

TOKEN = "a" * 64


def test_token_is_required_on_every_route_but_health(runs: Path, no_execute) -> None:
    store = RunStore()
    app = make_app(scope=SCOPE, runs_dir=runs, store=store, token=TOKEN)
    assert _call_full(app, "GET", "/health")[0] == 200
    for method, path in [
        ("GET", "/api/v1/red/runs"),
        ("GET", "/api/v1/red/runs/aaaaaaaaaaaa"),
        ("GET", "/api/v1/red/scope"),
        ("GET", "/api/v1/red/services"),
        ("POST", "/api/v1/red/runs"),
    ]:
        for wrong in (None, "", "b" * 64, TOKEN[:-1]):
            code, _, body = _call_full(app, method, path, {}, token=wrong)
            assert code == 401 and body["error"]["code"] == "unauthorized", (method, path, wrong)
    assert no_execute == [] and all(r.source == "disk" for r in store.list())


def test_the_right_token_is_served(runs: Path, no_execute) -> None:
    app = make_app(scope=SCOPE, runs_dir=runs, store=RunStore(), token=TOKEN)
    assert _call_full(app, "GET", "/api/v1/red/runs", token=TOKEN)[0] == 200
    assert _call_full(app, "POST", "/api/v1/red/runs", {}, token=TOKEN)[0] == 202


def test_preflight_needs_no_token_and_allows_the_header(runs: Path) -> None:
    app = make_app(scope=SCOPE, runs_dir=runs, origins=frozenset({CONSOLE}), token=TOKEN)
    code, headers, _ = _call_full(app, "OPTIONS", "/api/v1/red/runs", origin=CONSOLE)
    assert code == 204 and "X-Service-Token" in headers["Access-Control-Allow-Headers"]


def test_token_comes_from_the_environment(runs: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ADMIN_SERVICE_TOKEN", f" {TOKEN} ")
    app = make_app(scope=SCOPE, runs_dir=runs)
    assert _call_full(app, "GET", "/api/v1/red/runs")[0] == 401
    assert _call_full(app, "GET", "/api/v1/red/runs", token=TOKEN)[0] == 200


def test_integrated_mode_refuses_to_start_without_a_token() -> None:
    with pytest.raises(SystemExit, match="ADMIN_SERVICE_TOKEN"):
        run_api.check_startup({"MODE": "integrated"})
    run_api.check_startup({"MODE": "integrated", "ADMIN_SERVICE_TOKEN": TOKEN})
    run_api.check_startup({"MODE": "standalone"})


def test_oversized_body_is_413_and_starts_nothing(runs: Path, no_execute) -> None:
    store = RunStore()
    app = make_app(scope=SCOPE, runs_dir=runs, store=store)
    raw = b'{"live": true, "pad": "' + b"x" * run_api.MAX_BODY_BYTES + b'"}'
    code, _, body = _call_full(app, "POST", "/api/v1/red/runs", raw=raw)
    assert code == 413 and body["error"]["code"] == "body_too_large"
    assert store.list() == [] and no_execute == []


def test_bad_content_length_is_400(runs: Path) -> None:
    app = make_app(scope=SCOPE, runs_dir=runs)
    for value in ("-5", "abc"):
        environ = {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/api/v1/red/runs",
            "CONTENT_LENGTH": value,
            "wsgi.input": io.BytesIO(b"{}"),
        }
        seen: list[str] = []

        def start(status: str, _headers: object, *_exc: object, out: list[str] = seen) -> None:
            out.append(status)

        app(environ, start)
        assert seen[0].startswith("400"), value


def test_only_one_run_at_a_time(runs: Path, no_execute) -> None:
    store = RunStore()
    app = make_app(scope=SCOPE, runs_dir=runs, store=store)
    code, first = _call(app, "POST", "/api/v1/red/runs", {})
    assert code == 202
    code, body = _call(app, "POST", "/api/v1/red/runs", {})
    assert code == 409 and body["error"]["code"] == "run_active"
    assert len(no_execute) == 1
    rec = store.get(first["run_id"])
    assert rec is not None
    rec.status = "done"  # the first run finished: the next one is accepted
    assert _call(app, "POST", "/api/v1/red/runs", {})[0] == 202


def test_lab_services_come_from_the_environment() -> None:
    assert run_api.lab_services({}) == run_api.LAB_SERVICES
    env = {"RED_LAB_SERVICES": "flask=flask-lab.lab:5000, oob=oob-listener.lab:8080"}
    assert run_api.lab_services(env) == (
        ("flask", "flask-lab.lab", 5000),
        ("oob", "oob-listener.lab", 8080),
    )
    for bad in ("flask", "flask=host", "=host:1", "flask=host:x"):
        with pytest.raises(ValueError, match="RED_LAB_SERVICES"):
            run_api.lab_services({"RED_LAB_SERVICES": bad})


def test_docker_fixture_set_matches_the_compose_lab() -> None:
    """The container's fixtures name the lab hostnames the scope allows (STD s.8)."""
    from red_team.scope import load_scope_config

    docker = RED_ROOT / "lab" / "fixtures-docker"
    assets = json.loads((docker / "grc" / "assets.json").read_text(encoding="utf-8"))
    hosts = {a["hostname"] for a in assets}
    assert hosts == {"flask-lab.lab", "juice-shop.lab"}
    allowed = set(load_scope_config(SCOPE).allowed_hosts)
    assert hosts <= allowed
    for a in assets:
        assert a["ip_or_url"].startswith(f"http://{a['hostname']}:")
    har = docker / "inputs" / assets[0]["asset_id"] / "login.har"
    assert "flask-lab.lab:5000" in har.read_text(encoding="utf-8")


def test_integrated_runs_need_a_verified_operator(runs: Path, no_execute: list[Any]) -> None:
    def operator(authorization: str) -> str:
        if authorization != "Bearer good":
            raise run_api.OperatorRefusedError("401 Unauthorized", "no")
        return "rana"

    app = make_app(mode="integrated", scope=SCOPE, runs_dir=runs, token="", operator=operator)
    assert _call(app, "POST", "/api/v1/red/runs", {})[0] == 401
    assert not no_execute
    default = make_app(mode="integrated", scope=SCOPE, runs_dir=runs, token="")
    assert _call(default, "POST", "/api/v1/red/runs", {})[0] == 401  # no session: GRC not asked


@pytest.mark.parametrize(
    ("role", "allowed"), [("red_operator", True), ("admin", True), ("soc_analyst", False)]
)
def test_only_red_operators_and_admins_start_runs(role: str, allowed: bool) -> None:
    def opener(req: Any, timeout: float) -> io.BytesIO:
        who = {"actor": "user:rana", "kind": "human", "role": role}
        return io.BytesIO(json.dumps(who).encode())

    check = run_api.grc_operator("http://grc.test", opener)
    if allowed:
        assert check("Bearer s") == "rana"
    else:
        with pytest.raises(run_api.OperatorRefusedError):
            check("Bearer s")

