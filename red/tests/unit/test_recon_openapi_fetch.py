"""Guarded OpenAPI discovery (M02-01): fetch rules, limits, redirects, scope, leakage.

Synthetic only: an ``httpx.MockTransport`` behind the scoped client, the synthetic DNS
table, and the autouse kill-switch. The one test without a mock records what the pinned
backend asks the socket layer for and refuses it, so nothing is ever sent.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpcore
import httpx
import pytest

import red_team.recon.openapi_fetch as of
from red_team.models.asm import EndpointSource
from red_team.recon.openapi_fetch import (
    MAX_CANDIDATES,
    MAX_DOCUMENT_BYTES,
    WELL_KNOWN_PATHS,
    OpenApiFetcher,
    candidate_urls,
    fetch_target_openapi,
)
from red_team.recon.orchestrator import TargetStatus, run_recon
from red_team.run_mode import ASSETS_FIXTURE
from red_team.scope import AttackStage, CorrelationContext
from tests.conftest import FIXTURE_EXERCISE_RUN_ID
from tests.unit.test_recon_orchestrator import FAST, FLASK, JUICE, LAB_ONLY, NOW, Lab

TARGET = "http://juice-shop.lab:3000"
PLANTED = "planted-value-9c41"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJl"
CTX = CorrelationContext(FIXTURE_EXERCISE_RUN_ID, AttackStage.RECON)
JSON_H = {"content-type": "application/json"}
Route = tuple[int, dict[str, str], Any]  # status, headers, body (bytes, str, dict or iterator)


class Site:
    """Mock target: path -> response; everything else 404. Records every request."""

    def __init__(self, routes: dict[str, Route | Callable[[httpx.Request], httpx.Response]]):
        self.routes = routes
        self.requests: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        route = self.routes.get(request.url.path) if request.url.host == "juice-shop.lab" else None
        if route is None:
            return httpx.Response(404, text="missing")
        if callable(route):
            return route(request)
        status, headers, body = route
        if isinstance(body, dict | list):
            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode()
        return httpx.Response(status, headers=headers, content=body)

    @property
    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]


@pytest.fixture
def spec(fixture_doc) -> dict[str, Any]:
    return fixture_doc("lab_openapi")


def _fetch(guard, site: Site, *, crawled=(), clock=None, target: str = TARGET):
    kw: dict[str, Any] = {"clock": clock} if clock else {}
    return fetch_target_openapi(
        guard, CTX, target, crawled=crawled, inner=site.transport, sleep=lambda _s: None, **kw
    )


def _codes(result) -> list[str]:
    return [d.detail for d in result.diagnostics]


def _no_leak(result, *secrets: str) -> None:
    text = repr(result.diagnostics) + repr(result.counts())
    for forbidden in ("juice-shop.lab", "http", "?", "@", PLANTED, JWT, *secrets):
        assert forbidden not in text


# ---- valid documents ----------------------------------------------------------------------


def test_a_served_json_document_is_imported(guard, spec) -> None:
    site = Site({"/openapi.json": (200, JSON_H, spec)})
    result = _fetch(guard, site)
    assert result.documents == 1 and result.diagnostics == [] and result.refused == []
    endpoints = result.imports[0].endpoints
    assert endpoints and {e.source for e in endpoints} == {EndpointSource.OPENAPI}
    assert all(e.url.startswith("http://juice-shop.lab:3000/api/") for e in endpoints)
    # each well-known path once, GET only, through the scoped client (API-02 headers)
    assert site.paths == list(WELL_KNOWN_PATHS)
    assert {r.method for r in site.requests} == {"GET"}
    assert {r.headers["x-exercise-run-id"] for r in site.requests} == {FIXTURE_EXERCISE_RUN_ID}
    assert {r.headers["x-attack-stage"] for r in site.requests} == {"recon"}


@pytest.mark.parametrize(
    "ctype",
    [
        "application/yaml",
        "application/x-yaml",
        "text/yaml; charset=utf-8",
        "application/vnd.oai.openapi",
    ],
)
def test_a_served_yaml_document_is_imported(guard, spec, ctype: str) -> None:
    import yaml

    site = Site({"/openapi.yaml": (200, {"content-type": ctype}, yaml.safe_dump(spec))})
    assert _fetch(guard, site).documents == 1


@pytest.mark.parametrize(
    "ctype",
    [
        "application/openapi+json",
        "application/vnd.oai.openapi+json; charset=UTF-8",
        "application/problem+json",
        'application/json; charset="utf-8"',
    ],
)
def test_json_content_types(guard, spec, ctype: str) -> None:
    site = Site({"/openapi.json": (200, {"content-type": ctype}, spec)})
    assert _fetch(guard, site).documents == 1


def test_a_utf8_bom_is_tolerated(guard, spec) -> None:
    body = b"\xef\xbb\xbf" + json.dumps(spec).encode()
    assert _fetch(guard, Site({"/openapi.json": (200, JSON_H, body)})).documents == 1


def test_spec_named_links_from_the_crawl_are_fetched(guard, spec) -> None:
    site = Site({"/docs/swagger.yml": (200, {"content-type": "text/plain"}, json.dumps(spec))})
    crawled = [TARGET + "/docs/swagger.yml?v=" + PLANTED, TARGET + "/docs/index.html"]
    result = _fetch(guard, site, crawled=crawled)
    assert result.documents == 1  # text/plain accepted for a .yml path
    assert site.paths[-1] == "/docs/swagger.yml"
    assert all(r.url.query == b"" for r in site.requests)  # crawl queries are not replayed


def test_the_same_document_under_two_paths_is_imported_once(guard, spec) -> None:
    site = Site({"/openapi.json": (200, JSON_H, spec), "/api-docs": (200, JSON_H, spec)})
    assert _fetch(guard, site).documents == 1


def test_nothing_served_is_quiet(guard) -> None:
    result = _fetch(guard, Site({}))
    assert result.documents == 0 and result.diagnostics == []  # 404 probes are expected
    assert result.counts() == {
        "candidates": len(WELL_KNOWN_PATHS),
        "requests": len(WELL_KNOWN_PATHS),
        "documents": 0,
        "refused": [],
    }


# ---- candidates ---------------------------------------------------------------------------


def test_candidates_stay_on_the_target_origin_and_are_capped() -> None:
    crawled = [
        "http://flask-lab.lab:5000/openapi.json",  # in scope, but another target's origin
        "http://juice-shop.lab:3001/openapi.json",  # other port
        "https://juice-shop.lab:3000/openapi.json",  # other scheme
        "http://public.example/swagger.json",
        TARGET + "/openapi.json",  # duplicate of a well-known path
        TARGET + "/x/openapi",
        TARGET + "/x/notopenapi.json",
        TARGET + "/x/openapi.json/",
        *(f"{TARGET}/v{i}/swagger.json" for i in range(20)),
    ]
    urls = candidate_urls(TARGET, crawled)
    assert len(urls) == MAX_CANDIDATES
    assert urls[: len(WELL_KNOWN_PATHS)] == [TARGET + p for p in WELL_KNOWN_PATHS]
    assert urls[len(WELL_KNOWN_PATHS)] == TARGET + "/x/openapi"
    assert all(u.startswith(TARGET + "/") for u in urls)


def test_an_off_origin_candidate_is_never_requested(guard) -> None:
    site = Site({})
    with OpenApiFetcher(guard, CTX, inner=site.transport, sleep=lambda _s: None) as fetcher:
        result = fetcher.fetch_all(
            TARGET,
            ["http://flask-lab.lab:5000/openapi.json", "http://public.example/openapi.json"],
        )
    assert site.requests == [] and result.requested == 0
    assert _codes(result) == ["/openapi.json: off_origin", "/openapi.json: off_origin"]


def test_discovery_runs_in_the_recon_stage_only(guard) -> None:
    with pytest.raises(ValueError, match="recon stage"):
        OpenApiFetcher(guard, CorrelationContext(FIXTURE_EXERCISE_RUN_ID, AttackStage.EXPLOIT))


# ---- rejected responses -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers", "body", "code"),
    [
        ({"content-type": "text/html"}, "<html>x</html>", "unsupported_content_type"),
        ({}, "{}", "unsupported_content_type"),
        ({"content-type": "text/plain"}, "{}", "unsupported_content_type"),  # no spec suffix
        ({"content-type": "application/javascript"}, "{}", "unsupported_content_type"),
        ({"content-type": "application/json; charset=latin-1"}, "{}", "unsupported_charset"),
        (JSON_H, b"\xff\xfe{\x00}\x00", "invalid_encoding"),
    ],
)
def test_wrong_content_types_are_refused_unparsed(guard, headers, body, code) -> None:
    site = Site({"/v3/api-docs": (200, headers, body)})
    assert _codes(_fetch(guard, site)) == [f"/v3/api-docs: {code}"]


@pytest.mark.parametrize(
    ("headers", "body", "code"),
    [
        (JSON_H, '{"openapi": "3.0.3", "paths": {' + PLANTED, "invalid_document: OpenAPI"),
        ({"content-type": "application/yaml"}, f"openapi: [3\n  {PLANTED}: :", "invalid_document"),
        (JSON_H, {"swagger": "2.0", "paths": {}}, "invalid_document"),
        (JSON_H, [PLANTED], "invalid_document"),
        (JSON_H, "NaN", "invalid_document"),
    ],
)
def test_invalid_documents_become_safe_diagnostics(guard, headers, body, code) -> None:
    result = _fetch(guard, Site({"/openapi.json": (200, headers, body)}))
    assert result.documents == 0 and len(result.diagnostics) == 1
    assert result.diagnostics[0].detail.startswith(f"/openapi.json: {code}")
    _no_leak(result)


@pytest.mark.parametrize("status", [401, 403, 500, 503])
def test_error_statuses_are_recorded_without_reading_the_body(guard, status) -> None:
    site = Site({"/openapi.json": (status, JSON_H, PLANTED)})
    assert _codes(_fetch(guard, site)) == [f"/openapi.json: http_{status}"]


def test_an_oversized_response_is_cut_off(guard) -> None:
    pulled: list[int] = []

    def chunks() -> Iterator[bytes]:
        for _ in range(64):
            pulled.append(1)
            yield b" " * 65_536  # 64 KiB at a time: 4 MiB offered

    site = Site({"/openapi.json": lambda _r: httpx.Response(200, headers=JSON_H, content=chunks())})
    assert _codes(_fetch(guard, site)) == ["/openapi.json: too_large"]
    assert len(pulled) <= MAX_DOCUMENT_BYTES // 65_536 + 1  # stopped at the limit


def test_a_document_exactly_at_the_limit_is_read(guard, spec) -> None:
    body = json.dumps(spec).encode()
    body += b" " * (MAX_DOCUMENT_BYTES - len(body))
    assert _fetch(guard, Site({"/openapi.json": (200, JSON_H, body)})).documents == 1


@pytest.mark.parametrize("error", [httpx.ReadTimeout("t"), httpx.ConnectTimeout("t")])
def test_timeouts(guard, error) -> None:
    def slow(_r: httpx.Request) -> httpx.Response:
        raise error

    assert _codes(_fetch(guard, Site({"/openapi.json": slow}))) == ["/openapi.json: timeout"]


def test_a_slow_trickle_hits_the_document_deadline(guard) -> None:
    now = [0.0]

    def clock() -> float:
        return now[0]

    def trickle() -> Iterator[bytes]:
        for _ in range(100):
            now[0] += 1.0  # each chunk arrives inside the read timeout, the total does not
            yield b" "

    site = Site(
        {"/openapi.json": lambda _r: httpx.Response(200, headers=JSON_H, content=trickle())}
    )
    assert _codes(_fetch(guard, site, clock=clock)) == ["/openapi.json: timeout"]
    assert now[0] <= of.DOCUMENT_DEADLINE_S + 2


def test_the_deadline_also_applies_to_a_single_late_chunk(guard) -> None:
    now = [0.0]

    def late() -> Iterator[bytes]:
        yield b"{}"
        now[0] = 60.0

    site = Site({"/openapi.json": lambda _r: httpx.Response(200, headers=JSON_H, content=late())})
    assert _codes(_fetch(guard, site, clock=lambda: now[0])) == ["/openapi.json: timeout"]


def test_connection_errors(guard) -> None:
    def down(_r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"refused {PLANTED}")

    result = _fetch(guard, Site({"/openapi.json": down}))
    assert _codes(result) == ["/openapi.json: unavailable:ConnectError"]
    _no_leak(result)


def test_the_client_timeout_is_strict(guard) -> None:
    with OpenApiFetcher(guard, CTX, inner=Site({}).transport) as fetcher:
        timeout = fetcher._client.timeout
    assert (timeout.connect, timeout.read, timeout.write, timeout.pool) == (3.0, 5.0, 5.0, 5.0)


# ---- redirects ----------------------------------------------------------------------------


def _redirect(location: str, status: int = 302) -> Route:
    return (status, {"location": location}, "")


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_same_origin_redirect_is_followed_through_the_guard(guard, spec, status) -> None:
    site = Site(
        {
            "/openapi.json": _redirect("/static/spec.json", status),
            "/static/spec.json": (200, JSON_H, spec),
        }
    )
    result = _fetch(guard, site)
    assert result.documents == 1
    assert site.paths[:2] == ["/openapi.json", "/static/spec.json"]
    hop = site.requests[1]  # a new request through the scoped client: checked and pinned again
    assert hop.headers["host"] == "juice-shop.lab:3000"
    assert hop.headers["x-exercise-run-id"] == FIXTURE_EXERCISE_RUN_ID


@pytest.mark.parametrize(
    "location",
    [
        "http://flask-lab.lab:5000/openapi.json",  # in scope, other target
        "http://juice-shop.lab:3001/openapi.json",
        "https://juice-shop.lab:3000/openapi.json",
        "http://public.example/openapi.json",
        "//public.example/openapi.json",
        "http://169.254.169.254/latest/meta-data",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ],
)
def test_an_off_origin_redirect_is_not_requested(guard, location: str) -> None:
    site = Site({"/openapi.json": _redirect(location)})
    result = _fetch(guard, site)
    assert "/openapi.json: redirect_off_origin" in _codes(result)
    assert all(r.url.host == "juice-shop.lab" and r.url.port == 3000 for r in site.requests)
    assert result.requested == len(WELL_KNOWN_PATHS)  # the hop was never sent
    _no_leak(result, "public.example", "169.254")


def test_redirect_chains_are_bounded(guard) -> None:
    site = Site(
        {f"/r{i}": _redirect(f"/r{i + 1}") for i in range(10)} | {"/openapi.json": _redirect("/r0")}
    )
    result = _fetch(guard, site)
    assert "/openapi.json: too_many_redirects" in _codes(result)
    assert site.paths[: of.MAX_REDIRECTS + 1] == ["/openapi.json", "/r0", "/r1", "/r2"]
    assert "/r3" not in site.paths


def test_a_redirect_loop_is_bounded(guard) -> None:
    site = Site({"/openapi.json": _redirect("/openapi.json")})
    assert "/openapi.json: too_many_redirects" in _codes(_fetch(guard, site))
    assert site.paths.count("/openapi.json") == of.MAX_REDIRECTS + 1


def test_a_redirect_without_location_is_an_error_status(guard) -> None:
    assert _codes(_fetch(guard, Site({"/openapi.json": (302, {}, "")}))) == [
        "/openapi.json: http_302"
    ]


# ---- scope: DNS rebinding and the pinned transport ----------------------------------------


def test_dns_rebinding_between_requests_is_refused(guard, resolver) -> None:
    def rebind(_r: httpx.Request) -> httpx.Response:
        resolver.set("juice-shop.lab", ["203.0.113.66"])
        return httpx.Response(404)

    site = Site({"/openapi.json": rebind})
    result = _fetch(guard, site)
    assert site.paths == ["/openapi.json"]  # every later probe refused before sending
    assert set(result.refused) == {"ip_not_in_allowed_network"}
    assert "/openapi.yaml: refused:ip_not_in_allowed_network" in _codes(result)
    _no_leak(result, "203.0.113")


def test_dns_rebinding_on_a_redirect_hop_is_refused(guard, resolver, spec) -> None:
    def rebind(_r: httpx.Request) -> httpx.Response:
        resolver.set("juice-shop.lab", ["10.9.9.9"])
        return httpx.Response(302, headers={"location": "/static/spec.json"})

    site = Site({"/openapi.json": rebind, "/static/spec.json": (200, JSON_H, spec)})
    result = _fetch(guard, site)
    assert "/static/spec.json" not in site.paths and result.documents == 0
    assert result.refused and "/openapi.json: refused:" in _codes(result)[0]


def test_an_unpinned_transport_is_refused(guard) -> None:
    with pytest.raises(ValueError, match="PinnedHTTPTransport, MockTransport"):
        OpenApiFetcher(guard, CTX, inner=httpx.HTTPTransport())


def test_without_a_mock_only_vetted_ip_literals_reach_the_socket_layer(guard, monkeypatch) -> None:
    asked: list[tuple[str, int]] = []

    def socket_layer(self: Any, host: str, port: int, *a: Any, **k: Any) -> Any:
        asked.append((host, port))
        raise httpcore.ConnectError("synthetic: no real sockets in tests")

    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", socket_layer)
    result = fetch_target_openapi(guard, CTX, TARGET, sleep=lambda _s: None)
    assert set(asked) == {("172.20.0.10", 3000)}  # the guard's answer, never the hostname
    assert len(asked) == len(WELL_KNOWN_PATHS)
    assert set(_codes(result)) == {f"{p}: unavailable:ConnectError" for p in WELL_KNOWN_PATHS}


def test_remote_refs_are_never_fetched(guard, spec) -> None:
    spec = json.loads(json.dumps(spec))
    spec["paths"]["/remote"] = {"$ref": "http://juice-shop.lab:3000/evil.json#/x"}
    spec["paths"]["/remote2"] = {"get": {"responses": {"200": {"$ref": "other.yaml#/r"}}}}
    site = Site({"/openapi.json": (200, JSON_H, spec), "/evil.json": (200, JSON_H, "{}")})
    _fetch(guard, site)
    assert "/evil.json" not in site.paths and "/other.yaml" not in site.paths
    assert site.paths == list(WELL_KNOWN_PATHS)


# ---- leakage ------------------------------------------------------------------------------


def test_tokens_and_queries_never_reach_diagnostics_or_logs(guard, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    crawled = [f"{TARGET}/k/{JWT}/openapi.json?key={PLANTED}", f"{TARGET}/{'ab' * 20}/swagger"]
    site = Site(
        {
            f"/k/{JWT}/openapi.json": (500, JSON_H, PLANTED),
            f"/{'ab' * 20}/swagger": (200, JSON_H, "{" + PLANTED),
        }
    )
    result = _fetch(guard, site, crawled=crawled)
    assert _codes(result) == [
        "/k/{token}/openapi.json: http_500",
        "/{token}/swagger: invalid_document: OpenAPI document is neither JSON nor YAML",
    ]
    # Red's own loggers; httpx's request lines are held at WARNING by the CLI entry point
    logs = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("red_team"))
    for secret in (JWT, JWT.split(".")[1], "ab" * 20, PLANTED):
        assert secret not in logs and secret not in repr(result.diagnostics)
    assert "openapi_discovery candidates=9 requests=9 documents=0 refused=0" in logs


# ---- orchestrator integration -------------------------------------------------------------


@pytest.fixture
def fixtures_dir(tmp_path: Path, fixture_doc) -> Path:
    root = tmp_path / "fixtures"
    (root / "grc").mkdir(parents=True)
    assets = [a for a in fixture_doc("api01_assets") if a["asset_id"] in LAB_ONLY]
    (root / ASSETS_FIXTURE).write_text(json.dumps(assets), encoding="utf-8")
    return root


def _recon(guard, fixtures_dir: Path, out: Path, lab: Lab, **kw: Any):
    env = {
        "MODE": "standalone",
        "FIXTURES_DIR": str(fixtures_dir),
        "EXERCISE_RUN_ID": FIXTURE_EXERCISE_RUN_ID,
    }
    return run_recon(
        env,
        guard=guard,
        output_dir=out,
        limits=FAST,
        crawl_transport=lab.transport,
        sleep=lambda _s: None,
        now=NOW,
        **kw,
    )


def _by_id(run) -> dict[str, Any]:
    return {o.asset_id: o for o in run.outcomes}


def test_served_documents_join_the_merged_map(guard, fixture_doc, fixtures_dir, tmp_path, spec):
    lab = Lab(fixture_doc)
    lab.sites[("juice-shop.lab", 3000)]["/openapi.json"] = {
        "status": 200,
        "headers": JSON_H,
        "body": json.dumps(spec),
    }
    lab.sites[("flask-lab.lab", 5000)]["/openapi.json"] = {
        "status": 200,
        "headers": JSON_H,
        "body": "{" + PLANTED,
    }
    run = _recon(guard, fixtures_dir, tmp_path / "out", lab)
    juice, flask = _by_id(run)[JUICE], _by_id(run)[FLASK]
    assert juice.status is flask.status is TargetStatus.COMPLETED
    asm = juice.report.asm
    assert EndpointSource.OPENAPI in asm.sources_used and EndpointSource.CRAWL in asm.sources_used
    assert any(e.source is EndpointSource.OPENAPI for e in asm.endpoints)
    assert juice.openapi_fetch["documents"] == 1
    # an invalid served document is a diagnostic: the crawl result is intact
    assert (
        flask.report.asm.endpoints and EndpointSource.OPENAPI not in flask.report.asm.sources_used
    )
    assert "/openapi.json: invalid_document" in " ".join(d.detail for d in flask.report.diagnostics)
    report = json.loads((tmp_path / "out" / FLASK / "recon_report.json").read_text())
    assert report["openapi_fetch"]["documents"] == 0
    assert PLANTED not in (tmp_path / "out" / FLASK / "recon_report.json").read_text()


def test_rebinding_during_discovery_ends_the_target_as_a_scope_violation(
    guard, resolver, fixture_doc, fixtures_dir, tmp_path
) -> None:
    def rebind(request: httpx.Request) -> None:
        if request.url.host == "juice-shop.lab" and request.url.path == "/openapi.json":
            resolver.set("juice-shop.lab", ["203.0.113.66"])

    run = _recon(guard, fixtures_dir, tmp_path / "out", Lab(fixture_doc, on_request=rebind))
    juice = _by_id(run)[JUICE]
    assert juice.status is TargetStatus.SCOPE_VIOLATION
    assert juice.error == "ip_not_in_allowed_network"
    assert not (tmp_path / "out" / JUICE / "attack_surface_map.json").exists()
    assert _by_id(run)[FLASK].status is TargetStatus.COMPLETED  # isolation


def test_discovery_can_be_switched_off(guard, fixture_doc, fixtures_dir, tmp_path) -> None:
    lab = Lab(fixture_doc)
    run = _recon(guard, fixtures_dir, tmp_path / "out", lab, discover_openapi=False)
    assert not any(r.url.path in WELL_KNOWN_PATHS for r in lab.requests)
    assert all(o.openapi_fetch == {} for o in run.outcomes)
