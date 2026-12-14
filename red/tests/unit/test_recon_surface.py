"""Merging crawl, js, openapi and har discoveries into one validated Attack Surface Map.

The full pipeline test crawls the synthetic lab SPA through the real scope-guarded client
(httpx.MockTransport behind it; the autouse kill-switch blocks real sockets), then imports
the synthetic OpenAPI document and HAR capture from local fixtures.
"""

from __future__ import annotations

import itertools
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator

from red_team.models.asm import EndpointSource
from red_team.recon import (
    Crawler,
    CrawlLimits,
    DiscoveredCookie,
    DiscoveredEndpoint,
    DiscoveredParam,
    SessionEvidence,
    SurfaceBuilder,
    add_crawl_result,
    import_har,
    import_openapi,
)
from red_team.recon.discovery import origin_of
from red_team.scope import CorrelationContext, OutOfScopeError
from tests.conftest import FIXTURE_EXERCISE_RUN_ID, SCHEMA_DIR, load_json

OA, HAR, CRAWL, JS = (
    EndpointSource.OPENAPI,
    EndpointSource.HAR,
    EndpointSource.CRAWL,
    EndpointSource.JS,
)
B = "http://juice-shop.lab:3000"
TARGET = f"{B}/"
WHEN = datetime(2026, 12, 14, 9, 0, 0, tzinfo=UTC)
JWT_FRAGMENT = "c3ludGhldGljLXNpZ25hdHVyZQ"  # signature part of the fixture's fake token


def _ep(method: str, path: str, source: EndpointSource, *params: tuple[str, str, str], **kw: Any):
    url = path if path.startswith("http") else B + path
    return DiscoveredEndpoint(
        method, url, source, params=tuple(DiscoveredParam(*p) for p in params), **kw
    )


def _build(guard, *endpoints: DiscoveredEndpoint, **kw: Any):
    builder = SurfaceBuilder()
    builder.add_endpoints(endpoints)
    return builder.build(
        target=TARGET, guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID, generated_at=WHEN, **kw
    )


def _rows(report) -> list[tuple[str, str, str]]:
    return [(e.method.value, e.url.removeprefix(B), e.source.value) for e in report.asm.endpoints]


def _params(report, i: int = 0) -> list[tuple[str, str, str]]:
    return [(p.name, p.location.value, p.type.value) for p in report.asm.endpoints[i].params]


# ---- the full pipeline on the synthetic lab app -------------------------------------------


def _crawl(guard, site: dict[str, Any]):
    def serve(request: httpx.Request) -> httpx.Response:
        page = site["pages"].get(request.url.path)
        if page is None:
            return httpx.Response(404)
        return httpx.Response(
            page["status"], headers=page["headers"], content=page["body"].encode()
        )

    ctx = CorrelationContext(FIXTURE_EXERCISE_RUN_ID)
    with Crawler(
        guard, ctx, inner=httpx.MockTransport(serve), limits=CrawlLimits(min_interval_s=0.0)
    ) as crawler:
        return crawler.crawl(TARGET)


def _feeders(guard, fixture_doc) -> dict[str, Callable[[SurfaceBuilder], None]]:
    crawl = _crawl(guard, fixture_doc("lab_spa_site"))
    oa = import_openapi(fixture_doc("lab_openapi"), target=TARGET)
    har = import_har(fixture_doc("lab_capture_har"))

    def feed_oa(b: SurfaceBuilder) -> None:
        b.add_endpoints(oa.endpoints)
        b.add_session_evidence(oa.evidence)
        b.add_diagnostics(oa.diagnostics)

    def feed_har(b: SurfaceBuilder) -> None:
        b.add_endpoints(har.endpoints)
        b.add_cookies(har.cookies)
        b.add_session_evidence(har.evidence)
        b.add_diagnostics(har.diagnostics)

    return {"crawl": lambda b: add_crawl_result(b, crawl), "openapi": feed_oa, "har": feed_har}


def _pipeline(guard, fixture_doc, order=("crawl", "openapi", "har")):
    feeders = _feeders(guard, fixture_doc)
    builder = SurfaceBuilder()
    for name in order:
        feeders[name](builder)
    return builder.build(
        target=TARGET, guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID, generated_at=WHEN
    )


def test_merged_map_has_every_endpoint_with_its_most_authoritative_source(
    guard, fixture_doc
) -> None:
    report = _pipeline(guard, fixture_doc)
    assert _rows(report) == [
        ("GET", "/", "crawl"),
        ("POST", "/api/baskets/{bid}/items", "openapi"),
        ("GET", "/api/health", "openapi"),
        ("GET", "/api/products", "openapi"),
        ("GET", "/api/products/{productId}", "openapi"),
        ("DELETE", "/api/products/{productId}", "openapi"),
        ("PUT", "/api/products/{productId}/reviews", "openapi"),
        ("GET", "/login", "crawl"),
        ("GET", "/main.js", "crawl"),
        ("POST", "/profile", "har"),
        ("GET", "/rest/admin/application-version", "js"),
        ("GET", "/rest/basket/3", "har"),
        ("POST", "/rest/user/login", "har"),
        ("GET", "/rest/user/whoami", "js"),
    ]
    assert [e.id for e in report.asm.endpoints] == [f"ep-{i:03d}" for i in range(1, 15)]
    assert report.asm.sources_used == [CRAWL, JS, OA, HAR]


def test_no_source_information_is_lost(guard, fixture_doc) -> None:
    report = _pipeline(guard, fixture_doc)
    prov = {p.endpoint_id: p for p in report.provenance}
    assert prov["ep-002"].sources == (OA, HAR, JS)
    assert prov["ep-002"].merged_urls == (f"{B}/api/baskets/3/items",)
    assert prov["ep-005"].sources == (OA, HAR, JS)
    assert prov["ep-005"].merged_urls == (f"{B}/api/products/7", f"{B}/api/products/12")
    assert prov["ep-013"].sources == (HAR, CRAWL)  # login: captured and found as a form
    assert prov["ep-011"].sources == (JS,) and prov["ep-011"].inferred_method is True
    assert prov["ep-014"].inferred_method is False
    for p in report.provenance:  # the map's source is always the first contributor
        assert report.asm.endpoints[int(p.endpoint_id[3:]) - 1].source == p.sources[0]


def test_parameters_and_conflicts(guard, fixture_doc) -> None:
    report = _pipeline(guard, fixture_doc)
    assert _params(report, 1) == [
        ("bid", "path", "integer"),
        ("ProductId", "body", "integer"),
        ("quantity", "body", "integer"),
        ("note", "body", "string"),  # only the capture saw it: kept
    ]
    assert [(c.endpoint_id, c.name, c.location, c.chosen, c.seen) for c in report.conflicts] == [
        ("ep-002", "ProductId", "body", "integer", ((OA, "integer"), (HAR, "string"))),
        ("ep-004", "sort", "query", "string", ((OA, "string"), (HAR, "integer"), (JS, "string"))),
    ]
    login = report.asm.endpoints[12]
    assert [(p.name, p.location.value) for p in login.params] == [
        ("email", "body"),
        ("password", "body"),
    ]
    assert report.asm.endpoints[11].auth_required is True  # 401 in the capture


def test_offsite_and_unsupported_items_are_reported_not_mapped(guard, fixture_doc) -> None:
    report = _pipeline(guard, fixture_doc)
    assert report.excluded == (
        ("POST", "http://public.example/collect", "offsite"),
        ("GET", "http://public.example/beacon", "offsite"),
    )
    assert [(d.source, d.code) for d in report.diagnostics] == [
        (JS, "unsupported_method"),
        (OA, "unsupported_method"),
        (HAR, "unsupported_method"),
        (HAR, "invalid_entry"),
        (HAR, "invalid_entry"),
    ]
    assert not any("legacy" in e.url or "public.example" in e.url for e in report.asm.endpoints)


def test_session_and_cookies(guard, fixture_doc) -> None:
    asm = _pipeline(guard, fixture_doc).asm
    assert asm.session is not None
    assert (
        asm.session.auth_type.value,
        asm.session.login_endpoint,
        asm.session.token_location,
    ) == (
        "jwt",
        "ep-013",
        "header:Authorization",  # the spec's bearer scheme outranks the capture
    )
    assert [(c.name, c.http_only) for c in asm.cookies] == [("token", False), ("language", False)]


def test_merged_map_validates_against_the_shared_schema_and_keeps_no_secrets(
    guard, fixture_doc
) -> None:
    doc = json.loads(_pipeline(guard, fixture_doc).asm.model_dump_json())
    schema = load_json(SCHEMA_DIR / "attack_surface_map.schema.json")
    assert list(Draft202012Validator(schema).iter_errors(doc)) == []
    text = json.dumps(doc)
    for secret in (JWT_FRAGMENT, "synthetic-password", "lab-user@lab.invalid", "language=en"):
        assert secret not in text


def test_merge_is_independent_of_input_order(guard, fixture_doc) -> None:
    dumps = {
        _pipeline(guard, fixture_doc, order).asm.model_dump_json()
        for order in itertools.permutations(("crawl", "openapi", "har"))
    }
    assert len(dumps) == 1


# ---- merge rules ---------------------------------------------------------------------------


def test_duplicates_merge_on_normalised_url(guard) -> None:
    report = _build(
        guard,
        _ep("get", "/a", JS),
        _ep("GET", "HTTP://Juice-Shop.lab:3000/a?x=1#f", HAR),
        _ep("GET", "/a", HAR),
        _ep("POST", "/a", HAR),
    )
    assert _rows(report) == [("GET", "/a", "har"), ("POST", "/a", "har")]
    assert report.provenance[0].sources == (HAR, JS)


def test_default_port_is_the_same_origin(guard) -> None:
    builder = SurfaceBuilder()
    builder.add_endpoints([_ep("GET", "http://localhost:80/x", HAR)])
    report = builder.build(
        target="http://localhost/", guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID
    )
    assert [e.url for e in report.asm.endpoints] == ["http://localhost:80/x"]


def test_template_names_are_ignored_for_matching(guard) -> None:
    report = _build(guard, _ep("GET", "/u/{id}", JS), _ep("GET", "/u/{userId}", OA))
    assert _rows(report) == [("GET", "/u/{userId}", "openapi")]
    assert _params(report) == [("userId", "path", "string")]  # declared by the template


def test_concrete_urls_go_to_the_most_specific_template_of_the_same_method(guard) -> None:
    report = _build(
        guard,
        _ep("GET", "/api/{a}/{b}", OA),
        _ep("GET", "/api/items/{id}", OA),
        _ep("GET", "/api/items/5", HAR),
        _ep("GET", "/api/users/7", HAR),
        _ep("DELETE", "/api/items/5", HAR),
        _ep("GET", "/api/items/5/x", HAR),
    )
    assert _rows(report) == [
        ("DELETE", "/api/items/5", "har"),  # no DELETE template
        ("GET", "/api/items/5/x", "har"),  # different length: no template
        ("GET", "/api/items/{id}", "openapi"),
        ("GET", "/api/{a}/{b}", "openapi"),
    ]
    prov = {p.endpoint_id: p.merged_urls for p in report.provenance}
    assert prov["ep-003"] == (f"{B}/api/items/5",)
    assert prov["ep-004"] == (f"{B}/api/users/7",)
    assert _params(report, 2) == [("id", "path", "integer")]
    assert _params(report, 3) == [("a", "path", "string"), ("b", "path", "integer")]


def test_a_declared_literal_path_is_never_folded_into_a_template(guard) -> None:
    report = _build(
        guard,
        _ep("GET", "/api/items/{id}", OA),
        _ep("GET", "/api/items/search", OA),
        _ep("GET", "/api/items/search", HAR),
        _ep("GET", "/api/items/9", HAR),
    )
    assert _rows(report) == [
        ("GET", "/api/items/search", "openapi"),
        ("GET", "/api/items/{id}", "openapi"),
    ]
    assert report.provenance[0].sources == (OA, HAR)
    assert report.provenance[1].merged_urls == (f"{B}/api/items/9",)


def test_uuid_path_values_are_strings(guard) -> None:
    report = _build(
        guard,
        _ep("GET", "/o/{oid}", JS),
        _ep("GET", "/o/123e4567-e89b-42d3-a456-426614174000", HAR),
    )
    assert _params(report) == [("oid", "path", "string")]
    assert report.conflicts == ()


def test_types_widen_within_one_source(guard) -> None:
    report = _build(
        guard,
        _ep("GET", "/s", HAR, ("n", "query", "integer")),
        _ep("GET", "/s", HAR, ("n", "query", "number")),
        _ep("GET", "/s", HAR, ("m", "query", "integer"), ("x", "query", "boolean")),
        _ep("GET", "/s", HAR, ("x", "query", "integer")),
    )
    assert _params(report) == [
        ("n", "query", "number"),
        ("m", "query", "integer"),
        ("x", "query", "string"),
    ]
    assert report.conflicts == ()


def test_conflicting_definitions_across_sources(guard) -> None:
    report = _build(
        guard,
        _ep("POST", "/p", JS, ("q", "query", "integer"), ("j", "body", "string")),
        _ep("POST", "/p", HAR, ("q", "query", "string"), ("h", "header", "string")),
        _ep("POST", "/p", OA, ("q", "query", "boolean"), ("q", "body", "object")),
    )
    assert _params(report) == [
        ("q", "query", "boolean"),
        ("q", "body", "object"),  # same name, other location: a separate parameter
        ("h", "header", "string"),
        ("j", "body", "string"),
    ]
    [conflict] = report.conflicts
    assert conflict.seen == ((OA, "boolean"), (HAR, "string"), (JS, "integer"))


def test_flags_and_content_type(guard) -> None:
    report = _build(
        guard,
        _ep("GET", "/f", OA),
        _ep("GET", "/f", HAR, content_type="application/json", auth_required=True),
        _ep("GET", "/f", CRAWL, content_type="text/html"),
    )
    [ep] = report.asm.endpoints
    assert (ep.source.value, ep.content_type, ep.auth_required) == (
        "openapi",
        "application/json",
        True,
    )


@pytest.mark.parametrize("method", ["PROPFIND", "TRACE", "CONNECT", "", 7, None])
def test_unsupported_methods_are_reported(guard, method: Any) -> None:
    report = _build(guard, _ep(method, "/m", HAR), _ep("GET", "/ok", HAR))
    assert _rows(report) == [("GET", "/ok", "har")]
    assert [d.code for d in report.diagnostics] == ["unsupported_method"]


@pytest.mark.parametrize(
    "url",
    [
        "ftp://juice-shop.lab/x",
        "/relative",
        "http:///nohost",
        "http://juice-shop.lab:99999/",
        "http://juice-shop.lab/a b",
        "http://juice-shop.lab/" + "a" * 2048,
        "",
    ],
)
def test_invalid_urls_are_reported(guard, url: str) -> None:
    report = _build(guard, DiscoveredEndpoint("GET", url, HAR), _ep("GET", "/ok", HAR))
    assert _rows(report) == [("GET", "/ok", "har")]
    assert [d.code for d in report.diagnostics] == ["invalid_url"]


def test_invalid_parameters_are_dropped_with_a_diagnostic(guard) -> None:
    report = _build(
        guard,
        _ep(
            "GET",
            "/p",
            HAR,
            ("ok", "query", "string"),
            ("", "query", "string"),
            ("x" * 257, "query", "string"),
            ("b", "matrix", "string"),
            ("c", "query", "date"),
        ),
    )
    assert _params(report) == [("ok", "query", "string")]
    assert [d.code for d in report.diagnostics] == ["invalid_param"]


def test_offsite_endpoints_are_excluded(guard) -> None:
    report = _build(
        guard,
        _ep("GET", "http://flask-lab.lab:5000/x", OA),  # in scope, but another target
        _ep("GET", "https://juice-shop.lab:3000/x", OA),  # other scheme
        _ep("GET", "http://juice-shop.lab:3001/x", OA),  # other port
        _ep("GET", "/x", OA),
    )
    assert _rows(report) == [("GET", "/x", "openapi")]
    assert [r[2] for r in report.excluded] == ["offsite"] * 3


def test_an_out_of_scope_target_is_refused(guard) -> None:
    builder = SurfaceBuilder()
    builder.add_endpoints([_ep("GET", "http://public.example/x", OA)])
    with pytest.raises(OutOfScopeError):
        builder.build(
            target="http://public.example/", guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID
        )


def test_sources_used_lists_analysed_sources_even_without_findings(guard) -> None:
    builder = SurfaceBuilder()
    builder.use_source(OA)
    builder.add_endpoints([_ep("GET", "/a", HAR)])
    report = builder.build(target=TARGET, guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID)
    assert report.asm.sources_used == [OA, HAR]


def test_session_detection_can_be_switched_off(guard) -> None:
    builder = SurfaceBuilder()
    builder.add_endpoints([_ep("POST", "/login", HAR)])
    builder.add_session_evidence([SessionEvidence(HAR, "basic", "header:Authorization")])
    builder.add_cookies([DiscoveredCookie("sid", True, True, "Lax", CRAWL)])
    common = {"target": TARGET, "guard": guard, "exercise_run_id": FIXTURE_EXERCISE_RUN_ID}
    assert builder.build(**common, session_detection=False).asm.session is None
    session = builder.build(**common).asm.session
    assert (session.auth_type.value, session.login_endpoint) == ("basic", "ep-001")


def test_cookie_from_the_more_authoritative_source_wins(guard) -> None:
    builder = SurfaceBuilder()
    builder.add_endpoints([_ep("GET", "/", CRAWL)])
    builder.add_cookies(
        [
            DiscoveredCookie("sid", False, False, None, CRAWL),
            DiscoveredCookie("sid", True, True, "Strict", HAR),
        ]
    )
    report = builder.build(target=TARGET, guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID)
    [cookie] = report.asm.cookies
    assert (cookie.http_only, cookie.secure) == (True, True)
    session = report.asm.session
    assert (session.auth_type.value, session.token_location) == ("cookie", "cookie:sid")


def test_empty_builder_gives_an_empty_valid_map(guard) -> None:
    report = SurfaceBuilder().build(
        target=TARGET, guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID
    )
    assert (
        report.asm.endpoints == [] and report.asm.session is None and report.asm.sources_used == []
    )


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("HTTP://Juice-Shop.LAB/x", ("http", "juice-shop.lab", 80)),
        ("https://juice-shop.lab/", ("https", "juice-shop.lab", 443)),
        ("http://juice-shop.lab:99999/", ("http", "juice-shop.lab", -1)),  # never a real origin
        ("ftp://juice-shop.lab/", ("ftp", "juice-shop.lab", None)),
    ],
)
def test_origin_of(url: str, expected: tuple[str, str, int | None]) -> None:
    assert origin_of(url) == expected


def test_session_analysis_of_the_merged_map(guard, fixture_doc) -> None:
    analysis = _pipeline(guard, fixture_doc).session_analysis
    assert analysis.login_candidates == ("ep-013",)  # the capture shows it issuing the token
    assert analysis.alternatives == (("jwt", "cookie:token"), ("jwt", "body:authentication.token"))
    assert analysis.ambiguities == ()  # one mechanism (JWT), seen in three places


def test_session_evidence_with_an_unusable_issuer_url_is_ignored(guard) -> None:
    builder = SurfaceBuilder()
    builder.add_endpoints([_ep("POST", "/login", HAR), _ep("POST", "/token", HAR)])
    builder.add_session_evidence(
        [
            SessionEvidence(HAR, "jwt", "body:t", ("POST", "not a url")),
            SessionEvidence(HAR, "jwt", "body:t", ("POST", f"{B}/token")),
        ]
    )
    report = builder.build(target=TARGET, guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID)
    assert report.session_analysis.login_candidates == ("ep-002", "ep-001")  # the issuer first
