"""Recon crawler, first milestone: a synthetic seeded lab site -> validated Attack Surface Map.

The site (``tests/fixtures/lab_site.json``) is served by httpx.MockTransport *behind* the
real scope guard, Host check and API-02 tagging (the crawler builds its client with
``build_scoped_client``). The autouse kill-switch blocks every real socket.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from jsonschema import Draft202012Validator

from red_team.recon.crawler import (
    Crawler,
    CrawlLimits,
    CrawlResult,
    _parse_set_cookie,
    build_attack_surface_map,
)
from red_team.scope import (
    AttackStage,
    CorrelationContext,
    OutOfScopeError,
    ScopeGuard,
)
from tests.conftest import FIXTURE_EXERCISE_RUN_ID, SCHEMA_DIR, load_json
from tests.unit.test_scope_pinning import LAB_IP, PUBLIC_IP, scripted_guard

BASE = "http://juice-shop.lab:3000"
WHEN = datetime(2026, 12, 14, 9, 0, 0, tzinfo=UTC)


class LabSite:
    """The mock 'network' behind the guard: serves the fixture and records every request."""

    def __init__(self, site: dict[str, Any], fail: set[str] | None = None) -> None:
        self.pages = site["pages"]
        self.requests: list[httpx.Request] = []
        self.fail = fail or set()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path in self.fail:
            raise httpx.ConnectError("lab container down")
        page = self.pages.get(request.url.path)
        if page is None:
            return httpx.Response(404, headers={"content-type": "text/html"}, text="missing")
        return httpx.Response(
            page["status"], headers=page["headers"], content=page["body"].encode("utf-8")
        )


@pytest.fixture
def site(fixture_doc) -> LabSite:
    return LabSite(fixture_doc("lab_site"))


def _crawl(
    guard: ScopeGuard, site: LabSite, limits: CrawlLimits | None = None, sleeps=None
) -> CrawlResult:
    ctx = CorrelationContext(FIXTURE_EXERCISE_RUN_ID, AttackStage.RECON)
    sleep = sleeps.append if sleeps is not None else (lambda _s: None)
    with Crawler(
        guard,
        ctx,
        inner=httpx.MockTransport(site),
        limits=limits or CrawlLimits(min_interval_s=0.0),
        sleep=sleep,
    ) as crawler:
        return crawler.crawl(f"{BASE}/")


def _paths(urls: list[str]) -> list[str]:
    return [httpx.URL(u).raw_path.decode() for u in urls]


# ---- the seeded site: everything known is found -------------------------------------------


def test_crawl_fetches_every_reachable_same_origin_page_once(guard, site) -> None:
    result = _crawl(guard, site)
    assert _paths(result.fetched) == [
        "/",
        "/products?page=1",
        "/products?page=1&sort=price",
        "/search?q=apple",
        "/login",
        "/about",
        "/old-about",
        "/admin",
        "/redirect-out",
        "/static/logo.png",
        "/products/42",
        "/deep/1",
        "/deep/2",
        "/deep/3",
    ]
    assert result.refused == [] and result.failed == []


def test_asm_has_every_known_endpoint_with_its_source(guard, site) -> None:
    asm = build_attack_surface_map(
        _crawl(guard, site), guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID, generated_at=WHEN
    )
    found = {(e.method.value, e.url): e for e in asm.endpoints}
    expected_get = [
        "/", "/products", "/search", "/login", "/about", "/old-about", "/admin",
        "/redirect-out", "/static/logo.png", "/products/42", "/deep/1", "/deep/2", "/deep/3",
    ]  # fmt: skip
    expected = {("GET", BASE + p) for p in expected_get} | {
        ("POST", f"{BASE}/basket"),
        ("POST", f"{BASE}/rest/user/login"),
    }
    assert set(found) == expected
    assert all(e.source.value == "crawl" for e in asm.endpoints)
    assert [e.id for e in asm.endpoints] == [f"ep-{i:03d}" for i in range(1, len(expected) + 1)]

    def params(method: str, path: str) -> list[tuple[str, str, str]]:
        return [
            (p.name, p.location.value, p.type.value) for p in found[(method, BASE + path)].params
        ]

    assert params("GET", "/products") == [("page", "query", "integer"), ("sort", "query", "string")]
    assert params("GET", "/search") == [("q", "query", "string")]  # query visit + GET form
    assert params("POST", "/basket") == [
        ("productId", "body", "string"),
        ("quantity", "body", "number"),
        ("csrf_token", "body", "string"),
    ]
    assert params("POST", "/rest/user/login") == [
        ("email", "body", "string"),
        ("password", "body", "string"),
        ("_csrf", "body", "string"),
    ]
    assert found[("GET", f"{BASE}/admin")].auth_required is True
    assert found[("GET", f"{BASE}/")].auth_required is False
    assert found[("GET", f"{BASE}/static/logo.png")].content_type == "image/png"
    assert found[("POST", f"{BASE}/basket")].content_type is None  # recorded, never submitted


def test_forms_and_cookies(guard, site) -> None:
    asm = build_attack_surface_map(
        _crawl(guard, site), guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID, generated_at=WHEN
    )
    assert [(f.id, f.action, f.method.value, f.fields, f.csrf) for f in asm.forms] == [
        ("form-001", "/search", "GET", ["q"], False),
        ("form-002", "/rest/user/login", "POST", ["email", "password", "_csrf"], True),
        ("form-003", "/basket", "POST", ["productId", "quantity", "csrf_token"], True),
    ]
    [cookie] = asm.cookies
    assert (cookie.name, cookie.http_only, cookie.secure, cookie.same_site.value) == (
        "session",
        True,
        False,
        "Lax",
    )


def test_asm_validates_against_the_shared_schema_and_keeps_no_secrets(guard, site) -> None:
    asm = build_attack_surface_map(
        _crawl(guard, site), guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID, generated_at=WHEN
    )
    doc = json.loads(asm.model_dump_json())
    schema = load_json(SCHEMA_DIR / "attack_surface_map.schema.json")
    assert list(Draft202012Validator(schema).iter_errors(doc)) == []
    assert doc["target"] == f"{BASE}/" and doc["in_scope"] is True
    assert doc["sources_used"] == ["crawl"] and doc["session"] is None
    assert doc["generated_at"] == "2026-12-14T09:00:00Z"
    text = json.dumps(doc)
    assert "synthetic-session-value" not in text and "synthetic-csrf" not in text


# ---- safety -------------------------------------------------------------------------------


def test_only_get_requests_to_the_seed_origin_with_api02_headers(guard, site) -> None:
    _crawl(guard, site)
    assert site.requests
    for req in site.requests:
        assert req.method == "GET"
        assert (req.url.scheme, req.url.host, req.url.port) == ("http", "juice-shop.lab", 3000)
        assert req.headers["host"] == "juice-shop.lab:3000"
        assert req.headers["x-exercise-run-id"] == FIXTURE_EXERCISE_RUN_ID
        assert req.headers["x-attack-stage"] == "recon"


def test_offsite_links_and_redirects_are_listed_never_requested(guard, site) -> None:
    result = _crawl(guard, site)
    assert result.offsite == [
        "http://public.example/partner",
        "http://flask-lab.lab:5000/",
        "http://169.254.169.254/latest/",
    ]
    requested = {str(r.url) for r in site.requests}
    assert not requested & set(result.offsite)


def test_forms_are_never_submitted(guard, site) -> None:
    _crawl(guard, site)
    assert not any(r.url.path in ("/basket", "/rest/user/login") for r in site.requests)


def test_out_of_scope_seed_is_refused_before_any_request(guard, site) -> None:
    ctx = CorrelationContext(FIXTURE_EXERCISE_RUN_ID)
    with Crawler(guard, ctx, inner=httpx.MockTransport(site)) as crawler:
        with pytest.raises(OutOfScopeError):
            crawler.crawl("http://public.example/")
    assert site.requests == []


def test_crawler_requires_the_recon_stage(guard, site) -> None:
    ctx = CorrelationContext(FIXTURE_EXERCISE_RUN_ID, AttackStage.EXPLOIT)
    with pytest.raises(ValueError, match="recon"):
        Crawler(guard, ctx, inner=httpx.MockTransport(site))


def test_url_refused_mid_crawl_is_recorded_and_not_sent(site) -> None:
    """DNS answer turns public after the seed: the next URL check refuses it."""
    guard = scripted_guard({"juice-shop.lab": [[LAB_IP], [LAB_IP], [PUBLIC_IP]]})
    result = _crawl(guard, site)
    assert _paths(result.fetched) == ["/"]
    assert result.refused and {reason for _, reason in result.refused} == {
        "ip_not_in_allowed_network"
    }
    assert len(site.requests) == 1


def test_connection_failure_is_recorded_and_the_crawl_continues(guard, fixture_doc) -> None:
    site = LabSite(fixture_doc("lab_site"), fail={"/login"})
    result = _crawl(guard, site)
    assert (f"{BASE}/login", "ConnectError") in result.failed
    assert f"{BASE}/about#team".split("#")[0] in result.fetched


# ---- limits -------------------------------------------------------------------------------


def test_max_pages_is_a_hard_limit(guard, site) -> None:
    result = _crawl(guard, site, CrawlLimits(max_pages=3, min_interval_s=0.0))
    assert len(result.fetched) == 3 and len(site.requests) == 3


def test_max_depth_zero_fetches_only_the_seed(guard, site) -> None:
    result = _crawl(guard, site, CrawlLimits(max_depth=0, min_interval_s=0.0))
    assert _paths(result.fetched) == ["/"]


def test_default_depth_stops_the_deep_chain(guard, site) -> None:
    fetched = _paths(_crawl(guard, site).fetched)
    assert "/deep/3" in fetched and "/deep/4" not in fetched  # /deep/3 is depth 4


def test_pagination_is_visited_once_per_parameter_set(guard, site) -> None:
    fetched = _paths(_crawl(guard, site).fetched)
    assert "/products?page=1" in fetched and "/products?page=2" not in fetched


def test_interval_between_requests(guard, site) -> None:
    sleeps: list[float] = []
    result = _crawl(guard, site, CrawlLimits(min_interval_s=0.25), sleeps)
    assert sleeps == [0.25] * (len(result.fetched) - 1)


def test_oversized_body_is_recorded_but_not_parsed(guard, site) -> None:
    result = _crawl(guard, site, CrawlLimits(max_body_bytes=64, min_interval_s=0.0))
    assert _paths(result.fetched) == ["/"]  # its links were not parsed
    assert ("GET", f"{BASE}/") in result.endpoints


@pytest.mark.parametrize(
    "kw",
    [{"max_pages": 0}, {"max_depth": -1}, {"max_body_bytes": 0}, {"min_interval_s": -0.1}],
)
def test_invalid_limits_are_refused(kw: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        CrawlLimits(**kw)


# ---- parsing details ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("a=1; HttpOnly; Secure; SameSite=Strict", ("a", True, True, "Strict")),
        ("b=2; samesite=none; secure", ("b", False, True, "None")),
        ("c=3; SameSite=Bogus", ("c", False, False, None)),
        ("d", ("d", False, False, None)),
    ],
)
def test_set_cookie_flags(header: str, expected: tuple[Any, ...]) -> None:
    c = _parse_set_cookie(header)
    assert c is not None and (c.name, c.http_only, c.secure, c.same_site) == expected


@pytest.mark.parametrize("header", ["=novalue", "; HttpOnly", "x" * 257 + "=1"])
def test_set_cookie_without_a_usable_name_is_ignored(header: str) -> None:
    assert _parse_set_cookie(header) is None


def _one_page_site(body: str) -> LabSite:
    return LabSite(
        {"pages": {"/": {"status": 200, "headers": {"content-type": "text/html"}, "body": body}}}
    )


def test_form_defaults_unknown_method_and_empty_action(guard) -> None:
    site = _one_page_site(
        '<form method="dialog"><input name="x"></form>'
        '<form action="http://public.example/collect" method="post"><input name="y"></form>'
        '<form action="mailto:a@lab.invalid"><input name="z"></form>'
    )
    result = _crawl(guard, site)
    assert [(f.action, f.method) for f in result.forms] == [
        ("/", "GET"),
        ("http://public.example/collect", "POST"),
        ("mailto:a@lab.invalid", "GET"),
    ]
    assert ("POST", "http://public.example/collect") not in {(m, u) for (m, u) in result.endpoints}
    assert "http://public.example/collect" in result.offsite
    assert ("GET", f"{BASE}/") in result.endpoints


def test_value_types_of_query_parameters(guard) -> None:
    site = _one_page_site('<a href="/q?i=7&n=1.5&b=true&s=abc&e=">q</a>')
    result = _crawl(guard, site)
    ep = result.endpoints[("GET", f"{BASE}/q")]
    assert [(p.name, p.type) for p in ep.params.values()] == [
        ("i", "integer"),
        ("n", "number"),
        ("b", "boolean"),
        ("s", "string"),
        ("e", "string"),
    ]


@pytest.mark.parametrize("location", ["javascript:alert(1)", "data:text/html,x", "mailto:a@lab"])
def test_a_malformed_redirect_location_fails_that_page_only(guard, site, location) -> None:
    """httpx builds ``next_request`` even with redirects off; a Location it cannot parse
    raises InvalidURL. That page fails; the rest of the crawl continues."""
    site.pages["/old"] = {"status": 302, "headers": {"location": location}, "body": ""}
    site.pages["/"] = dict(site.pages["/"])
    site.pages["/"]["body"] += '<a href="/old">old</a>'
    result = _crawl(guard, site)
    assert (f"{BASE}/old", "InvalidURL") in result.failed
    assert len(result.fetched) > 1
