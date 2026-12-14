"""Static JavaScript endpoint extraction (``source: "js"``): text only, nothing executed."""

from __future__ import annotations

import pytest

from red_team.models.asm import EndpointSource
from red_team.recon import js as js_mod
from red_team.recon.discovery import DiscoveredParam
from red_team.recon.js import extract_js_endpoints

BASE = "http://juice-shop.lab:3000/"


def _found(script: str, base: str = BASE) -> list[tuple[str, str, bool]]:
    endpoints, diagnostics = extract_js_endpoints(script, base_url=base)
    assert diagnostics == []
    assert all(e.source is EndpointSource.JS for e in endpoints)
    return [(e.method, e.url.removeprefix(BASE.rstrip("/")), e.inferred_method) for e in endpoints]


def test_lab_bundle(fixture_doc) -> None:
    script = fixture_doc("lab_spa_site")["pages"]["/main.js"]["body"]
    assert _found(script) == [
        ("GET", "/api/products", True),
        ("GET", "/api/products/{id}", False),
        ("POST", "/api/baskets/{basketId}/items", False),
        ("PUT", "/api/products/{id}/reviews", False),
        ("DELETE", "/api/products/{id}", False),
        ("PROPFIND", "/rest/legacy/props", False),  # kept: the merge step reports it
        ("GET", "/rest/user/whoami", False),
        ("GET", "/rest/admin/application-version", True),
        ("POST", "http://public.example/collect", False),  # kept: the merge step excludes it
    ]


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        ("fetch('/api/a', {method: 'PATCH'})", [("PATCH", "/api/a", False)]),
        ('fetch("/api/a", { headers: {}, method: "delete" })', [("DELETE", "/api/a", False)]),
        ("fetch('/api/a')", [("GET", "/api/a", True)]),
        ("fetch('/api/a', opts)", [("GET", "/api/a", True)]),
        ("http.post<Item>('/api/items', body)", [("POST", "/api/items", False)]),
        ("$.get('/x/y')", [("GET", "/x/y", False)]),
        ("xhr.open('get', '/x')", [("GET", "/x", False)]),
        ("fetch(`/api/u/${user.id}/o/${f(x)}`)", [("GET", "/api/u/{id}/o/{param}", True)]),
        ("axios.get('/api/u/' + session.user.id)", [("GET", "/api/u/{id}", False)]),
        ("axios.get('/api/u' + id)", [("GET", "/api/u", False)]),  # no '/', no template
        ("fetch('./rel/path')", [("GET", "/rel/path", True)]),
        ("x = '/graphql'", [("GET", "/graphql", True)]),
        ("x = '/v2/orders?page=1'", [("GET", "/v2/orders", True)]),
    ],
)
def test_call_forms(script: str, expected: list[tuple[str, str, bool]]) -> None:
    assert _found(script) == expected


@pytest.mark.parametrize(
    "script",
    [
        "const api = '/api';",  # a base path, not an endpoint
        "x = '/apiary/x'; y = '/graphqlx'; z = '/restaurant'",
        "fetch(base + path)",
        "fetch('not a url')",
        "fetch('/api/a\\'b')",  # escapes: not trusted
        "fetch(`/api/${`nested`}`)",
        "axios.get('/api x')",  # whitespace: not a URL
        "const s = 'https://cdn.public.example/lib.js';",  # not a call, not an API path
        "unterminated = 'fetch(/api/x",
        "\x00\xff garbage ((((( fetch(",
        "",
    ],
)
def test_ignored(script: str) -> None:
    assert _found(script) == []


def test_query_parameters_and_types() -> None:
    [ep] = extract_js_endpoints("fetch(`/api/s?q=${term}&n=5&f=1.5&b=true`)", base_url=BASE)[0]
    assert ep.url == "http://juice-shop.lab:3000/api/s"
    assert ep.params == (
        DiscoveredParam("q", "query", "string"),
        DiscoveredParam("n", "query", "integer"),
        DiscoveredParam("f", "query", "number"),
        DiscoveredParam("b", "query", "boolean"),
    )


def test_repeats_are_reported_once_and_an_explicit_method_wins() -> None:
    script = "fetch('/api/b'); fetch('/api/a'); fetch('/api/b'); axios.get('/api/a')"
    assert _found(script) == [("GET", "/api/b", True), ("GET", "/api/a", False)]


def test_a_url_used_by_a_call_is_not_also_counted_as_a_bare_literal() -> None:
    assert _found("axios.post('/api/login', creds)") == [("POST", "/api/login", False)]


def test_relative_urls_resolve_against_the_document() -> None:
    assert _found("fetch('items')", base="http://juice-shop.lab:3000/shop/") == []  # bare word
    assert _found("fetch('./items')", base="http://juice-shop.lab:3000/shop/") == [
        ("GET", "/shop/items", True)
    ]


def test_oversized_script_is_not_analysed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(js_mod, "MAX_SCRIPT_BYTES", 10)
    endpoints, diagnostics = extract_js_endpoints("fetch('/api/abcdef')", base_url=BASE)
    assert endpoints == []
    assert [(d.source, d.code) for d in diagnostics] == [(EndpointSource.JS, "too_large")]


def test_method_search_is_bounded_to_the_call() -> None:
    far = "fetch('/api/a', {" + " " * 700 + "method: 'POST'})"
    near_but_outside = "fetch('/api/b'); const o = {method: 'DELETE'}"
    assert _found(far) == [("GET", "/api/a", True)]
    assert _found(near_but_outside) == [("GET", "/api/b", True)]


# ---- false-positive regressions (review, M02-01) ------------------------------------------


@pytest.mark.parametrize(
    "script",
    [
        "// fetch('/api/old-endpoint')",
        "/* axios.post('/api/removed', x) */",
        "/*\n * const legacy = '/rest/legacy/report';\n */",
        "x = 1; // see '/api/docs/v1' for details",
    ],
)
def test_commented_out_code_is_ignored(script: str) -> None:
    assert _found(script) == []


def test_comment_markers_inside_strings_and_regexes_do_not_hide_code() -> None:
    script = (
        "const u = 'http://juice-shop.lab:3000/x'; fetch('/api/a');\n"
        "const r = /\\/\\/not-a-comment/g; fetch('/api/b');\n"
        "const s = \"/* not a comment\"; fetch('/api/c');\n"
        "const t = `// ${x}`; fetch('/api/d'); const d = a / b; fetch('/api/e');\n"
        "const k = /[/]'/; fetch('/api/f');"
    )
    assert [u for _, u, _ in _found(script)] == [
        "/api/a", "/api/b", "/api/c", "/api/d", "/api/e", "/api/f"
    ]  # fmt: skip


def test_unterminated_comment_hides_the_rest() -> None:
    assert _found("fetch('/api/a'); /* never closed fetch('/api/b')") == [("GET", "/api/a", True)]


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        # collections: not requests; an API-shaped literal is still a bare guess
        ("cache.get('/x/y'); seen.delete('/x/z'); headers.get('/h')", []),
        ("routes.get('/api/items')", [("GET", "/api/items", True)]),
        ("params.delete('/api/items')", [("GET", "/api/items", True)]),
        # HTTP clients by receiver name
        ("this.http.delete('/x/1')", [("DELETE", "/x/1", False)]),
        ("this.httpClient.patch('/x')", [("PATCH", "/x", False)]),
        ("$http.head('/x')", [("HEAD", "/x", False)]),
        ("apiClient.put('/x')", [("PUT", "/x", False)]),
        ("jQuery.post('/x')", [("POST", "/x", False)]),
        ("restService.options('/x')", [("OPTIONS", "/x", False)]),
        ("capital.get('/x')", []),  # 'api' inside another word is not the word api
        # base + path keeps the method (Angular style)
        (
            "this.http.post(this.hostServer + '/rest/user/login', creds)",
            [("POST", "/rest/user/login", False)],
        ),
        ("fetch(API_BASE + '/api/a', {method: 'PUT'})", [("PUT", "/api/a", False)]),
    ],
)
def test_receivers(script: str, expected: list[tuple[str, str, bool]]) -> None:
    assert _found(script) == expected


@pytest.mark.parametrize(
    "script",
    [
        "axios.get('/api/u/' + 5)",
        "axios.get('/api/u/' + id + '/orders')",
        "fetch('/api/' + 'v2')",
        "fetch('/api/x' + suffix + more)",
        "x = '/api/u/' + id + '/x'",
    ],
)
def test_incomplete_concatenation_is_dropped_not_truncated(script: str) -> None:
    assert _found(script) == []


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        ("dialog.open('confirm', '/x')", []),  # not an HTTP method token
        ("window.open('/help', '_blank')", []),
        ("xhr.open('post', '/x')", [("POST", "/x", False)]),
        ("xhr.open('MKCOL', '/x')", [("MKCOL", "/x", False)]),  # reported by the merge step
    ],
)
def test_open_calls(script: str, expected: list[tuple[str, str, bool]]) -> None:
    assert _found(script) == expected


def test_protocol_relative_and_absolute_urls_resolve_but_are_not_trusted() -> None:
    endpoints, _ = extract_js_endpoints(
        "fetch('//public.example/x'); fetch('http://public.example/y')", base_url=BASE
    )
    assert [e.url for e in endpoints] == ["http://public.example/x", "http://public.example/y"]
    # the merge step excludes both as off-site (test_recon_surface)


def test_dot_segments_are_resolved() -> None:
    assert _found("fetch('/api/a/../admin')") == [("GET", "/api/admin", True)]
