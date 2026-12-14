"""OpenAPI 3.x import (``source: "openapi"``): local documents only, nothing fetched."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from red_team.models.asm import EndpointSource
from red_team.recon import openapi as oa_mod
from red_team.recon.discovery import DiscoveredParam, ReconInputError, SessionEvidence
from red_team.recon.openapi import import_openapi, load_openapi, parse_openapi_text
from tests.conftest import FIXTURE_EXERCISE_RUN_ID

TARGET = "http://juice-shop.lab:3000/"
B = "http://juice-shop.lab:3000"


def _doc(paths: dict[str, Any], **top: Any) -> dict[str, Any]:
    return {"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": paths, **top}


def _codes(result: oa_mod.OpenApiImport) -> list[str]:
    return [d.code for d in result.diagnostics]


def test_lab_spec(fixture_doc) -> None:
    result = import_openapi(fixture_doc("lab_openapi"), target=TARGET)
    got = [
        (
            e.method,
            e.url,
            e.auth_required,
            e.content_type,
            [(p.name, p.location, p.type) for p in e.params],
        )
        for e in result.endpoints
    ]
    assert got == [
        (
            "GET",
            f"{B}/api/products",
            False,
            "application/json",
            [("limit", "query", "integer"), ("sort", "query", "string")],
        ),
        (
            "GET",
            f"{B}/api/products/{{productId}}",
            False,
            "application/json",
            [("productId", "path", "integer")],
        ),
        (
            "DELETE",
            f"{B}/api/products/{{productId}}",
            True,
            None,
            [("productId", "path", "integer")],
        ),
        (
            "PUT",
            f"{B}/api/products/{{productId}}/reviews",
            True,
            "application/json",
            [
                ("productId", "path", "integer"),
                ("message", "body", "string"),
                ("rating", "body", "number"),
            ],
        ),
        (
            "POST",
            f"{B}/api/baskets/{{bid}}/items",
            True,
            "application/json",
            [
                ("bid", "path", "integer"),
                ("ProductId", "body", "integer"),
                ("quantity", "body", "integer"),
            ],
        ),
        ("GET", f"{B}/api/health", False, "text/plain", []),
    ]
    assert all(e.source is EndpointSource.OPENAPI for e in result.endpoints)
    assert result.evidence == [
        SessionEvidence(EndpointSource.OPENAPI, "jwt", "header:Authorization")
    ]
    assert [(d.code, d.detail) for d in result.diagnostics] == [
        ("unsupported_method", "trace /products/{productId}")
    ]


# ---- refused documents --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ({"swagger": "2.0", "paths": {}}, "Swagger 2.0"),
        ({"paths": {}}, "not an OpenAPI 3"),
        ({"openapi": 3.0, "paths": {}}, "not an OpenAPI 3"),
        ({"openapi": "2.0", "paths": {}}, "not an OpenAPI 3"),
        ({"openapi": "3.0.0"}, "no 'paths'"),
        ({"openapi": "3.0.0", "paths": []}, "no 'paths'"),
    ],
)
def test_unusable_documents_are_refused(doc: dict[str, Any], message: str) -> None:
    with pytest.raises(ReconInputError, match=message):
        import_openapi(doc, target=TARGET)


def test_too_many_operations(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oa_mod, "MAX_OPERATIONS", 1)
    with pytest.raises(ReconInputError, match="too many"):
        import_openapi(_doc({"/a": {"get": {}, "post": {}}}), target=TARGET)


def test_text_and_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    yaml_text = "openapi: 3.0.0\npaths:\n  /a:\n    get: {}\n"
    assert parse_openapi_text(yaml_text)["paths"] == {"/a": {"get": {}}}
    assert parse_openapi_text('{"openapi": "3.0.0", "paths": {}}')["openapi"] == "3.0.0"
    for bad in ("- a list", "a: [unclosed", "just text"):
        with pytest.raises(ReconInputError):
            parse_openapi_text(bad)
    path = tmp_path / "spec.yaml"
    path.write_text(yaml_text, encoding="utf-8")
    assert load_openapi(path)["openapi"] == "3.0.0"
    monkeypatch.setattr(oa_mod, "MAX_SPEC_BYTES", 10)
    with pytest.raises(ReconInputError, match="too large"):
        load_openapi(path)


def test_yaml_is_loaded_safely() -> None:
    with pytest.raises(ReconInputError):
        parse_openapi_text("!!python/object/apply:os.system ['echo unsafe']")


# ---- malformed parts are skipped with a diagnostic ----------------------------------------


def test_malformed_paths_and_operations() -> None:
    result = import_openapi(
        _doc(
            {
                "no-slash": {"get": {}},
                "/item": "not an object",
                "/ref": {"$ref": "#/components/missing"},
                "/ops": {
                    "summary": "s",
                    "x-internal": {"get": {}},
                    "trace": {},
                    "connect": {},
                    "get": "not an object",
                    "post": {},
                },
            }
        ),
        target=TARGET,
    )
    assert [(e.method, e.url) for e in result.endpoints] == [("POST", f"{B}/ops")]
    assert _codes(result) == [
        "invalid_path",
        "invalid_path",
        "invalid_path",
        "unsupported_method",
        "unsupported_method",
        "invalid_operation",
    ]


def test_operation_parameter_replaces_path_level_one() -> None:
    result = import_openapi(
        _doc(
            {
                "/a/{id}": {
                    "parameters": [
                        {"name": "id", "in": "path", "schema": {"type": "string"}},
                        {"name": "v", "in": "header", "schema": {"type": "integer"}},
                    ],
                    "get": {
                        "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]
                    },
                }
            }
        ),
        target=TARGET,
    )
    assert result.endpoints[0].params == (
        DiscoveredParam("id", "path", "integer"),
        DiscoveredParam("v", "header", "integer"),
    )
    assert result.diagnostics == []


def test_conflicting_duplicate_parameter_keeps_the_first() -> None:
    result = import_openapi(
        _doc(
            {
                "/a": {
                    "get": {
                        "parameters": [
                            {"name": "q", "in": "query", "schema": {"type": "integer"}},
                            {"name": "q", "in": "query", "schema": {"type": "string"}},
                            {"name": "q", "in": "header", "schema": {"type": "string"}},
                        ]
                    }
                }
            }
        ),
        target=TARGET,
    )
    assert result.endpoints[0].params == (
        DiscoveredParam("q", "query", "integer"),
        DiscoveredParam("q", "header", "string"),
    )
    assert _codes(result) == ["duplicate_parameter"]


@pytest.mark.parametrize(
    "param",
    [
        {"in": "query"},
        {"name": "", "in": "query"},
        {"name": "x" * 257, "in": "query"},
        {"name": "q", "in": "body"},  # OpenAPI 2 style, not valid in 3.x
        {"$ref": "https://public.example/param.json"},  # external refs are never fetched
        {"$ref": "#/components/parameters/Loop"},
        "not an object",
    ],
)
def test_invalid_parameters_are_skipped(param: Any) -> None:
    doc = _doc(
        {"/a": {"get": {"parameters": [param]}}},
        components={"parameters": {"Loop": {"$ref": "#/components/parameters/Loop"}}},
    )
    result = import_openapi(doc, target=TARGET)
    assert result.endpoints[0].params == ()
    assert _codes(result) == ["invalid_parameter"]


def test_parameters_not_a_list() -> None:
    result = import_openapi(_doc({"/a": {"parameters": {}, "get": {}}}), target=TARGET)
    assert _codes(result) == ["invalid_parameters"]


@pytest.mark.parametrize(
    ("schema", "expected"),
    [
        ({"type": ["null", "integer"]}, "integer"),
        ({"type": "null"}, "string"),
        ({"type": "uuid"}, "string"),
        ({"properties": {}}, "object"),
        ({"items": {}}, "array"),
        ({"$ref": "#/components/schemas/N"}, "number"),
        ({"$ref": "#/components/schemas/Cycle"}, "string"),  # bad ref: reported, typed string
        ("not a schema", "string"),
        (None, "string"),
    ],
)
def test_schema_types(schema: Any, expected: str) -> None:
    doc = _doc(
        {"/a": {"get": {"parameters": [{"name": "p", "in": "query", "schema": schema}]}}},
        components={
            "schemas": {"N": {"type": "number"}, "Cycle": {"$ref": "#/components/schemas/Cycle"}}
        },
    )
    assert import_openapi(doc, target=TARGET).endpoints[0].params[0].type == expected


def test_ref_with_escaped_pointer_and_deep_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    doc = _doc(
        {"/a": {"get": {"parameters": [{"$ref": "#/components/parameters/a~1b"}]}}},
        components={"parameters": {"a/b": {"name": "p", "in": "query"}}},
    )
    assert import_openapi(doc, target=TARGET).endpoints[0].params[0].name == "p"
    monkeypatch.setattr(oa_mod, "_REF_DEPTH", 1)
    result = import_openapi(doc, target=TARGET)
    assert _codes(result) == ["invalid_parameter"]


def test_request_bodies() -> None:
    doc = _doc(
        {
            "/form": {
                "post": {
                    "requestBody": {
                        "content": {
                            "text/plain": {"schema": {"type": "string"}},
                            "application/x-www-form-urlencoded": {
                                "schema": {"properties": {"u": {"type": "string"}}}
                            },
                        }
                    }
                }
            },
            "/no-props": {
                "post": {
                    "requestBody": {"content": {"application/json": {"schema": {"type": "array"}}}}
                }
            },
            "/bad": {"post": {"requestBody": {"$ref": "#/nowhere"}}},
            "/none": {"post": {"requestBody": "x"}},
            "/dup": {
                "post": {
                    "parameters": [{"name": "u", "in": "query"}],
                    "requestBody": {
                        "content": {
                            "multipart/form-data": {
                                "schema": {"properties": {"u": {}, "f": {"type": "string"}}}
                            }
                        }
                    },
                }
            },
        }
    )
    result = import_openapi(doc, target=TARGET)
    params = {
        e.url.removeprefix(B): [(p.name, p.location) for p in e.params] for e in result.endpoints
    }
    assert params == {
        "/form": [("u", "body")],
        "/no-props": [],
        "/bad": [],
        "/none": [],
        "/dup": [("u", "query"), ("u", "body"), ("f", "body")],
    }
    assert _codes(result) == ["invalid_request_body"]


@pytest.mark.parametrize(
    ("responses", "expected"),
    [
        (
            {"404": {"content": {"text/html": {}}}, "201": {"content": {"application/xml": {}}}},
            "application/xml",
        ),
        ({"2XX": {"content": {"application/json": {}}}}, "application/json"),
        ({"200": {"description": "no content"}}, None),
        ({"default": {"content": {"text/plain": {}}}}, None),
        ("bad", None),
    ],
)
def test_content_type_from_the_first_success_response(responses: Any, expected: str | None) -> None:
    doc = _doc({"/a": {"get": {"responses": responses}}})
    assert import_openapi(doc, target=TARGET).endpoints[0].content_type == expected


# ---- servers -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("servers", "expected", "codes"),
    [
        (None, f"{B}/a", []),
        ([], f"{B}/a", []),
        ([{"url": "/v2/"}], f"{B}/v2/a", []),
        (
            [{"url": "http://public.example/api"}],
            "http://public.example/api/a",
            [],
        ),  # merge excludes
        ([{"url": "/{ver}", "variables": {"ver": {"default": "v3"}}}], f"{B}/v3/a", []),
        ([{"url": "/{ver}"}, {"url": "/ok"}], f"{B}/ok/a", ["invalid_server"]),
        ([{"url": "/{ver", "variables": {}}], f"{B}/a", ["invalid_server"]),
        (["x", {"url": 5}], f"{B}/a", ["invalid_server", "invalid_server"]),
    ],
)
def test_servers(servers: Any, expected: str, codes: list[str]) -> None:
    top = {} if servers is None else {"servers": servers}
    result = import_openapi(_doc({"/a": {"get": {}}}, **top), target=TARGET)
    assert result.endpoints[0].url == expected
    assert _codes(result) == codes


# ---- security ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("top", "op", "required"),
    [
        (None, None, False),
        ([{"s": []}], None, True),
        ([{"s": []}], [], False),
        ([{"s": []}], [{}, {"s": []}], False),  # anonymous alternative
        (None, [{"s": []}], True),
        ("bad", None, False),
    ],
)
def test_auth_required(top: Any, op: Any, required: bool) -> None:
    operation: dict[str, Any] = {} if op is None else {"security": op}
    extra = {} if top is None else {"security": top}
    result = import_openapi(_doc({"/a": {"get": operation}}, **extra), target=TARGET)
    assert result.endpoints[0].auth_required is required


@pytest.mark.parametrize(
    ("scheme", "evidence"),
    [
        ({"type": "http", "scheme": "Bearer"}, ("jwt", "header:Authorization")),
        ({"type": "http", "scheme": "basic"}, ("basic", "header:Authorization")),
        ({"type": "apiKey", "in": "cookie", "name": "sid"}, ("cookie", "cookie:sid")),
        ({"type": "apiKey", "in": "cookie", "name": "bad name"}, ("cookie", None)),
        ({"type": "apiKey", "in": "header", "name": "X-Key"}, None),
        ({"type": "oauth2"}, None),
        ({"type": "http", "scheme": "digest"}, None),
        ({"$ref": "#/nowhere"}, None),
        ("bad", None),
    ],
)
def test_session_evidence_from_required_schemes(scheme: Any, evidence: Any) -> None:
    doc = _doc(
        {"/a": {"get": {"security": [{"s": []}]}}, "/b": {"get": {"security": [{"s": []}]}}},
        components={
            "securitySchemes": {"s": scheme, "unused": {"type": "http", "scheme": "basic"}}
        },
    )
    result = import_openapi(doc, target=TARGET)
    got = [(e.auth_type, e.token_location) for e in result.evidence]
    assert got == ([] if evidence is None else [evidence])  # once, unused schemes ignored


def test_fixture_round_trips_through_json(fixture_doc, tmp_path: Path) -> None:
    path = tmp_path / "spec.json"
    path.write_text(json.dumps(fixture_doc("lab_openapi")), encoding="utf-8")
    assert len(import_openapi(load_openapi(path), target=TARGET).endpoints) == 6


# ---- server variables and $ref failures (review, M02-01) ----------------------------------


@pytest.mark.parametrize(
    ("server", "expected", "codes"),
    [
        # a default naming its own or another variable is used literally, never re-expanded
        ({"url": "/{v}", "variables": {"v": {"default": "{v}"}}}, f"{B}/a", ["invalid_server"]),
        (
            {"url": "/{a}/{b}", "variables": {"a": {"default": "{b}"}, "b": {"default": "{a}"}}},
            f"{B}/a",
            ["invalid_server"],
        ),
        (
            {"url": "/{a}/{b}", "variables": {"a": {"default": "x"}, "b": {"default": "y"}}},
            f"{B}/x/y/a",
            [],
        ),
        ({"url": "/{v}", "variables": {"v": {"default": 2}}}, f"{B}/a", ["invalid_server"]),
        ({"url": "/{v}", "variables": {"v": "2"}}, f"{B}/a", ["invalid_server"]),
        ({"url": "/{v}", "variables": [{"default": "x"}]}, f"{B}/a", ["invalid_server"]),
        (
            {"url": "/{v}", "variables": {"v": {"default": "v9", "enum": ["v1", "v2"]}}},
            f"{B}/a",
            ["invalid_server"],
        ),
        (
            {"url": "/{v}", "variables": {"v": {"default": "v2", "enum": ["v1", "v2"]}}},
            f"{B}/v2/a",
            [],
        ),
        ({"url": "/x}"}, f"{B}/a", ["invalid_server"]),
        ({"url": "/{}"}, f"{B}/a", ["invalid_server"]),
        ({"url": "/api?key=1"}, f"{B}/a", ["invalid_server"]),
        ({"url": "/api#frag"}, f"{B}/a", ["invalid_server"]),
    ],
)
def test_server_variable_edge_cases(
    server: dict[str, Any], expected: str, codes: list[str]
) -> None:
    result = import_openapi(_doc({"/a": {"get": {}}}, servers=[server]), target=TARGET)
    assert result.endpoints[0].url == expected
    assert _codes(result) == codes


def test_a_server_default_cannot_move_the_map_to_another_host(guard) -> None:
    from red_team.recon import SurfaceBuilder

    doc = _doc(
        {"/a": {"get": {}}},
        servers=[
            {
                "url": "http://{host}/",
                "variables": {"host": {"default": "juice-shop.lab:3000@public.example"}},
            },
            {"url": "ws://juice-shop.lab:3000/"},
        ],
    )
    result = import_openapi(doc, target=TARGET)
    builder = SurfaceBuilder()
    builder.add_endpoints(result.endpoints)
    builder.add_endpoints(
        import_openapi(
            _doc({"/b": {"get": {}}}, servers=[doc["servers"][1]]), target=TARGET
        ).endpoints
    )
    report = builder.build(target=TARGET, guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID)
    assert report.asm.endpoints == []
    # the userinfo trick is stripped first, so the exclusion names the real host
    assert report.excluded == (("GET", "http://public.example/a", "offsite"),)
    assert [d.code for d in report.diagnostics] == ["credentials_in_url", "invalid_url"]


@pytest.mark.parametrize(
    ("ref", "name"),
    [
        ("#/components/x-list/1", "second"),  # JSON pointer into a list
        ("#/components/x-list/2", None),  # out of range
        ("#/components/x-list/-1", None),
        ("#/components/x-list/a", None),
        ("#/info/title", None),  # resolves to a string, not a parameter
        ("#", None),
        ("other.yaml#/components/parameters/P", None),  # relative file refs are never read
        ("file:///etc/passwd", None),
    ],
)
def test_ref_pointer_edge_cases(ref: str, name: str | None) -> None:
    doc = _doc(
        {"/a": {"get": {"parameters": [{"$ref": ref}]}}},
        components={
            "x-list": [{"name": "first", "in": "query"}, {"name": "second", "in": "query"}]
        },
    )
    result = import_openapi(doc, target=TARGET)
    assert [p.name for p in result.endpoints[0].params] == ([] if name is None else [name])
    assert _codes(result) == ([] if name else ["invalid_parameter"])


def test_non_string_ref_is_not_followed() -> None:
    result = import_openapi(_doc({"/a": {"get": {"parameters": [{"$ref": 5}]}}}), target=TARGET)
    assert _codes(result) == ["invalid_parameter"]


def test_recursive_schema_terminates() -> None:
    doc = _doc(
        {
            "/t": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/Tree"}}
                        }
                    }
                }
            }
        },
        components={
            "schemas": {
                "Tree": {
                    "type": "object",
                    "properties": {
                        "children": {
                            "type": "array",
                            "items": {"$ref": "#/components/schemas/Tree"},
                        },
                        "self": {"$ref": "#/components/schemas/Tree"},
                    },
                }
            }
        },
    )
    result = import_openapi(doc, target=TARGET)
    assert [(p.name, p.type) for p in result.endpoints[0].params] == [
        ("children", "array"),
        ("self", "object"),
    ]


def test_ref_cycles_in_path_items_and_request_bodies() -> None:
    doc = _doc(
        {
            "/loop": {"$ref": "#/paths/~1loop"},
            "/body": {"post": {"requestBody": {"$ref": "#/components/requestBodies/B"}}},
        },
        components={"requestBodies": {"B": {"$ref": "#/components/requestBodies/B"}}},
    )
    result = import_openapi(doc, target=TARGET)
    assert [(e.method, e.url) for e in result.endpoints] == [("POST", f"{B}/body")]
    assert _codes(result) == ["invalid_path", "invalid_request_body"]


def test_parse_errors_do_not_carry_document_text() -> None:
    marker = "synthetic-api-key-0000"
    with pytest.raises(ReconInputError) as exc:
        parse_openapi_text(f"openapi: 3.0.0\nexample: {{key: {marker}\n  bad: [")
    assert marker not in str(exc.value)
    assert exc.value.__cause__ is None and exc.value.__suppress_context__
