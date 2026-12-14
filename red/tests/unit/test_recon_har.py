"""HAR 1.2 import (``source: "har"``): a recorded lab capture, nothing replayed, no values kept."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from red_team.models.asm import EndpointSource
from red_team.recon import har as har_mod
from red_team.recon.discovery import ReconInputError
from red_team.recon.har import import_har, load_har
from tests.conftest import FIXTURE_EXERCISE_RUN_ID

B = "http://juice-shop.lab:3000"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c2ln"


def _har(*entries: Any) -> dict[str, Any]:
    return {"log": {"version": "1.2", "entries": list(entries)}}


def _entry(method: str = "GET", url: str = f"{B}/a", **request: Any) -> dict[str, Any]:
    response = request.pop("response", {"status": 200, "content": {"mimeType": "text/html"}})
    return {"request": {"method": method, "url": url, **request}, "response": response}


def _params(result: har_mod.HarImport, i: int = 0) -> list[tuple[str, str, str]]:
    return [(p.name, p.location, p.type) for p in result.endpoints[i].params]


def test_lab_capture(fixture_doc) -> None:
    result = import_har(fixture_doc("lab_capture_har"))
    got = [(e.method, e.url, e.auth_required, e.content_type) for e in result.endpoints]
    assert got == [
        ("POST", f"{B}/rest/user/login", False, "application/json"),
        ("GET", f"{B}/api/products/7", False, "application/json"),
        ("GET", f"{B}/api/products/12", False, "application/json"),
        ("GET", f"{B}/api/products", False, "application/json"),
        ("POST", f"{B}/api/baskets/3/items", False, "application/json"),
        ("GET", f"{B}/rest/basket/3", True, "application/json"),
        ("POST", f"{B}/profile", False, "text/html"),
        ("GET", "http://public.example/beacon", False, "application/json"),  # merge excludes
        ("PROPFIND", f"{B}/rest/legacy/props", False, "application/json"),  # merge reports
    ]
    assert all(e.source is EndpointSource.HAR for e in result.endpoints)
    assert _params(result, 0) == [("email", "body", "string"), ("password", "body", "string")]
    assert _params(result, 3) == [("limit", "query", "integer"), ("sort", "query", "integer")]
    assert _params(result, 4) == [
        ("ProductId", "body", "string"),  # a JSON string stays a string
        ("quantity", "body", "integer"),
        ("note", "body", "string"),
    ]
    assert _params(result, 6) == [("username", "body", "string"), ("age", "body", "integer")]
    assert [(c.name, c.http_only, c.source) for c in result.cookies] == [
        ("token", False, EndpointSource.HAR)
    ]
    assert [(e.auth_type, e.token_location) for e in result.evidence] == [
        ("jwt", "cookie:token"),
        ("jwt", "body:authentication.token"),
        ("jwt", "header:Authorization"),
        ("jwt", "header:Authorization"),
        ("jwt", "header:Authorization"),
    ]
    assert [(d.code, d.detail) for d in result.diagnostics] == [
        ("invalid_entry", "entry 9: request without method/url"),
        ("invalid_entry", "entry 10: request without method/url"),
    ]


def test_no_secret_value_survives_the_import(fixture_doc) -> None:
    doc = fixture_doc("lab_capture_har")
    result = import_har(doc)
    text = repr((result.endpoints, result.cookies, result.evidence, result.diagnostics))
    jwt = doc["log"]["entries"][1]["request"]["headers"][0]["value"].split(" ", 1)[1]
    for secret in (jwt, "synthetic-password", "lab-user@lab.invalid", "Bearer"):
        assert secret not in text


# ---- refused documents --------------------------------------------------------------------


@pytest.mark.parametrize("doc", [{}, {"log": []}, {"log": {}}, {"log": {"entries": {}}}])
def test_not_a_har_document(doc: Any) -> None:
    with pytest.raises(ReconInputError, match="log.entries"):
        import_har(doc)


def test_too_many_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(har_mod, "MAX_ENTRIES", 1)
    with pytest.raises(ReconInputError, match="too many"):
        import_har(_har(_entry(), _entry()))


def test_load_har(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "c.har"
    path.write_text(json.dumps(_har(_entry())), encoding="utf-8")
    assert len(import_har(load_har(path)).endpoints) == 1
    for content, message in (
        (b"{not json", "not valid JSON"),
        (b"\xff\xfe", "not valid JSON"),
        (b"[1]", "must be an object"),
    ):
        path.write_bytes(content)
        with pytest.raises(ReconInputError, match=message):
            load_har(path)
    monkeypatch.setattr(har_mod, "MAX_HAR_BYTES", 2)
    with pytest.raises(ReconInputError, match="too large"):
        load_har(path)


@pytest.mark.parametrize(
    "entry",
    [
        "x",
        {},
        {"request": "x"},
        {"request": {"method": "GET"}},
        {"request": {"url": f"{B}/a"}},
        {"request": {"method": 1, "url": f"{B}/a"}},
        {"request": {"method": "GET", "url": "http://[bad"}},
    ],
)
def test_bad_entries_are_skipped(entry: Any) -> None:
    result = import_har(_har(entry, _entry()))
    assert len(result.endpoints) == 1
    assert [d.code for d in result.diagnostics] == ["invalid_entry"]


# ---- parameters ---------------------------------------------------------------------------


def test_query_from_the_url_when_query_string_is_absent() -> None:
    result = import_har(_har(_entry(url=f"{B}/s?q=a&n=1&n=2.5&x=1&x=b")))
    assert result.endpoints[0].url == f"{B}/s"
    assert _params(result) == [
        ("q", "query", "string"),
        ("n", "query", "number"),
        ("x", "query", "string"),
    ]


def test_query_string_items_with_bad_names_are_ignored() -> None:
    query = [{"name": "ok", "value": "1"}, {"name": ""}, {"value": "2"}, "x", {"name": "v"}]
    result = import_har(_har(_entry(queryString=query)))
    assert _params(result) == [("ok", "query", "integer"), ("v", "query", "string")]


@pytest.mark.parametrize(
    ("post", "expected"),
    [
        (
            {
                "mimeType": "application/json",
                "text": '{"a": 1, "b": [1], "c": {}, "d": true, "e": 1.5}',
            },
            [
                ("a", "body", "integer"),
                ("b", "body", "array"),
                ("c", "body", "object"),
                ("d", "body", "boolean"),
                ("e", "body", "number"),
            ],
        ),
        (
            {"mimeType": "application/vnd.api+json; charset=utf-8", "text": '{"a": "x"}'},
            [("a", "body", "string")],
        ),
        ({"mimeType": "application/json", "text": "[1, 2]"}, []),
        ({"mimeType": "application/json", "text": "{broken"}, []),
        (
            {"mimeType": "application/x-www-form-urlencoded", "text": "u=a&n=5"},
            [("u", "body", "string"), ("n", "body", "integer")],
        ),
        (
            {
                "mimeType": "multipart/form-data",
                "params": [
                    {"name": "f", "value": "1", "fileName": "a.txt"},
                    {"name": "n", "value": "2"},
                    "bad",
                ],
            },
            [("f", "body", "string"), ("n", "body", "integer")],
        ),
        ({"mimeType": "multipart/form-data", "text": "raw multipart"}, []),
        ({"mimeType": "text/plain", "text": "a=1"}, []),
        ("not an object", []),
    ],
)
def test_request_bodies(post: Any, expected: list[tuple[str, str, str]]) -> None:
    assert _params(import_har(_har(_entry("POST", postData=post)))) == expected


def test_oversized_body_is_not_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(har_mod, "MAX_BODY_CHARS", 5)
    post = {"mimeType": "application/json", "text": '{"a": 1}'}
    assert _params(import_har(_har(_entry("POST", postData=post)))) == []


@pytest.mark.parametrize(
    ("response", "auth", "ctype"),
    [
        ({"status": 403, "content": {"mimeType": "Text/HTML; charset=utf-8"}}, True, "text/html"),
        ({"status": 302}, False, None),
        ({"status": 200, "content": {"mimeType": ""}}, False, None),
        ("bad", False, None),
    ],
)
def test_response_status_and_content_type(response: Any, auth: bool, ctype: str | None) -> None:
    [ep] = import_har(_har(_entry(response=response))).endpoints
    assert (ep.auth_required, ep.content_type) == (auth, ctype)


# ---- cookies and session evidence ---------------------------------------------------------


def test_set_cookie_flags_and_values_dropped() -> None:
    headers = [
        {"name": "Set-Cookie", "value": "sid=abc; HttpOnly; Secure; SameSite=Strict"},
        {"name": "set-cookie", "value": "=nameless"},
        {"name": "X-Other", "value": "1"},
        {"name": "Set-Cookie"},
    ]
    result = import_har(_har(_entry(response={"status": 200, "headers": headers})))
    assert [(c.name, c.http_only, c.secure, c.same_site) for c in result.cookies] == [
        ("sid", True, True, "Strict")
    ]
    assert result.evidence == []  # a cookie with a non-JWT value is not JWT evidence


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ([{"name": "Authorization", "value": f"Bearer {JWT}"}], [("jwt", "header:Authorization")]),
        (
            [{"name": "authorization", "value": "Basic bGFiOmxhYg=="}],
            [("basic", "header:Authorization")],
        ),
        ([{"name": "Authorization", "value": "Bearer opaque-token"}], []),
        ([{"name": "Authorization", "value": "Basic"}], []),
        ([{"name": "X-Token", "value": JWT}], []),
        ("bad", []),
    ],
)
def test_authorization_header_evidence(headers: Any, expected: list[tuple[str, str]]) -> None:
    result = import_har(_har(_entry(headers=headers)))
    assert [(e.auth_type, e.token_location) for e in result.evidence] == expected


def test_jwt_in_a_request_cookie() -> None:
    cookies = [{"name": "token", "value": JWT}, {"name": "lang", "value": "en"}, "bad"]
    result = import_har(_har(_entry(cookies=cookies)))
    assert [(e.auth_type, e.token_location) for e in result.evidence] == [("jwt", "cookie:token")]


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (
            {
                "mimeType": "application/json",
                "text": json.dumps({"a": {"b": {"tok": JWT}}, "x": 1}),
            },
            ["body:a.b.tok"],
        ),
        (
            {
                "mimeType": "application/json",
                "text": json.dumps({"token": JWT}),
                "encoding": "base64",
            },
            [],
        ),
        ({"mimeType": "application/json", "text": json.dumps([JWT])}, []),
        ({"mimeType": "application/json", "text": "{bad"}, []),
        ({"mimeType": "text/html", "text": json.dumps({"token": JWT})}, []),
        (
            {
                "mimeType": "application/json",
                "text": json.dumps({"a": {"b": {"c": {"d": {"e": {"f": JWT}}}}}}),
            },
            [],
        ),  # too deep
    ],
)
def test_jwt_in_a_json_response(content: dict[str, Any], expected: list[str]) -> None:
    result = import_har(_har(_entry(response={"status": 200, "content": content})))
    assert [e.token_location for e in result.evidence] == expected


# ---- secret leakage through logs, errors and the map (review, M02-01) ---------------------


def _all_text(report: Any) -> str:
    return repr(report) + report.asm.model_dump_json()


def test_no_secret_reaches_logs_errors_or_the_merged_map(fixture_doc, guard, caplog) -> None:
    from red_team.recon import SurfaceBuilder

    caplog.set_level(logging.DEBUG)
    doc = fixture_doc("lab_capture_har")
    jwt = doc["log"]["entries"][1]["request"]["headers"][0]["value"].split(" ", 1)[1]
    result = import_har(doc)
    builder = SurfaceBuilder()
    builder.add_endpoints(result.endpoints)
    builder.add_cookies(result.cookies)
    builder.add_session_evidence(result.evidence)
    builder.add_diagnostics(result.diagnostics)
    report = builder.build(target=f"{B}/", guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID)
    text = _all_text(report) + caplog.text
    for secret in (jwt, jwt.split(".")[2], "synthetic-password", "lab-user@lab.invalid"):
        assert secret not in text
    assert report.asm.session.login_endpoint is not None


def test_credentials_in_a_captured_url_are_removed(guard) -> None:
    from red_team.recon import SurfaceBuilder

    result = import_har(_har(_entry(url="http://lab-user:synthetic-pw@juice-shop.lab:3000/a?k=v")))
    builder = SurfaceBuilder()
    builder.add_endpoints(result.endpoints)
    report = builder.build(target=f"{B}/", guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID)
    assert [e.url for e in report.asm.endpoints] == [f"{B}/a"]
    assert [(d.code, d.detail) for d in report.diagnostics] == [
        ("credentials_in_url", "userinfo removed")
    ]
    assert "synthetic-pw" not in _all_text(report) and "lab-user" not in _all_text(report)


@pytest.mark.parametrize(
    ("path", "mapped"),
    [
        (f"/reset/{JWT}", "/reset/{token}"),
        ("/confirm/" + "ab12" * 8, "/confirm/{token}"),
        ("/confirm/" + "AB12" * 10 + "/done", "/confirm/{token}/done"),
        (
            "/orders/123e4567-e89b-42d3-a456-426614174000",
            "/orders/123e4567-e89b-42d3-a456-426614174000",
        ),
        ("/items/42", "/items/42"),
        ("/hex/" + "ab12" * 7, "/hex/" + "ab12" * 7),  # 28 hex digits: an id, not a secret
    ],
)
def test_token_shaped_path_segments_are_redacted(guard, path: str, mapped: str) -> None:
    from red_team.recon import SurfaceBuilder

    builder = SurfaceBuilder()
    builder.add_endpoints(import_har(_har(_entry(url=B + path))).endpoints)
    report = builder.build(target=f"{B}/", guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID)
    assert [e.url for e in report.asm.endpoints] == [B + mapped]
    redacted = mapped != path
    assert [d.code for d in report.diagnostics] == (["token_in_path"] if redacted else [])
    if redacted:
        assert ("token", "path", "string") in [
            (p.name, p.location.value, p.type.value) for p in report.asm.endpoints[0].params
        ]


@pytest.mark.parametrize(
    ("method", "shown"),
    [
        ("PROPFIND", "PROPFIND"),
        (f"Bearer {JWT}", "<not a method token>"),
        ("X" * 30, "<not a method token>"),
    ],
)
def test_unsupported_method_diagnostic_never_echoes_odd_input(
    guard, method: str, shown: str
) -> None:
    from red_team.recon import SurfaceBuilder

    builder = SurfaceBuilder()
    builder.add_endpoints(import_har(_har(_entry(method))).endpoints)
    report = builder.build(target=f"{B}/", guard=guard, exercise_run_id=FIXTURE_EXERCISE_RUN_ID)
    assert [(d.code, d.detail) for d in report.diagnostics] == [("unsupported_method", shown)]


def test_load_errors_carry_no_capture_content(tmp_path: Path) -> None:
    path = tmp_path / "c.har"
    path.write_text('{"log": {"entries": [{"request": {"headers": "' + JWT + '"', encoding="utf-8")
    with pytest.raises(ReconInputError) as exc:
        load_har(path)
    assert JWT not in str(exc.value)
    assert exc.value.__cause__ is None and exc.value.__suppress_context__


def test_import_errors_and_diagnostics_carry_no_capture_content() -> None:
    bad = {"request": {"method": "GET", "url": f"http://[{JWT}"}}
    result = import_har(_har(bad, {"request": {"url": JWT}}))
    assert JWT not in repr(result.diagnostics)
    with pytest.raises(ReconInputError) as exc:
        import_har({"log": {"entries": JWT}})
    assert JWT not in str(exc.value)


def test_har_import_logs_nothing(fixture_doc, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    import_har(fixture_doc("lab_capture_har"))
    assert caplog.records == []
