"""R1 restricted JSONPath: the supported subset, refusals, and total lookup."""

from __future__ import annotations

from typing import Any

import pytest

from red_team.verification.jsonpath import (
    MAX_SEGMENTS,
    MISSING,
    JsonPathError,
    evaluate,
    lookup,
    parse_json_path,
)

DOC = {
    "authentication": {"token": "t", "bid": 7, "roles": ["user", "admin"], "none": None},
    "list": [{"id": 0}, {"id": 1}],
    "odd key": {"x-y": True},
}


@pytest.mark.parametrize(
    ("path", "segments"),
    [
        ("$", ()),
        ("$.authentication.token", ("authentication", "token")),
        ("$.list[1].id", ("list", 1, "id")),
        ("$['odd key']['x-y']", ("odd key", "x-y")),
        ("$.a_b-c[0][10]", ("a_b-c", 0, 10)),
        ("$['ключ']", ("ключ",)),
    ],
)
def test_supported_paths(path: str, segments: tuple) -> None:
    assert parse_json_path(path) == segments


@pytest.mark.parametrize(
    "path",
    [
        "",
        "x",
        "authentication",
        "$.",
        "$..token",
        "$.*",
        "$[*]",
        "$[-1]",
        "$[01]",
        "$[1234567]",
        "$[0:2]",
        "$[0,1]",
        "$[?(@.a)]",
        "$.a()",
        "$['a\\'b']",
        "$['']",
        "$['a\nb']",
        "$.1abc",
        "$ .a",
        "$.a.",
        "$['a\"]",
        "$" + ".a" * (MAX_SEGMENTS + 1),
        "$." + "a" * 600,
    ],
)
def test_refused_paths(path: str) -> None:
    with pytest.raises(JsonPathError):
        parse_json_path(path)


@pytest.mark.parametrize("value", [None, 5, b"$.a", ["$.a"]])
def test_only_strings_are_paths(value: Any) -> None:
    with pytest.raises(JsonPathError):
        parse_json_path(value)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("$", DOC),
        ("$.authentication.token", "t"),
        ("$.authentication.bid", 7),
        ("$.authentication.roles[1]", "admin"),
        ("$.authentication.none", None),  # JSON null is a value, not MISSING
        ("$.list[0].id", 0),
        ("$['odd key']['x-y']", True),
        ("$.authentication.missing", MISSING),
        ("$.authentication.roles[2]", MISSING),
        ("$.authentication.token.deeper", MISSING),
        ("$.authentication[0]", MISSING),  # an index never matches an object
        ("$.list.id", MISSING),  # a name never matches a list
        ("$.authentication.none.x", MISSING),
    ],
)
def test_lookup(path: str, expected: Any) -> None:
    assert (
        evaluate(DOC, path) == expected
        if expected is not MISSING
        else evaluate(DOC, path) is MISSING
    )


def test_lookup_on_scalars_and_missing_documents() -> None:
    assert lookup("text", ("a",)) is MISSING
    assert lookup([1, 2], ("0",)) is MISSING
    assert lookup(MISSING, ("a",)) is MISSING
    assert repr(MISSING) == "MISSING"
