"""Attack Surface Map Pydantic model."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from red_team.models import AttackSurfaceMap
from red_team.models.asm import EndpointSource


def parse(doc: dict) -> AttackSurfaceMap:
    # Contract inputs arrive as JSON, so validate in JSON mode.
    return AttackSurfaceMap.model_validate_json(json.dumps(doc))


def test_sample_parses(fixture_doc) -> None:
    asm = parse(fixture_doc("asm_sample"))
    assert asm.in_scope is True
    assert len(asm.endpoints) == 5
    assert asm.endpoint("ep-001").method == "POST"
    assert asm.session and asm.session.login_endpoint == "ep-001"
    # every endpoint carries the source that proves dynamic discovery
    assert {e.source for e in asm.endpoints} == set(EndpointSource)


def test_round_trip_is_lossless(fixture_doc) -> None:
    doc = fixture_doc("asm_sample")
    out = json.loads(parse(doc).model_dump_json())
    assert out == doc


def test_endpoint_lookup_unknown(fixture_doc) -> None:
    with pytest.raises(KeyError):
        parse(fixture_doc("asm_sample")).endpoint("ep-999")


@pytest.mark.parametrize(
    ("mutate", "msg"),
    [
        (lambda d: d["endpoints"].append(dict(d["endpoints"][0])), "duplicate local ids"),
        (lambda d: d["session"].update(login_endpoint="ep-404"), "not an endpoint id"),
        (lambda d: d.update(sources_used=["crawl", "js", "openapi"]), "not listed in sources_used"),
        # uniqueItems: enforced by the generated model (its message names no field)
        (lambda d: d.update(sources_used=["crawl", "crawl", "js", "openapi", "har"]), "unique"),
    ],
)
def test_cross_field_rules(fixture_doc, mutate, msg: str) -> None:
    doc = fixture_doc("asm_sample")
    mutate(doc)
    with pytest.raises(ValidationError, match=msg):
        parse(doc)


def test_strict_types_no_coercion(fixture_doc) -> None:
    doc = fixture_doc("asm_sample")
    doc["in_scope"] = "true"
    with pytest.raises(ValidationError):
        parse(doc)


def test_discovered_target_must_state_scope_explicitly(fixture_doc) -> None:
    doc = fixture_doc("asm_sample")
    del doc["in_scope"]
    with pytest.raises(ValidationError):
        parse(doc)
