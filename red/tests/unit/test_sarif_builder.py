"""SARIF 2.1.0 builder (ADR-004 D3, D6). Red-internal."""

from __future__ import annotations

import json

import pytest

from red_team.models import Finding, PocCandidate, PocReplay
from red_team.models.finding import sarif_level
from red_team.reporting.sarif import TOOL_NAME, build_sarif


def test_builder_reproduces_the_shared_fixture_byte_for_byte(fixture_doc) -> None:
    finding = fixture_doc("findings_sample")
    poc = PocReplay.model_validate(finding["poc"])
    built = build_sarif(poc, title=finding["title"])
    assert json.dumps(built) == json.dumps(finding["sarif"])  # key order included


def test_builder_output_is_the_std_structure_exactly(fixture_doc) -> None:
    """STD s.6.1 example: these keys and no others, at every level (D3)."""
    log = build_sarif(PocReplay.model_validate(fixture_doc("poc_chain_idor")), title="Some title")
    assert list(log) == ["version", "runs"]
    (run,) = log["runs"]
    assert list(run) == ["tool", "results"]
    assert list(run["tool"]) == ["driver"]
    assert list(run["tool"]["driver"]) == ["name", "version"]
    (result,) = run["results"]
    assert list(result) == ["ruleId", "level", "message"]
    assert list(result["message"]) == ["text"]


def test_builder_is_deterministic(fixture_doc) -> None:
    poc = PocReplay.model_validate(fixture_doc("poc_chain_idor"))
    assert json.dumps(build_sarif(poc, title="Same title")) == json.dumps(
        build_sarif(poc, title="Same title")
    )


def test_built_log_is_accepted_inside_a_finding(fixture_doc) -> None:
    doc = fixture_doc("findings_sample")
    poc = PocReplay.model_validate(doc["poc"])
    doc["title"] = "Another lab account's basket is readable"
    doc["sarif"] = build_sarif(poc, title=doc["title"])
    f = Finding.model_validate(doc)
    assert f.sarif.result.message.text == doc["title"]
    assert f.sarif.result.rule_id == f.cwe
    assert f.sarif.runs[0].tool.driver.name == TOOL_NAME


def test_reflected_xss_poc_gets_its_band(fixture_doc) -> None:
    poc = PocReplay.model_validate(fixture_doc("poc_reflected_xss"))
    assert build_sarif(poc, title="Reflected script")["runs"][0]["results"][0]["level"] == "warning"


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (10.0, "error"),
        (9.0, "error"),
        (8.9, "error"),
        (7.0, "error"),
        (6.9, "warning"),
        (4.0, "warning"),
        (3.9, "note"),
        (0.1, "note"),
        (0.0, "none"),
    ],
)
def test_level_follows_cvss_bands(score: float, level: str) -> None:
    assert sarif_level(score) == level


def test_builder_refuses_a_candidate(fixture_doc) -> None:
    candidate = PocCandidate.model_validate(fixture_doc("poc_unverified_candidate"))
    with pytest.raises(TypeError):
        build_sarif(candidate, title="Unverified candidate")  # type: ignore[arg-type]
