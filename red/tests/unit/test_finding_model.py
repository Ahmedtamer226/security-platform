"""Finding v1.0 model (LOCAL DRAFT, ADR-004)."""

from __future__ import annotations

import json
import pathlib
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from red_team.models import Finding, PocCandidate, PocReplay

SRC = pathlib.Path(__file__).resolve().parents[2] / "src" / "red_team"


def _finding(fixture_doc) -> dict[str, Any]:
    return fixture_doc("findings_sample")


def _rejects(doc: dict[str, Any], match: str | None = None) -> None:
    with pytest.raises(ValidationError, match=match):
        Finding.model_validate(doc)


def test_sample_finding_is_valid(fixture_doc) -> None:
    f = Finding.model_validate(_finding(fixture_doc))
    assert isinstance(f.poc, PocReplay)
    assert f.verified is True


def test_serialization_is_byte_identical_to_fixture(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    compact = json.dumps(doc, separators=(",", ":"), ensure_ascii=False)
    assert Finding.model_validate(doc).model_dump_json() == compact


# ---- A1 / D1: verified PoC only ---------------------------------------------------


def test_candidate_object_is_rejected_as_poc(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    cand = fixture_doc("poc_unverified_candidate")
    for name in ("finding_id", "asset_id", "exercise_run_id"):
        cand[name] = doc[name]
    candidate = PocCandidate.model_validate(cand)
    doc["poc"] = candidate
    _rejects(doc)


def test_candidate_dict_is_rejected_as_poc(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["poc"] = fixture_doc("poc_unverified_candidate")
    _rejects(doc)


def test_poc_with_unverified_status_is_rejected(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["poc"]["replay"]["status"] = "unverified"
    _rejects(doc, "replay.status must be 'verified'")


@pytest.mark.parametrize("result", ["patched", "inconclusive"])
def test_poc_result_must_be_vulnerable(fixture_doc, result: str) -> None:
    doc = _finding(fixture_doc)
    doc["poc"]["replay"]["result"] = result
    _rejects(doc)


@pytest.mark.parametrize("bad", [False, 1, 1.0, "true", None])
def test_verified_must_be_strictly_true(fixture_doc, bad: Any) -> None:
    doc = _finding(fixture_doc)
    doc["verified"] = bad
    _rejects(doc)


def test_verified_false_names_not_verified(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["verified"] = False
    _rejects(doc, "not_verified")


# ---- STD 6.1 cross-field rules ----------------------------------------------------


@pytest.mark.parametrize("name", ["finding_id", "asset_id", "exercise_run_id"])
def test_poc_ids_must_match(fixture_doc, name: str) -> None:
    doc = _finding(fixture_doc)
    doc["poc"][name] = "9bc5166f-e03b-4ecb-834f-f655580ce582"
    _rejects(doc, f"poc.{name}")


@pytest.mark.parametrize(("name", "value"), [("cwe", "CWE-284"), ("mitre_attack_id", "T1078")])
def test_vulnerability_values_must_match(fixture_doc, name: str, value: Any) -> None:
    doc = _finding(fixture_doc)
    doc[name] = value
    doc["sarif"]["runs"][0]["results"][0]["ruleId"] = doc["cwe"]
    _rejects(doc, f"{name} must equal poc.vulnerability")


def test_cvss_vector_must_match_poc(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["cvss_vector"] = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
    _rejects(doc, "cvss_vector must equal")


def test_evidence_must_match_poc(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["evidence"]["detail"] = "something else"
    _rejects(doc, "evidence must equal poc.evidence")


# ---- D4: score consistent with the vector -------------------------------------------


def test_score_inconsistent_with_vector_is_rejected(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["cvss_score"] = 6.6
    doc["poc"]["vulnerability"]["cvss_score"] = 6.6
    PocReplay.model_validate(doc["poc"])  # the PoC contract alone does not check this
    _rejects(doc, "base score")


def test_score_needs_one_decimal(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["cvss_score"] = 6.55
    _rejects(doc, "one decimal")


# ---- D5: chain steps ------------------------------------------------------------------


def _chain(doc: dict, *items: tuple[int, str]) -> None:
    doc["chain_steps"] = [
        {"order": o, "poc_step_id": s, "mitre_attack_id": None, "description": "step"}
        for o, s in items
    ]


@pytest.mark.parametrize(
    ("items", "match"),
    [
        (((1, "s1"), (3, "s2")), "order must run 1..n"),
        (((2, "s1"), (3, "s2")), "order must run 1..n"),
        (((1, "s1"), (2, "s1")), "duplicate poc_step_id"),
        (((1, "s1"), (2, "s3")), "not a step of the poc"),
        (((1, "s2"), (2, "s1")), "follow the order"),
    ],
)
def test_chain_rules(fixture_doc, items, match: str) -> None:
    doc = _finding(fixture_doc)
    _chain(doc, *items)
    _rejects(doc, match)


def test_chain_may_skip_poc_steps(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    _chain(doc, (1, "s2"))
    Finding.model_validate(doc)


@pytest.mark.parametrize("bad", ["", "x" * 301])
def test_chain_description_length(fixture_doc, bad: str) -> None:
    doc = _finding(fixture_doc)
    doc["chain_steps"][0]["description"] = bad
    _rejects(doc)


def test_chain_mitre_key_must_be_present(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    del doc["chain_steps"][0]["mitre_attack_id"]
    _rejects(doc)


def test_chain_order_must_be_an_integer(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["chain_steps"][0]["order"] = 1.0
    _rejects(doc)


# ---- D2: timestamps ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verified_at", "created_at", "detected_at"),
    [
        ("2026-12-14T09:12:36Z", "2026-12-14T09:12:35Z", "2026-12-14T09:12:40Z"),
        ("2026-12-14T09:12:30Z", "2026-12-14T09:12:41Z", "2026-12-14T09:12:40Z"),
        ("2026-12-14T09:12:41Z", "2026-12-14T09:12:42Z", "2026-12-14T09:12:40Z"),
    ],
)
def test_timestamp_order_is_enforced(fixture_doc, verified_at, created_at, detected_at) -> None:
    doc = _finding(fixture_doc)
    doc["poc"]["replay"]["verified_at"] = verified_at
    doc["poc"]["created_at"] = created_at
    doc["detected_at"] = detected_at
    _rejects(doc, "verified_at <= poc.created_at <= detected_at")


def test_equal_timestamps_are_allowed(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    t = "2026-12-14T09:12:35Z"
    doc["poc"]["replay"]["verified_at"] = doc["poc"]["created_at"] = doc["detected_at"] = t
    Finding.model_validate(doc)


def test_detected_at_needs_z_suffix(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["detected_at"] = "2026-12-14T09:12:40+00:00"
    _rejects(doc)


# ---- D3: closed SARIF (STD 6.1 structure) ----------------------------------------------


def _result(s: dict) -> dict:
    return s["runs"][0]["results"][0]


SARIF_BREAKS: dict[str, Callable[[dict], None]] = {
    "version": lambda s: s.update(version="2.0.0"),
    "no runs": lambda s: s.pop("runs"),
    "two runs": lambda s: s["runs"].append(s["runs"][0]),
    "run not object": lambda s: s.update(runs=["x"]),
    "no driver name": lambda s: s["runs"][0]["tool"]["driver"].pop("name"),
    "empty driver name": lambda s: s["runs"][0]["tool"]["driver"].update(name=""),
    "no driver version": lambda s: s["runs"][0]["tool"]["driver"].pop("version"),
    "driver version not semver": lambda s: s["runs"][0]["tool"]["driver"].update(version="1.0"),
    "tool not object": lambda s: s["runs"][0].update(tool="x"),
    "no results": lambda s: s["runs"][0].update(results=[]),
    "two results": lambda s: s["runs"][0]["results"].append(_result(s)),
    "ruleId not a cwe": lambda s: _result(s).update(ruleId="XSS"),
    "snake_case rule_id": lambda s: _result(s).update(rule_id=_result(s).pop("ruleId")),
    "no level": lambda s: _result(s).pop("level"),
    "unknown level": lambda s: _result(s).update(level="critical"),
    "no message": lambda s: _result(s).pop("message"),
    "empty message": lambda s: _result(s).update(message={"text": ""}),
    # Closed at every level (STD s.2).
    "extra on log": lambda s: s.update({"$schema": "https://example.invalid/sarif.json"}),
    "extra on run": lambda s: s["runs"][0].update(invocations=[]),
    "extra on tool": lambda s: s["runs"][0]["tool"].update(extensions=[]),
    "extra on driver": lambda s: s["runs"][0]["tool"]["driver"].update(rules=[]),
    "extra on result": lambda s: _result(s).update(properties={"k": 1}),
    "extra on message": lambda s: _result(s)["message"].update(markdown="x"),
}


@pytest.mark.parametrize("case", SARIF_BREAKS)
def test_sarif_shape_rules(fixture_doc, case: str) -> None:
    doc = _finding(fixture_doc)
    SARIF_BREAKS[case](doc["sarif"])
    _rejects(doc, "sarif")


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda r: r.update(ruleId="CWE-79"), "ruleId must equal cwe"),
        (lambda r: r["message"].update(text="A different title"), "message.text must equal title"),
        (lambda r: r.update(level="error"), "level must follow the CVSS band"),
        (lambda r: r.update(level="none"), "level must follow the CVSS band"),
    ],
)
def test_sarif_cross_field_rules(fixture_doc, mutate, match: str) -> None:
    doc = _finding(fixture_doc)
    mutate(_result(doc["sarif"]))
    _rejects(doc, match)


def test_sarif_serializes_camel_case_rule_id(fixture_doc) -> None:
    f = Finding.model_validate(_finding(fixture_doc))
    assert f.sarif.result.rule_id == "CWE-639"
    assert '"ruleId":"CWE-639"' in f.model_dump_json()
    assert "rule_id" not in f.model_dump_json()


def test_rest_of_finding_is_closed(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["severity"] = "medium"
    _rejects(doc)


# ---- shape -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", "1.1"),
        ("title", "abcd"),
        ("title", "x" * 201),
        ("stride", []),
        ("stride", ["spoofing", "spoofing"]),
        ("stride", ["unknown"]),
        ("cvss_score", "6.5"),
        ("finding_id", "05A4E0BF-AAB6-4CB0-8DC8-10760DA7B7D7"),
    ],
)
def test_shape_rules(fixture_doc, field: str, value: Any) -> None:
    doc = _finding(fixture_doc)
    doc[field] = value
    _rejects(doc)


def test_too_many_chain_steps(fixture_doc) -> None:
    doc = _finding(fixture_doc)
    doc["chain_steps"] = doc["chain_steps"] * 6
    _rejects(doc)


# ---- boundary hygiene -----------------------------------------------------------------------


def test_no_model_construct_in_models_or_reporting() -> None:
    """ADR-004: no model_construct() for Finding or PoC objects on the export path."""
    offenders = [
        str(p.relative_to(SRC))
        for pkg in ("models", "reporting")
        for p in (SRC / pkg).rglob("*.py")
        if "model_construct" in p.read_text(encoding="utf-8")
    ]
    assert offenders == []
