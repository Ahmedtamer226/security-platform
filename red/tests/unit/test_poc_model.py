"""PoC Replay v1.0 Pydantic model: the cross-field rules Blue and GRC rely on.

Contract: Shared Technical Standards v1.0, s.5 and s.6.2. Field formats and
limits that the JSON Schema also enforces are covered by the parity tests in
tests/contract; this file covers the model-only rules and the Red-internal
candidate type (A1).
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from red_team.models import EVIDENCE_VERIFIER, PocBase, PocCandidate, PocReplay
from red_team.models.poc import (
    AssertionSubject,
    EvidenceType,
    ReplayResult,
    ReplayStatus,
    Verifier,
)
from red_team.scope import load_scope_config
from tests.conftest import SCOPE_CONFIG_PATH

VERIFIED_FIXTURES = ["poc_reflected_xss", "poc_chain_idor"]


def parse(doc: dict) -> PocReplay:
    return PocReplay.model_validate_json(json.dumps(doc))


def parse_candidate(doc: dict) -> PocCandidate:
    return PocCandidate.model_validate_json(json.dumps(doc))


def _xss(fixture_doc) -> dict:
    return fixture_doc("poc_reflected_xss")


def _idor(fixture_doc) -> dict:
    return fixture_doc("poc_chain_idor")


# ---- fixtures ------------------------------------------------------------------------------


@pytest.mark.parametrize("name", VERIFIED_FIXTURES)
def test_verified_fixtures_parse_and_are_exportable(fixture_doc, name: str) -> None:
    poc = parse(fixture_doc(name))
    assert poc.schema_version == "1.0"
    assert poc.replay.status is ReplayStatus.VERIFIED
    assert poc.replay.result is ReplayResult.VULNERABLE
    assert poc.is_exportable


@pytest.mark.parametrize("name", VERIFIED_FIXTURES)
def test_round_trip_is_lossless(fixture_doc, name: str) -> None:
    """Every field is present (nulls included), so output equals input exactly."""
    doc = fixture_doc(name)
    assert json.loads(parse(doc).model_dump_json()) == doc


def test_chain_fixture_passes_values_between_steps(fixture_doc) -> None:
    poc = parse(_idor(fixture_doc))
    assert [s.step_id for s in poc.steps] == ["s1", "s2"]
    assert poc.steps[1].depends_on == ["s1"]
    assert poc.steps[1].headers["Authorization"] == "Bearer {{s1.token}}"
    assert set(poc.steps[0].extract) == {"token", "basket_id"}
    assert poc.assertions.success[0].subject is AssertionSubject.JSON_PATH_VALUE


def test_every_evidence_type_has_exactly_one_verifier() -> None:
    assert set(EVIDENCE_VERIFIER) == set(EvidenceType)
    assert len(set(EVIDENCE_VERIFIER.values())) == len(Verifier)


# ---- A1: unverified candidates are Red-internal ---------------------------------------------


def test_candidate_is_valid_internally_but_never_exportable(fixture_doc) -> None:
    doc = fixture_doc("poc_unverified_candidate")
    cand = parse_candidate(doc)
    assert cand.replay.status is ReplayStatus.UNVERIFIED
    assert cand.replay.result is None and cand.replay.verifier is None
    assert not cand.is_exportable  # M04-03: 0% unverified findings exported
    assert json.loads(cand.model_dump_json()) == doc


def test_candidate_cannot_pass_as_shared_poc(fixture_doc) -> None:
    with pytest.raises(ValidationError):
        parse(fixture_doc("poc_unverified_candidate"))


def test_candidate_status_is_always_unverified(fixture_doc) -> None:
    doc = fixture_doc("poc_unverified_candidate")
    doc["replay"]["status"] = "verified"
    with pytest.raises(ValidationError):
        parse_candidate(doc)


def test_candidate_still_obeys_outcome_rule(fixture_doc) -> None:
    doc = fixture_doc("poc_unverified_candidate")
    doc["replay"]["result"] = "patched"  # control check failed
    with pytest.raises(ValidationError, match="requires control_check=passed"):
        parse_candidate(doc)


# ---- B1: PocCandidate and PocReplay are siblings, never parent and child ------------------------


class _Holder(BaseModel):
    """Stand-in for any model that carries a shared PoC (e.g. the future Finding)."""

    poc: PocReplay


def test_candidate_is_not_a_poc_replay_instance(fixture_doc) -> None:
    cand = parse_candidate(fixture_doc("poc_unverified_candidate"))
    assert not isinstance(cand, PocReplay)
    assert isinstance(cand, PocBase)


def test_candidate_class_is_not_a_subclass_of_poc_replay() -> None:
    assert not issubclass(PocCandidate, PocReplay)
    assert not issubclass(PocReplay, PocCandidate)
    assert issubclass(PocCandidate, PocBase) and issubclass(PocReplay, PocBase)


def test_poc_replay_field_rejects_a_candidate_object(fixture_doc) -> None:
    cand = parse_candidate(fixture_doc("poc_unverified_candidate"))
    with pytest.raises(ValidationError, match="PocReplay"):
        _Holder(poc=cand)
    with pytest.raises(ValidationError):
        _Holder.model_validate({"poc": cand})
    with pytest.raises(ValidationError):
        _Holder.model_validate_json(json.dumps({"poc": json.loads(cand.model_dump_json())}))


@pytest.mark.parametrize("name", VERIFIED_FIXTURES)
def test_poc_replay_field_accepts_verified_pocs(fixture_doc, name: str) -> None:
    poc = parse(fixture_doc(name))
    assert _Holder(poc=poc).poc is poc
    assert _Holder.model_validate({"poc": fixture_doc(name)}).poc == poc


def test_candidate_field_rejects_a_verified_poc_object(fixture_doc) -> None:
    class CandidateHolder(BaseModel):
        poc: PocCandidate

    with pytest.raises(ValidationError):
        CandidateHolder(poc=parse(_xss(fixture_doc)))


def test_poc_base_cannot_be_instantiated(fixture_doc) -> None:
    with pytest.raises(TypeError, match="PocBase is abstract"):
        PocBase.model_validate(_xss(fixture_doc))


@pytest.mark.parametrize(
    ("model", "name"),
    [
        (PocReplay, "poc_reflected_xss"),
        (PocReplay, "poc_chain_idor"),
        (PocCandidate, "poc_unverified_candidate"),
    ],
)
def test_serialization_keeps_field_order(fixture_doc, model, name: str) -> None:
    """Byte-for-byte: same keys, same order as the fixture (replay before created_at)."""
    doc = fixture_doc(name)
    compact = json.dumps(doc, separators=(",", ":"), ensure_ascii=False)
    assert model.model_validate(doc).model_dump_json() == compact


def test_shared_poc_with_unverified_status_is_still_not_exportable(fixture_doc) -> None:
    """The approved enum keeps 'unverified'; such a PoC parses but is never exported."""
    doc = _xss(fixture_doc)
    doc["replay"]["status"] = "unverified"
    assert not parse(doc).is_exportable


# ---- cross-field rules (model-only; the JSON Schema cannot express them) -----------------------


def _set_header(step: int, value: str) -> Any:
    return lambda d: d["steps"][step]["headers"].update(Authorization=value)


@pytest.mark.parametrize(
    ("mutate", "msg"),
    [
        (lambda d: d["steps"][1].update(step_id="s1"), "duplicate step_id"),
        (lambda d: d["steps"][1].update(depends_on=["s9"]), "not an earlier step"),
        # forward reference: s1 may not depend on s2 (keeps the step graph acyclic)
        (lambda d: d["steps"][0].update(depends_on=["s2"]), "not an earlier step"),
        (lambda d: d["auth"].update(login_step="s7"), "is not a step"),
        # placeholder rules (s.6.2): earlier step, listed in depends_on, extracts the name
        (_set_header(1, "Bearer {{s5.token}}"), "not in its depends_on"),
        (lambda d: d["steps"][1].update(depends_on=[]), "not in its depends_on"),
        (_set_header(1, "Bearer {{s1.csrf}}"), "does not extract 'csrf'"),
        (_set_header(0, "Bearer {{s1.token}}"), "not in its depends_on"),  # self-reference
        (lambda d: d["steps"][0].update(extract={}), "does not extract 'token'"),
        (
            lambda d: d["steps"][1].update(url="http://juice-shop.lab:3000/x/{{s1.nope}}"),
            "does not extract 'nope'",
        ),
        (
            lambda d: d["steps"][1].update(body={"a": [{"b": "{{s1.nope}}"}]}),
            "does not extract 'nope'",
        ),
        (lambda d: d["steps"][1].update(body="raw {{s1.nope}}"), "does not extract 'nope'"),
        (
            lambda d: d["control_check"]["benign_request"]["headers"].update(
                Authorization="Bearer {{s3.token}}"
            ),
            "not in its steps",
        ),
        (
            lambda d: d["control_check"]["benign_request"].update(
                url="http://juice-shop.lab:3000/{{s1.nope}}"
            ),
            "does not extract 'nope'",
        ),
        # assertions must reference existing steps
        (lambda d: d["assertions"]["success"][0].update(step_id="s9"), "is not a step"),
        (lambda d: d["assertions"]["failure"][0].update(step_id="s3"), "is not a step"),
        # consistency
        (
            lambda d: (
                d["replay"].update(control_check="failed", result="inconclusive"),
                None,
            ),
            "must equal control_check.result",
        ),
        (lambda d: d["replay"].update(verifier="oob_listener"), "must be verified by playwright"),
        (lambda d: d["vulnerability"].update(cvss_score=6.15), "one decimal"),  # A3
    ],
)
def test_model_only_rules(fixture_doc, mutate, msg: str) -> None:
    doc = _xss(fixture_doc)
    mutate(doc)
    with pytest.raises(ValidationError, match=msg):
        parse(doc)


def test_placeholder_source_must_be_a_direct_dependency(fixture_doc) -> None:
    """s3 depends only on s2, so it may not use s1's token even though s1 is earlier."""
    doc = _idor(fixture_doc)
    s3 = dict(doc["steps"][1], step_id="s3", depends_on=["s2"])
    s3["headers"] = {"Authorization": "Bearer {{s1.token}}"}
    doc["steps"].append(s3)
    with pytest.raises(ValidationError, match=r"names 's1', which is not in its depends_on"):
        parse(doc)
    s3["depends_on"] = ["s1", "s2"]
    parse(doc)


def test_placeholders_in_url_body_and_headers_accepted_when_sourced(fixture_doc) -> None:
    doc = _idor(fixture_doc)
    doc["steps"][1]["url"] = "http://juice-shop.lab:3000/rest/basket/{{s1.basket_id}}"
    doc["steps"][1]["body"] = {"ids": ["{{s1.basket_id}}"], "note": "x"}
    doc["steps"][1]["headers"]["X-Api-Key"] = "{{s1.token}}"
    parse(doc)


def test_text_that_only_looks_like_a_placeholder_is_left_alone(fixture_doc) -> None:
    """Template-style payloads (e.g. '{{7*7}}') are request data, not placeholders."""
    doc = _xss(fixture_doc)
    doc["steps"][1]["body"] = "{{7*7}} {{ s1.token }} {{config}}"
    parse(doc)


# ---- outcome rule (s.5): vulnerable / patched need a passing control check ----------------------


def _fail_control(d: dict) -> None:
    d["control_check"].update(result="failed", target_reachable=False)
    d["replay"].update(control_check="failed")


@pytest.mark.parametrize("result", ["vulnerable", "patched"])
def test_vulnerable_and_patched_require_passing_control_check(fixture_doc, result: str) -> None:
    doc = _xss(fixture_doc)
    doc["replay"]["result"] = result
    parse(doc)  # control check passed -> legal
    _fail_control(doc)
    with pytest.raises(ValidationError, match=f"result={result} requires control_check=passed"):
        parse(doc)


def test_failed_control_check_means_inconclusive(fixture_doc) -> None:
    doc = _xss(fixture_doc)
    _fail_control(doc)
    doc["replay"]["result"] = "inconclusive"
    assert parse(doc).replay.result is ReplayResult.INCONCLUSIVE


def test_control_check_passed_requires_healthy_target(fixture_doc) -> None:
    doc = _xss(fixture_doc)
    doc["control_check"]["auth_validated"] = False
    with pytest.raises(ValidationError, match="requires auth_validated"):
        parse(doc)


# ---- auth ----------------------------------------------------------------------------------------


def test_auth_required_needs_login_step(fixture_doc) -> None:
    doc = _xss(fixture_doc)
    doc["auth"]["login_step"] = None
    with pytest.raises(ValidationError, match="login_step is required"):
        parse(doc)


def test_auth_not_required_forbids_login_step(fixture_doc) -> None:
    doc = fixture_doc("poc_unverified_candidate")
    doc["auth"]["login_step"] = "s1"
    with pytest.raises(ValidationError, match="must be null"):
        parse_candidate(doc)


# ---- structured assertions --------------------------------------------------------------------


def test_json_path_required_only_for_json_path_value(fixture_doc) -> None:
    doc = _idor(fixture_doc)
    doc["assertions"]["success"][0]["json_path"] = None
    with pytest.raises(ValidationError, match="required for subject json_path_value"):
        parse(doc)
    doc = _xss(fixture_doc)
    doc["assertions"]["failure"][0]["json_path"] = "$.x"
    with pytest.raises(ValidationError, match="must be null for subject status"):
        parse(doc)


@pytest.mark.parametrize(
    ("value", "kind"), [(True, bool), (403, int), (1.5, float), ("lab-user-b", str)]
)
def test_assertion_value_keeps_its_json_type(fixture_doc, value: object, kind: type) -> None:
    doc = _xss(fixture_doc)
    doc["assertions"]["success"][0]["value"] = value
    got = parse(doc).assertions.success[0].value
    assert type(got) is kind and got == value


# ---- URL rule (s.6.2): every step and benign URL uses a hostname in scope.yaml -------------------


@pytest.mark.parametrize("name", VERIFIED_FIXTURES)
def test_fixture_urls_use_scope_hostnames(fixture_doc, name: str) -> None:
    hosts = load_scope_config(SCOPE_CONFIG_PATH).allowed_hosts
    assert parse(fixture_doc(name)).hosts_outside(hosts) == []


def test_hosts_outside_reports_unlisted_hosts_once(fixture_doc) -> None:
    doc = _xss(fixture_doc)
    doc["steps"][1]["url"] = "http://evil.example/x"
    doc["control_check"]["benign_request"]["url"] = "http://EVIL.example/y"
    poc = parse(doc)
    hosts = load_scope_config(SCOPE_CONFIG_PATH).allowed_hosts
    assert poc.hosts_outside(hosts) == ["evil.example"]
    assert list(poc.request_urls())[-1] == "http://EVIL.example/y"
