"""Contract tests: shared JSON Schemas vs. Red's Pydantic models.

The JSON Schemas in /shared/contracts are what Blue and GRC validate
against; the Pydantic models are what Red's code uses. If the two drift,
integration breaks (DEP-01). These tests check that:

1. the schemas are themselves valid Draft 2020-12 documents;
2. every fixture is accepted by BOTH;
3. a catalogue of broken documents is rejected by BOTH.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from red_team.models import AttackSurfaceMap, PocCandidate, PocReplay

pytestmark = pytest.mark.contract

MODELS = {"asm": AttackSurfaceMap, "poc": PocReplay}
#: Shared fixtures only. Unverified candidates are Red-internal (A1) - see
#: test_unverified_candidate_cannot_cross_the_boundary.
FIXTURES = {
    "asm_sample": "asm",
    "poc_reflected_xss": "poc",
    "poc_chain_idor": "poc",
}


def schema_errors(schema: dict, doc: Any) -> list[str]:
    v = Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
    return [f"{'/'.join(map(str, e.path))}: {e.message}" for e in v.iter_errors(doc)]


def model_accepts(kind: str, doc: Any) -> bool:
    try:
        MODELS[kind].model_validate_json(json.dumps(doc))
    except ValidationError:
        return False
    return True


@pytest.mark.parametrize("kind", ["asm", "poc"])
def test_schema_is_valid_draft_2020_12(schemas: dict, kind: str) -> None:
    Draft202012Validator.check_schema(schemas[kind])


@pytest.mark.parametrize(("name", "kind"), FIXTURES.items())
def test_fixture_valid_in_schema_and_model(schemas, fixture_doc, name: str, kind: str) -> None:
    doc = fixture_doc(name)
    assert schema_errors(schemas[kind], doc) == []
    assert model_accepts(kind, doc)


@pytest.mark.parametrize(("name", "kind"), FIXTURES.items())
def test_model_output_still_valid_in_schema(schemas, fixture_doc, name: str, kind: str) -> None:
    """What Red *emits* (model_dump) must satisfy the schema Blue/GRC check."""
    model = MODELS[kind].model_validate_json(json.dumps(fixture_doc(name)))
    assert schema_errors(schemas[kind], json.loads(model.model_dump_json())) == []


def _set(path: tuple, value: Any) -> Callable[[dict], None]:
    def mutate(d: dict) -> None:
        for k in path[:-1]:
            d = d[k]
        d[path[-1]] = value

    return mutate


def _del(path: tuple) -> Callable[[dict], None]:
    def mutate(d: dict) -> None:
        for k in path[:-1]:
            d = d[k]
        del d[path[-1]]

    return mutate


ASM_BREAKS = {
    "wrong_version": _set(("asm_version",), "2.0"),
    "uuid_v1": _set(("exercise_run_id",), "66f67171-8704-1437-9b92-de4f9b4715af"),
    "uuid_upper": _set(("exercise_run_id",), "66F67171-8704-4437-9B92-DE4F9B4715AF"),
    "non_utc_time": _set(("generated_at",), "2026-12-14T09:00:00+02:00"),
    "missing_in_scope": _del(("in_scope",)),
    "missing_endpoints": _del(("endpoints",)),
    "extra_field": _set(("unexpected",), 1),
    "bad_endpoint_id": _set(("endpoints", 0, "id"), "endpoint-1"),
    "bad_source": _set(("endpoints", 0, "source"), "guess"),
    "bad_method": _set(("endpoints", 0, "method"), "TRACE"),
    "non_http_url": _set(("target",), "ftp://juice-shop.lab"),
    "bad_param_location": _set(("endpoints", 0, "params", 0, "location"), "fragment"),
    "form_put": _set(("forms", 0, "method"), "PUT"),
    "bad_same_site": _set(("cookies", 0, "same_site"), "lax"),
    "bad_token_location": _set(("session", "token_location"), "Authorization"),
    "bool_as_string": _set(("in_scope",), "true"),
    "dup_sources": _set(("sources_used",), ["crawl", "crawl", "js", "openapi", "har"]),
}


def _assertion(**over: Any) -> dict:
    base = {"step_id": "s2", "subject": "status", "op": "eq", "value": 403, "json_path": None}
    return {**base, **over}


def _eleven_steps(d: dict) -> None:
    steps = [dict(d["steps"][0], step_id=f"s{i}", depends_on=[]) for i in range(1, 11)]
    d["steps"] = [*steps, dict(steps[0])]


def _fail_control_keep_vulnerable(d: dict) -> None:
    d["control_check"].update(result="failed", target_reachable=False)
    d["replay"].update(control_check="failed")  # result stays "vulnerable"


POC_BREAKS = {
    # v0 catalogue, still rejected under v1.0
    "missing_control_check": _del(("control_check",)),
    "extra_field": _set(("vulnerability", "severity"), "high"),
    "bad_category": _set(("vulnerability", "category"), "network"),
    "bad_cwe": _set(("vulnerability", "cwe"), "79"),
    "bad_mitre": _set(("vulnerability", "mitre_attack_id"), "T59.7"),
    "cvss_v2_vector": _set(("vulnerability", "cvss_vector"), "AV:N/AC:L/Au:N/C:P/I:P/A:N"),
    "cvss_out_of_range": _set(("vulnerability", "cvss_score"), 11),
    "cvss_as_string": _set(("vulnerability", "cvss_score"), "6.1"),
    "no_steps": _set(("steps",), []),
    "bad_step_id": _set(("steps", 0, "step_id"), "step1"),
    "timeout_zero": _set(("steps", 0, "timeout_ms"), 0),
    "timeout_huge": _set(("steps", 0, "timeout_ms"), 999_999),
    "expected_empty": _set(("steps", 1, "expected"), {}),
    "bad_status": _set(("steps", 1, "expected", "status"), 700),
    "bad_json_path": _set(("steps", 0, "extract"), {"token": "authentication.token"}),
    "live_bearer": _set(("steps", 1, "headers", "Authorization"), "Bearer eyJhbGciOi.abc.def"),
    "live_cookie": _set(("steps", 1, "headers", "cookie"), "session=abc123"),
    "bad_evidence_type": _set(("evidence", "type"), "llm_said_so"),
    "path_traversal": _set(("evidence", "artifact_ref"), "runs/../../secret"),
    "absolute_artifact": _set(("evidence", "artifact_ref"), "/etc/passwd"),
    "no_success_assertion": _set(("assertions", "success"), []),
    "bad_replay_status": _set(("replay", "status"), "maybe"),
    "verified_without_time": _set(("replay", "verified_at"), None),
    "verified_without_verifier": _del(("replay", "verifier")),
    "patched_with_failed_check": lambda d: (
        d["replay"].update(result="patched", control_check="failed"),
        d["control_check"].update(result="failed"),
    ),
    "passed_check_but_unreachable": _set(("control_check", "target_reachable"), False),
    "auth_required_no_login_step": _set(("auth", "login_step"), None),
    "non_z_timestamp": _set(("replay", "verified_at"), "2026-12-14T09:05:00+00:00"),
    # v1.0: version and creation time
    "missing_schema_version": _del(("schema_version",)),
    "wrong_schema_version": _set(("schema_version",), "1.1"),
    "missing_created_at": _del(("created_at",)),
    "non_z_created_at": _set(("created_at",), "2026-12-14T09:05:05"),
    # v1.0: limits
    "eleven_steps": _eleven_steps,
    "step_id_s11": _set(("steps", 0, "step_id"), "s11"),
    "step_id_s0": _set(("steps", 0, "step_id"), "s0"),
    "timeout_99": _set(("steps", 0, "timeout_ms"), 99),
    "control_timeout_99": _set(("control_check", "timeout_ms"), 99),
    "method_head": _set(("steps", 1, "method"), "HEAD"),
    "benign_method_options": _set(("control_check", "benign_request", "method"), "OPTIONS"),
    "body_array": _set(("steps", 0, "body"), [{"email": "x"}]),
    "body_number": _set(("steps", 0, "body"), 1),
    "extract_null": _set(("steps", 1, "extract"), None),
    "name_121": _set(("vulnerability", "name"), "x" * 121),
    "detail_1001": _set(("evidence", "detail"), "x" * 1001),
    "step_status_null": _set(("steps", 1, "expected", "status"), None),
    # v1.0: every field present, optional values as null
    "missing_depends_on": _del(("steps", 0, "depends_on")),
    "missing_headers": _del(("steps", 1, "headers")),
    "missing_body": _del(("steps", 1, "body")),
    "missing_extract": _del(("steps", 1, "extract")),
    "missing_expected_json_path": _del(("steps", 1, "expected", "json_path")),
    "missing_expected_body_contains": _del(("steps", 0, "expected", "body_contains")),
    "missing_artifact_ref": _del(("evidence", "artifact_ref")),
    "missing_login_step": _del(("auth", "login_step")),
    "missing_benign_headers": _del(("control_check", "benign_request", "headers")),
    "missing_control_body_contains": _del(("control_check", "expected", "body_contains")),
    "missing_failure_assertions": _del(("assertions", "failure")),
    "missing_replay_result": _del(("replay", "result")),
    # v1.0: control-check outcomes are passed|failed
    "control_not_run": lambda d: (
        d["control_check"].update(result="not_run", target_reachable=False),
        d["replay"].update(control_check="not_run", result="inconclusive"),
    ),
    "control_expected_json_path": _set(("control_check", "expected", "json_path"), "$.data"),
    "replay_result_null": _set(("replay", "result"), None),
    "replay_verifier_null": _set(("replay", "verifier"), None),
    "vulnerable_with_failed_check": _fail_control_keep_vulnerable,
    # v1.0: structured assertions
    "legacy_string_assertion": _set(("assertions", "success"), ["dom_executed == true"]),
    "assertion_bad_subject": _set(("assertions", "failure", 0), _assertion(subject="waf_block")),
    "assertion_bad_op": _set(("assertions", "failure", 0), _assertion(op="==")),
    "assertion_value_list": _set(("assertions", "failure", 0), _assertion(value=[403])),
    "assertion_value_null": _set(("assertions", "failure", 0), _assertion(value=None)),
    "assertion_missing_json_path": _set(
        ("assertions", "failure", 0), {k: v for k, v in _assertion().items() if k != "json_path"}
    ),
    "assertion_path_for_status": _set(("assertions", "failure", 0), _assertion(json_path="$.x")),
    "assertion_value_without_path": _set(
        ("assertions", "failure", 0), _assertion(subject="json_path_value")
    ),
    "assertion_extra_field": _set(("assertions", "failure", 0), _assertion(note="x")),
    "assertion_bad_step_id": _set(("assertions", "failure", 0), _assertion(step_id="step2")),
    # v1.0 / A2: secret headers carry only {{sN.name}} placeholders
    "redacted_secret": _set(("steps", 1, "headers", "Authorization"), "REDACTED"),
    "bearer_redacted": _set(("steps", 1, "headers", "Authorization"), "Bearer REDACTED"),
    "legacy_token_secret": _set(("steps", 1, "headers", "Authorization"), "Bearer TOKEN_FROM_S1"),
    "redacted_cookie": _set(("steps", 1, "headers", "Cookie"), "sid=REDACTED"),
    "malformed_placeholder": _set(("steps", 1, "headers", "Authorization"), "Bearer {{s1}}"),
    "newline_in_secret": _set(("steps", 1, "headers", "Authorization"), "Bearer\n{{s1.token}}"),
    "benign_redacted": _set(
        ("control_check", "benign_request", "headers", "Authorization"), "REDACTED"
    ),
}


@pytest.mark.parametrize("case", ASM_BREAKS)
def test_broken_asm_rejected_by_both(schemas, fixture_doc, case: str) -> None:
    doc = fixture_doc("asm_sample")
    ASM_BREAKS[case](doc)
    assert schema_errors(schemas["asm"], doc), f"schema accepted {case}"
    assert not model_accepts("asm", doc), f"model accepted {case}"


@pytest.mark.parametrize("case", POC_BREAKS)
def test_broken_poc_rejected_by_both(schemas, fixture_doc, case: str) -> None:
    doc = fixture_doc("poc_reflected_xss")
    POC_BREAKS[case](doc)
    assert schema_errors(schemas["poc"], doc), f"schema accepted {case}"
    assert not model_accepts("poc", doc), f"model accepted {case}"


def test_unverified_candidate_cannot_cross_the_boundary(schemas, fixture_doc) -> None:
    """A1: a Red-internal candidate is rejected by the shared schema and PocReplay,
    and accepted only by the Red-internal PocCandidate model."""
    doc = fixture_doc("poc_unverified_candidate")
    assert schema_errors(schemas["poc"], doc)
    assert not model_accepts("poc", doc)
    PocCandidate.model_validate_json(json.dumps(doc))


def test_breaks_are_unique_mutations(fixture_doc) -> None:
    """Guard against a catalogue entry that silently leaves the fixture unchanged."""
    base = fixture_doc("poc_reflected_xss")
    for case, mutate in POC_BREAKS.items():
        doc = fixture_doc("poc_reflected_xss")
        mutate(doc)
        assert doc != base, case
