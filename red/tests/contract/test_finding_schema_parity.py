"""Contract tests: DRAFT Finding v1.0 schema vs. the LOCAL DRAFT Finding model (ADR-004).

Same idea as test_schema_parity.py: fixtures pass both, and a catalogue of
schema-expressible breaks is rejected by both. Rules the schema cannot express
(cross-field, D2, D4, D5) are model-only; tests/unit/test_finding_model.py
covers them, and test_model_only_rules_pass_the_schema documents the split.

The ``sarif`` log is closed at every level (D3, STD s.2). Also checks the D4 shared
CVSS fixture against Red's calculator, and that the
standalone SARIF fixture equals the Finding's embedded log.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from referencing import Registry, Resource

from red_team.models import Finding
from red_team.models.cvss31 import base_score
from tests.conftest import FIXTURE_DIR, SCHEMA_DIR, load_json

pytestmark = pytest.mark.contract


@pytest.fixture(scope="module")
def validator() -> Draft202012Validator:
    finding = load_json(SCHEMA_DIR / "finding.schema.json")
    poc = load_json(SCHEMA_DIR / "poc_replay.schema.json")
    registry = Registry().with_resources(
        (s["$id"], Resource.from_contents(s)) for s in (finding, poc)
    )
    Draft202012Validator.check_schema(finding)
    return Draft202012Validator(
        finding, registry=registry, format_checker=Draft202012Validator.FORMAT_CHECKER
    )


def schema_errors(v: Draft202012Validator, doc: Any) -> list[str]:
    return [f"{'/'.join(map(str, e.path))}: {e.message}" for e in v.iter_errors(doc)]


def model_accepts(doc: Any) -> bool:
    try:
        Finding.model_validate(doc)
    except ValidationError:
        return False
    return True


def test_fixture_valid_in_schema_and_model(validator, fixture_doc) -> None:
    doc = fixture_doc("findings_sample")
    assert schema_errors(validator, doc) == []
    assert model_accepts(doc)


def test_model_output_still_valid_in_schema(validator, fixture_doc) -> None:
    out = json.loads(Finding.model_validate(fixture_doc("findings_sample")).model_dump_json())
    assert schema_errors(validator, out) == []


def _set(path: tuple, value: Any) -> Callable[[dict], None]:
    def mutate(d: dict) -> None:
        for key in path[:-1]:
            d = d[key]
        d[path[-1]] = value

    return mutate


def _del(path: tuple) -> Callable[[dict], None]:
    def mutate(d: dict) -> None:
        for key in path[:-1]:
            d = d[key]
        del d[path[-1]]

    return mutate


BREAKS: dict[str, Callable[[dict], None]] = {
    "extra_top_level": _set(("severity",), "medium"),
    "missing_sarif": _del(("sarif",)),
    "schema_version": _set(("schema_version",), "1.1"),
    "uppercase_uuid": _set(("finding_id",), "05A4E0BF-AAB6-4CB0-8DC8-10760DA7B7D7"),
    "title_short": _set(("title",), "abcd"),
    "bad_cwe": _set(("cwe",), "CWE-"),
    "empty_stride": _set(("stride",), []),
    "duplicate_stride": _set(("stride",), ["spoofing", "spoofing"]),
    "unknown_stride": _set(("stride",), ["phishing"]),
    "bad_mitre": _set(("mitre_attack_id",), "T19"),
    "bad_vector": _set(("cvss_vector",), "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    "score_string": _set(("cvss_score",), "6.5"),
    "score_high": _set(("cvss_score",), 10.5),
    "verified_false": _set(("verified",), False),
    "evidence_extra": _set(("evidence", "extra"), 1),
    "poc_unverified": _set(("poc", "replay", "status"), "unverified"),
    "poc_patched": _set(("poc", "replay", "result"), "patched"),
    "poc_extra": _set(("poc", "extra"), 1),
    "empty_chain": _set(("chain_steps",), []),
    "chain_order_zero": _set(("chain_steps", 0, "order"), 0),
    "chain_order_float": _set(("chain_steps", 0, "order"), 1.5),
    "chain_bad_step": _set(("chain_steps", 0, "poc_step_id"), "s11"),
    "chain_no_mitre_key": _del(("chain_steps", 0, "mitre_attack_id")),
    "chain_extra": _set(("chain_steps", 0, "extra"), 1),
    "chain_empty_description": _set(("chain_steps", 0, "description"), ""),
    "detected_at_offset": _set(("detected_at",), "2026-12-14T09:12:40+00:00"),
    "sarif_version": _set(("sarif", "version"), "2.0.0"),
    "sarif_two_runs": lambda d: d["sarif"]["runs"].append(d["sarif"]["runs"][0]),
    "sarif_no_results": _set(("sarif", "runs", 0, "results"), []),
    "sarif_no_driver_name": _del(("sarif", "runs", 0, "tool", "driver", "name")),
    "sarif_no_message": _del(("sarif", "runs", 0, "results", 0, "message")),
    "sarif_no_driver_version": _del(("sarif", "runs", 0, "tool", "driver", "version")),
    "sarif_bad_driver_version": _set(("sarif", "runs", 0, "tool", "driver", "version"), "v1"),
    "sarif_no_level": _del(("sarif", "runs", 0, "results", 0, "level")),
    "sarif_unknown_level": _set(("sarif", "runs", 0, "results", 0, "level"), "critical"),
    "sarif_rule_id_not_cwe": _set(("sarif", "runs", 0, "results", 0, "ruleId"), "XSS"),
    "sarif_long_message": _set(("sarif", "runs", 0, "results", 0, "message", "text"), "x" * 201),
    # D3: closed at every level, as STD s.2 requires.
    "sarif_extra_on_log": _set(("sarif", "$schema"), "https://example.invalid/sarif.json"),
    "sarif_extra_on_run": _set(("sarif", "runs", 0, "invocations"), []),
    "sarif_extra_on_tool": _set(("sarif", "runs", 0, "tool", "extensions"), []),
    "sarif_extra_on_driver": _set(("sarif", "runs", 0, "tool", "driver", "rules"), []),
    "sarif_extra_on_result": _set(("sarif", "runs", 0, "results", 0, "properties"), {}),
    "sarif_extra_on_message": _set(("sarif", "runs", 0, "results", 0, "message", "markdown"), "x"),
}


@pytest.mark.parametrize("case", BREAKS)
def test_broken_finding_rejected_by_both(validator, fixture_doc, case: str) -> None:
    doc = fixture_doc("findings_sample")
    BREAKS[case](doc)
    assert schema_errors(validator, doc), f"schema accepted {case}"
    assert not model_accepts(doc), f"model accepted {case}"


#: Rules JSON Schema cannot express: the schema passes them, the model rejects them.
MODEL_ONLY: dict[str, Callable[[dict], None]] = {
    "poc_id_mismatch": _set(("poc", "finding_id"), "9bc5166f-e03b-4ecb-834f-f655580ce582"),
    "cwe_mismatch": lambda d: (
        d.update(cwe="CWE-284"),
        d["sarif"]["runs"][0]["results"][0].update(ruleId="CWE-284"),
    ),
    "evidence_mismatch": _set(("evidence", "detail"), "different"),
    "score_vs_vector": lambda d: (
        d.update(cvss_score=6.6),
        d["poc"]["vulnerability"].update(cvss_score=6.6),
    ),
    "chain_unknown_step": _set(("chain_steps", 1, "poc_step_id"), "s3"),
    "chain_order_gap": _set(("chain_steps", 1, "order"), 3),
    "timestamps": _set(("detected_at",), "2026-12-14T09:12:00Z"),
    "sarif_rule_id": _set(("sarif", "runs", 0, "results", 0, "ruleId"), "CWE-79"),
    "sarif_text_vs_title": _set(("sarif", "runs", 0, "results", 0, "message", "text"), "Other"),
    "sarif_level_vs_score": _set(("sarif", "runs", 0, "results", 0, "level"), "error"),
}


@pytest.mark.parametrize("case", MODEL_ONLY)
def test_model_only_rules_pass_the_schema(validator, fixture_doc, case: str) -> None:
    doc = fixture_doc("findings_sample")
    MODEL_ONLY[case](doc)
    assert schema_errors(validator, doc) == [], f"schema now enforces {case}; move it to BREAKS"
    assert not model_accepts(doc)


def test_breaks_are_unique_mutations(fixture_doc) -> None:
    seen: dict[str, str] = {}
    for name, mutate in {**BREAKS, **MODEL_ONLY}.items():
        doc = fixture_doc("findings_sample")
        mutate(doc)
        key = json.dumps(doc, sort_keys=True)
        assert key not in seen, f"{name} duplicates {seen.get(key)}"
        seen[key] = name


# ---- shared fixtures ---------------------------------------------------------------


def test_cvss_vector_fixture_matches_calculator(fixture_doc) -> None:
    rows = fixture_doc("cvss31_vectors")["vectors"]
    assert len(rows) >= 20
    assert len({r["source"] for r in rows}) == len(rows)
    by_vector: dict[str, float] = {}
    for row in rows:
        # Different FIRST examples may share a vector (e.g. 8 and 17); they must agree.
        assert by_vector.setdefault(row["vector"], row["base_score"]) == row["base_score"]
        assert float(base_score(row["vector"])) == row["base_score"], row["source"]


def test_sarif_fixture_equals_embedded_log(fixture_doc) -> None:
    standalone = load_json(FIXTURE_DIR / "findings_sample.sarif")
    assert standalone == fixture_doc("findings_sample")["sarif"]
