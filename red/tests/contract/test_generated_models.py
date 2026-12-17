"""The generated contract models (STD s.10, ADR-004 D8) and the Red layer built on them.

* ``generate.py --check``: the committed modules are what the pinned generator
  produces from the shared schemas today;
* every Red contract class subclasses its generated class and adds no field;
  the Red-internal candidate classes keep the generated field set;
* Red enums have the generated enums' values;
* exact JSON: an assertion value keeps its JSON type (``1`` is not ``1.0``);
* the break catalogues run against the generated models too. The cases the
  generator cannot express (``if``/``then``/``else`` and ``not``) are listed in
  ``GENERATOR_GAPS``: the generated model accepts them, the Red model rejects them.
"""

from __future__ import annotations

import json
import subprocess
import sys
from enum import Enum
from typing import Any

import pytest
from platform_contracts import attack_surface_map_schema as gen_asm
from platform_contracts import finding_schema as gen_finding
from platform_contracts import poc_replay_schema as gen_poc
from pydantic import BaseModel, ValidationError

from red_team.models import asm, finding, poc
from tests.conftest import REPO_ROOT
from tests.contract.test_finding_schema_parity import BREAKS as FINDING_BREAKS
from tests.contract.test_schema_parity import ASM_BREAKS, POC_BREAKS

GENERATE = REPO_ROOT / "shared" / "contracts" / "models" / "generate.py"

#: Red class -> the generated class it is built on.
SUBCLASSES: list[tuple[type[BaseModel], type[BaseModel]]] = [
    (asm.Param, gen_asm.Param),
    (asm.Endpoint, gen_asm.Endpoint),
    (asm.Form, gen_asm.Form),
    (asm.Cookie, gen_asm.Cookie),
    (asm.SessionInfo, gen_asm.SessionInfo),
    (asm.AttackSurfaceMap, gen_asm.AttackSurfaceMap),
    (poc.Vulnerability, gen_poc.Vulnerability),
    (poc.PocAuth, gen_poc.PocAuth),
    (poc.Expected, gen_poc.Expected),
    (poc.ControlExpected, gen_poc.ControlExpected),
    (poc.PocStep, gen_poc.PocStep),
    (poc.Evidence, gen_poc.Evidence),
    (poc.Assertion, gen_poc.Assertion),
    (poc.Assertions, gen_poc.Assertions),
    (poc.BenignRequest, gen_poc.BenignRequest),
    (poc.ControlCheck, gen_poc.ControlCheck),
    (poc.Replay, gen_poc.Replay),
    (poc.PocReplay, gen_poc.PocReplay),
    (finding.SarifDriver, gen_finding.SarifDriver),
    (finding.SarifTool, gen_finding.SarifTool),
    (finding.SarifMessage, gen_finding.SarifMessage),
    (finding.SarifResult, gen_finding.SarifResult),
    (finding.SarifRun, gen_finding.SarifRun),
    (finding.SarifLog, gen_finding.SarifLog),
    (finding.ChainStep, gen_finding.ChainStep),
    (finding.Finding, gen_finding.Finding),
]

#: Red-internal classes (never exported) that must keep a generated field set.
SAME_FIELDS: list[tuple[type[BaseModel], type[BaseModel]]] = [
    (poc.PocBase, gen_poc.PocReplay),
    (poc.PocCandidate, gen_poc.PocReplay),
    (poc.CandidateReplay, gen_poc.Replay),
]

ENUMS: list[tuple[type[Enum], type[Enum]]] = [
    (asm.EndpointSource, gen_asm.EndpointSource),
    (asm.ParamLocation, gen_asm.ParamLocation),
    (asm.ParamType, gen_asm.ParamType),
    (asm.AuthType, gen_asm.AuthType),
    (asm.FormMethod, gen_asm.FormMethod),
    (asm.SameSite, gen_asm.SameSite),
    (asm.HttpMethod, gen_asm.HttpMethod),
    (poc.PocMethod, gen_poc.PocMethod),
    (poc.VulnCategory, gen_poc.VulnCategory),
    (poc.SessionType, gen_poc.SessionType),
    (poc.EvidenceType, gen_poc.EvidenceType),
    (poc.Verifier, gen_poc.Verifier),
    (poc.ReplayStatus, gen_poc.ReplayStatus),
    (poc.ReplayResult, gen_poc.ReplayResult),
    (poc.CheckResult, gen_poc.CheckResult),
    (poc.AssertionSubject, gen_poc.AssertionSubject),
    (poc.AssertionOp, gen_poc.AssertionOp),
    (finding.StrideCategory, gen_finding.StrideCategory),
    (finding.SarifLevel, gen_finding.SarifLevel),
]

#: Schema rules the generator does not express (JSON Schema ``if``/``then``/``else``
#: and ``not``). The generated model accepts these documents; the Red layer rejects them.
GENERATOR_GAPS = {
    "path_traversal",  # evidence.artifact_ref: "not": {"pattern": "\\.\\."}
    "auth_required_no_login_step",  # auth: if required then login_step
    "passed_check_but_unreachable",  # control_check: if passed then healthy
    "patched_with_failed_check",  # replay: if vulnerable/patched then passed
    "vulnerable_with_failed_check",
    "assertion_path_for_status",  # assertion: if json_path_value then json_path
    "assertion_value_without_path",
}

CATALOGUES = {
    "asm": (ASM_BREAKS, "asm_sample", gen_asm.AttackSurfaceMap, asm.AttackSurfaceMap),
    "poc": (POC_BREAKS, "poc_reflected_xss", gen_poc.PocReplay, poc.PocReplay),
    "finding": (FINDING_BREAKS, "findings_sample", gen_finding.Finding, finding.Finding),
}
SHARED_FIXTURES = {
    "asm_sample": gen_asm.AttackSurfaceMap,
    "poc_reflected_xss": gen_poc.PocReplay,
    "poc_chain_idor": gen_poc.PocReplay,
    "findings_sample": gen_finding.Finding,
}


def _accepts(model: type[BaseModel], doc: Any) -> bool:
    try:
        model.model_validate_json(json.dumps(doc))
    except ValidationError:
        return False
    return True


def _compact(doc: Any) -> str:
    return json.dumps(doc, separators=(",", ":"), ensure_ascii=False)


# ---- the generated modules are current ---------------------------------------------


def test_generated_modules_are_up_to_date() -> None:
    run = subprocess.run(  # noqa: S603 - fixed argv: this interpreter and a repo script
        [sys.executable, str(GENERATE), "--check"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
        check=False,
    )
    assert run.returncode == 0, run.stderr or run.stdout


# ---- the Red layer is built on the generated models --------------------------------


@pytest.mark.parametrize(("red", "generated"), SUBCLASSES, ids=lambda c: c.__name__)
def test_red_class_subclasses_generated_and_adds_no_field(red, generated) -> None:
    assert issubclass(red, generated)
    assert list(red.model_fields) == list(generated.model_fields)
    assert red.model_config["extra"] == "forbid"
    assert red.model_config["validate_assignment"] is True


@pytest.mark.parametrize(("red", "generated"), SAME_FIELDS, ids=lambda c: c.__name__)
def test_red_internal_class_keeps_generated_fields(red, generated) -> None:
    assert not issubclass(red, generated)  # never an instance of the shared contract
    assert list(red.model_fields) == list(generated.model_fields)


def test_candidate_is_not_a_generated_or_red_poc_replay(fixture_doc) -> None:
    cand = poc.PocCandidate.model_validate(fixture_doc("poc_unverified_candidate"))
    assert not isinstance(cand, gen_poc.PocReplay | poc.PocReplay)
    assert not _accepts(gen_poc.PocReplay, fixture_doc("poc_unverified_candidate"))


@pytest.mark.parametrize(("red", "generated"), ENUMS, ids=lambda c: c.__name__)
def test_red_enum_values_equal_generated(red, generated) -> None:
    values = [m.value for m in generated]
    if generated is gen_asm.SameSite:
        # The schema lists null in this enum; the generator makes it a member, Red
        # writes it as ``SameSite | None``.
        assert values.pop() is None
    assert [m.value for m in red] == values


# ---- exact JSON: assertion values keep their JSON type ------------------------------

#: (JSON text of the value, Python type it must stay)
ASSERTION_VALUES = [
    ("1", int),
    ("0", int),
    ("-3", int),
    ("100000000000000000000", int),
    ("1.0", float),
    ("6.1", float),
    ("2.5e-3", float),
    ('"6.1"', str),
    ('"1"', str),
    ("true", bool),
    ("false", bool),
]


def _assertion_json(value_json: str) -> str:
    return (
        '{"step_id":"s1","subject":"status","op":"eq","value":' + value_json + ',"json_path":null}'
    )


@pytest.mark.parametrize("model", [gen_poc.Assertion, poc.Assertion], ids=lambda c: c.__module__)
@pytest.mark.parametrize(("value_json", "kind"), ASSERTION_VALUES, ids=lambda v: str(v))
def test_assertion_value_keeps_json_type(model, value_json: str, kind: type) -> None:
    a = model.model_validate_json(_assertion_json(value_json))
    assert type(a.value) is kind
    assert a.value == json.loads(value_json)
    expected = _assertion_json(json.dumps(json.loads(value_json)))
    assert a.model_dump_json() == expected
    # The Python path, too: a dict with the same value.
    b = model.model_validate(json.loads(_assertion_json(value_json)))
    assert type(b.value) is kind and b.model_dump_json() == expected


@pytest.mark.parametrize("model", [gen_poc.Assertion, poc.Assertion], ids=lambda c: c.__module__)
def test_integer_one_is_not_written_as_float(model) -> None:
    out = model.model_validate_json(_assertion_json("1")).model_dump_json()
    assert '"value":1,' in out and '"value":1.0' not in out


@pytest.mark.parametrize("model", [gen_poc.Assertion, poc.Assertion], ids=lambda c: c.__module__)
@pytest.mark.parametrize("value_json", ["null", "[1]", '{"a":1}'])
def test_assertion_value_rejects_non_scalars(model, value_json: str) -> None:
    with pytest.raises(ValidationError):
        model.model_validate_json(_assertion_json(value_json))


@pytest.mark.parametrize(
    "model", [gen_finding.Finding, finding.Finding], ids=lambda c: c.__module__
)
@pytest.mark.parametrize(("value_json", "kind"), [("1", int), ("1.0", float), ('"6.1"', str)])
def test_assertion_value_round_trips_inside_a_finding(
    fixture_doc, model, value_json: str, kind: type
) -> None:
    doc = fixture_doc("findings_sample")
    doc["poc"]["assertions"]["success"][0]["value"] = json.loads(value_json)
    f = model.model_validate_json(_compact(doc))
    assert type(f.poc.assertions.success[0].value) is kind
    assert f.model_dump_json() == _compact(doc)


def test_cvss_score_is_a_json_number_written_with_one_decimal(fixture_doc) -> None:
    """``cvss_score`` is a float by contract: an integer score (10) is accepted and
    written as ``10.0``, same as before generation. Only assertion values keep int."""
    v = fixture_doc("poc_reflected_xss")["vulnerability"]
    v.update(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", cvss_score=10)
    for model in (gen_poc.Vulnerability, poc.Vulnerability):
        out = model.model_validate_json(_compact(v))
        assert type(out.cvss_score) is float
        assert '"cvss_score":10.0' in out.model_dump_json()


# ---- the break catalogues against the generated models -------------------------------


@pytest.mark.parametrize("name", list(SHARED_FIXTURES))
def test_generated_model_round_trips_shared_fixture_exactly(fixture_doc, name: str) -> None:
    doc = fixture_doc(name)
    assert SHARED_FIXTURES[name].model_validate_json(_compact(doc)).model_dump_json() == _compact(
        doc
    )


CASES = [(kind, case) for kind, (breaks, *_) in CATALOGUES.items() for case in breaks]


@pytest.mark.parametrize(("kind", "case"), CASES, ids=[f"{k}-{c}" for k, c in CASES])
def test_generated_model_rejects_schema_break(fixture_doc, kind: str, case: str) -> None:
    breaks, base, generated, red = CATALOGUES[kind]
    doc = fixture_doc(base)
    breaks[case](doc)
    assert not _accepts(red, doc), f"Red model accepted {case}"
    if case in GENERATOR_GAPS:
        assert _accepts(generated, doc), f"{case} is no longer a generator gap: update the list"
    else:
        assert not _accepts(generated, doc), f"generated model accepted {case}"


def test_generator_gaps_are_catalogue_cases() -> None:
    assert GENERATOR_GAPS <= POC_BREAKS.keys()


@pytest.mark.parametrize(
    ("path", "field"), [(("endpoints", 0), "params"), (("forms", 0), "fields")]
)
def test_optional_arrays_stay_non_null_in_the_red_layer(fixture_doc, path, field: str) -> None:
    """The generator makes these optional arrays nullable; the schema does not."""
    doc = fixture_doc("asm_sample")
    doc[path[0]][path[1]][field] = None
    assert _accepts(gen_asm.AttackSurfaceMap, doc)  # generator leniency, documented
    assert not _accepts(asm.AttackSurfaceMap, doc)
