"""Strict UUID v4 validation for shared entity IDs (models/common.py).

Shared IDs (exercise_run_id, asset_id, finding_id, poc_id) must be canonical
lower-case, hyphenated UUID v4 strings (team plan p.3, p.15). The pre-check
must match the *whole* string: ``re.match`` with ``$`` would let a trailing
newline through.
"""

from __future__ import annotations

import json
import uuid

import pytest
from pydantic import TypeAdapter, ValidationError

from red_team.models import AttackSurfaceMap, PocCandidate, PocReplay
from red_team.models.common import UUID4_PATTERN, UuidV4, _require_canonical_uuid
from red_team.scope import CorrelationContext, CorrelationError

VALID = "66f67171-8704-4437-9b92-de4f9b4715af"
UUID_TA = TypeAdapter(UuidV4)

VALID_V4 = [
    VALID,
    "00000000-0000-4000-8000-000000000000",
    "ffffffff-ffff-4fff-bfff-ffffffffffff",
    *[f"d8162aaf-6c70-42ed-{v}e96-7ffa40104d0e" for v in "89ab"],  # all four variants
    str(uuid.UUID("12345678-1234-4234-9234-123456789abc")),
]

INVALID = {
    "trailing newline": VALID + "\n",
    "trailing CRLF": VALID + "\r\n",
    "leading newline": "\n" + VALID,
    "leading space": " " + VALID,
    "trailing space": VALID + " ",
    "trailing tab": VALID + "\t",
    "inner newline": VALID[:8] + "\n" + VALID[8:],
    "uppercase": VALID.upper(),
    "mixed case": VALID[:-4] + VALID[-4:].upper(),  # ...4715AF
    "version 1": "66f67171-8704-1437-9b92-de4f9b4715af",
    "version 3": "66f67171-8704-3437-9b92-de4f9b4715af",
    "version 5": "66f67171-8704-5437-9b92-de4f9b4715af",
    "version 7": "66f67171-8704-7437-9b92-de4f9b4715af",
    "variant 0 (NCS)": "66f67171-8704-4437-7b92-de4f9b4715af",
    "variant c (Microsoft)": "66f67171-8704-4437-cb92-de4f9b4715af",
    "variant e (future)": "66f67171-8704-4437-eb92-de4f9b4715af",
    "nil uuid": "00000000-0000-0000-0000-000000000000",
    "no hyphens": VALID.replace("-", ""),
    "braces": "{" + VALID + "}",
    "urn prefix": "urn:uuid:" + VALID,
    "too short": VALID[:-1],
    "too long": VALID + "0",
    "non-hex": VALID[:-1] + "g",
    "empty": "",
}


# ---- the pre-check itself ------------------------------------------------------------


@pytest.mark.parametrize("value", VALID_V4)
def test_precheck_accepts_canonical_v4(value: str) -> None:
    assert _require_canonical_uuid(value) == value


@pytest.mark.parametrize("value", INVALID.values(), ids=INVALID.keys())
def test_precheck_rejects_non_canonical(value: str) -> None:
    with pytest.raises(ValueError, match="canonical lower-case UUID v4"):
        _require_canonical_uuid(value)


def test_precheck_itself_catches_trailing_newline() -> None:
    """Regression: previously this passed the pre-check and relied on pydantic's parser."""
    with pytest.raises(ValidationError) as exc:
        UUID_TA.validate_python(VALID + "\n")
    assert exc.value.errors()[0]["type"] == "value_error"  # our check, not uuid_parsing


# ---- through the UuidV4 type (python and JSON input) ---------------------------------


@pytest.mark.parametrize("value", VALID_V4)
def test_type_accepts_valid_v4(value: str) -> None:
    assert str(UUID_TA.validate_python(value)) == value
    assert str(UUID_TA.validate_json(json.dumps(value))) == value


@pytest.mark.parametrize("value", INVALID.values(), ids=INVALID.keys())
def test_type_rejects_invalid(value: str) -> None:
    with pytest.raises(ValidationError):
        UUID_TA.validate_python(value)
    with pytest.raises(ValidationError):
        UUID_TA.validate_json(json.dumps(value))


def test_type_round_trips_to_canonical_string() -> None:
    assert UUID_TA.dump_json(UUID_TA.validate_python(VALID)) == json.dumps(VALID).encode()


def test_python_uuid_objects_still_accepted_only_if_v4() -> None:
    """Unchanged behaviour: in-process uuid.UUID values are left to pydantic's UUID4."""
    assert str(UUID_TA.validate_python(uuid.UUID(VALID))) == VALID
    with pytest.raises(ValidationError):
        UUID_TA.validate_python(uuid.UUID("66f67171-8704-1437-9b92-de4f9b4715af"))


@pytest.mark.parametrize("value", [None, 123, 1.5, ["x"], {"a": 1}])
def test_type_rejects_non_uuid_types(value: object) -> None:
    with pytest.raises(ValidationError):
        UUID_TA.validate_python(value)


# ---- every Red-internal call site ------------------------------------------------------

POC_ID_FIELDS = ["poc_id", "finding_id", "asset_id", "exercise_run_id"]


@pytest.mark.parametrize("field", POC_ID_FIELDS)
@pytest.mark.parametrize("bad", [VALID + "\n", " " + VALID, VALID.upper()])
def test_poc_id_fields_reject_non_canonical(fixture_doc, field: str, bad: str) -> None:
    doc = fixture_doc("poc_chain_idor")
    doc[field] = bad
    with pytest.raises(ValidationError):
        PocReplay.model_validate(doc)


@pytest.mark.parametrize("bad", [VALID + "\n", " " + VALID, VALID.upper()])
def test_asm_exercise_run_id_rejects_non_canonical(fixture_doc, bad: str) -> None:
    doc = fixture_doc("asm_sample")
    doc["exercise_run_id"] = bad
    with pytest.raises(ValidationError):
        AttackSurfaceMap.model_validate(doc)


@pytest.mark.parametrize(
    "name", ["poc_chain_idor", "poc_reflected_xss", "poc_unverified_candidate", "asm_sample"]
)
def test_existing_fixtures_still_validate(fixture_doc, name: str) -> None:
    if name.startswith("asm"):
        model = AttackSurfaceMap
    else:  # the unverified candidate is Red-internal (A1)
        model = PocCandidate if "unverified" in name else PocReplay
    model.model_validate(fixture_doc(name))


def test_id_assignment_is_also_strict(fixture_doc) -> None:
    poc = PocReplay.model_validate(fixture_doc("poc_chain_idor"))
    with pytest.raises(ValidationError):
        poc.finding_id = VALID + "\n"  # validate_assignment=True on ContractModel


# ---- models and the API-02 correlation context agree exactly ---------------------------


@pytest.mark.parametrize("value", [*VALID_V4, *INVALID.values()])
def test_models_and_correlation_context_agree(value: str) -> None:
    try:
        UUID_TA.validate_python(value)
        model_ok = True
    except ValidationError:
        model_ok = False
    try:
        CorrelationContext(value)
        corr_ok = True
    except CorrelationError:
        corr_ok = False
    assert model_ok == corr_ok


def test_shared_pattern_text_is_unchanged() -> None:
    """The pattern mirrors the shared JSON Schemas; only the matching call changed."""
    assert UUID4_PATTERN == (
        r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
    )
