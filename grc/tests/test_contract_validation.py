"""Finding and incident contract validation, without the web framework."""

import copy

import pytest
from pydantic import ValidationError

from app.core.exceptions import APIError
from app.modules.gateway.validation import validate_finding, validate_incident
from app.schemas.finding import FindingIn
from app.schemas.incident import IncidentIn
from tests import factories


def _finding_error(payload: dict) -> APIError:
    with pytest.raises(APIError) as info:
        validate_finding(FindingIn.model_validate(payload))
    return info.value


def test_valid_finding_passes() -> None:
    validate_finding(FindingIn.model_validate(factories.finding()))


def test_unverified_finding_fails_schema() -> None:
    payload = factories.finding()
    payload["verified"] = False
    with pytest.raises(ValidationError) as info:
        FindingIn.model_validate(payload)
    assert info.value.errors()[0]["loc"] == ("verified",)


def test_string_true_is_not_verified() -> None:
    payload = factories.finding()
    payload["verified"] = "true"  # strict mode: no coercion
    with pytest.raises(ValidationError):
        FindingIn.model_validate(payload)


def test_unknown_field_rejected() -> None:
    payload = factories.finding()
    payload["severity"] = "high"  # GRC derives severity; Red must not send it
    with pytest.raises(ValidationError):
        FindingIn.model_validate(payload)


@pytest.mark.parametrize(
    "bad_id",
    ["not-a-uuid", "545E9415-E369-4D17-97CC-6B0E4CE085F5", "545e9415-e369-1d17-97cc-6b0e4ce085f5"],
)
def test_ids_must_be_lowercase_uuid4(bad_id: str) -> None:
    payload = factories.finding()
    payload["finding_id"] = bad_id
    with pytest.raises(ValidationError):
        FindingIn.model_validate(payload)


def test_cvss_score_must_match_vector() -> None:
    payload = factories.finding()
    payload["cvss_score"] = 7.5
    payload["poc"]["vulnerability"]["cvss_score"] = 7.5
    error = _finding_error(payload)
    assert error.field == "/cvss_score"


def test_cvss_score_out_of_range() -> None:
    payload = factories.finding()
    payload["cvss_score"] = 11.0
    with pytest.raises(ValidationError):
        FindingIn.model_validate(payload)


def test_poc_ids_must_match() -> None:
    payload = factories.finding()
    payload["poc"]["asset_id"] = factories.WIKI
    assert _finding_error(payload).field == "/poc/asset_id"


def test_poc_must_be_verified() -> None:
    payload = factories.finding()
    payload["poc"]["replay"]["status"] = "unverified"
    error = _finding_error(payload)
    assert error.code == "not_verified"


def test_evidence_must_equal_poc_evidence() -> None:
    payload = factories.finding()
    payload["evidence"]["detail"] = "something else"
    assert _finding_error(payload).field == "/evidence"


def test_live_secret_in_authorization_header_rejected() -> None:
    payload = factories.finding()
    payload["poc"]["steps"][1]["headers"]["Authorization"] = "Bearer eyJhbGciOiJIUzI1NiJ9.x.y"
    assert _finding_error(payload).field == "/poc/steps/1/headers/Authorization"


def test_placeholder_needs_dependency() -> None:
    payload = factories.finding()
    payload["poc"]["steps"][1]["depends_on"] = []
    assert _finding_error(payload).field == "/poc/steps/1/depends_on"


def test_chain_steps_contiguous_and_reference_poc_steps() -> None:
    payload = factories.finding()
    payload["chain_steps"][1]["order"] = 3
    assert _finding_error(payload).field == "/chain_steps"
    payload = factories.finding()
    payload["chain_steps"][1]["poc_step_id"] = "s7"
    assert _finding_error(payload).field == "/chain_steps/1/poc_step_id"


def test_sarif_structure() -> None:
    payload = factories.finding()
    payload["sarif"]["version"] = "2.0.0"
    assert _finding_error(payload).field == "/sarif/version"
    payload = factories.finding()
    payload["sarif"]["runs"][0]["results"][0]["ruleId"] = "CWE-89"
    assert _finding_error(payload).field == "/sarif/runs/0/results/0/ruleId"
    payload = factories.finding()
    payload["sarif"]["runs"].append(copy.deepcopy(payload["sarif"]["runs"][0]))
    assert _finding_error(payload).field == "/sarif/runs"


def test_bad_timestamp_rejected() -> None:
    payload = factories.finding()
    payload["detected_at"] = "2026-13-14T09:04:00Z"
    with pytest.raises(ValidationError):
        FindingIn.model_validate(payload)
    payload["detected_at"] = "2026-12-14 09:04:00"
    with pytest.raises(ValidationError):
        FindingIn.model_validate(payload)


# ------------------------------------------------------------------ incidents


def test_valid_incident_passes() -> None:
    validate_incident(IncidentIn.model_validate(factories.incident()))


def test_mtt_must_match_timestamps() -> None:
    payload = factories.incident()
    payload["mttd_sec"] = 500
    with pytest.raises(APIError) as info:
        validate_incident(IncidentIn.model_validate(payload))
    assert info.value.field == "/mttd_sec"


def test_mtt_within_one_second_is_fine() -> None:
    payload = factories.incident()
    payload["mttd_sec"] = 91
    validate_incident(IncidentIn.model_validate(payload))


def test_patched_retest_needs_passed_control_check() -> None:
    payload = factories.incident()
    payload["poc_retests"] = [
        {
            "poc_id": factories.new_id(),
            "finding_id": factories.new_id(),
            "result": "patched",
            "control_check": "failed",
            "retested_at": "2026-12-14T09:06:00Z",
        }
    ]
    with pytest.raises(APIError) as info:
        validate_incident(IncidentIn.model_validate(payload))
    assert info.value.field == "/poc_retests/0/control_check"


def test_contained_before_detected_rejected() -> None:
    payload = factories.incident()
    payload["contained_at"] = "2026-12-14T09:00:30Z"
    payload["mttc_sec"] = None
    with pytest.raises(APIError):
        validate_incident(IncidentIn.model_validate(payload))


def test_optional_fields_must_be_present_as_null() -> None:
    payload = factories.incident()
    del payload["resolved_at"]
    with pytest.raises(ValidationError):
        IncidentIn.model_validate(payload)
