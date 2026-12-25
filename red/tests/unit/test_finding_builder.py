"""M04-04 Finding builder: verified PocReplay / chain -> Finding v1.0. Offline.

The builder only ever takes a PocReplay (the type that exists after the R1 gate), so an
unverified candidate - or a chain with any unfired link - can never become a Finding.
Everything reported is derived in code from the PoC: CWE/MITRE/CVSS from the vulnerability,
STRIDE from the CWE table, SARIF from the builder. The findings go through the real
export_guard to the queued bytes.
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime

import pytest

from red_team.models.finding import Finding, StrideCategory
from red_team.models.poc import PocReplay
from red_team.reporting.export_guard import check_before_send, prepare_for_queue
from red_team.reporting.finding_builder import CWE_STRIDE, build_finding
from red_team.reporting.secrets import SecretStore
from red_team.verification import promote
from tests.conftest import FIXTURE_DIR, load_json
from tests.unit.test_orchestrator_chain_planner import ChainLab, compose
from tests.unit.test_replay_engine import as_candidate, run

SAMPLE = FIXTURE_DIR / "findings_sample.json"


def sample_poc() -> PocReplay:
    return PocReplay.model_validate(load_json(SAMPLE)["poc"])


# ---- the happy path from a single verified PoC --------------------------------------------


def test_builds_a_valid_finding_from_a_verified_poc() -> None:
    poc = sample_poc()
    finding = build_finding(poc)
    assert isinstance(finding, Finding)
    assert finding.verified is True
    # IDs and vulnerability values are copied from the PoC, not re-derived or invented
    assert finding.finding_id == poc.finding_id
    assert finding.asset_id == poc.asset_id
    assert finding.exercise_run_id == poc.exercise_run_id
    assert (finding.cwe, finding.mitre_attack_id) == (
        poc.vulnerability.cwe,
        poc.vulnerability.mitre_attack_id,
    )
    assert finding.cvss_vector == poc.vulnerability.cvss_vector
    assert finding.cvss_score == poc.vulnerability.cvss_score
    assert finding.evidence == poc.evidence
    assert finding.poc == poc


def test_title_defaults_to_the_vulnerability_name_and_can_be_overridden() -> None:
    poc = sample_poc()
    assert build_finding(poc).title == poc.vulnerability.name
    assert build_finding(poc, title="Custom lab finding title").title == "Custom lab finding title"


def test_stride_is_derived_from_the_cwe_table() -> None:
    finding = build_finding(sample_poc())  # CWE-639
    assert finding.stride == [
        StrideCategory.INFORMATION_DISCLOSURE,
        StrideCategory.ELEVATION_OF_PRIVILEGE,
    ]
    assert tuple(finding.stride) == CWE_STRIDE["CWE-639"]


def test_chain_steps_cover_every_poc_step_with_mitre_off_the_login_step() -> None:
    poc = sample_poc()
    finding = build_finding(poc)
    assert [s.poc_step_id for s in finding.chain_steps] == [s.step_id for s in poc.steps]
    assert [s.order for s in finding.chain_steps] == [1, 2]
    login = poc.auth.login_step
    for step in finding.chain_steps:
        if step.poc_step_id == login:
            assert step.mitre_attack_id is None
        else:
            assert step.mitre_attack_id == poc.vulnerability.mitre_attack_id


def test_an_empty_chain_is_refused() -> None:
    with pytest.raises(ValueError, match="chain is empty"):
        build_finding(sample_poc(), chain=[])


def test_detected_at_accepts_a_timestamp_string() -> None:
    finding = build_finding(sample_poc(), detected_at="2026-12-20T09:00:00Z")
    assert finding.detected_at == datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)


def test_sarif_is_built_for_the_finding() -> None:
    finding = build_finding(sample_poc())
    assert finding.sarif.result.rule_id == finding.cwe
    assert finding.sarif.result.message.text == finding.title


def test_detected_at_defaults_to_now_and_is_never_before_the_poc() -> None:
    poc = sample_poc()
    finding = build_finding(poc)
    assert finding.detected_at >= poc.created_at
    explicit = datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)
    assert build_finding(poc, detected_at=explicit).detected_at == explicit


# ---- unverified input is refused ----------------------------------------------------------


def test_an_unverified_candidate_is_refused() -> None:
    candidate = as_candidate(load_json(SAMPLE)["poc"])  # a PocCandidate, replay unverified
    with pytest.raises(TypeError, match="verified PocReplay"):
        build_finding(candidate)


def test_a_chained_candidate_before_verification_is_refused() -> None:
    with pytest.raises(TypeError, match="verified PocReplay"):
        build_finding(compose())  # a ChainedCandidate, not a PocReplay


def test_an_unmapped_cwe_raises_rather_than_guessing_stride() -> None:
    data = copy.deepcopy(load_json(SAMPLE)["poc"])
    data["vulnerability"]["cwe"] = "CWE-99999"
    poc = PocReplay.model_validate(data)
    with pytest.raises(ValueError, match="no STRIDE mapping for CWE-99999"):
        build_finding(poc)


def _poc_with_cwe(cwe: str) -> PocReplay:
    data = copy.deepcopy(load_json(SAMPLE)["poc"])
    data["vulnerability"]["cwe"] = cwe
    return PocReplay.model_validate(data)


def test_cwe_1427_prompt_injection_builds_a_finding() -> None:
    finding = build_finding(_poc_with_cwe("CWE-1427"))
    assert finding.cwe == "CWE-1427"


def test_cwe_1427_maps_to_tampering_and_information_disclosure() -> None:
    finding = build_finding(_poc_with_cwe("CWE-1427"))
    assert tuple(finding.stride) == CWE_STRIDE["CWE-1427"]
    assert tuple(finding.stride) == (
        StrideCategory.TAMPERING,
        StrideCategory.INFORMATION_DISCLOSURE,
    )


def test_cwe_1427_finding_serialises_through_the_export_guard() -> None:
    finding = build_finding(_poc_with_cwe("CWE-1427"))
    data = prepare_for_queue(finding, SecretStore())
    again = check_before_send(data)
    assert again.cwe == "CWE-1427" and tuple(again.stride) == CWE_STRIDE["CWE-1427"]
    assert finding.sarif.result.rule_id == "CWE-1427"  # D3: SARIF ruleId == cwe


def test_existing_cwe_mappings_are_unchanged() -> None:
    assert CWE_STRIDE["CWE-639"] == (
        StrideCategory.INFORMATION_DISCLOSURE,
        StrideCategory.ELEVATION_OF_PRIVILEGE,
    )
    assert len(CWE_STRIDE) == 14  # 13 existing + the one new entry, nothing removed


# ---- a real verified chain -> Finding, and a broken chain -> no Finding --------------------


def test_builds_a_chained_finding_from_a_verified_chain(guard) -> None:
    composed = compose()
    outcome = run(composed.candidate, guard, ChainLab())
    poc = promote(composed.candidate, outcome)
    finding = build_finding(poc, chain=composed.chain)
    assert finding.cwe == "CWE-640"  # the terminal (takeover) weakness
    # chain_steps are the interacting weaknesses, MITRE on the last (realising) node
    assert [(s.order, s.poc_step_id) for s in finding.chain_steps] == [(1, "s2"), (2, "s3")]
    assert finding.chain_steps[0].mitre_attack_id is None
    assert finding.chain_steps[-1].mitre_attack_id == poc.vulnerability.mitre_attack_id


def test_a_chain_with_an_unfired_link_never_becomes_a_finding(guard) -> None:
    composed = compose()
    outcome = run(composed.candidate, guard, ChainLab(leak_fixed=True))  # the leak link dies
    assert outcome.result.value != "vulnerable"  # so there is no PocReplay to build from
    with pytest.raises(TypeError, match="verified PocReplay"):
        build_finding(composed.candidate, chain=composed.chain)


# ---- the finding goes through the real export guard to the queued bytes -------------------


def test_the_finding_serialises_through_the_export_guard() -> None:
    finding = build_finding(sample_poc())
    data = prepare_for_queue(finding, SecretStore())
    assert isinstance(data, bytes) and data
    again = check_before_send(data)  # re-validates the queued bytes
    assert again.finding_id == finding.finding_id
