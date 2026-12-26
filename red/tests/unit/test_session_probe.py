"""ADR-005 s6: session fixation / hijacking probe. Offline: synthetic login responses, no
real HTTP -- the proof is entirely in the recorded Set-Cookie header."""

from __future__ import annotations

import pytest

from red_team.models.poc import EvidenceType, Verifier
from red_team.verification.probes import EvidenceProbe, Observation, ResponseView
from red_team.verification.session_probe import SessionCheckProbe


def view(headers: dict[str, str]) -> ResponseView:
    return ResponseView(
        step_id="s1",
        method="POST",
        url="http://juice-shop.lab:3000/rest/user/login",
        status=200,
        body=b'{"authentication": {"token": "t"}}',
        elapsed_ms=12.0,
        headers=headers,
    )


def test_the_probe_is_an_evidence_probe_for_session_check() -> None:
    probe = SessionCheckProbe("connect.sid", "fixation-plant-lab00001")
    assert isinstance(probe, EvidenceProbe)
    assert probe.verifier is Verifier.SESSION_CHECK


def test_needs_a_name_and_value() -> None:
    with pytest.raises(ValueError, match="planted cookie"):
        SessionCheckProbe("", "fixation-plant-lab00001")
    with pytest.raises(ValueError, match="planted cookie"):
        SessionCheckProbe("connect.sid", "")


def test_no_set_cookie_at_all_is_observed() -> None:
    probe = SessionCheckProbe("connect.sid", "fixation-plant-lab00001")
    assert probe.observe(EvidenceType.SESSION_FIXATION, view({})) is Observation.OBSERVED


def test_set_cookie_echoing_the_planted_value_is_observed() -> None:
    probe = SessionCheckProbe("connect.sid", "fixation-plant-lab00001")
    headers = {"set-cookie": "connect.sid=fixation-plant-lab00001; HttpOnly; Path=/"}
    assert probe.observe(EvidenceType.SESSION_FIXATION, view(headers)) is Observation.OBSERVED


def test_set_cookie_with_a_fresh_value_is_not_observed() -> None:
    probe = SessionCheckProbe("connect.sid", "fixation-plant-lab00001")
    headers = {"set-cookie": "connect.sid=rotated-7f3a9c; HttpOnly; Path=/"}
    assert (
        probe.observe(EvidenceType.SESSION_FIXATION, view(headers)) is Observation.NOT_OBSERVED
    )


def test_set_cookie_for_a_different_name_is_observed() -> None:
    probe = SessionCheckProbe("connect.sid", "fixation-plant-lab00001")
    headers = {"set-cookie": "other=1; Path=/"}
    assert probe.observe(EvidenceType.SESSION_FIXATION, view(headers)) is Observation.OBSERVED


@pytest.mark.parametrize(
    "evidence",
    [
        EvidenceType.DOM_EXECUTION,
        EvidenceType.OOB_CALLBACK,
        EvidenceType.TIMING_DIFF,
        EvidenceType.BOOLEAN_DIFF,
        EvidenceType.CROSS_ACCOUNT,
    ],
)
def test_other_evidence_types_are_not_this_probes_job(evidence) -> None:
    probe = SessionCheckProbe("connect.sid", "fixation-plant-lab00001")
    assert probe.observe(evidence, view({})) is Observation.UNAVAILABLE
