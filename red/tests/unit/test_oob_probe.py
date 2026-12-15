"""M04-02 OOB callback probe (blind SSRF). Offline: an in-memory listener stands in for the
live OOB server. Also proves it drives the R1 gate as an oob_listener evidence source."""

from __future__ import annotations

from typing import Any

import pytest

from red_team.models.poc import EvidenceType, PocReplay, ReplayResult, Verifier
from red_team.verification import promote
from red_team.verification.oob_probe import (
    DEFAULT_OOB_HOST,
    InMemoryOobListener,
    OobCallbackProbe,
    OobListener,
)
from red_team.verification.probes import EvidenceProbe, Observation, ResponseView
from tests.unit.test_replay_engine import ReplayLab, as_candidate, doc, run

CB_LABEL = "abc123def456"
SSRF_URL = f"http://juice-shop.lab:3000/search?q=x&cb=http://{CB_LABEL}.oob-listener.lab:8080/"


def view(url: str = SSRF_URL) -> ResponseView:
    return ResponseView(step_id="s2", method="GET", url=url, status=200, body=b"{}", elapsed_ms=3.0)


class RaisingListener:
    def seen(self, token: str) -> bool:
        raise RuntimeError("listener down")


# ---- construction -------------------------------------------------------------------------


def test_the_probe_needs_a_listener() -> None:
    with pytest.raises(TypeError, match="OobListener"):
        OobCallbackProbe(object())  # type: ignore[arg-type]


def test_the_probe_is_an_evidence_probe_for_the_oob_listener() -> None:
    probe = OobCallbackProbe(InMemoryOobListener())
    assert isinstance(probe, EvidenceProbe)
    assert probe.verifier is Verifier.OOB_LISTENER


def test_the_in_memory_listener_records_and_reports() -> None:
    listener = InMemoryOobListener()
    assert isinstance(listener, OobListener)
    assert listener.seen(CB_LABEL) is False
    listener.record(CB_LABEL)
    assert listener.seen(CB_LABEL) is True


# ---- observe decision logic ---------------------------------------------------------------


def test_a_recorded_callback_is_observed() -> None:
    listener = InMemoryOobListener()
    listener.record(CB_LABEL)
    assert OobCallbackProbe(listener).observe(EvidenceType.OOB_CALLBACK, view()) is (
        Observation.OBSERVED
    )


def test_a_token_never_seen_is_not_observed() -> None:
    assert (
        OobCallbackProbe(InMemoryOobListener()).observe(EvidenceType.OOB_CALLBACK, view())
        is Observation.NOT_OBSERVED
    )


def test_a_url_without_an_oob_token_is_unavailable() -> None:
    listener = InMemoryOobListener()
    listener.record(CB_LABEL)
    plain = view("http://juice-shop.lab:3000/search?q=x")
    assert OobCallbackProbe(listener).observe(EvidenceType.OOB_CALLBACK, plain) is (
        Observation.UNAVAILABLE
    )


def test_a_listener_failure_is_unavailable() -> None:
    assert OobCallbackProbe(RaisingListener()).observe(EvidenceType.OOB_CALLBACK, view()) is (
        Observation.UNAVAILABLE
    )


@pytest.mark.parametrize(
    "evidence",
    [
        EvidenceType.DOM_EXECUTION,
        EvidenceType.TIMING_DIFF,
        EvidenceType.CROSS_ACCOUNT,
        EvidenceType.STATE_CHANGE,
        EvidenceType.PROMPT_LEAK,
    ],
)
def test_other_evidence_types_are_not_this_probes_job(evidence) -> None:
    listener = InMemoryOobListener()
    listener.record(CB_LABEL)
    assert OobCallbackProbe(listener).observe(evidence, view()) is Observation.UNAVAILABLE


def test_a_path_style_token_is_recognised() -> None:
    listener = InMemoryOobListener()
    listener.record("zzzz9999yyyy")
    url = "http://juice-shop.lab:3000/fetch?u=http://oob-listener.lab:8080/zzzz9999yyyy"
    assert OobCallbackProbe(listener).observe(EvidenceType.OOB_CALLBACK, view(url)) is (
        Observation.OBSERVED
    )


def test_only_tokens_under_the_configured_oob_host_match() -> None:
    listener = InMemoryOobListener()
    listener.record(CB_LABEL)
    elsewhere = view(f"http://juice-shop.lab:3000/x?cb=http://{CB_LABEL}.evil.example/")
    assert OobCallbackProbe(listener).observe(EvidenceType.OOB_CALLBACK, elsewhere) is (
        Observation.UNAVAILABLE
    )
    assert DEFAULT_OOB_HOST == "oob-listener.lab"


def test_a_custom_oob_host_can_be_configured() -> None:
    listener = InMemoryOobListener()
    listener.record(CB_LABEL)
    probe = OobCallbackProbe(listener, oob_host="callback.internal")
    url = view(f"http://juice-shop.lab:3000/x?cb=http://{CB_LABEL}.callback.internal/")
    assert probe.observe(EvidenceType.OOB_CALLBACK, url) is Observation.OBSERVED


# ---- it drives the R1 gate just like any evidence probe -----------------------------------


def oob_candidate() -> Any:
    data = doc("poc_reflected_xss")
    data["evidence"]["type"] = "oob_callback"
    data["evidence"]["detail"] = "synthetic fixture: target fetched the OOB listener URL"
    for step in data["steps"]:
        if step["step_id"] == "s2":
            step["url"] = SSRF_URL
    return as_candidate(data)


def test_a_blind_ssrf_candidate_verifies_when_the_callback_was_seen(guard) -> None:
    listener = InMemoryOobListener()
    listener.record(CB_LABEL)
    candidate = oob_candidate()
    outcome = run(candidate, guard, ReplayLab(), probe=OobCallbackProbe(listener))
    assert outcome.result is ReplayResult.VULNERABLE
    assert outcome.evidence_verifier is Verifier.OOB_LISTENER
    promoted = promote(candidate, outcome)
    assert isinstance(promoted, PocReplay) and promoted.replay.verifier is Verifier.OOB_LISTENER


def test_a_blind_ssrf_candidate_is_inconclusive_with_no_callback(guard) -> None:
    candidate = oob_candidate()
    outcome = run(candidate, guard, ReplayLab(), probe=OobCallbackProbe(InMemoryOobListener()))
    assert outcome.result is not ReplayResult.VULNERABLE
