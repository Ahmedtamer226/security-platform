"""M04-02 Playwright DOM-execution probe. Offline: a fake runner stands in for the browser
(the live browser run waits for Docker + lab authorization). Also proves the probe is a
drop-in evidence source for the R1 replay/promote gate."""

from __future__ import annotations

from typing import Any

import pytest

from red_team.models.poc import EvidenceType, PocReplay, ReplayResult, Verifier
from red_team.verification import promote
from red_team.verification.browser_probe import (
    DEFAULT_SENTINEL,
    BrowserRunner,
    PlaywrightBrowserRunner,
    PlaywrightDomProbe,
)
from red_team.verification.probes import EvidenceProbe, Observation, ResponseView
from tests.unit.test_replay_engine import ReplayLab, as_candidate, doc, run

IN_SCOPE = "http://juice-shop.lab:3000/search?q=PAYLOAD"
OUT_OF_SCOPE = "http://public.example/search"


class FakeRunner:
    """Stands in for the headless browser. Records calls; returns or raises as configured."""

    def __init__(self, result: bool = True, *, raises: bool = False) -> None:
        self.result = result
        self.raises = raises
        self.calls: list[dict[str, Any]] = []

    def detect_execution(self, html: str, *, base_url: str, sentinel: str, timeout_ms: int) -> bool:
        self.calls.append({"html": html, "base_url": base_url, "sentinel": sentinel,
                           "timeout_ms": timeout_ms})  # fmt: skip
        if self.raises:
            raise RuntimeError("browser crashed")
        return self.result


def view(url: str = IN_SCOPE, body: bytes = b"<p>reflected-marker</p>") -> ResponseView:
    return ResponseView(step_id="s2", method="GET", url=url, status=200, body=body, elapsed_ms=4.0)


# ---- construction -------------------------------------------------------------------------


def test_the_probe_needs_a_real_scope_guard() -> None:
    with pytest.raises(TypeError, match="ScopeGuard"):
        PlaywrightDomProbe(object())  # type: ignore[arg-type]


def test_the_probe_is_an_evidence_probe_for_playwright(guard) -> None:
    probe = PlaywrightDomProbe(guard, runner=FakeRunner())
    assert isinstance(probe, EvidenceProbe)
    assert probe.verifier is Verifier.PLAYWRIGHT


def test_the_default_runner_is_the_real_browser(guard) -> None:
    assert isinstance(PlaywrightDomProbe(guard)._runner, PlaywrightBrowserRunner)


# ---- observe decision logic ---------------------------------------------------------------


def test_script_execution_is_observed(guard) -> None:
    runner = FakeRunner(result=True)
    probe = PlaywrightDomProbe(guard, runner=runner)
    assert probe.observe(EvidenceType.DOM_EXECUTION, view()) is Observation.OBSERVED
    call = runner.calls[0]
    assert call["base_url"] == IN_SCOPE and call["sentinel"] == DEFAULT_SENTINEL
    assert "reflected-marker" in call["html"]


def test_no_execution_is_not_observed(guard) -> None:
    probe = PlaywrightDomProbe(guard, runner=FakeRunner(result=False))
    assert probe.observe(EvidenceType.DOM_EXECUTION, view()) is Observation.NOT_OBSERVED


def test_a_runner_failure_is_unavailable_never_a_guess(guard) -> None:
    probe = PlaywrightDomProbe(guard, runner=FakeRunner(raises=True))
    assert probe.observe(EvidenceType.DOM_EXECUTION, view()) is Observation.UNAVAILABLE


@pytest.mark.parametrize(
    "evidence",
    [
        EvidenceType.OOB_CALLBACK,
        EvidenceType.TIMING_DIFF,
        EvidenceType.CROSS_ACCOUNT,
        EvidenceType.STATE_CHANGE,
        EvidenceType.PROMPT_LEAK,
    ],
)
def test_other_evidence_types_are_not_this_probes_job(guard, evidence) -> None:
    runner = FakeRunner(result=True)
    probe = PlaywrightDomProbe(guard, runner=runner)
    assert probe.observe(evidence, view()) is Observation.UNAVAILABLE
    assert runner.calls == []  # the browser is never launched for them


def test_an_out_of_scope_response_is_refused_before_the_browser(guard) -> None:
    runner = FakeRunner(result=True)
    probe = PlaywrightDomProbe(guard, runner=runner)
    assert probe.observe(EvidenceType.DOM_EXECUTION, view(OUT_OF_SCOPE)) is Observation.UNAVAILABLE
    assert runner.calls == []  # scope guard stops it; nothing renders


def test_the_timeout_and_sentinel_are_passed_through(guard) -> None:
    runner = FakeRunner()
    probe = PlaywrightDomProbe(guard, runner=runner, sentinel="__probe__", timeout_ms=1234)
    probe.observe(EvidenceType.DOM_EXECUTION, view())
    assert runner.calls[0]["sentinel"] == "__probe__" and runner.calls[0]["timeout_ms"] == 1234


def test_a_non_utf8_body_is_decoded_leniently(guard) -> None:
    probe = PlaywrightDomProbe(guard, runner=FakeRunner())
    assert probe.observe(EvidenceType.DOM_EXECUTION, view(body=b"\xff\xfe bad")) is (
        Observation.OBSERVED
    )


def test_a_custom_runner_satisfies_the_protocol() -> None:
    assert isinstance(FakeRunner(), BrowserRunner)


# ---- it drives the R1 gate just like any evidence probe -----------------------------------


def test_the_xss_fixture_verifies_with_an_observing_dom_probe(guard) -> None:
    candidate = as_candidate(doc("poc_reflected_xss"))
    probe = PlaywrightDomProbe(guard, runner=FakeRunner(result=True))
    outcome = run(candidate, guard, ReplayLab(), probe=probe)
    assert outcome.result is ReplayResult.VULNERABLE
    assert outcome.evidence_verifier is Verifier.PLAYWRIGHT
    promoted = promote(candidate, outcome)
    assert isinstance(promoted, PocReplay) and promoted.replay.verifier is Verifier.PLAYWRIGHT


def test_the_xss_fixture_is_inconclusive_when_the_dom_probe_sees_nothing(guard) -> None:
    candidate = as_candidate(doc("poc_reflected_xss"))
    probe = PlaywrightDomProbe(guard, runner=FakeRunner(result=False))
    outcome = run(candidate, guard, ReplayLab(), probe=probe)
    # evidence_observed fails -> not a vulnerable verdict, so nothing is exported
    assert outcome.result is not ReplayResult.VULNERABLE
