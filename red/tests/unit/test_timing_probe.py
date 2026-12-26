"""M04-02 timing / statistics probe (blind time-based SQLi) and ADR-005 s5's content-diff
sibling (boolean-based blind SQLi). Offline: synthetic baselines through a fake sampler,
and the pure outlier test. The live baseline sampling (benign requests through the scoped
client) waits for the Docker + lab run."""

from __future__ import annotations

from collections.abc import Sequence

import pytest

from red_team.models.poc import EvidenceType, Verifier
from red_team.verification.probes import EvidenceProbe, Observation, ResponseView
from red_team.verification.timing_probe import (
    ContentSampler,
    ResponseDiffProbe,
    TimingSampler,
    is_timing_outlier,
)

BASELINE = [95.0, 102.0, 98.0, 101.0, 104.0]  # a quiet endpoint ~100 ms


class FakeSampler:
    def __init__(self, baseline: Sequence[float] | None, *, raises: bool = False) -> None:
        self.baseline_value = baseline
        self.raises = raises

    def baseline(self, response: ResponseView) -> Sequence[float] | None:
        if self.raises:
            raise RuntimeError("sampler failed")
        return self.baseline_value


def view(elapsed_ms: float) -> ResponseView:
    return ResponseView(step_id="s2", method="GET", url="http://juice-shop.lab:3000/search",
                        status=200, body=b"{}", elapsed_ms=elapsed_ms)  # fmt: skip


# ---- the pure outlier test ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("observed", "baseline", "expected"),
    [
        (5100.0, BASELINE, True),  # a ~5 s SLEEP: huge, far outside the noise
        (150.0, BASELINE, False),  # 50 ms slower: below the absolute floor
        (1200.0, BASELINE, True),  # ~1.1 s slower and many sigma out
        (5000.0, [80.0, 90.0, 5000.0, 95.0, 100.0], False),  # noisy baseline: not significant
        (3000.0, [100.0, 100.0], True),  # zero-variance baseline plus a big delay
    ],
)
def test_is_timing_outlier(observed, baseline, expected) -> None:
    assert is_timing_outlier(observed, baseline) is expected


def test_outlier_needs_two_baseline_samples() -> None:
    with pytest.raises(ValueError, match="two baseline samples"):
        is_timing_outlier(5000.0, [100.0])


def test_thresholds_are_configurable() -> None:
    # a 300 ms delay counts only once the absolute floor is lowered to match
    assert is_timing_outlier(400.0, BASELINE, min_delay_ms=200.0, z_threshold=2.0) is True
    assert is_timing_outlier(400.0, BASELINE, min_delay_ms=1000.0) is False


# ---- construction -------------------------------------------------------------------------


def test_the_probe_needs_a_sampler() -> None:
    with pytest.raises(TypeError, match="TimingSampler"):
        ResponseDiffProbe(object())  # type: ignore[arg-type]


def test_min_samples_must_allow_a_stddev() -> None:
    with pytest.raises(ValueError, match="min_samples"):
        ResponseDiffProbe(FakeSampler(BASELINE), min_samples=1)


def test_the_probe_is_an_evidence_probe_for_response_diff() -> None:
    probe = ResponseDiffProbe(FakeSampler(BASELINE))
    assert isinstance(probe, EvidenceProbe)
    assert probe.verifier is Verifier.RESPONSE_DIFF
    assert isinstance(FakeSampler(BASELINE), TimingSampler)


# ---- observe decision logic ---------------------------------------------------------------


def test_a_significant_delay_is_observed() -> None:
    probe = ResponseDiffProbe(FakeSampler(BASELINE))
    assert probe.observe(EvidenceType.TIMING_DIFF, view(5100.0)) is Observation.OBSERVED


def test_a_normal_response_is_not_observed() -> None:
    probe = ResponseDiffProbe(FakeSampler(BASELINE))
    assert probe.observe(EvidenceType.TIMING_DIFF, view(103.0)) is Observation.NOT_OBSERVED


@pytest.mark.parametrize(
    "evidence",
    [
        EvidenceType.DOM_EXECUTION,
        EvidenceType.OOB_CALLBACK,
        EvidenceType.CROSS_ACCOUNT,
        EvidenceType.STATE_CHANGE,
        EvidenceType.PROMPT_LEAK,
    ],
)
def test_other_evidence_types_are_not_this_probes_job(evidence) -> None:
    probe = ResponseDiffProbe(FakeSampler(BASELINE))
    assert probe.observe(evidence, view(5100.0)) is Observation.UNAVAILABLE


def test_no_baseline_is_unavailable() -> None:
    probe = ResponseDiffProbe(FakeSampler(None))
    assert probe.observe(EvidenceType.TIMING_DIFF, view(5100.0)) is Observation.UNAVAILABLE


def test_too_few_baseline_samples_is_unavailable() -> None:
    probe = ResponseDiffProbe(FakeSampler([100.0, 101.0]), min_samples=3)
    assert probe.observe(EvidenceType.TIMING_DIFF, view(5100.0)) is Observation.UNAVAILABLE


def test_a_sampler_failure_is_unavailable() -> None:
    probe = ResponseDiffProbe(FakeSampler(BASELINE, raises=True))
    assert probe.observe(EvidenceType.TIMING_DIFF, view(5100.0)) is Observation.UNAVAILABLE


# ---- content-diff (ADR-005 s5, boolean_diff) ----------------------------------------------


class FakeContentSampler:
    def __init__(self, baseline: bytes | None, *, raises: bool = False) -> None:
        self.baseline_value = baseline
        self.raises = raises

    def baseline(self, response: ResponseView) -> bytes | None:
        if self.raises:
            raise RuntimeError("content sampler failed")
        return self.baseline_value


def test_the_probe_needs_a_sampler_or_a_content_sampler() -> None:
    with pytest.raises(TypeError, match="sampler, a content_sampler, or both"):
        ResponseDiffProbe()


def test_a_content_sampler_alone_is_enough() -> None:
    probe = ResponseDiffProbe(content_sampler=FakeContentSampler(b"benign"))
    assert isinstance(probe, EvidenceProbe)
    assert isinstance(FakeContentSampler(b"benign"), ContentSampler)


def test_a_matching_body_is_not_observed() -> None:
    probe = ResponseDiffProbe(content_sampler=FakeContentSampler(b"item: widget #1"))
    r = view(5.0)
    r = ResponseView(r.step_id, r.method, r.url, r.status, b"item: widget #1", r.elapsed_ms)
    assert probe.observe(EvidenceType.BOOLEAN_DIFF, r) is Observation.NOT_OBSERVED


def test_a_diverging_body_is_observed() -> None:
    probe = ResponseDiffProbe(content_sampler=FakeContentSampler(b"item: widget #1"))
    r = view(5.0)
    r = ResponseView(r.step_id, r.method, r.url, r.status, b"no item found", r.elapsed_ms)
    assert probe.observe(EvidenceType.BOOLEAN_DIFF, r) is Observation.OBSERVED


def test_boolean_diff_with_no_content_sampler_is_unavailable() -> None:
    probe = ResponseDiffProbe(FakeSampler(BASELINE))  # timing-only, no content_sampler
    assert probe.observe(EvidenceType.BOOLEAN_DIFF, view(5.0)) is Observation.UNAVAILABLE


def test_boolean_diff_with_no_baseline_is_unavailable() -> None:
    probe = ResponseDiffProbe(content_sampler=FakeContentSampler(None))
    assert probe.observe(EvidenceType.BOOLEAN_DIFF, view(5.0)) is Observation.UNAVAILABLE


def test_boolean_diff_sampler_failure_is_unavailable() -> None:
    probe = ResponseDiffProbe(content_sampler=FakeContentSampler(b"x", raises=True))
    assert probe.observe(EvidenceType.BOOLEAN_DIFF, view(5.0)) is Observation.UNAVAILABLE


def test_timing_diff_still_works_when_both_samplers_are_given() -> None:
    probe = ResponseDiffProbe(FakeSampler(BASELINE), content_sampler=FakeContentSampler(b"x"))
    assert probe.observe(EvidenceType.TIMING_DIFF, view(5100.0)) is Observation.OBSERVED
    r = view(5.0)
    r = ResponseView(r.step_id, r.method, r.url, r.status, b"x", r.elapsed_ms)
    assert probe.observe(EvidenceType.BOOLEAN_DIFF, r) is Observation.NOT_OBSERVED
