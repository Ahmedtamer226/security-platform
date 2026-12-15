"""M04-02 timing / statistics probe (blind, time-based SQLi).

The ``evidence_observed`` answer for a ``timing_diff`` PoC: was the injected step
*statistically* slower than the endpoint's benign baseline? This is the
:class:`~red_team.verification.probes.EvidenceProbe` whose verifier is ``response_diff``.

A time-based blind SQLi makes the backend sleep when a condition holds. One reading proves
nothing (networks jitter), so the probe compares the replayed step's ``elapsed_ms`` against
a baseline of benign timings for the same endpoint and asks whether the step is both
**absolutely** slower (by ``min_delay_ms``) and a **statistical** outlier (``z_threshold``
standard deviations above the baseline mean). Requiring both guards against a slow-but-noisy
endpoint producing a false positive.

* **offline-testable** - the baseline comes from an injected :class:`TimingSampler`, and the
  decision is the pure :func:`is_timing_outlier`. The unit tests pass synthetic baselines;
  the live sampler (which issues the benign requests through the scope-guarded client)
  waits for the Docker + lab run.
* **safe three-valued result** - no baseline, too few samples, a sampler error, or a non-
  timing evidence type yields ``UNAVAILABLE``, never a guessed verdict.
"""

from __future__ import annotations

import logging
import statistics
from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from red_team.models.poc import EvidenceType, Verifier
from red_team.verification.probes import Observation, ResponseView

log = logging.getLogger(__name__)

DEFAULT_Z_THRESHOLD = 4.0
DEFAULT_MIN_DELAY_MS = 1000.0
DEFAULT_MIN_SAMPLES = 3


@runtime_checkable
class TimingSampler(Protocol):
    """Supplies benign ``elapsed_ms`` samples for the endpoint a step hit."""

    def baseline(self, response: ResponseView) -> Sequence[float] | None: ...


def is_timing_outlier(
    observed_ms: float,
    baseline_ms: Sequence[float],
    *,
    z_threshold: float = DEFAULT_Z_THRESHOLD,
    min_delay_ms: float = DEFAULT_MIN_DELAY_MS,
) -> bool:
    """True when ``observed_ms`` is both ``min_delay_ms`` slower than the baseline mean and a
    ``z_threshold``-sigma outlier above it. Needs at least two baseline samples."""
    if len(baseline_ms) < 2:
        raise ValueError("need at least two baseline samples")
    mean = statistics.fmean(baseline_ms)
    delta = observed_ms - mean
    if delta < min_delay_ms:
        return False
    sd = statistics.pstdev(baseline_ms)
    if sd == 0.0:
        return True  # a steady baseline plus a delay this large is a clear outlier
    return (delta / sd) >= z_threshold


class ResponseDiffProbe:
    """Timing / statistics probe (module docstring)."""

    verifier: Verifier | None = Verifier.RESPONSE_DIFF

    def __init__(
        self,
        sampler: TimingSampler,
        *,
        z_threshold: float = DEFAULT_Z_THRESHOLD,
        min_delay_ms: float = DEFAULT_MIN_DELAY_MS,
        min_samples: int = DEFAULT_MIN_SAMPLES,
    ) -> None:
        if not isinstance(sampler, TimingSampler):
            raise TypeError("ResponseDiffProbe needs a TimingSampler (baseline(response))")
        if min_samples < 2:
            raise ValueError("min_samples must be at least 2 (a stddev needs two points)")
        self._sampler = sampler
        self._z_threshold = z_threshold
        self._min_delay_ms = min_delay_ms
        self._min_samples = min_samples

    def observe(self, evidence_type: EvidenceType, response: ResponseView) -> Observation:
        if evidence_type is not EvidenceType.TIMING_DIFF:
            return Observation.UNAVAILABLE
        try:
            baseline = self._sampler.baseline(response)
        except Exception:
            log.debug("timing_probe sampler failed; reporting unavailable")
            return Observation.UNAVAILABLE
        if baseline is None or len(baseline) < self._min_samples:
            log.debug("timing_probe has no sufficient baseline; reporting unavailable")
            return Observation.UNAVAILABLE
        outlier = is_timing_outlier(
            response.elapsed_ms,
            baseline,
            z_threshold=self._z_threshold,
            min_delay_ms=self._min_delay_ms,
        )
        return Observation.OBSERVED if outlier else Observation.NOT_OBSERVED
