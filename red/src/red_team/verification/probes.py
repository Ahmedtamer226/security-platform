"""Evidence probes: the only source of ``evidence_observed`` (R1 interface).

An assertion with subject ``evidence_observed`` asks whether out-of-band proof was
seen for a step: a DOM execution callback, an OOB hit, a statistical timing diff.
Only a probe can answer that, and every probe declares the one :class:`Verifier`
it is (``EVIDENCE_VERIFIER`` in :mod:`red_team.models.poc` says which verifier may
produce which evidence).

The answer is three-valued on purpose. ``UNAVAILABLE`` means "no proof either way"
and makes the replay ``inconclusive``. Treating it as "not observed" would turn a
missing browser into a false ``patched``, and treating it as "observed" would be a
hallucinated finding.

The default is :class:`NoEvidenceProbe`, which is always ``UNAVAILABLE``. The real
probes (headless browser, OOB listener, timing statistics) are later milestones.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol, runtime_checkable

from red_team.models.poc import EvidenceType, Verifier


class Observation(StrEnum):
    OBSERVED = "observed"
    NOT_OBSERVED = "not_observed"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class ResponseView:
    """What a probe may inspect for one replayed step. In-process only; never logged."""

    step_id: str
    method: str
    url: str
    status: int
    body: bytes = field(repr=False)
    elapsed_ms: float
    #: Lower-cased response header names (M02-02 session_fixation reads Set-Cookie).
    headers: dict[str, str] = field(default_factory=dict, repr=False)


@runtime_checkable
class EvidenceProbe(Protocol):
    """Answers ``evidence_observed`` for one step.

    ``verifier`` is ``None`` only for the default probe. An exception raised by
    :meth:`observe` is treated as ``UNAVAILABLE``.
    """

    @property
    def verifier(self) -> Verifier | None: ...

    def observe(self, evidence_type: EvidenceType, response: ResponseView) -> Observation: ...


class NoEvidenceProbe:
    """The safe default: there is no proof source, so every answer is ``UNAVAILABLE``."""

    verifier: Verifier | None = None

    def observe(self, evidence_type: EvidenceType, response: ResponseView) -> Observation:
        return Observation.UNAVAILABLE
