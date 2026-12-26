"""Promotion gate: the only path from an unverified candidate to a verified PoC (R1, M04-03).

``promote(candidate, outcome)`` returns a :class:`~red_team.models.poc.PocReplay` with
``replay.status = verified`` only when every condition holds:

1. ``candidate`` is a :class:`~red_team.models.poc.PocCandidate` and ``outcome`` a
   :class:`~red_team.verification.replay.ReplayOutcome`;
2. the outcome was issued by :func:`~red_team.verification.replay.replay` in this
   process, is unchanged, and has not promoted anything before
   (:func:`~red_team.verification.replay.is_issued`): a hand-built, copied,
   ``dataclasses.replace``-d or mutated outcome is refused (``outcome_not_issued``).
   This is an application-level invariant, not a cryptographic one;
3. the outcome belongs to this candidate: same ``poc_id`` and the same
   :func:`~red_team.verification.replay.poc_digest`, so an outcome from another PoC, or
   from a PoC edited after its replay, is refused;
4. the replay result is ``vulnerable`` with every success verdict ``HOLDS`` and every
   failure verdict ``FAILS`` (``contradictory_evidence`` otherwise), the control check
   ``passed``, and both ``auth_validated`` and ``target_reachable`` true;
5. the verifier is the one ``EVIDENCE_VERIFIER`` requires for the candidate's evidence
   type. For the out-of-band kinds in :data:`PROBE_EVIDENCE` (DOM execution, OOB
   callback, timing diff), a matching probe must have reported the evidence as
   OBSERVED during the replay; the response alone can never prove them. The other
   kinds (cross-account, state change, prompt leak) are proved by the PoC's own
   success assertions on the responses.

Then ``replay`` gets ``{status: verified, result: vulnerable, control_check: passed,
verified_at, verifier}``, ``control_check`` gets ``result: passed`` with
``auth_validated`` and ``target_reachable`` true, and ``created_at = verified_at``.
Everything else is copied unchanged. The result is built through full model
validation (``PocReplay.model_validate``, never ``model_construct``), so every
contract rule runs again.

Checks 4 and 5 repeat what :func:`replay` already guarantees for an issued outcome, so
a future bug in the engine still cannot verify a PoC on its own. An outcome is retired
when it promotes, so it promotes at most once. Failures raise :class:`PromotionError`
with a fixed code.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Final

from red_team.models.poc import (
    EVIDENCE_VERIFIER,
    CheckResult,
    EvidenceType,
    PocCandidate,
    PocReplay,
    ReplayResult,
)
from red_team.verification.assertions import Verdict
from red_team.verification.replay import ReplayOutcome, is_issued, poc_digest, retire

#: Evidence only an out-of-band probe can prove (M04-02: browser, OOB listener,
#: statistics; ADR-005 §5/§6: content-diff, session check -- same reasoning, neither
#: is provable from a single response's own fields).
PROBE_EVIDENCE: Final = frozenset(
    {
        EvidenceType.DOM_EXECUTION,
        EvidenceType.OOB_CALLBACK,
        EvidenceType.TIMING_DIFF,
        EvidenceType.BOOLEAN_DIFF,
        EvidenceType.SESSION_FIXATION,
    }
)


class PromotionError(ValueError):
    """The candidate may not become a verified PoC; ``code`` is fixed text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _utc_now() -> datetime:
    return datetime.now(UTC)


def promote(
    candidate: PocCandidate,
    outcome: ReplayOutcome,
    *,
    now: Callable[[], datetime] = _utc_now,
) -> PocReplay:
    """The verified PoC for ``candidate``, or :class:`PromotionError` (module docstring)."""
    if not isinstance(candidate, PocCandidate):
        raise TypeError("promote needs a PocCandidate")
    if not isinstance(outcome, ReplayOutcome):
        raise TypeError("promote needs a ReplayOutcome")
    if not is_issued(outcome):
        raise PromotionError("outcome_not_issued")
    if outcome.poc_id != str(candidate.poc_id) or outcome.poc_digest != poc_digest(candidate):
        raise PromotionError("outcome_mismatch")
    if outcome.result is not ReplayResult.VULNERABLE:
        raise PromotionError("not_vulnerable")
    if not outcome.success or any(v is not Verdict.HOLDS for v in outcome.success):
        raise PromotionError("not_vulnerable")
    if any(v is not Verdict.FAILS for v in outcome.failure):
        raise PromotionError("contradictory_evidence")
    if not (
        outcome.control_check is CheckResult.PASSED
        and outcome.auth_validated
        and outcome.target_reachable
    ):
        raise PromotionError("control_check_failed")
    required = EVIDENCE_VERIFIER[candidate.evidence.type]
    if candidate.evidence.type in PROBE_EVIDENCE:
        if outcome.evidence_verifier is not required:
            raise PromotionError("evidence_not_observed")
    elif outcome.evidence_verifier is not None and outcome.evidence_verifier is not required:
        raise PromotionError("verifier_mismatch")

    stamp = now().astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = candidate.model_dump(mode="json")
    data["control_check"].update(result="passed", auth_validated=True, target_reachable=True)
    data["replay"] = {
        "status": "verified",
        "result": "vulnerable",
        "control_check": "passed",
        "verified_at": stamp,
        "verifier": required.value,
    }
    data["created_at"] = stamp
    promoted = PocReplay.model_validate(data)
    retire(outcome)
    return promoted
