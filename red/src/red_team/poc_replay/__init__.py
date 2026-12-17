"""``poc_replay`` -- the Blue-facing contract for replaying a Red PoC (prototype).

**What this is.** A thin, stable facade over Red's existing deterministic replay core
(:mod:`red_team.verification`). It re-exports *only* the names another module needs to
take a verified :class:`~red_team.models.poc.PocReplay` and re-run it to a verdict. It adds
no logic of its own -- every symbol here is the very object the verification package
defines -- so there is a single implementation and nothing to drift.

**Why it lives in ``red/`` first.** The plan puts a shared ``/shared/poc_replay/`` under
Red's ownership, but that directory does not exist yet and is a shared surface. Rather than
write into it speculatively, this package *is the proposal*: the exact import surface Blue
(411) would consume. The verification core already depends only on ``red_team.models``,
``red_team.scope`` and ``SecretStore`` (not ``recon`` or ``orchestrator``), so when the team
approves, this surface can move to ``shared/poc_replay/`` unchanged -- see ``CONTRACT.md``.

**What Blue gets, and nothing more:**

* :class:`PocReplay` -- the typed PoC contract (the same object embedded in a Finding);
* :func:`plan_replay` -- validate a PoC's shape before issuing any request;
* :func:`replay` -- run it through the scoped client and return a verdict;
* :class:`ReplayOutcome`, :class:`Reason` -- the structured result and its reason codes;
* the evidence-probe interface (:class:`EvidenceProbe`, :class:`NoEvidenceProbe`,
  :class:`Observation`, :class:`ResponseView`) for callers that supply their own probe;
* :exc:`ReplayPlanError` -- raised when a PoC cannot be planned.

Deliberately **not** exposed: the promotion gate, assertion internals, placeholder and
JSONPath helpers -- those are Red-internal and not part of the replay contract.

**Offline only (R1).** As in the core, :func:`replay` requires an ``httpx.MockTransport``;
it cannot reach a real network. Wiring a live transport is a separately approved step.
"""

from __future__ import annotations

from red_team.models.poc import PocReplay
from red_team.verification import (
    EvidenceProbe,
    NoEvidenceProbe,
    Observation,
    Reason,
    ReplayOutcome,
    ReplayPlanError,
    ResponseView,
    plan_replay,
    poc_digest,
    replay,
)

__all__ = [
    "EvidenceProbe",
    "NoEvidenceProbe",
    "Observation",
    "PocReplay",
    "Reason",
    "ReplayOutcome",
    "ReplayPlanError",
    "ResponseView",
    "plan_replay",
    "poc_digest",
    "replay",
]
