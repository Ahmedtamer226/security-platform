"""M04-02/03 verification: deterministic PoC replay and the promotion gate (R1).

* ``replay``     - :func:`replay` runs a PoC through the scoped client and returns
  ``vulnerable`` / ``patched`` / ``inconclusive`` (STD s.5); :func:`plan_replay`
  re-validates a PoC before any request; :func:`poc_digest` binds an outcome to a PoC
* ``assertions`` - structured assertion semantics (the subject x op table)
* ``placeholders`` - ``{{sN.name}}`` extraction and rendering
* ``jsonpath``   - the restricted JSONPath subset
* ``probes``     - the :class:`EvidenceProbe` interface and its safe default
* ``promotion``  - :func:`promote`, the only path from ``PocCandidate`` to a verified
  ``PocReplay``

Browser, OOB-listener and timing-statistics probes are later milestones. This package
depends on ``red_team.models``, ``red_team.scope`` and ``SecretStore`` only (not
``recon`` or ``orchestrator``), so it can move to ``/shared/poc_replay/`` unchanged
once the team approves.
"""

from red_team.verification.assertions import AssertionSpecError, Verdict
from red_team.verification.jsonpath import MISSING, JsonPathError, parse_json_path
from red_team.verification.placeholders import PlaceholderError
from red_team.verification.probes import EvidenceProbe, NoEvidenceProbe, Observation, ResponseView
from red_team.verification.promotion import PROBE_EVIDENCE, PromotionError, promote
from red_team.verification.replay import (
    DEFAULT_DEADLINE_S,
    MAX_RESPONSE_BYTES,
    Reason,
    ReplayOutcome,
    ReplayPlanError,
    StepRecord,
    is_issued,
    plan_replay,
    poc_digest,
    replay,
)

__all__ = [
    "DEFAULT_DEADLINE_S",
    "MAX_RESPONSE_BYTES",
    "MISSING",
    "PROBE_EVIDENCE",
    "AssertionSpecError",
    "EvidenceProbe",
    "JsonPathError",
    "NoEvidenceProbe",
    "Observation",
    "PlaceholderError",
    "PromotionError",
    "Reason",
    "ReplayOutcome",
    "ReplayPlanError",
    "ResponseView",
    "StepRecord",
    "Verdict",
    "is_issued",
    "parse_json_path",
    "plan_replay",
    "poc_digest",
    "promote",
    "replay",
]
