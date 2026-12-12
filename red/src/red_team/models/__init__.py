"""Pydantic models for the Red Team's shared contracts (DEP-01).

Each model mirrors a JSON Schema in ``shared/contracts/schemas``. The tests in
``tests/contract`` check that both reject and accept the same documents.
"""

from red_team.models.asm import AttackSurfaceMap, Cookie, Endpoint, Form, Param, SessionInfo
from red_team.models.poc import (
    EVIDENCE_VERIFIER,
    Assertion,
    Assertions,
    CandidateReplay,
    ControlCheck,
    Evidence,
    PocBase,
    PocCandidate,
    PocReplay,
    PocStep,
    Replay,
    Vulnerability,
)

__all__ = [
    "EVIDENCE_VERIFIER",
    "Assertion",
    "Assertions",
    "AttackSurfaceMap",
    "CandidateReplay",
    "ControlCheck",
    "Cookie",
    "Endpoint",
    "Evidence",
    "Form",
    "Param",
    "PocBase",
    "PocCandidate",
    "PocReplay",
    "PocStep",
    "Replay",
    "SessionInfo",
    "Vulnerability",
]
