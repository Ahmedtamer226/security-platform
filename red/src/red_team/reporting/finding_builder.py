"""Build a Finding v1.0 from a verified PoC (M04-04). Red-internal.

A Finding is only ever made from a :class:`~red_team.models.poc.PocReplay` -- the type
that exists solely after the R1 gate promoted a candidate it replayed as ``vulnerable``
(ADR-003 A1). :func:`build_finding` refuses anything else, so an unverified ``PocCandidate``
(or a ``ChainedCandidate`` holding one) can never become a Finding. A multi-step chain is a
single composed PoC: it replays as ``vulnerable`` only when every link fired, so a chain
with any unverified step never reaches this builder.

Every reported value is computed in code from the verified PoC, never taken from LLM
output (SRS A-03): the CWE, MITRE ATT&CK id, CVSS vector and score come from
``poc.vulnerability``; STRIDE from the :data:`CWE_STRIDE` table (an unmapped CWE raises, it
is never guessed); the SARIF log from :func:`~red_team.reporting.sarif.build_sarif`. The
Finding model then re-checks every cross-field rule (STD s.6.1), so a wrong derivation here
cannot slip through.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

from red_team.models.finding import Finding, StrideCategory
from red_team.models.poc import PocReplay, PocStep
from red_team.reporting.sarif import build_sarif

_S = StrideCategory.SPOOFING
_T = StrideCategory.TAMPERING
_R = StrideCategory.REPUDIATION
_I = StrideCategory.INFORMATION_DISCLOSURE
_D = StrideCategory.DENIAL_OF_SERVICE
_E = StrideCategory.ELEVATION_OF_PRIVILEGE

#: CWE -> STRIDE categories (STD s.2). Explicit per CWE so the mapping is auditable; an
#: unmapped CWE raises in :func:`build_finding` rather than defaulting to a wrong category.
CWE_STRIDE: dict[str, tuple[StrideCategory, ...]] = {
    "CWE-79": (_T, _I),  # reflected/stored XSS
    "CWE-89": (_T, _I),  # SQL injection (error / boolean / time-based)
    "CWE-94": (_T, _E),  # code / prompt injection
    "CWE-200": (_I,),  # exposure of sensitive information
    "CWE-285": (_E, _I),  # improper authorization (BOLA)
    "CWE-287": (_S, _E),  # improper authentication
    "CWE-347": (_S, _T),  # improper verification of a cryptographic signature (weak JWT)
    "CWE-352": (_T, _S),  # cross-site request forgery
    "CWE-639": (_I, _E),  # IDOR / authorization bypass through a user-controlled key
    "CWE-640": (_S, _E),  # weak password-recovery mechanism (account takeover)
    "CWE-915": (_T, _E),  # improperly controlled modification of attributes (mass assignment)
    "CWE-918": (_I, _S),  # server-side request forgery
    "CWE-1321": (_T, _E),  # prototype pollution / object-key tamper
    "CWE-1427": (_T, _I),  # prompt injection (LLM input neutralization); CWE-77 lineage,
                           # same pair as its siblings CWE-79/CWE-89 -- not CWE-94's (T,E):
                           # no code-execution sink here, just overridden behavior + leaked data
}

_TIMESTAMP = "%Y-%m-%dT%H:%M:%SZ"


@runtime_checkable
class ChainNodeLike(Protocol):
    """One weakness in an exploit chain. :class:`ChainNode` from the chain planner matches it
    structurally, so the reporting layer need not import the orchestrator."""

    order: int
    poc_step_id: str
    technique: str


def build_finding(
    poc: PocReplay,
    *,
    title: str | None = None,
    chain: Sequence[ChainNodeLike] | None = None,
    detected_at: datetime | str | None = None,
) -> Finding:
    """A Finding v1.0 for the verified ``poc``.

    ``title`` defaults to the vulnerability name (the Finding requires 5..200 chars).
    ``chain`` are the interacting weaknesses of a composed chain (from a ``ChainedCandidate``);
    without it ``chain_steps`` lists every PoC step in order. ``detected_at`` defaults to now,
    never earlier than ``poc.created_at`` (D2).
    """
    if not isinstance(poc, PocReplay):
        raise TypeError("build_finding needs a verified PocReplay; verify and promote first")
    vuln = poc.vulnerability
    try:
        stride = CWE_STRIDE[vuln.cwe]
    except KeyError:
        raise ValueError(
            f"no STRIDE mapping for {vuln.cwe}; add it to CWE_STRIDE deliberately"
        ) from None
    finding_title = vuln.name if title is None else title
    data = {
        "schema_version": "1.0",
        "finding_id": str(poc.finding_id),
        "exercise_run_id": str(poc.exercise_run_id),
        "asset_id": str(poc.asset_id),
        "title": finding_title,
        "cwe": vuln.cwe,
        "stride": [s.value for s in stride],
        "mitre_attack_id": vuln.mitre_attack_id,
        "cvss_vector": vuln.cvss_vector,
        "cvss_score": vuln.cvss_score,
        "verified": True,
        "evidence": poc.evidence,
        "poc": poc,
        "chain_steps": _chain_steps(poc, chain, vuln.mitre_attack_id),
        "detected_at": _detected_at(detected_at, poc.created_at),
        "sarif": build_sarif(poc, title=finding_title),
    }
    return Finding.model_validate(data)


def _chain_steps(
    poc: PocReplay, chain: Sequence[ChainNodeLike] | None, mitre: str
) -> list[dict[str, object]]:
    """``chain_steps`` for the finding: the chain's weakness nodes, or every PoC step.

    MITRE id sits on the step that realises the technique (the chain's last node, or every
    non-login step) and is null on pure setup/login steps, matching the shared fixture.
    """
    if chain is not None:
        nodes = sorted(chain, key=lambda n: n.order)
        if not nodes:
            raise ValueError("chain is empty; a chained finding needs at least one node")
        last = nodes[-1]
        return [
            {
                "order": node.order,
                "poc_step_id": node.poc_step_id,
                "mitre_attack_id": mitre if node is last else None,
                "description": _clip(f"Exploit weakness: {node.technique}"),
            }
            for node in nodes
        ]
    login = poc.auth.login_step
    return [
        {
            "order": i,
            "poc_step_id": step.step_id,
            "mitre_attack_id": None if step.step_id == login else mitre,
            "description": _step_description(step, login),
        }
        for i, step in enumerate(poc.steps, start=1)
    ]


def _step_description(step: PocStep, login_step: str) -> str:
    if step.step_id == login_step:
        return "Authenticate as the synthetic lab account to obtain a session"
    path = urlsplit(step.url).path or "/"
    return _clip(f"{step.method.value} {path}")


def _clip(text: str) -> str:
    """A non-empty description within the schema's 300-char limit."""
    return text[:300] if len(text) > 300 else text


def _detected_at(detected_at: datetime | str | None, created_at: datetime) -> str:
    if detected_at is None:
        now = datetime.now(UTC).replace(microsecond=0)
        chosen = now if now >= created_at else created_at
        return chosen.strftime(_TIMESTAMP)
    if isinstance(detected_at, datetime):
        return detected_at.astimezone(UTC).replace(microsecond=0).strftime(_TIMESTAMP)
    return detected_at
