"""M03-03 Phase 1: derive chain links from verified campaign evidence.

:func:`links_from_weaknesses` turns the campaign's *verified* PoCs (the only objects that
exist after the R1 verify-then-promote gate) into :class:`~red_team.orchestrator.chain_planner.ChainLink`
specs that :mod:`red_team.orchestrator.chain_planner` can later compose into a multi-step
exploit chain. **This module is pure and standalone: it is not wired into the campaign yet
(that is Phase 3). It never performs network I/O and never builds a Finding.**

Design, kept deliberately conservative (no invented capabilities):

* **Evidence only.** Every link is built from one verified PoC's own *attack step* -- its
  method/url/headers/assertions/evidence are copied, not guessed. Informational weaknesses
  (``WebWeakness``/``ApiWeakness``: no verified, replayable step) never become links.
* **requires** is read off the evidence: the capability names the attack step consumes via
  ``{{<login_step>.<name>}}`` placeholders (rewritten to the planner's ``{{cap:<name>}}``).
* **grants** is what the step itself extracts (``extract`` keys) plus one goal capability
  mapped 1:1 from the PoC's fixed ``evidence.type`` (:data:`GOAL_CAP_BY_EVIDENCE`).
* **technique** comes from an explicit ``(category, cwe)`` table (:data:`TECHNIQUE_BY_CWE`);
  an unrecognised pair is **skipped**, never force-mapped.
* Anything incomplete or ambiguous (no attack step, several attack steps, a reference to a
  non-login step, no success assertion, no grantable capability, a duplicate) is **skipped
  with an explicit reason** rather than yielding a doubtful link.

The returned :class:`LinkDerivation` carries the usable ``links`` and the ``skipped`` pairs
``(identifier, reason)`` so the caller (and the tests) can see exactly what was rejected and
why.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from red_team.models.poc import PocReplay, ReplayResult
from red_team.orchestrator.business_logic import VulnInfo
from red_team.orchestrator.chain_planner import LOGIN_STEP, ChainLink, LinkStep

#: ``{{<step_id>.<capability>}}`` placeholder as it appears inside a verified PoC step.
_PLACEHOLDER = re.compile(r"\{\{([A-Za-z0-9_]+)\.([A-Za-z_][A-Za-z0-9_]*)\}\}")

#: Explicit, deterministic technique per ``(vulnerability.category, cwe)``. A pair that is
#: not here is treated as *unsupported* and skipped -- we never invent a technique.
TECHNIQUE_BY_CWE: dict[tuple[str, str], str] = {
    ("business_logic", "CWE-639"): "idor.horizontal",
    ("business_logic", "CWE-285"): "bac.horizontal",
    ("business_logic", "CWE-269"): "privesc.vertical",
    ("business_logic", "CWE-863"): "authz.incorrect",
    ("api_mobile", "CWE-639"): "idor.api",
    ("api_mobile", "CWE-285"): "bac.object_access",
    ("web", "CWE-640"): "takeover.reset",
}

#: One goal capability per fixed ``evidence.type`` value (PoC contract ``EvidenceType``).
#: 1:1 with the enum, so the mapping is stable and not per-weakness guesswork.
GOAL_CAP_BY_EVIDENCE: dict[str, str] = {
    "cross_account": "cross_account_read",
    "state_change": "state_mutation",
    "oob_callback": "oob_interaction",
    "dom_execution": "client_execution",
    "timing_diff": "blind_inference",
    "prompt_leak": "prompt_disclosure",
}


@dataclass(frozen=True, slots=True)
class LinkDerivation:
    """The outcome of :func:`links_from_weaknesses`: usable links and explicit rejections."""

    links: tuple[ChainLink, ...]
    skipped: tuple[tuple[str, str], ...]  # (identifier, reason)


def _value(obj: Any) -> Any:
    """Return an enum's ``.value`` (so it round-trips to the planner's plain strings)."""
    return getattr(obj, "value", obj)


def _invert(text: str, login_step: str, requires: set[str], foreign: set[str]) -> str:
    """Rewrite ``{{<login_step>.<name>}}`` to the planner marker ``{{cap:<name>}}`` and record
    ``name`` in ``requires``. A reference to any other step goes into ``foreign`` (the attack
    cannot be modelled as a single link) and is left untouched."""

    def repl(match: re.Match[str]) -> str:
        step_id, name = match.group(1), match.group(2)
        if step_id == login_step:
            requires.add(name)
            return f"{{{{cap:{name}}}}}"
        foreign.add(step_id)
        return match.group(0)

    return _PLACEHOLDER.sub(repl, text)


def _invert_body(body: Any, login_step: str, requires: set[str], foreign: set[str]) -> Any:
    if isinstance(body, str):
        return _invert(body, login_step, requires, foreign)
    if isinstance(body, dict):
        return {k: _invert_body(v, login_step, requires, foreign) for k, v in body.items()}
    if isinstance(body, list):
        return [_invert_body(v, login_step, requires, foreign) for v in body]
    return body


def _link_from_poc(poc: PocReplay) -> tuple[ChainLink | None, str]:
    """Build one ChainLink from a verified PoC, or return ``(None, reason)`` if it is not a
    clean, single-attack-step, recognised, evidence-backed weakness."""
    if getattr(poc.replay, "result", None) is not ReplayResult.VULNERABLE:
        return None, "not_verified"

    category = _value(poc.vulnerability.category)
    cwe = poc.vulnerability.cwe
    technique = TECHNIQUE_BY_CWE.get((category, cwe))
    if technique is None:
        return None, f"unsupported_technique:{category}/{cwe}"

    login_step = poc.auth.login_step
    attack_steps = [s for s in poc.steps if s.step_id != login_step]
    if len(attack_steps) != 1:
        return None, f"expected_one_attack_step:got_{len(attack_steps)}"
    attack = attack_steps[0]

    requires: set[str] = set()
    foreign: set[str] = set()
    headers = {k: _invert(v, login_step, requires, foreign) for k, v in dict(attack.headers).items()}
    body = _invert_body(getattr(attack, "body", None), login_step, requires, foreign)
    if foreign:
        return None, f"depends_on_non_login_step:{sorted(foreign)}"

    # grants: what the step actually extracts, plus the goal capability for its evidence type.
    grants: set[str] = set(dict(attack.extract).keys())
    goal_cap = GOAL_CAP_BY_EVIDENCE.get(_value(poc.evidence.type))
    if goal_cap is not None:
        grants.add(goal_cap)
    if not grants:
        return None, "no_grantable_capability"

    # assertions must all target this single attack step.
    success = tuple(
        (_value(a.subject), _value(a.op), a.value, a.json_path)
        for a in poc.assertions.success
        if a.step_id == attack.step_id
    )
    if len(success) != len(poc.assertions.success):
        return None, "success_assertion_on_other_step"
    if not success:
        return None, "no_success_assertion"
    failure = tuple(
        (_value(a.subject), _value(a.op), a.value, a.json_path)
        for a in poc.assertions.failure
        if a.step_id == attack.step_id
    )
    if len(failure) != len(poc.assertions.failure):
        return None, "failure_assertion_on_other_step"

    vuln = poc.vulnerability
    link = ChainLink(
        name=f"{technique}@{urlsplit(attack.url).path or '/'}",
        technique=technique,
        requires=frozenset(requires),
        grants=frozenset(grants),
        step=LinkStep(
            method=_value(attack.method),
            url=attack.url,
            expected_status=attack.expected.status,
            headers=headers,
            body=body,
            expected_json_path=attack.expected.json_path,
            extract=dict(attack.extract),
        ),
        vulnerability=VulnInfo(
            category=category,
            name=vuln.name,
            cwe=cwe,
            mitre_attack_id=vuln.mitre_attack_id,
            cvss_vector=vuln.cvss_vector,
            cvss_score=vuln.cvss_score,
        ),
        success=success,
        failure=failure,
        evidence_type=_value(poc.evidence.type),
        evidence_detail=poc.evidence.detail,
    )
    return link, ""


def links_from_weaknesses(
    verified: Sequence[PocReplay],
    weaknesses: Sequence[object] = (),
) -> LinkDerivation:
    """Derive composable :class:`ChainLink`s from verified PoCs (``verified``).

    ``weaknesses`` are the campaign's informational, not-yet-PoC findings; they carry no
    verified, replayable step, so by design they never yield a link -- each is reported in
    ``skipped`` with the reason ``informational_weakness_no_verified_step``. Only evidence
    that passed the R1 gate becomes a link.
    """
    links: list[ChainLink] = []
    skipped: list[tuple[str, str]] = []
    seen_names: set[str] = set()

    for poc in verified:
        ident = str(getattr(poc, "poc_id", "<poc>"))
        link, reason = _link_from_poc(poc)
        if link is None:
            skipped.append((ident, reason))
            continue
        if link.name in seen_names:
            skipped.append((ident, f"duplicate_link:{link.name}"))
            continue
        seen_names.add(link.name)
        links.append(link)

    for weakness in weaknesses:
        ident = getattr(weakness, "technique", None) or getattr(weakness, "endpoint_url", "<weakness>")
        skipped.append((str(ident), "informational_weakness_no_verified_step"))

    return LinkDerivation(links=tuple(links), skipped=tuple(skipped))
