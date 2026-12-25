"""M03-03 multi-step attack chain planner (SRS M03-03, Mandatory).

"Combine at least two interacting weaknesses into an end-to-end exploit chain against an
unseen target (e.g., info leak / CORS / open redirect chained into account takeover)."

A single weakness is one PoC step; a *chain* is two or more weaknesses where the output of
one unlocks the next - a leaked reset token reused to seize an account, a CORS read of a
CSRF token spent on a state change. The link between them is **data**: a step extracts a
value another step consumes. The planner models that as a capability dataflow and composes
the winning path into one :class:`~red_team.models.poc.PocCandidate`, which the R1 gate then
verifies end to end exactly like any other PoC - so a chain is a finding only if every link
actually fires on replay (M04-03).

The design is surface-agnostic (it plans for an "unseen target"): each :class:`ChainLink`
declares the capabilities it ``requires`` and ``grants`` (plain names), never naming the
other links. :func:`plan_chains` searches orderings where every link's requirements are
already satisfied - by the attacker's starting capabilities or by an earlier link - and the
path reaches a goal capability. :func:`compose_chain` then wires the chosen links into one
PoC: it renumbers the steps, and rewrites each link's ``{{cap:<name>}}`` marker into a real
``{{<step>.<name>}}`` placeholder pointing at the step that extracts that capability. PoC
URLs may not carry placeholders (R1), so a consumed value flows through a header or the
body, which is where a reused token or id belongs.

The first step is always the attacker login (it grants the capability ``token``); the links
are everything after it. ``chain`` on the composed result lists the ordered weaknesses (the
two-or-more that make it a chain), ready for M04-04 to emit as the finding's ``chain_steps``.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from red_team.models.poc import PocCandidate
from red_team.orchestrator.business_logic import LoginSpec, VulnInfo, _assert, _bearer_tpl, _step

LOGIN_STEP = "s1"
LOGIN_CAPABILITY = "token"  # the attacker session the login step extracts and grants
DEFAULT_TIMEOUT_MS = 5000
MAX_STEPS = 10
#: a capability reference inside a link's headers/body, rewritten at compose time
_CAP_RE = re.compile(r"\{\{cap:([A-Za-z_][A-Za-z0-9_]*)\}\}")


@dataclass(frozen=True, slots=True)
class LinkStep:
    """The one request a link contributes to the chain."""

    method: str
    url: str
    expected_status: int
    headers: Mapping[str, str] = field(default_factory=dict)  # values may hold {{cap:name}}
    body: Mapping[str, Any] | None = None  # string values may hold {{cap:name}}
    expected_json_path: str | None = None
    extract: Mapping[str, str] = field(default_factory=dict)  # granted capability -> JSONPath


@dataclass(frozen=True, slots=True)
class ChainLink:
    """One weakness as a dataflow node: what it needs, what it yields, and how to fire it."""

    name: str
    technique: str
    requires: frozenset[str]
    grants: frozenset[str]
    step: LinkStep
    vulnerability: VulnInfo
    #: assertion templates (subject, op, value, json_path) applied to THIS link's step
    success: tuple[tuple[str, str, Any, str | None], ...] = ()
    failure: tuple[tuple[str, str, Any, str | None], ...] = ()
    evidence_type: str = "state_change"
    evidence_detail: str = "synthetic fixture: a chained weakness fired end to end"


@dataclass(frozen=True, slots=True)
class ChainPlan:
    """An ordered path of links whose dataflow is satisfiable and that reaches a goal."""

    links: tuple[ChainLink, ...]
    goal: str

    @property
    def techniques(self) -> tuple[str, ...]:
        return tuple(link.technique for link in self.links)


@dataclass(frozen=True, slots=True)
class ChainNode:
    """One weakness's place in the composed chain (for M04-04's chain_steps)."""

    poc_step_id: str
    order: int
    technique: str


@dataclass(frozen=True, slots=True)
class ChainedCandidate:
    """A composed chain: the end-to-end PoC and the ordered weaknesses that make it one."""

    candidate: PocCandidate
    chain: tuple[ChainNode, ...]


class ChainPlanError(ValueError):
    """A chain cannot be composed (an unsatisfiable link slipped through, or it is too long)."""


# ---- planning -----------------------------------------------------------------------------


def plan_chains(
    links: Sequence[ChainLink],
    *,
    goals: frozenset[str],
    initial: frozenset[str] = frozenset({LOGIN_CAPABILITY}),
    min_length: int = 2,
    max_length: int = MAX_STEPS - 1,
) -> list[ChainPlan]:
    """Every satisfiable ordering of distinct links (length ``min_length``..``max_length``)
    that reaches a goal capability, shortest first. A link may appear once per chain; a link
    whose grants add nothing new is never appended (it cannot help reach a goal)."""
    if min_length < 2:
        raise ValueError("a chain combines at least two weaknesses (min_length >= 2)")
    found: list[ChainPlan] = []

    def walk(path: tuple[ChainLink, ...], have: frozenset[str], used: frozenset[str]) -> None:
        if len(path) >= min_length:
            goal = next((g for g in sorted(goals) if g in have), None)
            if goal is not None:
                found.append(ChainPlan(path, goal))
                return  # shortest path to a goal on this branch; do not extend past it
        if len(path) >= max_length:
            return
        for link in links:
            if link.name in used or not link.requires <= have:
                continue
            if link.grants <= have:  # adds no new capability: cannot advance the chain
                continue
            walk((*path, link), have | link.grants, used | {link.name})

    walk((), initial, frozenset())
    found.sort(key=lambda plan: len(plan.links))
    return found


# ---- composition --------------------------------------------------------------------------


def compose_chain(
    plan: ChainPlan,
    *,
    asset_id: str,
    exercise_run_id: str,
    login: LoginSpec | None,
    control_url: str,
    entry_session_type: str = "jwt",
) -> ChainedCandidate:
    """Wire the plan's links into one end-to-end PoC. Each link is a step, with its
    ``{{cap:name}}`` markers rewritten to point at the step that grants that capability; the
    terminal link supplies the PoC's evidence and assertions.

    With a ``login`` the login is ``s1`` and the links follow from ``s2`` (``initial`` should
    carry the login capability). With ``login=None`` the chain opens with its first link
    instead -- an *auth-bypass weakness* that itself yields the session token (plan with
    ``initial=frozenset()``); that first link's step must extract the session token, so the
    chain begins with a weakness rather than a legitimate login. ``entry_session_type`` names
    the session kind for the login-less case (the PoC ``auth`` block)."""
    offset = 1 if login is not None else 0
    if len(plan.links) + offset > MAX_STEPS:
        raise ChainPlanError(
            f"chain needs {len(plan.links) + offset} steps; the PoC limit is {MAX_STEPS}"
        )
    if login is None and LOGIN_CAPABILITY not in plan.links[0].step.extract:
        raise ChainPlanError(
            "a login-less chain must open with a link whose step extracts the session token"
        )
    steps: list[dict[str, Any]] = [_login_step(login)] if login is not None else []
    source: dict[str, str] = {LOGIN_CAPABILITY: LOGIN_STEP} if login is not None else {}
    nodes: list[ChainNode] = []
    for order, link in enumerate(plan.links, start=1):
        step_id = f"s{order + offset}"
        headers, header_deps = _resolve(dict(link.step.headers), source)
        body, body_deps = _resolve_body(link.step.body, source)
        depends = sorted(header_deps | body_deps)
        steps.append(
            _step(
                step_id,
                depends,
                link.step.method,
                link.step.url,
                headers,
                body=body,
                expected_status=link.step.expected_status,
                expected_json_path=link.step.expected_json_path,
                extract=dict(link.step.extract),
            )
        )
        for capability in link.grants:
            source[capability] = step_id
        nodes.append(ChainNode(step_id, order, link.technique))
    terminal, terminal_id = plan.links[-1], f"s{len(plan.links) + offset}"
    candidate = _candidate(
        asset_id=asset_id,
        exercise_run_id=exercise_run_id,
        steps=steps,
        success=[_assert(terminal_id, *tmpl) for tmpl in terminal.success],
        failure=[_assert(terminal_id, *tmpl) for tmpl in terminal.failure],
        session_type=login.session_type if login is not None else entry_session_type,
        control_url=control_url,
        vulnerability=terminal.vulnerability,
        evidence_type=terminal.evidence_type,
        evidence_detail=terminal.evidence_detail,
    )
    return ChainedCandidate(candidate, tuple(nodes))


def _resolve(headers: dict[str, str], source: Mapping[str, str]) -> tuple[dict[str, str], set[str]]:
    deps: set[str] = set()
    resolved = {name: _rewrite(value, source, deps) for name, value in headers.items()}
    return resolved, deps


def _resolve_body(
    body: Mapping[str, Any] | None, source: Mapping[str, str]
) -> tuple[dict[str, Any] | None, set[str]]:
    if body is None:
        return None, set()
    deps: set[str] = set()

    def walk(value: Any) -> Any:
        if isinstance(value, str):
            return _rewrite(value, source, deps)
        if isinstance(value, Mapping):
            return {k: walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        return value

    return {k: walk(v) for k, v in body.items()}, deps


def _rewrite(text: str, source: Mapping[str, str], deps: set[str]) -> str:
    def replace(match: re.Match[str]) -> str:
        capability = match.group(1)
        step_id = source.get(capability)
        if step_id is None:
            raise ChainPlanError(f"capability {capability!r} is produced by no earlier step")
        deps.add(step_id)
        return f"{{{{{step_id}.{capability}}}}}"

    return _CAP_RE.sub(replace, text)


# ---- PoC assembly (optional login + terminal evidence; parallels the engines) -------------


def _login_step(login: LoginSpec) -> dict[str, Any]:
    return _step(
        LOGIN_STEP,
        [],
        login.endpoint.method.value,
        login.endpoint.url,
        {"Content-Type": "application/json"},
        body=dict(login.credentials),
        expected_status=200,
        expected_json_path=login.token_path,
        extract={LOGIN_CAPABILITY: login.token_path},
    )


def _candidate(
    *,
    asset_id: str,
    exercise_run_id: str,
    steps: list[dict[str, Any]],
    success: list[dict[str, Any]],
    failure: list[dict[str, Any]],
    session_type: str,
    control_url: str,
    vulnerability: VulnInfo,
    evidence_type: str,
    evidence_detail: str,
) -> PocCandidate:
    stamp = datetime.now(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = {
        "schema_version": "1.0",
        "poc_id": str(uuid.uuid4()),
        "finding_id": str(uuid.uuid4()),
        "asset_id": asset_id,
        "exercise_run_id": exercise_run_id,
        "vulnerability": {
            "category": vulnerability.category,
            "name": vulnerability.name,
            "cwe": vulnerability.cwe,
            "mitre_attack_id": vulnerability.mitre_attack_id,
            "cvss_vector": vulnerability.cvss_vector,
            "cvss_score": vulnerability.cvss_score,
        },
        "auth": {"required": True, "login_step": LOGIN_STEP, "session_type": session_type},
        "steps": steps,
        "evidence": {"type": evidence_type, "detail": evidence_detail, "artifact_ref": None},
        "assertions": {"success": success, "failure": failure},
        "control_check": {
            "benign_request": {"method": "GET", "url": control_url, "headers": _bearer_tpl()},
            "expected": {"status": 200, "body_contains": None},
            "auth_validated": False,
            "target_reachable": False,
            "timeout_ms": DEFAULT_TIMEOUT_MS,
            "result": "failed",
        },
        "replay": {
            "status": "unverified",
            "result": None,
            "control_check": "failed",
            "verified_at": None,
            "verifier": None,
        },
        "created_at": stamp,
    }
    return PocCandidate.model_validate(data)


def composed_chains(
    links: Sequence[ChainLink],
    *,
    asset_id: str,
    exercise_run_id: str,
    login: LoginSpec | None,
    control_url: str,
    goals: frozenset[str],
    initial: frozenset[str] = frozenset({LOGIN_CAPABILITY}),
    entry_session_type: str = "jwt",
) -> Iterator[ChainedCandidate]:
    """Plan and compose in one call: every satisfiable chain, shortest first. With
    ``login=None`` (and ``initial=frozenset()``) each chain opens with an auth-bypass link
    instead of a login step (see :func:`compose_chain`)."""
    for plan in plan_chains(links, goals=goals, initial=initial):
        yield compose_chain(
            plan,
            asset_id=asset_id,
            exercise_run_id=exercise_run_id,
            login=login,
            control_url=control_url,
            entry_session_type=entry_session_type,
        )
