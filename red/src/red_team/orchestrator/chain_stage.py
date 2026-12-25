"""Weakness-chain stage of the campaign (M03-03): turn one asset's verified single-weakness
PoCs into end-to-end exploit *chains*, and verify each through the same R1 gate.

This is the campaign-path home of the Chain Planner. It runs after the per-engine loop, over
the campaign's own ``result.verified`` PoCs -- not a separate execution path:

1. :func:`~red_team.orchestrator.chain_links.links_from_weaknesses` turns each verified PoC
   into a :class:`~red_team.orchestrator.chain_planner.ChainLink` (deterministic, evidence
   only; Phase 1).
2. :func:`~red_team.orchestrator.chain_planner.plan_chains` orders the links into candidate
   chains (>= 2 links, shortest first).
3. A *dataflow* guard (:func:`has_dataflow`) keeps only genuine chains: at least one weakness
   must consume a capability an earlier weakness produced, not merely the shared login token.
   A plan whose every link is satisfied by the login alone is a concatenation of unrelated
   weaknesses, never a chain -- SRS M03-03 requires *interacting* weaknesses, and Phase 1's
   rule is "do not assume unrelated weaknesses are chainable". The planner's reachability
   check alone would admit such a concatenation; this guard is what rejects it.
4. Each surviving chain is composed into one PoC and verified through ``verify_chain`` -- the
   SAME scope guard, pinned transport and R1 replay the per-engine ``run_one`` uses (built by
   :func:`~red_team.live_runner.build_chain_verifier`). Only a candidate that replays
   ``vulnerable`` and promotes cleanly becomes a chain Finding; an unverified chain never does.

The stage is optional: ``run_campaign`` runs it only when a ``verify_chain`` is wired in (the
live, separately-approved path), so standalone/offline runs are unchanged.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from red_team.models.poc import PocCandidate, PocReplay, ReplayResult
from red_team.orchestrator.business_logic import LoginSpec
from red_team.orchestrator.chain_links import links_from_weaknesses
from red_team.orchestrator.chain_planner import (
    LOGIN_CAPABILITY,
    ChainLink,
    ChainNode,
    ChainPlan,
    ChainPlanError,
    compose_chain,
    plan_chains,
)
from red_team.verification.promotion import PromotionError, promote
from red_team.verification.replay import ReplayOutcome

log = logging.getLogger(__name__)

#: Verify one composed chain candidate through the R1 gate and return its outcome. In live
#: mode this is :func:`~red_team.live_runner.build_chain_verifier` (the same guard, pinned
#: transport and replay the per-engine runner uses); a test injects a synthetic one.
VerifyChain = Callable[[PocCandidate], ReplayOutcome]

#: default: the attacker session the login step yields, present before any weakness fires.
INITIAL_CAPABILITIES = frozenset({LOGIN_CAPABILITY})


def has_dataflow(links: Sequence[ChainLink], *, initial: frozenset[str]) -> bool:
    """True iff some link requires a capability beyond ``initial`` -- i.e. one an earlier
    weakness in the chain produced.

    A chain where *every* link's ``requires`` is already met by ``initial`` (the login token)
    is a concatenation of unrelated weaknesses that merely share a session, not an
    *interacting* chain. The planner's reachability check admits such a concatenation; this is
    the guard that keeps the campaign from ever presenting one as a verified chain.
    """
    return any(not link.requires <= initial for link in links)


def genuine_chain_plans(
    links: Sequence[ChainLink], *, goals: frozenset[str], initial: frozenset[str]
) -> list[ChainPlan]:
    """The planner's chains, minus concatenations of non-interacting weaknesses."""
    return [
        plan
        for plan in plan_chains(links, goals=goals, initial=initial)
        if has_dataflow(plan.links, initial=initial)
    ]


@dataclass(slots=True)
class ChainStageResult:
    """What the chain stage produced for one asset. ``findings`` pairs each promoted chain
    PoC with its ordered weakness nodes (for ``build_finding``'s chain_steps)."""

    findings: list[tuple[PocReplay, tuple[ChainNode, ...]]] = field(default_factory=list)
    verified: int = 0
    concatenations_skipped: int = 0
    unverified_skipped: int = 0
    links_derived: int = 0
    links_skipped: int = 0


def verify_chains(
    links: Sequence[ChainLink],
    *,
    asset_id: str,
    exercise_run_id: str,
    login: LoginSpec | None,
    control_url: str | None,
    verify_chain: VerifyChain,
    initial: frozenset[str] = INITIAL_CAPABILITIES,
) -> ChainStageResult:
    """Plan genuine chains from ``links``, verify each through ``verify_chain``, and return the
    promoted chain PoCs. Never raises on an individual chain: one that does not replay
    ``vulnerable`` -- or that the promotion gate refuses -- is counted and dropped, never a
    Finding (the verified-only guarantee, extended to chains)."""
    result = ChainStageResult(links_derived=len(links))
    if not links or not control_url:
        return result

    goals = frozenset().union(*(link.grants for link in links))
    for plan in plan_chains(links, goals=goals, initial=initial):
        if not has_dataflow(plan.links, initial=initial):
            result.concatenations_skipped += 1
            log.debug("chain plan rejected: concatenation of non-interacting weaknesses")
            continue
        try:
            chained = compose_chain(
                plan,
                asset_id=asset_id,
                exercise_run_id=exercise_run_id,
                login=login,
                control_url=control_url,
            )
        except ChainPlanError:  # an unsatisfiable/login-less-without-entry plan: drop it
            result.unverified_skipped += 1
            continue
        outcome = verify_chain(chained.candidate)
        if outcome.result is not ReplayResult.VULNERABLE:
            result.unverified_skipped += 1
            continue
        try:
            promoted = promote(chained.candidate, outcome)
        except (PromotionError, TypeError) as exc:  # unverified / malformed: never a Finding
            result.unverified_skipped += 1
            log.warning("chain not promoted: %s", type(exc).__name__)
            continue
        result.findings.append((promoted, chained.chain))

    result.verified = len(result.findings)
    return result


def run_chain_stage(
    verified: Sequence[PocReplay],
    *,
    asset_id: str,
    exercise_run_id: str,
    login: LoginSpec | None,
    control_url: str | None,
    verify_chain: VerifyChain,
    initial: frozenset[str] = INITIAL_CAPABILITIES,
) -> ChainStageResult:
    """Derive links from the asset's verified PoCs, then verify every genuine chain. See the
    module docstring for the pipeline."""
    derivation = links_from_weaknesses(verified)
    result = verify_chains(
        derivation.links,
        asset_id=asset_id,
        exercise_run_id=exercise_run_id,
        login=login,
        control_url=control_url,
        verify_chain=verify_chain,
        initial=initial,
    )
    result.links_derived = len(derivation.links)
    result.links_skipped = len(derivation.skipped)
    return result


__all__ = [
    "INITIAL_CAPABILITIES",
    "ChainStageResult",
    "VerifyChain",
    "genuine_chain_plans",
    "has_dataflow",
    "run_chain_stage",
    "verify_chains",
]
