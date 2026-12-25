"""End-to-end campaign (M02-M04): hypotheses -> engines -> R1 gate -> Finding+SARIF -> GRC.

This is the wiring that turns a reconnaissance surface into exported findings. Given an
:class:`~red_team.models.asm.AttackSurfaceMap` for one asset it:

1. generates every hypothesis the surface supports (M02-01, :func:`plan_hypotheses`);
2. asks the advisory planner for an order (A-03; deterministic fallback), for the audit
   trail and the demo narrative -- execution still groups by engine;
3. drives each engine through the R1 verify-then-promote gate (``run_engine``), collecting
   only the verified :class:`~red_team.models.poc.PocReplay`s and the flagged weaknesses;
4. builds a Finding v1.0 + SARIF from each verified PoC (M04-04), serialises it through the
   export guard, and submits it to GRC (API-03), queueing on an unavailable GRC;
5. writes a Red Operator audit line (M01-06) at every step.

The infrastructure -- how to reach the lab target and which probes verify a candidate, and
how to reach GRC -- is injected (``run_one`` and ``submit``), so the orchestration here is
pure and offline-testable; the CLI supplies the live versions, a test supplies mock ones.
The anti-hallucination guarantee is untouched: only gate-verified PoCs become findings.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from red_team.chain_discovery import discover_chain_links
from red_team.grc.client import GrcRejectedError, PostOutcome
from red_team.models.asm import AttackSurfaceMap
from red_team.models.poc import PocReplay
from red_team.orchestrator.api_mobile import (
    ApiMobileEngine,
    DebugEndpointHypothesis,
    JwtValidationHypothesis,
)
from red_team.orchestrator.audit import AuditLog
from red_team.orchestrator.business_logic import BusinessLogicEngine, ObjectAccessHypothesis
from red_team.orchestrator.chain_planner import ChainLink
from red_team.orchestrator.chain_stage import VerifyChain, run_chain_stage, verify_chains
from red_team.orchestrator.engine import Engine, EngineRun
from red_team.orchestrator.hypotheses import (
    HypothesisPlan,
    ProbeKit,
    _login_spec,
    plan_hypotheses,
)
from red_team.orchestrator.llm import InsecureOutputHypothesis, LlmEngine, LlmLeakHypothesis
from red_team.orchestrator.planner import AttackPlanner
from red_team.orchestrator.web_session import WebSessionEngine
from red_team.reporting.export_guard import ExportRejectedError, prepare_for_queue
from red_team.reporting.finding_builder import build_finding
from red_team.reporting.secrets import SecretStore

log = logging.getLogger(__name__)


def _build_engines(plan: HypothesisPlan) -> list[tuple[str, Engine]]:
    """One engine per non-empty family, each constructed with the split its type needs."""
    engines: list[tuple[str, Engine]] = []
    if plan.business_logic:
        engines.append(("business_logic", BusinessLogicEngine(list(plan.business_logic))))
    if plan.web_session:
        engines.append(("web_session", WebSessionEngine(list(plan.web_session))))
    if plan.api_mobile:
        api = plan.api_mobile
        engines.append(
            (
                "api_mobile",
                ApiMobileEngine(
                    bola=[h for h in api if isinstance(h, ObjectAccessHypothesis)],
                    jwt=[h for h in api if isinstance(h, JwtValidationHypothesis)],
                    debug=[h for h in api if isinstance(h, DebugEndpointHypothesis)],
                ),
            )
        )
    if plan.llm:
        engines.append(
            (
                "llm",
                LlmEngine(
                    leaks=[h for h in plan.llm if isinstance(h, LlmLeakHypothesis)],
                    outputs=[h for h in plan.llm if isinstance(h, InsecureOutputHypothesis)],
                ),
            )
        )
    return engines


@dataclass(slots=True)
class CampaignResult:
    """What one asset's campaign produced."""

    asset_id: str
    exercise_run_id: str
    plan_source: str = "fallback"
    verified: list[PocReplay] = field(default_factory=list)
    weaknesses: list[Any] = field(default_factory=list)
    posted: int = 0
    queued: int = 0
    rejected: int = 0
    errors: int = 0
    chains: int = 0
    chains_skipped: int = 0


def run_campaign(
    asm: AttackSurfaceMap,
    *,
    asset_id: str,
    exercise_run_id: str,
    run_one: Callable[[Engine], EngineRun],
    submit: Callable[[bytes], PostOutcome | None],
    secrets: SecretStore,
    planner: AttackPlanner | None = None,
    audit: AuditLog | None = None,
    kit: ProbeKit | None = None,
    verify_chain: VerifyChain | None = None,
) -> CampaignResult:
    """Drive the full pipeline for one asset. See the module docstring for the steps.

    ``verify_chain`` (live only) turns on the M03-03 chain stage: after the per-engine loop,
    the asset's verified PoCs are composed into interacting weakness chains and verified
    through the same gate. Left ``None`` (standalone/offline), the stage is a no-op."""
    result = CampaignResult(asset_id=asset_id, exercise_run_id=exercise_run_id)
    _audit(audit, "campaign.start", "ok", exercise_run_id, target=asset_id)

    plan = plan_hypotheses(asm, asset_id, kit or ProbeKit())
    if planner is not None:
        plan_result = planner.order(plan)
        result.plan_source = plan_result.source
        _audit(
            audit,
            "plan",
            plan_result.outcome,
            exercise_run_id,
            source=plan_result.source,
            n=len(plan_result.items),
        )

    # seed interacting chain links from recon (an auth-bypass entry + its BAC consumer); the
    # chain stage verifies them live, so this only matters when a chain verifier is wired in.
    engine_chain_links: list[ChainLink] = (
        discover_chain_links(asm, kit=kit) if verify_chain is not None else []
    )
    for family, engine in _build_engines(plan):
        run = run_one(engine)
        result.verified.extend(run.verified)
        result.weaknesses.extend(getattr(engine, "weaknesses", []))
        engine_chain_links.extend(getattr(engine, "chain_links", []))
        _audit(
            audit,
            "engine.run",
            "ok",
            exercise_run_id,
            target=family,
            verified=len(run.verified),
            rejected=len(run.rejected),
            weaknesses=len(getattr(engine, "weaknesses", [])),
        )
        for poc in run.verified:
            _export_one(poc, secrets, submit, audit, exercise_run_id, result)

    _run_chain_stage(
        asm,
        result=result,
        asset_id=asset_id,
        exercise_run_id=exercise_run_id,
        verify_chain=verify_chain,
        secrets=secrets,
        submit=submit,
        audit=audit,
        kit=kit,
        engine_links=engine_chain_links,
    )

    _audit(
        audit,
        "campaign.end",
        "ok",
        exercise_run_id,
        target=asset_id,
        verified=len(result.verified),
        posted=result.posted,
        queued=result.queued,
        rejected=result.rejected,
        weaknesses=len(result.weaknesses),
    )
    log.info(
        "campaign asset=%s verified=%d posted=%d queued=%d rejected=%d weaknesses=%d",
        asset_id,
        len(result.verified),
        result.posted,
        result.queued,
        result.rejected,
        len(result.weaknesses),
    )
    return result


def _run_chain_stage(
    asm: AttackSurfaceMap,
    *,
    result: CampaignResult,
    asset_id: str,
    exercise_run_id: str,
    verify_chain: VerifyChain | None,
    secrets: SecretStore,
    submit: Callable[[bytes], PostOutcome | None],
    audit: AuditLog | None,
    kit: ProbeKit | None,
    engine_links: Sequence[ChainLink] = (),
) -> None:
    """M03-03: compose this asset's weaknesses into interacting chains, verify each through the
    gate, and export every promoted chain as a Finding via the same guard+submit the single
    findings use. A no-op unless a live ``verify_chain`` is wired in.

    Two sources feed it: links the engines emit directly (``engine_links`` -- e.g. an
    auth-bypass entry weakness that yields the session, composed from scratch with no
    legitimate login, ``initial`` empty), and links derived from the verified single-weakness
    PoCs (behind the legitimate login). Only a chain that replays ``vulnerable`` and promotes
    becomes a Finding; an unverified chain never does."""
    if verify_chain is None:
        return
    findings: list[Any] = []
    verified = concatenations = unverified = 0
    if engine_links:  # auth-bypass-style chains: the entry link yields the session itself
        stage = verify_chains(
            engine_links,
            asset_id=asset_id,
            exercise_run_id=exercise_run_id,
            login=None,
            control_url=asm.target,
            verify_chain=verify_chain,
            initial=frozenset(),
        )
        findings += stage.findings
        verified += stage.verified
        concatenations += stage.concatenations_skipped
        unverified += stage.unverified_skipped
    if result.verified:  # chains derived from the verified PoCs, behind the legitimate login
        stage = run_chain_stage(
            result.verified,
            asset_id=asset_id,
            exercise_run_id=exercise_run_id,
            login=_login_spec(asm, kit or ProbeKit()),
            control_url=asm.target,
            verify_chain=verify_chain,
        )
        findings += stage.findings
        verified += stage.verified
        concatenations += stage.concatenations_skipped
        unverified += stage.unverified_skipped
    result.chains = verified
    result.chains_skipped = concatenations + unverified
    _audit(
        audit,
        "chain.stage",
        "ok",
        exercise_run_id,
        target=asset_id,
        verified=verified,
        concatenations=concatenations,
        unverified=unverified,
        engine_links=len(engine_links),
    )
    for promoted, chain in findings:
        _export_one(promoted, secrets, submit, audit, exercise_run_id, result, chain=chain)


def _export_one(
    poc: PocReplay,
    secrets: SecretStore,
    submit: Callable[[bytes], PostOutcome | None],
    audit: AuditLog | None,
    exercise_run_id: str,
    result: CampaignResult,
    *,
    chain: Any = None,
) -> None:
    """Build Finding+SARIF, guard it, and submit it; tally the outcome. Never raises.

    ``chain`` (the ordered weakness nodes) builds a chain Finding with chain_steps (M04-04);
    its absence builds an ordinary single-weakness Finding."""
    try:
        finding = build_finding(poc, chain=chain) if chain else build_finding(poc)
        data = prepare_for_queue(finding, secrets)
    except (ValueError, TypeError, ExportRejectedError) as exc:
        result.errors += 1
        _audit(audit, "finding.build", "error", exercise_run_id, reason=type(exc).__name__)
        log.warning("finding build/guard failed: %s", type(exc).__name__)
        return
    try:
        outcome = submit(data)
    except GrcRejectedError as exc:
        result.rejected += 1
        _audit(
            audit,
            "finding.post",
            "rejected",
            exercise_run_id,
            finding_id=finding.finding_id,
            code=exc.code,
        )
        return
    if outcome is None:  # GRC unavailable: the export guard-queued it for a later flush
        result.queued += 1
        _audit(audit, "finding.post", "queued", exercise_run_id, finding_id=finding.finding_id)
    else:
        result.posted += 1
        _audit(
            audit,
            "finding.post",
            outcome.status,
            exercise_run_id,
            finding_id=outcome.finding_id or finding.finding_id,
        )


def _audit(audit: AuditLog | None, action: str, result: str, run_id: str, **fields: Any) -> None:
    if audit is not None:
        audit.record(action, result=result, exercise_run_id=run_id, **fields)


__all__ = ["CampaignResult", "run_campaign"]


def engine_families(plan: HypothesisPlan) -> Sequence[str]:
    """The families (in drive order) that this plan actually has hypotheses for."""
    return [family for family, _engine in _build_engines(plan)]
