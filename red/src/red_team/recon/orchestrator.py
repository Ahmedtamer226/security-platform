"""M02 recon orchestrator: one entry point from settings to emitted Attack Surface Maps.

(Not :mod:`red_team.orchestrator`, which is reserved for the M03 campaign orchestrator.
Import this module directly; :mod:`red_team.recon` does not re-export it, because
``run_mode`` -> ``grc.client`` -> ``recon.targets`` would make that an import cycle.)

:func:`run_recon` runs the tested M02-01 components in a fixed order:

1. **Settings.** ``MODE`` and that mode's variables (:func:`~red_team.run_mode.load_run_settings`).
2. **Asset source.** Fixtures in standalone mode, GRC API-01 in integrated mode, chosen
   only by ``MODE`` (:func:`~red_team.run_mode.open_asset_source`). No fallback.
3. **Target plan.** Ranked and scope-checked (:func:`~red_team.run_mode.plan_targets`);
   in standalone mode a fixture naming a non-lab target refuses the whole run.

Then, per target, in rank order, one at a time:

4. **Crawl** through the scope-guarded client
   (:class:`~red_team.recon.crawler.Crawler`, with JS extraction from fetched scripts).
5. **Imports.** (a) OpenAPI documents the target itself serves, discovered and fetched
   through the scope guard (:mod:`red_team.recon.openapi_fetch`; on by default); then
   (b) any OpenAPI document and HAR captures the operator placed in
   ``inputs_dir/<asset_id>/`` (local files; nothing is fetched for them). A missing or
   invalid served document is a diagnostic; an invalid operator file is ``input_invalid``.
6. **Merge** every source into one deterministic map, and
7. **session detection**, in one call (:meth:`~red_team.recon.surface.SurfaceBuilder.build`).
8. **Validate and emit**: the map is re-validated from its own JSON, then written.

Fail-closed rules:

* **Before any request:** invalid settings, a fixture or GRC failure, a standalone
  fixture naming a non-lab target, an exercise ID that does not match the mode, an
  unsafe ``output_dir`` or ``inputs_dir``, a crawl transport that is not pinned (or a
  test mock). The whole run stops; nothing is written.
* **Per target:** a refused seed, or a request (crawl or spec fetch) the guard refuses
  for a host or address reason (DNS answer outside the allowlist, hard-denied IP,
  resolution failure, Host mismatch) marks the target ``scope_violation``. Its map is
  not written: a target whose name stopped resolving to approved addresses gets no
  partial map. Refusals of a URL's *shape* (credentials, scheme) are only recorded: a
  page cannot end its own
  recon by containing one odd link. A target whose seed could not be fetched at all is
  ``failed`` (``seed_unreachable:<error>``), never an empty "completed" map.
* **Isolation:** each target gets its own crawler (own client and connection pool),
  its own builder and its own output folder. A failure is recorded for that target
  only; the other targets run and are written as usual.

Output in ``output_dir`` (must be absent or empty, and outside the fixture and input
folders):

* ``<asset_id>/attack_surface_map.json``: the shared-contract map (completed targets).
* ``<asset_id>/recon_report.json``: Red-internal provenance, conflicts, exclusions,
  diagnostics, session analysis, crawl counts (every target).
* ``recon_run.json``: the run summary, written last.

Every file is written atomically. No value that could be a secret is written: maps and
reports carry names, types, flags, sanitised URLs, counts and reason codes.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

import httpx

from red_team.models.asm import AttackSurfaceMap, EndpointSource
from red_team.models.common import UUID4_PATTERN
from red_team.recon.crawler import Crawler, CrawlLimits, CrawlResult, add_crawl_result
from red_team.recon.discovery import ReconInputError
from red_team.recon.har import import_har, load_har
from red_team.recon.openapi import import_openapi, load_openapi
from red_team.recon.openapi_fetch import SpecFetchResult, fetch_target_openapi
from red_team.recon.surface import SurfaceBuilder, SurfaceReport
from red_team.recon.targets import RankedTarget, SkippedAsset
from red_team.run_mode import (
    RunMode,
    StandaloneSettings,
    load_run_settings,
    open_asset_source,
    plan_targets,
)
from red_team.scope import (
    AttackStage,
    CorrelationContext,
    OutOfScopeError,
    PinnedHTTPTransport,
    ScopeGuard,
    ScopeReason,
)

log = logging.getLogger(__name__)

ASM_FILE = "attack_surface_map.json"
REPORT_FILE = "recon_report.json"
RUN_FILE = "recon_run.json"
OPENAPI_NAMES = ("openapi.json", "openapi.yaml", "openapi.yml")
HAR_PATTERN = "*.har"

#: A same-origin request refused for one of these reasons means the target's name no
#: longer resolves to approved addresses (or the request was tampered with).
_FATAL_REASONS = frozenset(
    {
        ScopeReason.HOST_NOT_ALLOWLISTED.value,
        ScopeReason.RESOLUTION_FAILED.value,
        ScopeReason.IP_HARD_DENIED.value,
        ScopeReason.IP_NOT_IN_ALLOWED_NETWORK.value,
        ScopeReason.HOST_HEADER_MISMATCH.value,
    }
)


class ReconRunError(Exception):
    """The orchestrator's own configuration is unsafe or inconsistent; nothing was run."""


class TargetStatus(StrEnum):
    COMPLETED = "completed"
    SCOPE_VIOLATION = "scope_violation"
    INPUT_INVALID = "input_invalid"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class TargetOutcome:
    rank: int
    asset_id: str
    target: str
    status: TargetStatus
    error: str | None  # reason code, safe message or exception type: never a value
    crawl: dict[str, Any]
    report: SurfaceReport | None
    openapi_fetch: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ReconRun:
    mode: RunMode
    exercise_run_id: str
    generated_at: str
    outcomes: tuple[TargetOutcome, ...]
    skipped: tuple[SkippedAsset, ...]
    output_dir: Path


# ---- configuration checks (before any request) --------------------------------------------


def _exercise_id(settings: Any, requested: str | None) -> str:
    if isinstance(settings, StandaloneSettings):
        if requested is not None and requested != settings.exercise_run_id:
            raise ReconRunError("standalone mode runs the fixture exercise only")
        return settings.exercise_run_id
    if requested is None or re.fullmatch(UUID4_PATTERN, requested) is None:
        raise ReconRunError(
            "integrated mode needs the exercise_run_id of the running exercise "
            "(canonical lower-case UUID v4)"
        )
    return requested


def _inside(path: Path, other: Path) -> bool:
    a, b = path.resolve(), other.resolve()
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def _check_dirs(output_dir: Path, inputs_dir: Path | None, settings: Any) -> None:
    if output_dir.exists() and (not output_dir.is_dir() or any(output_dir.iterdir())):
        raise ReconRunError("output_dir must be absent or an empty directory")
    if inputs_dir is not None and not inputs_dir.is_dir():
        raise ReconRunError("inputs_dir is not a directory")
    if inputs_dir is not None and _inside(output_dir, inputs_dir):
        raise ReconRunError("output_dir and inputs_dir must not overlap")
    if isinstance(settings, StandaloneSettings) and _inside(output_dir, settings.fixtures_dir):
        raise ReconRunError("output_dir must not overlap FIXTURES_DIR (shared fixtures)")


# ---- per-target steps ---------------------------------------------------------------------


def _input_file(path: Path, inputs_dir: Path) -> Path:
    if not path.resolve().is_relative_to(inputs_dir.resolve()) or not path.is_file():
        raise ReconInputError(f"{path.name} is not a regular file inside inputs_dir")
    return path


def _add_local_inputs(
    builder: SurfaceBuilder, inputs_dir: Path | None, asset_id: str, target: str
) -> None:
    """Step 5 (imports): OpenAPI and HAR files the operator placed for this asset."""
    if inputs_dir is None or not (inputs_dir / asset_id).exists():
        return
    folder = inputs_dir / asset_id
    specs = [folder / n for n in OPENAPI_NAMES if (folder / n).exists()]
    if len(specs) > 1:
        raise ReconInputError("more than one OpenAPI document for this asset")
    for spec in specs:
        result = import_openapi(load_openapi(_input_file(spec, inputs_dir)), target=target)
        builder.use_source(EndpointSource.OPENAPI)
        builder.add_endpoints(result.endpoints)
        builder.add_session_evidence(result.evidence)
        builder.add_diagnostics(result.diagnostics)
    for har_path in sorted(folder.glob(HAR_PATTERN)):
        result = import_har(load_har(_input_file(har_path, inputs_dir)))
        builder.use_source(EndpointSource.HAR)
        builder.add_endpoints(result.endpoints)
        builder.add_cookies(result.cookies)
        builder.add_session_evidence(result.evidence)
        builder.add_diagnostics(result.diagnostics)


def _crawl_counts(crawl: CrawlResult | None) -> dict[str, Any]:
    if crawl is None:
        return {"fetched": 0, "refused": {}, "failed": 0, "offsite": 0}
    return {
        "fetched": len(crawl.fetched),
        "refused": dict(sorted(Counter(reason for _, reason in crawl.refused).items())),
        "failed": len(crawl.failed),
        "offsite": len(crawl.offsite),
    }


def _run_target(
    target: RankedTarget,
    *,
    guard: ScopeGuard,
    exercise_run_id: str,
    generated_at: datetime,
    inputs_dir: Path | None,
    limits: CrawlLimits | None,
    crawl_transport: httpx.BaseTransport | None,
    sleep: Callable[[float], None],
    discover_openapi: bool = True,
    clock: Callable[[], float] = time.monotonic,
) -> TargetOutcome:
    asset_id = str(target.asset.asset_id)
    url = target.target_url
    crawl: CrawlResult | None = None
    spec: SpecFetchResult | None = None

    def outcome(status: TargetStatus, error: str | None, report: SurfaceReport | None = None):
        counts = spec.counts() if spec is not None else {}
        return TargetOutcome(
            target.rank, asset_id, url, status, error, _crawl_counts(crawl), report, counts
        )

    try:
        # Step 4: a fresh guarded crawler per target (own client, pool and correlation).
        correlation = CorrelationContext(exercise_run_id, AttackStage.RECON)
        with Crawler(
            guard, correlation, inner=crawl_transport, limits=limits, sleep=sleep
        ) as crawler:
            crawl = crawler.crawl(url)
        fatal = sorted({reason for _, reason in crawl.refused if reason in _FATAL_REASONS})
        if fatal:
            return outcome(TargetStatus.SCOPE_VIOLATION, fatal[0])
        if not crawl.fetched:  # nothing observed: an empty map would claim "no surface"
            error = crawl.failed[0][1] if crawl.failed else "no_response"
            return outcome(TargetStatus.FAILED, f"seed_unreachable:{error}")
        builder = SurfaceBuilder()
        add_crawl_result(builder, crawl)
        if discover_openapi:  # step 5a: documents the target serves, through the guard
            spec = fetch_target_openapi(
                guard,
                correlation,
                url,
                crawled=crawl.fetched,
                inner=crawl_transport,
                sleep=sleep,
                clock=clock,
                min_interval_s=(limits or CrawlLimits()).min_interval_s,
            )
            fatal = sorted({reason for reason in spec.refused if reason in _FATAL_REASONS})
            if fatal:
                return outcome(TargetStatus.SCOPE_VIOLATION, fatal[0])
            if spec.imports:  # listed in sources_used only when a document was imported
                builder.use_source(EndpointSource.OPENAPI)
            for imported in spec.imports:
                builder.add_endpoints(imported.endpoints)
                builder.add_session_evidence(imported.evidence)
                builder.add_diagnostics(imported.diagnostics)
            builder.add_diagnostics(spec.diagnostics)
        _add_local_inputs(builder, inputs_dir, asset_id, url)  # step 5b: operator files
        report = builder.build(  # steps 6 and 7
            target=url,
            guard=guard,
            exercise_run_id=exercise_run_id,
            generated_at=generated_at,
            session_detection=True,
        )
        AttackSurfaceMap.model_validate_json(report.asm.model_dump_json())  # step 8
        return outcome(TargetStatus.COMPLETED, None, report)
    except OutOfScopeError as exc:
        return outcome(TargetStatus.SCOPE_VIOLATION, exc.decision.reason.value)
    except ReconInputError as exc:  # messages are fixed texts, never document content
        return outcome(TargetStatus.INPUT_INVALID, str(exc))
    except Exception as exc:  # isolation: one target's fault never reaches another
        # Type only: a message or traceback could quote a value from a page or input file.
        log.error(
            "recon_target_error rank=%d asset_id=%s error_type=%s",
            target.rank,
            asset_id,
            type(exc).__name__,
        )
        return outcome(TargetStatus.FAILED, type(exc).__name__)


# ---- emit ---------------------------------------------------------------------------------


def _write_json(path: Path, data: Any) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _report_doc(o: TargetOutcome) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "asset_id": o.asset_id,
        "rank": o.rank,
        "target": o.target,
        "status": o.status.value,
        "error": o.error,
        "crawl": o.crawl,
        "openapi_fetch": o.openapi_fetch,
    }
    r = o.report
    if r is None:
        return doc
    a = r.session_analysis
    doc |= {
        "endpoints": len(r.asm.endpoints),
        "provenance": [
            {
                "endpoint_id": p.endpoint_id,
                "sources": [s.value for s in p.sources],
                "merged_urls": list(p.merged_urls),
                "inferred_method": p.inferred_method,
            }
            for p in r.provenance
        ],
        "conflicts": [
            {
                "endpoint_id": c.endpoint_id,
                "name": c.name,
                "location": c.location,
                "chosen": c.chosen,
                "seen": [{"source": s.value, "type": t} for s, t in c.seen],
            }
            for c in r.conflicts
        ],
        "excluded": [{"method": m, "url": u, "reason": why} for m, u, why in r.excluded],
        "diagnostics": [
            {"source": d.source.value, "code": d.code, "detail": d.detail} for d in r.diagnostics
        ],
        "session": {
            "alternatives": [{"auth_type": t, "token_location": loc} for t, loc in a.alternatives],
            "login_candidates": list(a.login_candidates),
            "ambiguities": list(a.ambiguities),
        },
    }
    return doc


def _emit(run: ReconRun) -> None:
    run.output_dir.mkdir(parents=True, exist_ok=True)
    for o in run.outcomes:
        folder = run.output_dir / o.asset_id  # a validated UUID: a safe folder name
        folder.mkdir(exist_ok=True)
        if o.status is TargetStatus.COMPLETED and o.report is not None:
            _write_json(folder / ASM_FILE, json.loads(o.report.asm.model_dump_json()))
        _write_json(folder / REPORT_FILE, _report_doc(o))
    _write_json(
        run.output_dir / RUN_FILE,
        {
            "mode": run.mode.value,
            "exercise_run_id": run.exercise_run_id,
            "generated_at": run.generated_at,
            "targets": [
                {
                    "rank": o.rank,
                    "asset_id": o.asset_id,
                    "status": o.status.value,
                    "error": o.error,
                    "endpoints": len(o.report.asm.endpoints) if o.report else 0,
                }
                for o in run.outcomes
            ],
            "skipped": [
                {"asset_id": str(s.asset.asset_id), "reason": s.reason.value} for s in run.skipped
            ],
        },
    )


# ---- entry point --------------------------------------------------------------------------


def run_recon(
    env: Mapping[str, str],
    *,
    guard: ScopeGuard,
    output_dir: Path,
    inputs_dir: Path | None = None,
    exercise_run_id: str | None = None,
    limits: CrawlLimits | None = None,
    crawl_transport: httpx.BaseTransport | None = None,
    grc_transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    now: datetime | None = None,
    discover_openapi: bool = True,
    clock: Callable[[], float] = time.monotonic,
) -> ReconRun:
    """Run M02 recon for every in-scope target and write the results to ``output_dir``.

    ``crawl_transport`` is the inner transport of the scoped client (default: the pinned
    transport); :func:`~red_team.scope.build_scoped_client` accepts only a pinned
    transport or ``httpx.MockTransport``, so it cannot bypass the guard.
    """
    settings = load_run_settings(env)  # step 1
    run_id = _exercise_id(settings, exercise_run_id)
    if crawl_transport is not None and not isinstance(
        crawl_transport, PinnedHTTPTransport | httpx.MockTransport
    ):
        raise ReconRunError("crawl_transport must be a pinned transport or httpx.MockTransport")
    _check_dirs(output_dir, inputs_dir, settings)
    when = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)

    source = open_asset_source(  # step 2
        settings, scope=guard.config, grc_transport=grc_transport, grc_sleep=sleep
    )
    try:
        plan = plan_targets(source, guard)  # step 3
    finally:
        source.close()

    outcomes = []
    for target in plan.targets:  # steps 4-7, one target at a time, in rank order
        result = _run_target(
            target,
            guard=guard,
            exercise_run_id=run_id,
            generated_at=when,
            inputs_dir=inputs_dir,
            limits=limits,
            crawl_transport=crawl_transport,
            sleep=sleep,
            discover_openapi=discover_openapi,
            clock=clock,
        )
        log.info(
            "recon_target rank=%d asset_id=%s status=%s error=%s",
            result.rank,
            result.asset_id,
            result.status.value,
            result.error,
        )
        outcomes.append(result)

    run = ReconRun(
        settings.mode,
        run_id,
        when.isoformat().replace("+00:00", "Z"),
        tuple(outcomes),
        plan.skipped,
        output_dir,
    )
    _emit(run)  # step 8
    return run
