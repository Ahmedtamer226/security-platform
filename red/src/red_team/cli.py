"""Command-line entry point for the Red attack campaign: ``python -m red_team``.

This is the Red Operator's full-run command (item 5). It consumes a recon output
directory (one Attack Surface Map per completed target, written by
``python -m red_team.recon``) and, for each in-scope asset, drives the whole
offensive pipeline end to end::

    hypotheses (M02-01)        -> every family, per the ASM
      -> advisory planner (A-03, deterministic fallback) orders them
      -> each engine through the R1 verification gate (offline replay)
      -> a Finding v1.0 + SARIF is built from every *verified* PoC (M04-04)
      -> the export guard serialises it and it is submitted to GRC (API-03)

A Red Operator audit line (M01-06) is written at every step. Only gate-verified
PoCs become findings; weaknesses (error-SQLi, CORS, clickjacking, boolean-blind
SQLi, session fixation) are recorded for the report but never exported.

Usage::

    python -m red_team --scope SCOPE_YAML --recon-dir RECON_OUT --output DIR
                       [--asset-id UUID ...] [--no-llm] [--live] [--actor NAME]

Run mode and settings come from the environment, exactly as the services read
them (STD s.8): ``MODE`` (``standalone`` | ``integrated``, required, no default),
then ``FIXTURES_DIR`` + ``EXERCISE_RUN_ID`` (standalone) or ``GRC_BASE_URL`` +
``RED_SERVICE_TOKEN`` (integrated). ``LOG_LEVEL`` sets the log level. ``OLLAMA_BASE_URL``
(optional) is where the advisory planner reaches Ollama; unset, it uses the planner default.

Where the exercise comes from: standalone runs the fixture exercise; integrated
reads the one active exercise from GRC (EX-01, ``GET /exercises/active``) and
stamps every Finding and audit line with its ``exercise_run_id``.

Where findings go: integrated submits to the live GRC (API-03), queueing to
``DIR/queue`` when GRC is unavailable; standalone has no GRC, so every finding is
written to that queue for a later flush.

Two ways to drive the engines. ``--live`` (separately approved) runs them against the
Red-only Docker lab: a :class:`~red_team.scope.PortRestrictedGuard` pinned to the recon'd
host and ports and a :class:`~red_team.scope.PinnedHTTPTransport` back the live
``Session``/replay (see :mod:`red_team.live_runner`), so only what recon mapped on the lab
is reachable and nothing else opens a socket. Without ``--live``, the engines stay offline
(``run_engine`` and :class:`~red_team.orchestrator.engine.Session` default to an
``httpx.MockTransport``); a test injects its own synthetic ``run_one`` through :func:`main`.

Exit codes:

====  =========================================================================
0     Run completed; every finding was accepted by GRC (or there were none).
1     Run completed; at least one finding was queued, rejected or errored.
2     Usage error (bad or missing command-line arguments).
3     Configuration error: scope/recon-dir/ASM missing or invalid, ``MODE`` or
      its settings invalid, or no engine runner wired (see above).
4     GRC failure in integrated mode: no active exercise, or GRC unavailable,
      rejected or invalid while reading the exercise.
5     Scope violation refused by the scope guard.
70    Internal error (the exception type is printed, nothing else).
74    I/O error while reading recon output or writing results.
130   Interrupted.
====  =========================================================================

Output safety: the summary names asset IDs, families, counts and reason codes. It
never prints target URLs, tokens, payloads or finding bodies; audit lines are
scrubbed by :class:`~red_team.orchestrator.audit.AuditLog`.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_hex
from typing import TextIO

from pydantic import ValidationError

from red_team.campaign import CampaignResult, run_campaign
from red_team.grc import (
    ActiveExercise,
    FindingQueue,
    GrcClient,
    GrcError,
    NoActiveExerciseError,
    submit_finding,
)
from red_team.live_runner import LiveOobListener, build_chain_verifier, build_live_runner
from red_team.models.asm import AttackSurfaceMap
from red_team.orchestrator.audit import AuditLog
from red_team.orchestrator.chain_stage import VerifyChain
from red_team.orchestrator.engine import EngineRun
from red_team.orchestrator.hypotheses import ProbeKit
from red_team.orchestrator.planner import AttackPlanner, OllamaSettings
from red_team.reporting.secrets import SecretStore
from red_team.run_mode import (
    FixtureError,
    IntegratedSettings,
    RunModeError,
    RunSettings,
    StandaloneSettings,
    load_run_settings,
)
from red_team.scope import OutOfScopeError, ScopeConfig, ScopeConfigError, load_scope_config

PROG = "python -m red_team"

#: The Red-only lab's OOB listener, on the loopback (see red/lab). ``--live`` is a lab-only
#: path, so a blind-SSRF callback is confirmed against this listener. It is the operator's own
#: listener, not an attack target, so the client talks to it directly (and fails closed).
LAB_OOB_URL = "http://localhost:18080"

#: recon's per-target map file and run summary (red_team.recon.orchestrator).
ASM_FILE = "attack_surface_map.json"
RECON_RUN_FILE = "recon_run.json"
RECON_COMPLETED = "completed"

#: what this command writes under --output.
CAMPAIGN_RUN_FILE = "campaign_run.json"
QUEUE_DIR = "queue"
AUDIT_FILE = "audit/red.jsonl"

EXIT_OK = 0
EXIT_FINDING_ISSUES = 1
EXIT_USAGE = 2
EXIT_CONFIG = 3
EXIT_GRC = 4
EXIT_SCOPE = 5
EXIT_INTERNAL = 70
EXIT_IO = 74
EXIT_INTERRUPTED = 130

_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

#: how one asset's engines are driven through the R1 gate. The caller provides it
#: (a synthetic lab in tests); see the module docstring on the live-transport boundary.
RunOne = Callable[[object], EngineRun]

#: how one serialised finding reaches GRC (or the queue). Returns None when queued.
Submit = Callable[[bytes], object]

#: builds the (run_one, submit) pair for one target, given its asset id.
RunnerFactory = Callable[[str], "tuple[RunOne, Submit]"]

#: builds the M03-03 chain verifier for one target (live only), given its asset id.
ChainVerifierFactory = Callable[[str], VerifyChain]


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


class ReconDirError(Exception):
    """The recon output directory is missing, malformed, or has no usable target."""


@dataclass(frozen=True, slots=True)
class CampaignTarget:
    """One asset to attack: its id and the Attack Surface Map recon produced."""

    asset_id: str
    asm: AttackSurfaceMap


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog=PROG,
        description=(
            "Red Team attack campaign: for every in-scope asset recon mapped, generate "
            "the attack hypotheses, verify each through the R1 gate, build a Finding + "
            "SARIF from every verified PoC and submit it to GRC. Run mode and settings "
            "come from the environment (MODE, FIXTURES_DIR, EXERCISE_RUN_ID, "
            "GRC_BASE_URL, RED_SERVICE_TOKEN)."
        ),
        epilog=(
            "exit codes: 0 all accepted, 1 some findings queued/rejected/errored, "
            "2 usage, 3 configuration, 4 GRC failure, 5 scope, 70 internal, 74 I/O, "
            "130 interrupted"
        ),
    )
    parser.add_argument(
        "--scope",
        required=True,
        type=Path,
        metavar="SCOPE_YAML",
        help="the approved allowlist (scope.yaml); validated before anything else",
    )
    parser.add_argument(
        "--recon-dir",
        required=True,
        type=Path,
        metavar="DIR",
        help=f"recon output folder (holds {RECON_RUN_FILE} and <asset_id>/{ASM_FILE})",
    )
    parser.add_argument(
        "--output",
        required=True,
        type=Path,
        metavar="DIR",
        help="results folder; receives the campaign summary, the finding queue and the audit log",
    )
    parser.add_argument(
        "--asset-id",
        action="append",
        default=None,
        metavar="UUID",
        help="only attack these assets (repeatable); default is every completed recon target",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="skip the advisory planner and use the deterministic order directly (A-03)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help=(
            "drive the engines against the live Red-only lab through the scope guard and "
            "pinned transport (separately approved); off by default. Only what recon mapped, "
            "on the lab host and ports, is reachable; nothing else opens a socket."
        ),
    )
    parser.add_argument(
        "--llm-target",
        action="append",
        default=None,
        metavar="URL",
        help=(
            "explicit LLM chat endpoint(s) to red-team (M02-04), e.g. "
            "http://flask-lab.lab:5000/chat (repeatable). Each becomes an in-scope attack "
            "target: its host must be in the scope allowlist and its path must look like a "
            "chat endpoint. Requires --live. Not a hardcoded endpoint -- supplied here."
        ),
    )
    parser.add_argument(
        "--llm-canary",
        default=None,
        metavar="TOKEN",
        help=(
            "the secret planted in the target chatbot's system prompt; a reply that reveals "
            "it proves prompt injection / system-prompt leakage. Defaults to the ProbeKit "
            "canary (which matches the lab chatbot out of the box)."
        ),
    )
    parser.add_argument(
        "--actor",
        default="red-operator",
        metavar="NAME",
        help="who the audit log records as the operator (default: red-operator)",
    )
    return parser


def _configure_logging(env: Mapping[str, str]) -> None:
    level = env.get("LOG_LEVEL", "INFO").upper()
    if level not in _LOG_LEVELS:
        raise RunModeError(f"LOG_LEVEL must be one of {', '.join(_LOG_LEVELS)}")
    logging.basicConfig(stream=sys.stderr, level=level, format="%(levelname)s %(name)s %(message)s")
    logging.getLogger("red_team").setLevel(level)
    for noisy in ("httpx", "httpcore"):  # their request lines would print full URLs
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _scope_error_text(exc: ScopeConfigError) -> str:
    """The first line, plus field locations for a validation error (never input values)."""
    first = str(exc).splitlines()[0] if str(exc) else "invalid scope config"
    cause = exc.__cause__
    if isinstance(cause, ValidationError):
        fields = sorted({".".join(str(p) for p in e["loc"]) or "(root)" for e in cause.errors()})
        head = first.split(":")[0]
        return f"{head}: invalid fields: {', '.join(fields)}"
    return first


def load_recon_targets(
    recon_dir: Path, *, only: Sequence[str] | None = None
) -> list[CampaignTarget]:
    """Read recon's run summary and load the ASM of each completed target.

    ``only`` restricts the result to those asset ids (order follows recon's ranking).
    Raises :class:`ReconDirError` if the summary or any required ASM is missing or
    malformed, or if ``only`` names an asset recon did not complete.
    """
    summary_path = recon_dir / RECON_RUN_FILE
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ReconDirError(f"no {RECON_RUN_FILE} in the recon directory") from None
    except (OSError, json.JSONDecodeError) as exc:
        raise ReconDirError(f"{RECON_RUN_FILE} is unreadable: {type(exc).__name__}") from None
    if not isinstance(summary, dict) or not isinstance(summary.get("targets"), list):
        raise ReconDirError(f"{RECON_RUN_FILE} is not a recon run summary")

    completed = {
        str(t["asset_id"]): t
        for t in summary["targets"]
        if isinstance(t, dict) and t.get("status") == RECON_COMPLETED and "asset_id" in t
    }
    wanted = list(completed) if only is None else list(dict.fromkeys(only))
    if only is not None:
        missing = [a for a in wanted if a not in completed]
        if missing:
            raise ReconDirError(f"recon has no completed target for: {', '.join(sorted(missing))}")
    if not wanted:
        raise ReconDirError("recon completed no targets to attack")

    targets: list[CampaignTarget] = []
    for asset_id in wanted:
        asm_path = recon_dir / asset_id / ASM_FILE
        try:
            raw = json.loads(asm_path.read_text(encoding="utf-8"))
            asm = AttackSurfaceMap.model_validate(raw)
        except FileNotFoundError:
            raise ReconDirError(f"no {ASM_FILE} for asset {asset_id}") from None
        except (OSError, json.JSONDecodeError) as exc:
            raise ReconDirError(
                f"{ASM_FILE} for {asset_id} is unreadable: {type(exc).__name__}"
            ) from None
        except ValidationError:
            raise ReconDirError(
                f"{ASM_FILE} for {asset_id} is not a valid Attack Surface Map"
            ) from None
        targets.append(CampaignTarget(asset_id, asm))
    return targets


def _is_chat_url(url: str) -> bool:
    """A supplied --llm-target must look like a chat endpoint (reuses the planner's hints)."""
    from red_team.orchestrator.hypotheses import _is_chat  # local: avoid a cycle at import time

    return _is_chat(url)


def synth_llm_targets(
    urls: Sequence[str],
    *,
    exercise_run_id: str,
    asset_ids: Sequence[str] | None,
    message_field: str = "message",
) -> list[CampaignTarget]:
    """Turn explicit ``--llm-target`` URLs into attack targets (M02-04).

    Each URL becomes a one-endpoint Attack Surface Map whose target is the chat origin and
    whose single POST endpoint carries a JSON body field (``message`` by default). The normal
    campaign path then plans :func:`llm_hypotheses` from it and the live runner attacks it
    through the SAME scope guard + pinned transport as every other engine -- so the scope
    allowlist (M04-01) and the recon'd-port pin both apply, and nothing is hardcoded. When
    ``--asset-id`` is given its ids bind the targets (first url -> first id, ...); otherwise a
    fresh UUID is minted per URL (standalone demo).
    """
    from urllib.parse import urlsplit
    from uuid import uuid4

    ids = list(asset_ids or [])
    targets: list[CampaignTarget] = []
    for index, raw_url in enumerate(urls):
        url = raw_url.strip()
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise RunModeError(f"--llm-target must be an http(s) URL with a host: {raw_url!r}")
        if not _is_chat_url(url):
            raise RunModeError(
                f"--llm-target {raw_url!r} does not look like a chat endpoint "
                "(path must contain one of: chat, chatbot, respond, completion, prompt, llm)"
            )
        origin = f"{parts.scheme}://{parts.netloc}"
        asset_id = ids[index] if index < len(ids) else str(uuid4())
        asm = AttackSurfaceMap.model_validate(
            {
                "asm_version": "1.0",
                "exercise_run_id": exercise_run_id,
                "target": origin,
                "in_scope": True,  # the scope guard still re-checks the host/port at run time
                "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "endpoints": [
                    {
                        "id": f"ep-8{index:02d}",
                        "url": url,
                        "method": "POST",
                        "source": "har",
                        "params": [
                            {"name": message_field, "location": "body", "type": "string"}
                        ],
                    }
                ],
                "forms": [],
                "cookies": [],
                "sources_used": ["har"],
            }
        )
        targets.append(CampaignTarget(asset_id, asm))
    return targets


def resolve_exercise_run_id(
    settings: RunSettings, *, active_exercise: Callable[[], ActiveExercise] | None
) -> str:
    """Standalone uses the fixture exercise; integrated reads the active one from GRC (EX-01)."""
    if isinstance(settings, StandaloneSettings):
        return settings.exercise_run_id
    if active_exercise is None:  # pragma: no cover - guarded by main's wiring
        raise RunModeError("integrated mode needs the active-exercise reader")
    return active_exercise().exercise_run_id


def run_campaigns(
    targets: Sequence[CampaignTarget],
    *,
    exercise_run_id: str,
    runner_for: RunnerFactory,
    secrets: SecretStore,
    planner: AttackPlanner | None,
    audit: AuditLog,
    kit: ProbeKit | None = None,
    chain_verifier_for: ChainVerifierFactory | None = None,
) -> list[CampaignResult]:
    """Run the campaign for every target and collect the results (one per asset).

    ``chain_verifier_for`` (live only) supplies each asset's M03-03 chain verifier; left
    ``None`` the campaign's chain stage is a no-op."""
    results: list[CampaignResult] = []
    for target in targets:
        run_one, submit = runner_for(target.asset_id)
        verify_chain = chain_verifier_for(target.asset_id) if chain_verifier_for else None
        results.append(
            run_campaign(
                target.asm,
                asset_id=target.asset_id,
                exercise_run_id=exercise_run_id,
                run_one=run_one,
                submit=submit,
                secrets=secrets,
                planner=planner,
                audit=audit,
                kit=kit,
                verify_chain=verify_chain,
            )
        )
    return results


def _write_campaign_run(
    output_dir: Path, *, mode: str, exercise_run_id: str, results: Sequence[CampaignResult]
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    doc = {
        "mode": mode,
        "exercise_run_id": exercise_run_id,
        "assets": [
            {
                "asset_id": r.asset_id,
                "plan_source": r.plan_source,
                "verified": len(r.verified),
                "weaknesses": len(r.weaknesses),
                "posted": r.posted,
                "queued": r.queued,
                "rejected": r.rejected,
                "errors": r.errors,
            }
            for r in results
        ],
    }
    path = output_dir / CAMPAIGN_RUN_FILE
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def _print_summary(
    results: Sequence[CampaignResult], *, mode: str, exercise_run_id: str, out: TextIO
) -> None:
    posted = sum(r.posted for r in results)
    queued = sum(r.queued for r in results)
    rejected = sum(r.rejected for r in results)
    errors = sum(r.errors for r in results)
    print(
        f"campaign: mode={mode} exercise={exercise_run_id} assets={len(results)} "
        f"posted={posted} queued={queued} rejected={rejected} errors={errors}",
        file=out,
    )
    for r in results:
        print(
            f"  asset {r.asset_id} plan={r.plan_source} verified={len(r.verified)} "
            f"weaknesses={len(r.weaknesses)} posted={r.posted} queued={r.queued} "
            f"rejected={r.rejected} errors={r.errors}",
            file=out,
        )


def campaign_exit_code(results: Sequence[CampaignResult]) -> int:
    """0 when every finding was accepted; 1 when any was queued, rejected or errored."""
    if any(r.queued or r.rejected or r.errors for r in results):
        return EXIT_FINDING_ISSUES
    return EXIT_OK


def _build_planner(
    output_dir: Path, *, enabled: bool, base_url: str | None = None, model: str | None = None
) -> AttackPlanner:
    """The advisory planner, writing one JSON line per call to the usage log (A-03).

    ``base_url`` / ``model`` are ``OLLAMA_BASE_URL`` / ``OLLAMA_CHAT_MODEL`` (STD s.8) when
    set; otherwise the planner defaults. Either way the planner stays advisory-only.
    """
    settings = OllamaSettings(enabled=enabled)
    if base_url:
        settings = replace(settings, base_url=base_url.rstrip("/"))
    if model and model.strip():
        settings = replace(settings, model=model.strip())
    return AttackPlanner(
        settings,
        usage_log=output_dir / "llm-usage" / "red.jsonl",
        clock=time.monotonic,
        now=lambda: datetime.now(UTC),
    )


def _integrated_submit_factory(client: GrcClient, queue: FindingQueue) -> Callable[[str], Submit]:
    """Integrated mode: submit to GRC via API-03, queueing when GRC is unavailable."""

    def for_asset(_asset_id: str) -> Submit:
        def submit(data: bytes) -> object:
            return submit_finding(client, queue, data)

        return submit

    return for_asset


def _live_runner_factory(
    targets: Sequence[CampaignTarget],
    *,
    scope: ScopeConfig,
    secrets: SecretStore,
    exercise_run_id: str,
    kit: ProbeKit | None,
    oob_url: str = LAB_OOB_URL,
) -> RunnerFactory:
    """--live: build a per-asset live runner that drives the engines against the real lab.

    Each asset's ``run_one`` is pinned to that asset's recon'd ports via
    :func:`~red_team.live_runner.build_live_runner`, planning with the same ``kit`` the
    campaign uses so the seeded endpoints match; the submit half is composed by ``main``.
    ``oob_url`` is the lab OOB listener: the loopback one by default, ``LAB_OOB_URL``
    (``http://oob-listener.lab:8080``) inside the compose stack.
    """
    asms = {t.asset_id: t.asm for t in targets}

    def factory(asset_id: str) -> tuple[RunOne, Submit]:
        run_one = build_live_runner(
            asms[asset_id],
            asset_id=asset_id,
            scope=scope,
            secrets=secrets,
            exercise_run_id=exercise_run_id,
            kit=kit,
            oob_listener=LiveOobListener(oob_url),  # lab-only: confirm blind-SSRF callbacks
        )
        return run_one, lambda _data: None  # submit is replaced by main's submit_for

    return factory


def _live_chain_verifier_factory(
    targets: Sequence[CampaignTarget],
    *,
    scope: ScopeConfig,
    secrets: SecretStore,
    exercise_run_id: str,
) -> ChainVerifierFactory:
    """--live: build a per-asset M03-03 chain verifier, pinned to that asset's recon'd surface
    through the same guard and transport the engine runner uses (see
    :func:`~red_team.live_runner.build_chain_verifier`)."""
    asms = {t.asset_id: t.asm for t in targets}

    def factory(asset_id: str) -> VerifyChain:
        return build_chain_verifier(
            asms[asset_id],
            scope=scope,
            secrets=secrets,
            exercise_run_id=exercise_run_id,
        )

    return factory


def _standalone_submit_factory(queue: FindingQueue) -> Callable[[str], Submit]:
    """Standalone mode: no GRC, so every finding is written to the queue for a later flush."""

    def for_asset(_asset_id: str) -> Submit:
        def submit(data: bytes) -> object:
            queue.enqueue(data)
            return None  # queued: no GRC acknowledgement in standalone

        return submit

    return for_asset


def main(  # noqa: C901 - a linear sequence of guarded setup steps
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    runner_factory: RunnerFactory | None = None,
    chain_verifier_factory: ChainVerifierFactory | None = None,
    active_exercise: Callable[[], ActiveExercise] | None = None,
    grc_client: GrcClient | None = None,
    kit: ProbeKit | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the campaign CLI and return the exit code.

    ``runner_factory``, ``active_exercise`` and ``grc_client`` are injection seams for tests
    (a synthetic lab and a mock GRC); see the module docstring on the engine's live-transport
    boundary. A real invocation drives the engines only with ``--live`` (the separately
    approved lab path); without it, and with no injected ``runner_factory``, there is no runner
    and the run is refused.
    """
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    environ = os.environ if env is None else env

    def fail(code: int, kind: str, message: str) -> int:
        print(f"{PROG}: error [{kind}]: {message}", file=err)
        return code

    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:  # --help (0) or a usage error (2)
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE

    owned_client: GrcClient | None = None  # only a client we built here gets closed here
    try:
        _configure_logging(environ)
        scope = load_scope_config(args.scope)  # 1. scope first: nothing runs without a valid one
        settings = load_run_settings(environ)  # 2. mode and its settings

        secrets = SecretStore()
        queue = FindingQueue(args.output / QUEUE_DIR)
        audit = AuditLog(args.output / AUDIT_FILE, actor=args.actor)
        planner = _build_planner(
            args.output,
            enabled=not args.no_llm,
            base_url=environ.get("OLLAMA_BASE_URL"),
            model=environ.get("OLLAMA_CHAT_MODEL"),
        )

        # 3. resolve the exercise (fixture / EX-01) and build the per-asset submit
        if isinstance(settings, IntegratedSettings):
            if grc_client is None:
                # scope refuses a GRC URL that points at a lab host (never send the token there)
                grc_client = owned_client = GrcClient(settings.grc, scope=scope)
            reader = active_exercise or grc_client.fetch_active_exercise
            submit_for = _integrated_submit_factory(grc_client, queue)
        else:
            reader = active_exercise
            submit_for = _standalone_submit_factory(queue)
        exercise_run_id = resolve_exercise_run_id(settings, active_exercise=reader)

        # 4. the targets: recon output, plus any explicit --llm-target (M02-04). When only
        # LLM targets are given, a recon dir with no completed targets is not an error.
        if args.llm_target and not args.live:
            raise RunModeError("--llm-target needs --live: the LLM engine runs only live")
        try:
            targets = list(load_recon_targets(args.recon_dir, only=args.asset_id))
        except ReconDirError:
            if not args.llm_target:
                raise
            targets = []
        if args.llm_target:
            targets.extend(
                synth_llm_targets(
                    args.llm_target, exercise_run_id=exercise_run_id, asset_ids=args.asset_id
                )
            )
        if not targets:
            raise ReconDirError("no targets to attack: recon completed none and no --llm-target")

        if args.live and kit is None:
            # a unique per-run OOB token for blind-SSRF correlation: the lab listener keeps its
            # hits, so a fixed token could let a later run read an earlier run's callback as its
            # own (a false-positive). The same kit is used for planning and for the runner.
            # --llm-canary (when set) makes the leak check match a target whose planted secret
            # differs from the ProbeKit default.
            canary = {"llm_canary": args.llm_canary} if args.llm_canary else {}
            kit = ProbeKit(oob_label=token_hex(8), **canary)

        # 5. the engine runner. --live drives the real lab (separately approved); a test may
        # inject its own synthetic runner instead. Without either, there is nothing to run.
        if runner_factory is None:
            if not args.live:
                raise RunModeError(
                    "no engine runner: pass --live to drive the real lab (separately "
                    "approved), or inject run_one via main() for an offline test."
                )
            runner_factory = _live_runner_factory(
                targets,
                scope=scope,
                secrets=secrets,
                exercise_run_id=exercise_run_id,
                kit=kit,
                oob_url=environ.get("LAB_OOB_URL") or LAB_OOB_URL,
            )

        # the M03-03 chain stage runs only live (it opens real lab sockets, through the same
        # guard as the engines); offline/injected runs leave it off, so the campaign is
        # unchanged there.
        if chain_verifier_factory is None and args.live:
            chain_verifier_factory = _live_chain_verifier_factory(
                targets,
                scope=scope,
                secrets=secrets,
                exercise_run_id=exercise_run_id,
            )

        def runner_for(asset_id: str) -> tuple[RunOne, Submit]:
            run_one, _ = runner_factory(asset_id)  # the factory owns verification
            return run_one, submit_for(asset_id)

        results = run_campaigns(  # 6. the run
            targets,
            exercise_run_id=exercise_run_id,
            runner_for=runner_for,
            secrets=secrets,
            planner=planner,
            audit=audit,
            kit=kit,
            chain_verifier_for=chain_verifier_factory,
        )
        _write_campaign_run(
            args.output, mode=settings.mode.value, exercise_run_id=exercise_run_id, results=results
        )
    except ScopeConfigError as exc:
        return fail(EXIT_CONFIG, "config", _scope_error_text(exc))
    except OutOfScopeError as exc:  # pragma: no cover - the approved live-verification path
        return fail(EXIT_SCOPE, "scope", f"refused by the scope guard: {exc.decision.reason}")
    except NoActiveExerciseError:
        return fail(EXIT_GRC, "grc", "no active exercise (EX-01)")
    except GrcError as exc:
        return fail(EXIT_GRC, "grc", f"{type(exc).__name__}: {exc}")
    except ReconDirError as exc:
        return fail(EXIT_CONFIG, "config", str(exc))
    except (RunModeError, FixtureError) as exc:
        return fail(EXIT_CONFIG, "config", str(exc))
    except ValueError as exc:  # settings validation (GRC_BASE_URL, RED_SERVICE_TOKEN, ...)
        return fail(EXIT_CONFIG, "config", str(exc))
    except OSError as exc:
        return fail(EXIT_IO, "io", exc.strerror or type(exc).__name__)
    except KeyboardInterrupt:
        return fail(EXIT_INTERRUPTED, "interrupted", "stopped by the operator")
    except Exception as exc:  # noqa: BLE001 - last resort: print the type, nothing else
        return fail(EXIT_INTERNAL, "internal", type(exc).__name__)
    finally:
        if owned_client is not None:
            owned_client.close()

    _print_summary(results, mode=settings.mode.value, exercise_run_id=exercise_run_id, out=out)
    return campaign_exit_code(results)
