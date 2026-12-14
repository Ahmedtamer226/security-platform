"""Command-line entry point for M02 recon: ``python -m red_team.recon``.

Usage::

    python -m red_team.recon --scope SCOPE_YAML --output DIR
                             [--inputs DIR] [--exercise-run-id UUID]
                             [--no-openapi-discovery]
                             [--max-pages N] [--max-depth N] [--min-interval SECONDS]

The run mode and its settings come from the environment, exactly as the services read
them (STD s.8): ``MODE`` (``standalone`` | ``integrated``, required, no default), then
``FIXTURES_DIR`` + ``EXERCISE_RUN_ID`` (standalone) or ``GRC_BASE_URL`` +
``RED_SERVICE_TOKEN`` (integrated). ``LOG_LEVEL`` sets the log level (default ``INFO``).

What it does, in order: load and validate ``--scope``; build the scope guard with the
system resolver (every crawl request then goes through the pinned transport, which
connects only to the addresses the guard vetted); read the settings; call
:func:`~red_team.recon.orchestrator.run_recon`; print a summary; exit with a code below.

Exit codes:

====  =========================================================================
0     Run completed; every planned target completed.
1     Run completed; at least one target ``failed`` or ``input_invalid``.
2     Usage error (bad or missing command-line arguments).
3     Configuration error: scope file missing or invalid, ``MODE`` or its
      settings invalid, fixture missing or malformed, unsafe output/input folder.
4     GRC failure in integrated mode (unavailable after the retries, rejected,
      invalid response). There is no fallback to fixtures.
5     Scope violation: a standalone fixture names a non-lab target (nothing was
      run), or at least one target ended in ``scope_violation``.
70    Internal error (the exception type is printed, nothing else).
74    I/O error while writing the results.
130   Interrupted.
====  =========================================================================

Output safety: the summary names asset IDs, statuses, reason codes and counts. It never
prints target URLs, tokens, cookie values or document content; error messages are the
library's fixed texts (field locations, never values).
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import TextIO

import httpx
from pydantic import ValidationError

from red_team.grc import GrcError
from red_team.recon.crawler import CrawlLimits
from red_team.recon.orchestrator import ReconRun, ReconRunError, TargetStatus, run_recon
from red_team.run_mode import FixtureError, RunModeError, StandaloneTargetError
from red_team.scope import (
    OutOfScopeError,
    Resolver,
    ScopeConfigError,
    ScopeGuard,
    SystemResolver,
    load_scope_config,
)

PROG = "python -m red_team.recon"

EXIT_OK = 0
EXIT_TARGET_FAILURES = 1
EXIT_USAGE = 2
EXIT_CONFIG = 3
EXIT_GRC = 4
EXIT_SCOPE = 5
EXIT_INTERNAL = 70
EXIT_IO = 74
EXIT_INTERRUPTED = 130

_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog=PROG,
        description=(
            "Red Team M02 recon: rank the in-scope targets, crawl each one through the "
            "scope guard, merge crawl/JS/OpenAPI/HAR findings and write one Attack "
            "Surface Map per target. Run mode and settings come from the environment "
            "(MODE, FIXTURES_DIR, EXERCISE_RUN_ID, GRC_BASE_URL, RED_SERVICE_TOKEN)."
        ),
        epilog=(
            "exit codes: 0 completed, 1 some targets failed, 2 usage, 3 configuration, "
            "4 GRC failure, 5 scope violation, 70 internal, 74 I/O, 130 interrupted"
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
        "--output",
        required=True,
        type=Path,
        metavar="DIR",
        help="results folder; must be absent or empty, outside FIXTURES_DIR and --inputs",
    )
    parser.add_argument(
        "--inputs",
        type=Path,
        metavar="DIR",
        help="local OpenAPI/HAR files per asset: DIR/<asset_id>/openapi.{json,yaml,yml}, *.har",
    )
    parser.add_argument(
        "--exercise-run-id",
        metavar="UUID",
        help="the running exercise (required in integrated mode; standalone uses the fixture one)",
    )
    parser.add_argument(
        "--no-openapi-discovery",
        action="store_true",
        help="do not request well-known OpenAPI paths on the targets (--inputs still apply)",
    )
    defaults = CrawlLimits()
    parser.add_argument(
        "--max-pages",
        type=_positive_int,
        default=defaults.max_pages,
        metavar="N",
        help=f"pages per target (default {defaults.max_pages})",
    )
    parser.add_argument(
        "--max-depth",
        type=_non_negative_int,
        default=defaults.max_depth,
        metavar="N",
        help=f"link depth (default {defaults.max_depth})",
    )
    parser.add_argument(
        "--min-interval",
        type=_non_negative_float,
        default=defaults.min_interval_s,
        metavar="SECONDS",
        help=f"pause between requests (default {defaults.min_interval_s})",
    )
    return parser


def _positive_int(text: str) -> int:
    value = _non_negative_int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _non_negative_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer") from None
    if value < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return value


def _non_negative_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number") from None
    if not 0 <= value < float("inf"):
        raise argparse.ArgumentTypeError("must be a non-negative number")
    return value


def _scope_error_text(exc: ScopeConfigError) -> str:
    """The first line, plus field locations for a validation error (never input values)."""
    first = str(exc).splitlines()[0] if str(exc) else "invalid scope config"
    cause = exc.__cause__
    if isinstance(cause, ValidationError):
        fields = sorted({".".join(str(p) for p in e["loc"]) or "(root)" for e in cause.errors()})
        head = first.split(":")[0]
        return f"{head}: invalid fields: {', '.join(fields)}"
    if "not valid YAML" in first:
        return first.split(": ")[0] + ": not valid YAML"  # YAML errors quote the file
    return first


def _print_summary(run: ReconRun, out: TextIO) -> None:
    print(
        f"recon run: mode={run.mode.value} exercise={run.exercise_run_id} "
        f"targets={len(run.outcomes)} skipped={len(run.skipped)} output={run.output_dir}",
        file=out,
    )
    for o in run.outcomes:
        endpoints = len(o.report.asm.endpoints) if o.report is not None else 0
        detail = f"endpoints={endpoints}" if o.error is None else f"error={o.error}"
        print(f"  target {o.rank} {o.asset_id} {o.status.value} {detail}", file=out)
    for s in run.skipped:
        print(f"  skipped {s.asset.asset_id} {s.reason.value}", file=out)


def _exit_code(run: ReconRun) -> int:
    statuses = {o.status for o in run.outcomes}
    if TargetStatus.SCOPE_VIOLATION in statuses:
        return EXIT_SCOPE
    if statuses & {TargetStatus.FAILED, TargetStatus.INPUT_INVALID}:
        return EXIT_TARGET_FAILURES
    return EXIT_OK


def _configure_logging(env: Mapping[str, str]) -> None:
    level = env.get("LOG_LEVEL", "INFO").upper()
    if level not in _LOG_LEVELS:
        raise RunModeError(f"LOG_LEVEL must be one of {', '.join(_LOG_LEVELS)}")
    logging.basicConfig(stream=sys.stderr, level=level, format="%(levelname)s %(name)s %(message)s")
    logging.getLogger("red_team").setLevel(level)
    for noisy in ("httpx", "httpcore"):  # their request lines would print full URLs
        logging.getLogger(noisy).setLevel(logging.WARNING)


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    resolver: Resolver | None = None,
    crawl_transport: httpx.BaseTransport | None = None,
    grc_transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the CLI and return the exit code.

    The keyword arguments exist for tests (synthetic DNS, mock lab, mock GRC); a normal
    invocation uses the system resolver and the pinned transport.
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

    try:
        _configure_logging(environ)
        config = load_scope_config(args.scope)  # 1. scope first: nothing runs without it
        guard = ScopeGuard(config, resolver if resolver is not None else SystemResolver())  # 2.
        limits = CrawlLimits(args.max_pages, args.max_depth, min_interval_s=args.min_interval)
        run = run_recon(  # 3. settings and mode, 4. the run
            environ,
            guard=guard,
            output_dir=args.output,
            inputs_dir=args.inputs,
            exercise_run_id=args.exercise_run_id,
            limits=limits,
            crawl_transport=crawl_transport,
            grc_transport=grc_transport,
            sleep=sleep,
            discover_openapi=not args.no_openapi_discovery,
        )
    except ScopeConfigError as exc:
        return fail(EXIT_CONFIG, "config", _scope_error_text(exc))
    except StandaloneTargetError as exc:
        return fail(EXIT_SCOPE, "scope", str(exc))  # asset IDs and reason codes only
    except OutOfScopeError as exc:
        return fail(EXIT_SCOPE, "scope", f"refused by the scope guard: {exc.decision.reason}")
    except GrcError as exc:
        return fail(EXIT_GRC, "grc", f"{type(exc).__name__}: {exc}")
    except (RunModeError, ReconRunError, FixtureError) as exc:
        return fail(EXIT_CONFIG, "config", str(exc))
    except ValueError as exc:  # settings validation (GRC_BASE_URL, RED_SERVICE_TOKEN, ...)
        return fail(EXIT_CONFIG, "config", str(exc))
    except OSError as exc:
        return fail(EXIT_IO, "io", exc.strerror or type(exc).__name__)
    except KeyboardInterrupt:
        return fail(EXIT_INTERRUPTED, "interrupted", "stopped by the operator")
    except Exception as exc:
        return fail(EXIT_INTERNAL, "internal", type(exc).__name__)

    _print_summary(run, out)
    return _exit_code(run)
