"""Red's run-trigger API: lets the operator console start a recon + campaign run over HTTP
instead of the CLI, and poll its result.

This is a thin HTTP front over the same entry points the CLI uses (:func:`red_team.recon.cli.main`
and :func:`red_team.cli.main`), called in-process with an explicit ``env`` mapping (never by
mutating ``os.environ``, so concurrent runs cannot interfere with each other). No new attack
surface is introduced: the scope guard and the R1 gate run exactly as they do from the CLI,
and the GUI can only toggle the same ``--live`` / ``--no-llm`` flags the CLI already exposes --
it cannot name an arbitrary target. Stdlib only (WSGI + threads), matching :mod:`.health`,
so the core runtime stays dependency-light.

Routes (CORS-open, 127.0.0.1-bound, no auth -- a local operator tool, like ``.health``):

====  ===============================  ================================================
GET   /health                          ``{status, service, version, mode}``
POST  /api/v1/red/runs                 ``{live?, no_llm?}`` -> 202 ``{run_id}``
GET   /api/v1/red/runs                 run summaries, newest first
GET   /api/v1/red/runs/{id}            full record: status, campaign_run, audit, error
====  ===============================  ================================================
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from red_team import __version__
from red_team.service.health import health_payload

log = logging.getLogger(__name__)

RED_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SCOPE = RED_ROOT / "config" / "scope.yaml"
DEFAULT_FIXTURES = RED_ROOT / "lab" / "fixtures"
DEFAULT_RUNS_DIR = RED_ROOT / "runs"
DEFAULT_PORT = 8912
# Standalone mode replays the fixed fixture exercise only (STD s.3); the fixtures under
# DEFAULT_FIXTURES are keyed to this id, so a random one is refused by recon's own check.
DEFAULT_EXERCISE_RUN_ID = "66f67171-8704-4437-9b92-de4f9b4715af"

_StartResponse = Callable[[str, list[tuple[str, str]]], object]


@dataclass
class RunRecord:
    id: str
    status: str = "queued"  # queued | recon | campaign | done | error
    live: bool = False
    no_llm: bool = True
    started_at: str = ""
    finished_at: str | None = None
    campaign_run: dict[str, Any] | None = None
    audit: list[dict[str, Any]] | None = None
    error: str | None = None
    log_tail: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "run_id": self.id, "status": self.status, "live": self.live, "no_llm": self.no_llm,
            "started_at": self.started_at, "finished_at": self.finished_at,
        }

    def as_dict(self) -> dict[str, Any]:
        d = self.summary()
        d["campaign_run"] = self.campaign_run
        d["audit"] = self.audit
        d["error"] = self.error
        d["log_tail"] = self.log_tail[-40:]
        return d


class RunStore:
    """Thread-safe in-memory run registry. One process, one operator -- no persistence needed."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, RunRecord] = {}

    def create(self, *, live: bool, no_llm: bool) -> RunRecord:
        rec = RunRecord(id=uuid.uuid4().hex[:12], live=live, no_llm=no_llm,
                         started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        with self._lock:
            self._runs[rec.id] = rec
        return rec

    def get(self, run_id: str) -> RunRecord | None:
        with self._lock:
            return self._runs.get(run_id)

    def list(self) -> list[RunRecord]:
        with self._lock:
            return sorted(self._runs.values(), key=lambda r: r.started_at, reverse=True)


def _execute(rec: RunRecord, *, scope: Path, fixtures: Path, runs_dir: Path) -> None:
    """Recon then campaign, in-process, against the record's own output directory."""
    import io

    from red_team.cli import main as campaign_main
    from red_team.recon.cli import main as recon_main

    run_dir = runs_dir / rec.id
    recon_out = run_dir / "recon"
    campaign_out = run_dir / "out"
    env = {**os.environ, "MODE": "standalone", "FIXTURES_DIR": str(fixtures),
            "EXERCISE_RUN_ID": DEFAULT_EXERCISE_RUN_ID}
    log_buf = io.StringIO()

    def tail() -> None:
        rec.log_tail = log_buf.getvalue().splitlines()[-200:]

    try:
        rec.status = "recon"
        tail()
        rc = recon_main(
            ["--scope", str(scope), "--output", str(recon_out), "--inputs", str(fixtures / "inputs")],
            env=env, stdout=log_buf, stderr=log_buf,
        )
        tail()
        if rc != 0:
            rec.status, rec.error = "error", f"recon exited {rc}: see log_tail"
            rec.finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            return

        rec.status = "campaign"
        argv = ["--scope", str(scope), "--recon-dir", str(recon_out), "--output", str(campaign_out)]
        if rec.no_llm:
            argv.append("--no-llm")
        if rec.live:
            argv.append("--live")
        rc = campaign_main(argv, env=env, stdout=log_buf, stderr=log_buf)
        tail()
        if rc not in (0, 1):  # 1 = some findings queued/rejected/errored -- still a real result
            rec.status, rec.error = "error", f"campaign exited {rc}: see log_tail"
            rec.finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            return

        run_json = campaign_out / "campaign_run.json"
        audit_jsonl = campaign_out / "audit" / "red.jsonl"
        rec.campaign_run = json.loads(run_json.read_text()) if run_json.is_file() else None
        rec.audit = (
            [json.loads(line) for line in audit_jsonl.read_text().splitlines() if line.strip()]
            if audit_jsonl.is_file() else []
        )
        rec.status = "done"
    except Exception as exc:  # the operator sees this; nothing here is secret
        rec.status, rec.error = "error", f"{type(exc).__name__}: {exc}"
    finally:
        rec.finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        tail()


def _cors(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return headers + [
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
        ("Access-Control-Allow-Headers", "Content-Type"),
    ]


def make_app(
    *, mode: str = "standalone", scope: Path = DEFAULT_SCOPE, fixtures: Path = DEFAULT_FIXTURES,
    runs_dir: Path = DEFAULT_RUNS_DIR, store: RunStore | None = None,
) -> Callable[[dict, _StartResponse], Iterable[bytes]]:
    runs_dir.mkdir(parents=True, exist_ok=True)
    store = store or RunStore()

    def respond(start_response: _StartResponse, code: str, payload: dict[str, Any] | list[Any]) -> list[bytes]:
        body = json.dumps(payload).encode()
        start_response(code, _cors([("Content-Type", "application/json"),
                                     ("Content-Length", str(len(body)))]))
        return [body]

    def app(environ: dict, start_response: _StartResponse) -> Iterable[bytes]:
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "/")

        if method == "OPTIONS":
            start_response("204 No Content", _cors([]))
            return [b""]

        if path == "/health" and method == "GET":
            return respond(start_response, "200 OK", health_payload(mode=mode))

        if path == "/api/v1/red/runs" and method == "POST":
            try:
                length = int(environ.get("CONTENT_LENGTH") or 0)
                raw = environ["wsgi.input"].read(length) if length else b"{}"
                body = json.loads(raw or b"{}")
            except (ValueError, json.JSONDecodeError):
                return respond(start_response, "400 Bad Request", {"error": {"code": "bad_request"}})
            live = bool(body.get("live", False))
            no_llm = bool(body.get("no_llm", True))
            rec = store.create(live=live, no_llm=no_llm)
            t = threading.Thread(
                target=_execute, args=(rec,), kwargs={"scope": scope, "fixtures": fixtures, "runs_dir": runs_dir},
                daemon=True,
            )
            t.start()
            return respond(start_response, "202 Accepted", rec.summary())

        if path == "/api/v1/red/runs" and method == "GET":
            return respond(start_response, "200 OK", [r.summary() for r in store.list()])

        if path.startswith("/api/v1/red/runs/") and method == "GET":
            run_id = path.rsplit("/", 1)[-1]
            rec = store.get(run_id)
            if rec is None:
                return respond(start_response, "404 Not Found", {"error": {"code": "not_found"}})
            return respond(start_response, "200 OK", rec.as_dict())

        return respond(start_response, "404 Not Found", {"error": {"code": "not_found"}})

    return app


def serve(*, host: str = "127.0.0.1", port: int = DEFAULT_PORT, mode: str = "standalone") -> None:  # pragma: no cover
    from wsgiref.simple_server import make_server

    with make_server(host, port, make_app(mode=mode)) as httpd:
        log.info("red run-trigger API on http://%s:%d (mode=%s)", host, port, mode)
        print(f"red run-trigger API on http://{host}:{port}  (POST /api/v1/red/runs to start one)")
        httpd.serve_forever()


def main() -> None:  # pragma: no cover - the live entry point
    mode = os.environ.get("MODE", "standalone")
    port = int(os.environ.get("RED_API_PORT", DEFAULT_PORT))
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    serve(mode=mode, port=port)


__all__ = ["RunRecord", "RunStore", "make_app", "serve", "DEFAULT_PORT"]
