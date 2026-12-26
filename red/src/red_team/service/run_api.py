"""Red's run-trigger API: lets the operator console start a recon + campaign run over HTTP
instead of the CLI, and poll its result.

This is a thin HTTP front over the same entry points the CLI uses (:func:`red_team.recon.cli.main`
and :func:`red_team.cli.main`), called in-process with an explicit ``env`` mapping (never by
mutating ``os.environ``, so concurrent runs cannot interfere with each other). No new attack
surface is introduced: the scope guard and the R1 gate run exactly as they do from the CLI,
and the GUI can only toggle the same ``--live`` / ``--no-llm`` flags the CLI already exposes --
it cannot name an arbitrary target. Stdlib only (WSGI + threads), matching :mod:`.health`,
so the core runtime stays dependency-light.

Access control, in the order a request meets it:

1. **Bind address.** ``RED_API_HOST`` (default ``127.0.0.1``). The container sets ``0.0.0.0``
   inside its own network namespace; compose publishes it on ``127.0.0.1:8002`` only (STD s.8).
2. **Origin allowlist** (a browser-only control, not authentication). Browsers may call the
   API only from the console origins in ``RED_CORS_ORIGINS`` (comma-separated, exact
   ``scheme://host:port``; defaults to the frontend on :5173 and the static console on
   :8999/:9000). Any other ``Origin`` (including ``null``) is refused with 403 before it
   reaches a route. Requests with no ``Origin`` (curl, scripts) skip this step.
3. **Service token** (STD s.4). When ``ADMIN_SERVICE_TOKEN`` is set, every route except
   ``GET /health`` and CORS preflights needs ``X-Service-Token: <that token>`` (compared in
   constant time), else 401. ``MODE=integrated`` refuses to start without one. Standalone
   with no token stays open to local callers, as before.
4. **Operator identity** (SRS M01-06). In ``MODE=integrated``, starting a run also needs a
   GRC human session (``Authorization: Bearer``) with role ``red_operator`` or ``admin``; the
   name is recorded on the run and in ``runs/operator-audit.jsonl``.
5. **Limits.** A ``POST`` body over 4 KiB is a 413; a second run while one is still active
   is a 409 ``run_active`` (one Chromium-driving run at a time).

Routes:

====  ===============================  ================================================
GET   /health                          ``{status, service, version, mode}``
POST  /api/v1/red/runs                 ``{live?, no_llm?}`` -> 202 ``{run_id}``
GET   /api/v1/red/runs                 run summaries, newest first
GET   /api/v1/red/runs/{id}            full record: status, campaign_run, audit, error
GET   /api/v1/red/runs/{id}/recon      the run's recon summary + Attack Surface Map per asset
GET   /api/v1/red/runs/{id}/findings   the run's exported (gate-verified) Finding payloads
GET   /api/v1/red/scope                the loaded scope allowlist (read-only)
GET   /api/v1/red/services             Ollama + lab target reachability, checked server-side
====  ===============================  ================================================

Runs already on disk under ``runs/`` are loaded into the history at start, so the console
keeps its run history across restarts. The read routes only ever serve files the run itself
wrote; a run id or asset id that is not in the expected shape is a 404, never a path.
Findings are the export-guarded bytes from the run's queue (verified-only, secret-checked,
placeholders in place of live credentials), so nothing here exposes more than API-03 would.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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

#: run ids are ``uuid4().hex[:12]``; asset ids are UUIDs. Anything else never touches the disk.
_RUN_ID_RE = re.compile(r"^[0-9a-f]{12}$")
_ASSET_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

#: the Red-only lab processes the live runner drives (lab/README.md); checked by TCP connect only.
#: ``RED_LAB_SERVICES`` (``name=host:port,...``) replaces them, e.g. the lab hostnames in compose.
LAB_SERVICES: tuple[tuple[str, str, int], ...] = (
    ("lab-vulnapp", "127.0.0.1", 8099),
    ("lab-oob-listener", "127.0.0.1", 18080),
)

#: the header and env var of the operator token (STD s.4 / s.8).
TOKEN_HEADER = "X-Service-Token"  # noqa: S105 - a header name, not a secret
TOKEN_ENV = "ADMIN_SERVICE_TOKEN"  # noqa: S105 - an env var name, not a secret
#: a run request is ``{live?, no_llm?}``; anything this large is not one.
MAX_BODY_BYTES = 4096
#: runs that are still working (one at a time: each live run drives Chromium).
ACTIVE_STATUSES = frozenset({"queued", "recon", "campaign"})

#: browser origins allowed to call the API (the operator consoles); override with RED_CORS_ORIGINS.
DEFAULT_CORS_ORIGINS: tuple[str, ...] = tuple(
    f"http://{host}:{port}" for port in (5173, 8999, 9000) for host in ("localhost", "127.0.0.1")
)

_StartResponse = Callable[..., object]


def allowed_origins(environ: dict[str, str] | None = None) -> frozenset[str]:
    """``RED_CORS_ORIGINS`` (comma-separated, exact ``scheme://host:port``) or the defaults."""
    env = os.environ if environ is None else environ
    raw = env.get("RED_CORS_ORIGINS")
    if raw is None:
        return frozenset(DEFAULT_CORS_ORIGINS)
    return frozenset(o.strip().rstrip("/") for o in raw.split(",") if o.strip())


def service_token(environ: dict[str, str] | None = None) -> str:
    """The operator token callers must present; empty means none is configured."""
    env = os.environ if environ is None else environ
    return (env.get(TOKEN_ENV) or "").strip()


def lab_services(environ: dict[str, str] | None = None) -> tuple[tuple[str, str, int], ...]:
    """``RED_LAB_SERVICES`` (``name=host:port,...``) or :data:`LAB_SERVICES`."""
    env = os.environ if environ is None else environ
    raw = env.get("RED_LAB_SERVICES")
    if not raw:
        return LAB_SERVICES
    out: list[tuple[str, str, int]] = []
    for item in raw.split(","):
        name, _, addr = item.strip().partition("=")
        host, _, port = addr.rpartition(":")
        if not (name and host and port.isdigit()):
            raise ValueError(f"RED_LAB_SERVICES: bad entry {item.strip()!r} (want name=host:port)")
        out.append((name, host, int(port)))
    return tuple(out)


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
    source: str = "api"  # "api" (started by this process) | "disk" (loaded from runs/ at start)
    started_by: str | None = None  # verified GRC operator (integrated mode)

    def summary(self) -> dict[str, Any]:
        return {
            "run_id": self.id,
            "status": self.status,
            "live": self.live,
            "no_llm": self.no_llm,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "source": self.source,
            "started_by": self.started_by,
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
        rec = RunRecord(
            id=uuid.uuid4().hex[:12],
            live=live,
            no_llm=no_llm,
            started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )
        with self._lock:
            self._runs[rec.id] = rec
        return rec

    def add(self, rec: RunRecord) -> None:
        with self._lock:
            self._runs.setdefault(rec.id, rec)

    def get(self, run_id: str) -> RunRecord | None:
        with self._lock:
            return self._runs.get(run_id)

    def list(self) -> list[RunRecord]:
        with self._lock:
            return sorted(self._runs.values(), key=lambda r: r.started_at, reverse=True)

    def create_if_idle(self, *, live: bool, no_llm: bool) -> RunRecord | None:
        """A new run, or ``None`` while another one is still active (checked under the lock)."""
        with self._lock:
            if any(r.status in ACTIVE_STATUSES for r in self._runs.values()):
                return None
            rec = RunRecord(
                id=uuid.uuid4().hex[:12],
                live=live,
                no_llm=no_llm,
                started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            )
            self._runs[rec.id] = rec
            return rec


def _execute(rec: RunRecord, *, scope: Path, fixtures: Path, runs_dir: Path) -> None:
    """Recon then campaign, in-process, against the record's own output directory."""
    import io

    from red_team.cli import main as campaign_main
    from red_team.recon.cli import main as recon_main

    run_dir = runs_dir / rec.id
    recon_out = run_dir / "recon"
    campaign_out = run_dir / "out"
    env = {
        **os.environ,
        "MODE": "standalone",
        "FIXTURES_DIR": str(fixtures),
        "EXERCISE_RUN_ID": DEFAULT_EXERCISE_RUN_ID,
    }
    log_buf = io.StringIO()

    def tail() -> None:
        rec.log_tail = log_buf.getvalue().splitlines()[-200:]

    try:
        rec.status = "recon"
        tail()
        rc = recon_main(
            [
                "--scope",
                str(scope),
                "--output",
                str(recon_out),
                "--inputs",
                str(fixtures / "inputs"),
            ],
            env=env,
            stdout=log_buf,
            stderr=log_buf,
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
            if audit_jsonl.is_file()
            else []
        )
        rec.status = "done"
    except Exception as exc:  # the operator sees this; nothing here is secret
        rec.status, rec.error = "error", f"{type(exc).__name__}: {exc}"
    finally:
        rec.finished_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        tail()


def _read_json(path: Path) -> Any:
    """A JSON file the run wrote, or ``None`` when it is missing or unreadable."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def _iso_mtime(path: Path) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(path.stat().st_mtime))


def load_runs_from_disk(runs_dir: Path, store: RunStore) -> int:
    """Put every run directory already under ``runs_dir`` into the history. Returns the count.

    A run with a ``campaign_run.json`` is ``done``; one that stopped after recon is ``error``.
    ``live`` is not recorded on disk, so it is reported from the audit trail when it says so.
    """
    n = 0
    if not runs_dir.is_dir():
        return 0
    for d in runs_dir.iterdir():
        if not (d.is_dir() and _RUN_ID_RE.match(d.name)):
            continue
        out = d / "out"
        campaign = _read_json(out / "campaign_run.json")
        audit = _read_jsonl(out / "audit" / "red.jsonl")
        recon = _read_json(d / "recon" / "recon_run.json")
        started = (recon or {}).get("generated_at") if isinstance(recon, dict) else None
        rec = RunRecord(id=d.name, source="disk", started_at=started or _iso_mtime(d))
        rec.finished_at = _iso_mtime(out / "campaign_run.json") if campaign else _iso_mtime(d)
        if isinstance(campaign, dict):
            rec.status, rec.campaign_run, rec.audit = "done", campaign, audit
            rec.no_llm = not any(a.get("plan_source") == "llm" for a in campaign.get("assets", []))
        else:
            rec.status, rec.error = (
                "error",
                "no campaign result on disk (the run stopped after recon)",
            )
        rec.live = any(row.get("action") == "engine.run" for row in audit)
        store.add(rec)
        n += 1
    return n


def recon_view(run_dir: Path) -> dict[str, Any]:
    """The run's recon summary plus each completed asset's Attack Surface Map and report."""
    recon_dir = run_dir / "recon"
    summary = _read_json(recon_dir / "recon_run.json")
    assets = []
    for t in (summary or {}).get("targets", []) if isinstance(summary, dict) else []:
        asset_id = str(t.get("asset_id", ""))
        if not _ASSET_ID_RE.match(asset_id):
            continue
        assets.append(
            {
                "asset_id": asset_id,
                "status": t.get("status"),
                "asm": _read_json(recon_dir / asset_id / "attack_surface_map.json"),
                "report": _read_json(recon_dir / asset_id / "recon_report.json"),
            }
        )
    return {"summary": summary, "assets": assets}


def findings_view(run_dir: Path) -> dict[str, Any]:
    """The run's exported Finding payloads: the queue (awaiting GRC) and any GRC rejected."""
    queue = run_dir / "out" / "queue"

    def load(folder: Path) -> list[Any]:
        if not folder.is_dir():
            return []
        return [f for f in (_read_json(p) for p in sorted(folder.glob("*.json"))) if f is not None]

    return {"queued": load(queue), "rejected": load(queue / "rejected")}


def scope_view(scope_path: Path) -> dict[str, Any]:
    """The allowlist as the scope guard loads it (validated).

    An invalid file is reported, not served.
    """
    from red_team.scope.config import load_scope_config
    from red_team.scope.errors import ScopeConfigError

    try:
        cfg = load_scope_config(scope_path)
    except ScopeConfigError as exc:
        return {"valid": False, "error": str(exc)}
    return {
        "valid": True,
        "file": scope_path.name,
        "allowed_hosts": sorted(cfg.allowed_hosts),
        "allowed_networks": [str(n) for n in cfg.allowed_networks],
        "allowed_schemes": sorted(cfg.allowed_schemes),
        "strict_hosts": not cfg.admit_unlisted_hosts_in_allowed_networks,
    }


def ollama_base_url(environ: dict[str, str] | None = None) -> str:
    """Where the A-03 planner reaches Ollama.

    ``OLLAMA_BASE_URL`` (STD s.8) when set, otherwise the planner default.
    """
    from red_team.orchestrator.planner import DEFAULT_BASE_URL

    env = os.environ if environ is None else environ
    return (env.get("OLLAMA_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")


def _check_ollama(base_url: str, timeout_s: float = 2.0) -> dict[str, Any]:
    started = time.monotonic()
    try:
        with urllib.request.urlopen(base_url + "/api/tags", timeout=timeout_s) as r:  # noqa: S310 - local, operator-configured
            tags = json.loads(r.read().decode("utf-8"))
        models = [m.get("name") for m in tags.get("models", []) if isinstance(m, dict)]
        return {
            "name": "ollama",
            "kind": "llm",
            "endpoint": base_url,
            "up": True,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "models": models,
        }
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {
            "name": "ollama",
            "kind": "llm",
            "endpoint": base_url,
            "up": False,
            "error": type(exc).__name__,
        }


def _check_tcp(name: str, host: str, port: int, timeout_s: float = 1.0) -> dict[str, Any]:
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            pass
        return {
            "name": name,
            "kind": "lab",
            "endpoint": f"{host}:{port}",
            "up": True,
            "latency_ms": int((time.monotonic() - started) * 1000),
        }
    except OSError as exc:
        return {
            "name": name,
            "kind": "lab",
            "endpoint": f"{host}:{port}",
            "up": False,
            "error": type(exc).__name__,
        }


def services_view(environ: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Reachability of the things a Red run depends on. A TCP connect only for the lab."""
    return [_check_ollama(ollama_base_url(environ))] + [
        _check_tcp(*s) for s in lab_services(environ)
    ]


def _cors(origin: str) -> list[tuple[str, str]]:
    """CORS headers for one allowed origin (never ``*``)."""
    return [
        ("Access-Control-Allow-Origin", origin),
        ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
        ("Access-Control-Allow-Headers", f"Content-Type, Authorization, {TOKEN_HEADER}"),
        ("Vary", "Origin"),
    ]


OPERATOR_ROLES = frozenset({"red_operator", "admin"})


class OperatorRefusedError(Exception):
    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def grc_operator(base_url: str, opener: Callable = urllib.request.urlopen) -> Callable[[str], str]:
    """``Authorization`` header -> GRC user name. Fails closed when GRC cannot confirm it."""

    def check(authorization: str) -> str:
        scheme, _, bearer = authorization.partition(" ")
        if scheme.lower() != "bearer" or not bearer.strip():
            raise OperatorRefusedError("401 Unauthorized", "sign in to GRC: an operator is required")
        req = urllib.request.Request(  # noqa: S310 - the operator's configured GRC base URL
            base_url.rstrip("/") + "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {bearer.strip()}"},
        )
        try:
            with opener(req, timeout=3) as resp:
                who = json.loads(resp.read())
        except urllib.error.HTTPError as e:
            status = "401 Unauthorized" if e.code in (401, 403) else "503 Service Unavailable"
            raise OperatorRefusedError(status, "GRC did not accept the session") from e
        except (OSError, ValueError) as e:
            raise OperatorRefusedError("503 Service Unavailable", "GRC is unreachable") from e
        name = str(who.get("actor", "")).removeprefix("user:") if isinstance(who, dict) else ""
        if not name or who.get("kind") != "human" or who.get("role") not in OPERATOR_ROLES:
            raise OperatorRefusedError("403 Forbidden", "a Red operator or administrator is required")
        return name

    return check


def make_app(
    *,
    mode: str = "standalone",
    scope: Path = DEFAULT_SCOPE,
    fixtures: Path = DEFAULT_FIXTURES,
    runs_dir: Path = DEFAULT_RUNS_DIR,
    store: RunStore | None = None,
    origins: frozenset[str] | None = None,
    token: str | None = None,
    operator: Callable[[str], str] | None = None,
) -> Callable[[dict, _StartResponse], Iterable[bytes]]:
    """The WSGI app.

    ``origins`` / ``token`` default to ``RED_CORS_ORIGINS`` / ``ADMIN_SERVICE_TOKEN``.
    """
    runs_dir.mkdir(parents=True, exist_ok=True)
    allowed = allowed_origins() if origins is None else origins
    expected = (service_token() if token is None else token).encode()
    if operator is None and mode == "integrated":
        operator = grc_operator(os.environ.get("GRC_BASE_URL") or "http://grc:8000")
    if store is None:
        store = RunStore()
        load_runs_from_disk(runs_dir, store)

    def run_dir_for(run_id: str) -> Path | None:
        """The on-disk folder of a known run; ``None`` for a malformed or unknown id."""
        if not _RUN_ID_RE.match(run_id) or store.get(run_id) is None:
            return None
        d = runs_dir / run_id
        return d if d.is_dir() else None

    def respond(
        start_response: _StartResponse, code: str, payload: dict[str, Any] | list[Any]
    ) -> list[bytes]:
        body = json.dumps(payload).encode()
        start_response(
            code, [("Content-Type", "application/json"), ("Content-Length", str(len(body)))]
        )
        return [body]

    def app(environ: dict, start_response: _StartResponse) -> Iterable[bytes]:
        origin = environ.get("HTTP_ORIGIN")
        if origin is not None and origin.rstrip("/") not in allowed:
            # A browser request from a site that is not an operator console (incl. "null").
            return respond(
                start_response,
                "403 Forbidden",
                {
                    "error": {
                        "code": "origin_not_allowed",
                        "message": "origin not in RED_CORS_ORIGINS",
                    }
                },
            )
        if origin is None:
            return route(environ, start_response)
        cors = _cors(origin.rstrip("/"))

        def with_cors(status: str, headers: list[tuple[str, str]], *exc: object) -> object:
            return start_response(status, headers + cors, *exc)

        return route(environ, with_cors)

    def route(environ: dict, start_response: _StartResponse) -> Iterable[bytes]:
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "/")

        if method == "OPTIONS":
            start_response("204 No Content", [])
            return [b""]

        if path == "/health" and method == "GET":
            return respond(start_response, "200 OK", health_payload(mode=mode))

        if expected:
            presented = (environ.get("HTTP_X_SERVICE_TOKEN") or "").encode()
            if not hmac.compare_digest(presented, expected):
                return respond(
                    start_response,
                    "401 Unauthorized",
                    {"error": {"code": "unauthorized", "message": f"{TOKEN_HEADER} required"}},
                )

        if path == "/api/v1/red/runs" and method == "POST":
            started_by = None
            if operator is not None:
                try:
                    started_by = operator(environ.get("HTTP_AUTHORIZATION") or "")
                except OperatorRefusedError as e:
                    code = "forbidden" if e.status.startswith("403") else "unauthorized"
                    return respond(
                        start_response, e.status, {"error": {"code": code, "message": e.message}}
                    )
            try:
                length = int(environ.get("CONTENT_LENGTH") or 0)
            except ValueError:
                length = -1
            if length < 0:
                return respond(
                    start_response, "400 Bad Request", {"error": {"code": "bad_request"}}
                )
            if length > MAX_BODY_BYTES:
                return respond(
                    start_response,
                    "413 Content Too Large",
                    {"error": {"code": "body_too_large", "max_bytes": MAX_BODY_BYTES}},
                )
            try:
                raw = environ["wsgi.input"].read(length) if length else b"{}"
                body = json.loads(raw or b"{}")
            except (ValueError, json.JSONDecodeError):
                return respond(
                    start_response, "400 Bad Request", {"error": {"code": "bad_request"}}
                )
            if not isinstance(body, dict):
                return respond(
                    start_response, "400 Bad Request", {"error": {"code": "bad_request"}}
                )
            live = bool(body.get("live", False))
            no_llm = bool(body.get("no_llm", True))
            rec = store.create_if_idle(live=live, no_llm=no_llm)
            if rec is None:
                return respond(
                    start_response,
                    "409 Conflict",
                    {"error": {"code": "run_active", "message": "a run is still in progress"}},
                )
            rec.started_by = started_by
            entry = {"ts": rec.started_at, "actor": started_by or "service-token",
                     "action": "run_started", "run_id": rec.id, "live": live}
            with (runs_dir / "operator-audit.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
            t = threading.Thread(
                target=_execute,
                args=(rec,),
                kwargs={"scope": scope, "fixtures": fixtures, "runs_dir": runs_dir},
                daemon=True,
            )
            t.start()
            return respond(start_response, "202 Accepted", rec.summary())

        if path == "/api/v1/red/runs" and method == "GET":
            return respond(start_response, "200 OK", [r.summary() for r in store.list()])

        if path == "/api/v1/red/scope" and method == "GET":
            return respond(start_response, "200 OK", scope_view(scope))

        if path == "/api/v1/red/services" and method == "GET":
            return respond(start_response, "200 OK", services_view())

        parts = path.strip("/").split("/")  # api v1 red runs <id> [recon|findings]
        if len(parts) == 6 and parts[:4] == ["api", "v1", "red", "runs"] and method == "GET":
            d = run_dir_for(parts[4])
            if d is None or parts[5] not in ("recon", "findings"):
                return respond(start_response, "404 Not Found", {"error": {"code": "not_found"}})
            view = recon_view(d) if parts[5] == "recon" else findings_view(d)
            return respond(start_response, "200 OK", view)

        if path.startswith("/api/v1/red/runs/") and method == "GET":
            run_id = path.rsplit("/", 1)[-1]
            rec = store.get(run_id)
            if rec is None:
                return respond(start_response, "404 Not Found", {"error": {"code": "not_found"}})
            return respond(start_response, "200 OK", rec.as_dict())

        return respond(start_response, "404 Not Found", {"error": {"code": "not_found"}})

    return app


def check_startup(environ: dict[str, str] | None = None) -> None:
    """Fail closed: integrated mode never serves without an operator token; bad config stops."""
    env = os.environ if environ is None else environ
    if env.get("MODE", "standalone") == "integrated" and not service_token(env):
        raise SystemExit(f"red run API: MODE=integrated needs {TOKEN_ENV} (STD s.4)")
    lab_services(env)  # raises on a malformed RED_LAB_SERVICES


def serve(
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    mode: str = "standalone",
    fixtures: Path = DEFAULT_FIXTURES,
) -> None:  # pragma: no cover
    from wsgiref.simple_server import make_server

    with make_server(host, port, make_app(mode=mode, fixtures=fixtures)) as httpd:
        auth = "token required" if service_token() else "no token (local only)"
        log.info("red run-trigger API on http://%s:%d (mode=%s, %s)", host, port, mode, auth)
        print(f"red run-trigger API on http://{host}:{port}  ({auth})")
        httpd.serve_forever()


def main() -> None:  # pragma: no cover - the live entry point
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    check_startup()
    serve(
        host=os.environ.get("RED_API_HOST", "127.0.0.1"),
        port=int(os.environ.get("RED_API_PORT", DEFAULT_PORT)),
        mode=os.environ.get("MODE", "standalone"),
        fixtures=Path(os.environ.get("RED_FIXTURES_DIR") or DEFAULT_FIXTURES),
    )


__all__ = ["RunRecord", "RunStore", "make_app", "serve", "DEFAULT_PORT"]
