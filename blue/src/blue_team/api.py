"""HTTP API + SOC workbench (FastAPI). Container port 8000, host ``127.0.0.1:8003``.

Endpoints (Blue's own; the shared contracts are only the GRC calls Blue makes):

==========  ===========================================  ==================================
GET         /health                                      ``{status, service, version, mode}``
GET         /                                            SOC XAI triage workbench (HTML)
GET         /api/v1/blue/incidents[/{id}]                incidents with alerts, XAI, gate, KPIs
GET         /api/v1/blue/alerts                          all alerts
GET         /api/v1/blue/containment                     current ``containment.json``
GET         /api/v1/blue/metrics                         last confusion-matrix report
POST        /api/v1/blue/ingest                          process the lab log directory now
POST        /api/v1/blue/events                          collector intake (``X-Ingest-Token``)
POST        /api/v1/blue/incidents/{id}/approve          ``{analyst_id}`` - tier 1/2 approval
POST        /api/v1/blue/incidents/{id}/reject           ``{analyst_id, reason}``
POST        /api/v1/blue/incidents/{id}/rollback         ``{analyst_id}``
POST        /api/v1/blue/incidents/{id}/retest           replay related Red PoCs (M07-04)
POST        /api/v1/blue/incidents/{id}/resolve          ``{analyst_id, note}``
==========  ===========================================  ==================================

Incident, alert and containment reads and every state-changing call are authenticated and
fail closed (see :mod:`blue_team.auth`): integrated mode needs a GRC human session,
standalone mode needs ``BLUE_ANALYST_TOKEN``. Browsers may call from ``BLUE_CORS_ORIGINS``.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from blue_team import __version__
from blue_team.auth import Authenticator, AuthError
from blue_team.collectors.receiver import Intake, IntakeFull, start_syslog
from blue_team.config import BLUE_ROOT, load_settings
from blue_team.model_store import get_model
from blue_team.service import BlueService

WEB = Path(__file__).with_name("web") / "index.html"
MAX_BATCH_BYTES = 1_000_000
#: The shipped UIs: React shell (8090), its dev server (5173) and Red's operator page (8002).
DEFAULT_CORS_ORIGINS = ",".join(f"http://{host}:{port}" for host in ("127.0.0.1", "localhost") for port in (8090, 5173, 8002))


class AnalystBody(BaseModel):
    #: Used only in standalone mode; in integrated mode the GRC session decides who this is.
    analyst_id: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9._-]{2,63}$")
    reason: str = ""
    note: str = ""


def create_app(service: BlueService | None = None, authenticator: Authenticator | None = None) -> FastAPI:
    svc = service or BlueService(load_settings(), get_model())
    lock = threading.Lock()
    app = FastAPI(title="Blue Team (CNC 411)", version=__version__)
    # Only the shipped operator UIs may call this API from a browser. Credentials travel in
    # headers (never cookies).
    origins = [o.strip() for o in (os.environ.get("BLUE_CORS_ORIGINS") or DEFAULT_CORS_ORIGINS).split(",") if o.strip()]
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"],
                       allow_headers=["Authorization", "Content-Type", "X-Analyst-Token"])
    auth = authenticator or Authenticator(svc.s, analyst_token=os.environ.get("BLUE_ANALYST_TOKEN"))

    def check(authorization: str | None, token: str | None, *, read: bool) -> str | None:
        try:
            return auth.verify(authorization, token, read=read)
        except AuthError as e:
            raise HTTPException(e.status, {"error": {"code": e.code, "message": e.message, "field": None}}) from e

    def analyst_auth(authorization: str | None = Header(default=None),
                     x_analyst_token: str | None = Header(default=None)) -> str | None:
        return check(authorization, x_analyst_token, read=False)

    def reader_auth(authorization: str | None = Header(default=None),
                    x_analyst_token: str | None = Header(default=None)) -> None:
        check(authorization, x_analyst_token, read=True)

    def who(verified: str | None, body: AnalystBody) -> str:
        name = verified or body.analyst_id
        if not name:
            raise HTTPException(422, {"error": {"code": "invalid_request", "message": "analyst_id is required",
                                                "field": "analyst_id"}})
        return name

    def refuse(status: int, code: str, message: str) -> HTTPException:
        return HTTPException(status, {"error": {"code": code, "message": message, "field": None}})

    def get(iid: str):
        rec = svc.incidents.get(iid)
        if rec is None:
            raise HTTPException(404, {"error": {"code": "not_found", "message": "unknown incident", "field": None}})
        return rec

    def act(fn):
        try:
            with lock:
                return fn().to_json()
        except ValueError as e:
            raise HTTPException(409, {"error": {"code": "invalid_state", "message": str(e), "field": None}}) from e

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "blue", "version": __version__, "mode": svc.s.mode}

    @app.get("/", response_class=HTMLResponse)
    def workbench():
        return WEB.read_text(encoding="utf-8")

    @app.get("/api/v1/blue/incidents", dependencies=[Depends(reader_auth)])
    def incidents():
        return [r.to_json() for r in svc.incidents.values()]

    @app.get("/api/v1/blue/incidents/{iid}", dependencies=[Depends(reader_auth)])
    def incident(iid: str):
        return get(iid).to_json()

    @app.get("/api/v1/blue/alerts", dependencies=[Depends(reader_auth)])
    def alerts():
        return [a.to_json() for a in svc.alerts.values()]

    @app.get("/api/v1/blue/containment", dependencies=[Depends(reader_auth)])
    def containment():
        return svc.lab_proxy.read()

    @app.get("/api/v1/blue/metrics")
    def metrics():
        p = BLUE_ROOT / "reports" / "confusion_matrix.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}

    intake = Intake(svc.state / "intake")
    ingest_token = os.environ.get("BLUE_INGEST_TOKEN") or ""

    @app.post("/api/v1/blue/events")
    async def receive(request: Request):
        """Collector intake (M05-01): newline-delimited log lines, X-Ingest-Token."""
        if not ingest_token:
            raise refuse(503, "ingest_unavailable", "BLUE_INGEST_TOKEN is not set")
        given = request.headers.get("x-ingest-token", "")
        if not secrets.compare_digest(given.encode(), ingest_token.encode()):
            raise refuse(401, "unauthorized", "A valid collector token is required")
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BATCH_BYTES:
                raise refuse(413, "payload_too_large", "Send smaller batches")
        try:
            return intake.accept(body.decode("utf-8", "replace").splitlines())
        except IntakeFull as e:
            raise refuse(503, "intake_full", f"Nothing was stored ({e} is full); keep the batch and retry") from e

    @app.post("/api/v1/blue/ingest", dependencies=[Depends(analyst_auth)])
    def ingest():
        with lock:
            recs = svc.process_directory()
        return {"report": svc.ingest_report.as_dict() if svc.ingest_report else None,
                "incidents": [r.incident_id for r in recs]}

    @app.post("/api/v1/blue/incidents/{iid}/approve")
    def approve(iid: str, body: AnalystBody, verified: str | None = Depends(analyst_auth)):
        get(iid)
        analyst = who(verified, body)
        return act(lambda: svc.approve(iid, analyst))

    @app.post("/api/v1/blue/incidents/{iid}/reject")
    def reject(iid: str, body: AnalystBody, verified: str | None = Depends(analyst_auth)):
        get(iid)
        analyst = who(verified, body)
        return act(lambda: svc.reject(iid, analyst, body.reason))

    @app.post("/api/v1/blue/incidents/{iid}/rollback")
    def rollback(iid: str, body: AnalystBody, verified: str | None = Depends(analyst_auth)):
        get(iid)
        analyst = who(verified, body)
        return act(lambda: svc.rollback(iid, analyst))

    @app.post("/api/v1/blue/incidents/{iid}/retest", dependencies=[Depends(analyst_auth)])
    def retest(iid: str):
        get(iid)
        return act(lambda: svc.retest(iid))

    @app.post("/api/v1/blue/incidents/{iid}/resolve")
    def resolve(iid: str, body: AnalystBody, verified: str | None = Depends(analyst_auth)):
        get(iid)
        analyst = who(verified, body)
        return act(lambda: svc.resolve(iid, analyst, body.note))

    def every(seconds: int, event: str, job) -> None:
        def loop() -> None:
            stop = threading.Event()
            while True:
                try:
                    with lock:
                        job()
                except Exception as exc:  # noqa: BLE001 - keep the SOC loop alive
                    print(json.dumps({"level": "ERROR", "service": "blue", "event": event, "message": str(exc)}))
                stop.wait(seconds)

        threading.Thread(target=loop, daemon=True).start()

    integrated = svc.s.mode == "integrated"
    syslog_port = int(os.environ.get("BLUE_SYSLOG_PORT") or 0)
    if syslog_port:
        app.state.syslog = start_syslog(
            intake, os.environ.get("BLUE_SYSLOG_ALLOW", ""),
            os.environ.get("BLUE_SYSLOG_HOST") or "0.0.0.0", syslog_port)
    # Integrated mode watches the lab logs by default; standalone ingests on request.
    interval = int(os.environ.get("BLUE_AUTO_INGEST_SEC") or (30 if integrated or syslog_port or ingest_token else 0))
    if interval > 0:
        every(interval, "ingest_failed", svc.process_directory)
    if integrated:
        every(int(svc.s.integration.get("poll_findings_sec", 30)), "grc_sync_failed", svc.sync)
    return app
