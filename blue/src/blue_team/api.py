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
POST        /api/v1/blue/incidents/{id}/approve          ``{analyst_id}`` - tier 1/2 approval
POST        /api/v1/blue/incidents/{id}/reject           ``{analyst_id, reason}``
POST        /api/v1/blue/incidents/{id}/rollback         ``{analyst_id}``
POST        /api/v1/blue/incidents/{id}/retest           replay related Red PoCs (M07-04)
POST        /api/v1/blue/incidents/{id}/resolve          ``{analyst_id, note}``
==========  ===========================================  ==================================

State-changing calls require ``X-Analyst-Token`` when ``BLUE_ANALYST_TOKEN`` is set.
"""

from __future__ import annotations

import hmac
import json
import os
import threading
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from blue_team import __version__
from blue_team.config import BLUE_ROOT, load_settings
from blue_team.model_store import get_model
from blue_team.service import BlueService

WEB = Path(__file__).with_name("web") / "index.html"


class AnalystBody(BaseModel):
    analyst_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{2,63}$")
    reason: str = ""
    note: str = ""


def create_app(service: BlueService | None = None) -> FastAPI:
    svc = service or BlueService(load_settings(), get_model())
    lock = threading.Lock()
    app = FastAPI(title="Blue Team (CNC 411)", version=__version__)
    # Lets the unified operator shell (served from Red's own origin) call this API in the
    # browser; 127.0.0.1-bound and no-auth already (or token-gated, see analyst_auth below),
    # same trust model as Red's run-trigger API.
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
    token = os.environ.get("BLUE_ANALYST_TOKEN")

    def analyst_auth(x_analyst_token: str | None = Header(default=None)) -> None:
        if token and not (x_analyst_token and hmac.compare_digest(x_analyst_token, token)):
            raise HTTPException(401, {"error": {"code": "unauthorized", "message": "bad analyst token", "field": None}})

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

    @app.get("/api/v1/blue/incidents")
    def incidents():
        return [r.to_json() for r in svc.incidents.values()]

    @app.get("/api/v1/blue/incidents/{iid}")
    def incident(iid: str):
        return get(iid).to_json()

    @app.get("/api/v1/blue/alerts")
    def alerts():
        return [a.to_json() for a in svc.alerts.values()]

    @app.get("/api/v1/blue/containment")
    def containment():
        return svc.lab_proxy.read()

    @app.get("/api/v1/blue/metrics")
    def metrics():
        p = BLUE_ROOT / "reports" / "confusion_matrix.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}

    @app.post("/api/v1/blue/ingest", dependencies=[Depends(analyst_auth)])
    def ingest():
        with lock:
            recs = svc.process_directory()
        return {"report": svc.ingest_report.as_dict() if svc.ingest_report else None,
                "incidents": [r.incident_id for r in recs]}

    @app.post("/api/v1/blue/incidents/{iid}/approve", dependencies=[Depends(analyst_auth)])
    def approve(iid: str, body: AnalystBody):
        get(iid)
        return act(lambda: svc.approve(iid, body.analyst_id))

    @app.post("/api/v1/blue/incidents/{iid}/reject", dependencies=[Depends(analyst_auth)])
    def reject(iid: str, body: AnalystBody):
        get(iid)
        return act(lambda: svc.reject(iid, body.analyst_id, body.reason))

    @app.post("/api/v1/blue/incidents/{iid}/rollback", dependencies=[Depends(analyst_auth)])
    def rollback(iid: str, body: AnalystBody):
        get(iid)
        return act(lambda: svc.rollback(iid, body.analyst_id))

    @app.post("/api/v1/blue/incidents/{iid}/retest", dependencies=[Depends(analyst_auth)])
    def retest(iid: str):
        get(iid)
        return act(lambda: svc.retest(iid))

    @app.post("/api/v1/blue/incidents/{iid}/resolve", dependencies=[Depends(analyst_auth)])
    def resolve(iid: str, body: AnalystBody):
        get(iid)
        return act(lambda: svc.resolve(iid, body.analyst_id, body.note))

    interval = int(os.environ.get("BLUE_AUTO_INGEST_SEC", "0") or 0)
    if interval > 0:
        def loop() -> None:
            stop = threading.Event()
            while not stop.wait(interval):
                try:
                    with lock:
                        svc.process_directory()
                except Exception as exc:  # noqa: BLE001 - keep the SOC loop alive
                    print(json.dumps({"level": "ERROR", "service": "blue", "event": "ingest_failed", "message": str(exc)}))

        threading.Thread(target=loop, daemon=True).start()
    return app
