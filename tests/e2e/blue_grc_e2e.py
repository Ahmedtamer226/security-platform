"""Blue <-> GRC over real HTTP (M01-01/04/05, M07-02). Run with ``run_blue_grc.sh``.

Uses only throwaway containers and synthetic data; the lab containment file is a temp file,
so nothing is enforced anywhere. Credentials are random and generated for this run.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import uvicorn

from blue_team.api import create_app
from blue_team.config import load_settings
from blue_team.model_store import train_and_save
from blue_team.samples import generate_scenario, write_scenario
from blue_team.service import BlueService

GRC = os.environ["GRC_BASE_URL"]
ADMIN = os.environ["ADMIN_SERVICE_TOKEN"]
RED = os.environ["RED_SERVICE_TOKEN"]
checks: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    checks.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def http(url, body=None, headers=None, method=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **(headers or {})},
                                 method=method or ("POST" if body is not None else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, json.loads(raw) if raw else None


def session(username, password):
    status, body = http(f"{GRC}/api/v1/auth/login", {"username": username, "password": password})
    assert status == 200, (status, body)
    return {"Authorization": "Bearer " + body["access_token"]}


def serve(app) -> str:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    return f"http://127.0.0.1:{port}"


def main() -> int:
    for _ in range(60):
        try:
            if http(f"{GRC}/health")[0] == 200:
                break
        except OSError:
            time.sleep(1)
    admin = session("admin", os.environ["E2E_ADMIN_PASSWORD"])
    password = secrets.token_urlsafe(18)
    status, _ = http(f"{GRC}/api/v1/users", {"username": "e2e.analyst", "display_name": "E2E analyst",
                                             "password": password, "role": "soc_analyst"}, admin)
    check("analyst account created in the test GRC", status == 201, f"HTTP {status}")
    analyst = session("e2e.analyst", password)
    status, ex = http(f"{GRC}/api/v1/exercises", {"name": "e2e"}, {"X-Service-Token": ADMIN})
    check("exercise started", status == 201, f"HTTP {status}")
    run_id = ex["exercise_run_id"]

    tmp = Path(tempfile.mkdtemp())
    write_scenario(generate_scenario(7), tmp / "logs")
    env = {"MODE": "integrated", "GRC_BASE_URL": GRC, "BLUE_SERVICE_TOKEN": os.environ["BLUE_SERVICE_TOKEN"],
           "BLUE_STATE_DIR": str(tmp / "state"), "BLUE_LOG_DIR": str(tmp / "logs")}
    os.environ["BLUE_AUTO_INGEST_SEC"] = "0"
    model = train_and_save(tmp / "model.joblib", n_scenarios=12)  # built by this interpreter
    svc = BlueService(load_settings(env=env), model)
    recs = svc.process_directory()
    opened = {r.incident_id for r in svc.incidents.values()}
    unknown = [r for r in recs if not r.asset_id]
    check("every incident maps to a GRC asset", not unknown, f"{len(recs)} incidents, {len(unknown)} unmatched")

    def stored():
        status, body = http(f"{GRC}/api/v1/incidents?limit=200", headers=analyst)
        assert status == 200, (status, body)
        return {i["incident_id"]: i for i in (body["items"] if isinstance(body, dict) else body)}

    check("GRC stored every incident (API-04)", opened == set(stored()), f"{len(stored())}/{len(opened)}")
    check("GRC keeps the per-alert rationale and evidence (M06-03)",
          all(i.get("alert_explanations") and i["alert_explanations"][0]["evidence"] and i.get("recommendation_reason")
              for i in stored().values()))

    api = serve(create_app(svc))
    pend = [r for r in svc.incidents.values() if r.status == "pending_approval"]
    target, later = pend[0], pend[1]
    url = f"{api}/api/v1/blue/incidents/{target.incident_id}/approve"
    check("approve without identity refused", http(url, {"analyst_id": "soc-analyst-01"})[0] == 401)
    check("approve with a made-up session refused",
          http(url, {}, {"Authorization": "Bearer nonsense"})[0] == 401)
    check("approve as GRC admin refused (not an approver role)", http(url, {}, admin)[0] == 403)
    check("nothing executed by refused calls", target.status == "pending_approval" and not target.driver_results)
    status, body = http(url, {"analyst_id": "somebody-else"}, analyst)
    check("approve as SOC analyst accepted, name taken from the session",
          status == 200 and body["approved_by"] == "e2e.analyst", f"HTTP {status} {body.get('approved_by')}")
    check("GRC received the approval revision", stored()[target.incident_id]["revision"] == target.revision,
          f"rev {target.revision}")

    finding = json.loads(Path("/work/shared/fixtures/red/findings_sample.json").read_text())
    finding = finding[0] if isinstance(finding, list) else finding.get("items", [finding])[0]
    finding["exercise_run_id"] = run_id
    times = []
    for _ in range(50):
        t0 = time.perf_counter()
        api01 = http(f"{GRC}/api/v1/assets/profile", headers={"X-Service-Token": RED})[0]
        times.append((time.perf_counter() - t0) * 1000)
    p95 = sorted(times)[47]
    check("API-01 answers within 500 ms (M01-02, 95th percentile of 50 calls)", api01 == 200 and p95 < 500,
          f"p95 {p95:.0f} ms, HTTP {api01}")
    finding.get("poc", {})["exercise_run_id"] = run_id
    status, body = http(f"{GRC}/api/v1/findings", finding, {"X-Service-Token": RED})
    check("Red's shared fixture finding is accepted by GRC's shipped registry (API-03)", status == 201,
          f"HTTP {status} {'' if status == 201 else str(body)[:200]}")
    svc.sync()
    linked = [r for r in svc.incidents.values() if finding["finding_id"] in r.related_finding_ids]
    check("Blue polled and linked the finding (API-03R)", status != 201 or any(r.asset_id == finding["asset_id"] for r in svc.incidents.values()) == bool(linked),
          f"{len(linked)} incident(s)")

    real = svc.grc.base
    svc.grc.base, svc.grc.backoff, svc.grc.sleep = "http://127.0.0.1:9", (), lambda _s: None
    svc.reject(later.incident_id, "e2e.analyst", "outage drill")
    check("post is queued while GRC is unreachable", later.last_post["queued"] is True)
    again = BlueService(load_settings(env=env), model)
    check("restart restores every incident and revision",
          {i: r.revision for i, r in again.incidents.items()} == {i: r.revision for i, r in svc.incidents.items()})
    assert again.grc.base == real
    again.sync()
    check("queued revision delivered after restart", stored()[later.incident_id]["revision"] == later.revision)
    again.process_directory()
    check("re-reading the same logs opens no duplicate", set(stored()) == set(again.incidents) == opened,
          f"{len(again.incidents)} vs {len(opened)}")

    failed = sum(not ok for _, ok, _ in checks)
    print(f"\n{len(checks) - failed}/{len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
