"""Durable incident state: what Blue knows must survive a restart (API-04 delivery).

Plain JSON, written atomically. A corrupt file raises instead of being silently dropped,
because losing a pending approval or an executed containment is worse than not starting.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, fields
from datetime import datetime, timedelta
from pathlib import Path

from blue_team.detection.engine import Alert
from blue_team.events import NormalizedEvent
from blue_team.soar.drivers.base import DriverResult
from blue_team.soar.intents import Action, ContainmentIntent, TargetKind
from blue_team.soar.safety import Decision, GateResult

_ALERT_TIMES = ("first_seen", "last_seen", "trigger_at", "detected_at")
_RECORD_TIMES = ("detected_at", "attack_started_at", "contained_at", "resolved_at", "closed_through")


def write_atomic(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _alert_out(a: Alert) -> dict:
    out = {f.name: getattr(a, f.name) for f in fields(Alert) if f.name != "evidence"}
    out.update({k: out[k].isoformat() for k in _ALERT_TIMES})
    out["evidence"] = [e.model_dump(mode="json") for e in a.evidence]
    return out


def _alert_in(d: dict) -> Alert:
    d = dict(d)
    d.update({k: datetime.fromisoformat(d[k]) for k in _ALERT_TIMES})
    d["evidence"] = [NormalizedEvent.model_validate(e) for e in d["evidence"]]
    return Alert(**d)


def _record_out(rec) -> dict:
    out = {f.name: getattr(rec, f.name) for f in fields(rec)}
    out.update({k: out[k].isoformat() if out[k] else None for k in _RECORD_TIMES})
    out["alerts"] = [a.alert_id for a in rec.alerts]
    out["intent"] = asdict(rec.intent) if rec.intent else None
    out["gate"] = {"decision": rec.gate.decision.value, "reason": rec.gate.reason} if rec.gate else None
    out["driver_results"] = [asdict(d) for d in rec.driver_results]
    return out


def save_state(path: Path, alerts: dict[str, Alert], incidents: dict, *, clock_offset: timedelta,
               exercise_run_id: str | None) -> None:
    doc = {"version": 1, "clock_offset_sec": clock_offset.total_seconds(), "exercise_run_id": exercise_run_id,
           "alerts": [_alert_out(a) for a in alerts.values()],
           "incidents": [_record_out(r) for r in incidents.values()]}
    write_atomic(path, json.dumps(doc) + "\n")


def load_state(path: Path, record_type) -> tuple[dict, dict, timedelta, str | None] | None:
    if not path.is_file():
        return None
    doc = json.loads(path.read_text(encoding="utf-8"))
    alerts = {d["alert_id"]: _alert_in(d) for d in doc["alerts"]}
    incidents = {}
    for d in doc["incidents"]:
        d = dict(d)
        d.update({k: datetime.fromisoformat(d[k]) if d.get(k) else None for k in _RECORD_TIMES})
        d["alerts"] = [alerts[i] for i in d["alerts"]]
        if i := d["intent"]:
            d["intent"] = ContainmentIntent(**{**i, "action": Action(i["action"]), "kind": TargetKind(i["kind"]),
                                               "tags": tuple(i["tags"])})
        if g := d["gate"]:
            d["gate"] = GateResult(Decision(g["decision"]), g["reason"])
        d["driver_results"] = [DriverResult(**r) for r in d["driver_results"]]
        incidents[d["incident_id"]] = record_type(**d)
    return alerts, incidents, timedelta(seconds=doc["clock_offset_sec"]), doc["exercise_run_id"]
