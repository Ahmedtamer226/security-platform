"""BlueService: the whole Blue pipeline in one object (used by the API and the CLI).

    logs -> normalize (M05) -> rules + ML + SHAP (M06) -> RAG brief (M06-04)
         -> incidents -> playbook intent -> safety gate (M07-02/03)
         -> drivers (M07-01) -> PoC retest (M07-04) -> KPIs -> API-04 to GRC

Time in replay mode: when Blue analyses old log files (the samples, a recorded
exercise) a stream processor would have seen each event when it happened. So
``detected_at`` = the moment the detection condition became true + the measured
processing time, and Blue's clock is shifted to the log timeline (``clock_offset``) so
approvals and containment are measured on the same timeline. Live logs: offset is 0.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path

from blue_team.collectors import receiver
from blue_team.config import BLUE_ROOT, Settings
from blue_team.detection.engine import Alert, DetectionEngine
from blue_team.detection.ml import DetectorModel
from blue_team.engine_ids import deterministic_uuid4
from blue_team.events import NormalizedEvent
from blue_team.integration.assets import AssetRegistry
from blue_team.integration.grc_client import FixtureGrc, GrcError, HttpGrc
from blue_team.integration.incident import Incident, kpis
from blue_team.integration.retest import LabTwinReplayer, RedLibraryReplayer, Replayer, attack_paths
from blue_team.normalizer import IngestReport, normalize_directory
from blue_team.persistence import load_state, save_state, write_atomic
from blue_team.soar.drivers.base import DriverResult
from blue_team.soar.drivers.lab_proxy import LabProxyDriver
from blue_team.soar.drivers.vendors import (
    ActiveDirectoryDriver,
    CiscoAsaDriver,
    FortiGateDriver,
    IptablesDriver,
    WindowsFirewallDriver,
)
from blue_team.soar.intents import Action, ContainmentIntent, TargetKind
from blue_team.soar.playbook import plan_intent
from blue_team.soar.safety import Decision, GateResult, SafetyGate
from blue_team.timeutil import fmt_utc, now_utc
from blue_team.triage.rag import Triage

ANALYST_RE = r"^[a-z0-9][a-z0-9._-]{2,63}$"
INCIDENT_MERGE_WINDOW = timedelta(minutes=30)


def _explanation(alert: Alert) -> dict:
    shown = alert.to_json()
    return {"alert_id": alert.alert_id, "rule_id": alert.xai.get("rule_id"),
            "summary": (alert.xai.get("summary") or alert.name)[:1000],
            "evidence": shown["evidence"], "evidence_count": shown["evidence_count"]}


@dataclass
class IncidentRecord:
    incident_id: str
    alerts: list[Alert]
    asset_id: str | None
    asset_hostname: str | None
    asset_tier: int
    exercise_run_id: str
    intent: ContainmentIntent | None
    plan_note: str
    gate: GateResult | None
    status: str = "not_required"
    approved_by: str | None = None
    detected_at: datetime | None = None
    attack_started_at: datetime | None = None
    contained_at: datetime | None = None
    resolved_at: datetime | None = None
    revision: int = 1
    driver_results: list[DriverResult] = field(default_factory=list)
    related_finding_ids: list[str] = field(default_factory=list)
    poc_retests: list[dict] = field(default_factory=list)
    history: list[dict] = field(default_factory=list)
    last_post: dict | None = None
    brief: str | None = None  # M06-04: one analyst brief for the correlated alerts
    brief_engine: str | None = None
    #: The closed incident whose activity continued in this one.
    recurred_from: str | None = None
    #: Opened while no exercise was known: it takes the next one. Never re-bound after that,
    #: because GRC refuses a revision that changes exercise_run_id.
    unbound: bool = False
    #: Newest evidence the incident covered when it was closed; anything later is new activity.
    closed_through: datetime | None = None

    @property
    def closed(self) -> bool:
        """Resolved, rejected or rolled back: nobody is watching it for new activity."""
        return self.resolved_at is not None or self.status == "rolled_back"

    def close(self) -> None:
        self.closed_through = max(a.last_seen for a in self.alerts)

    def covered_until(self) -> datetime:
        return self.closed_through or max(a.last_seen for a in self.alerts)

    @property
    def primary(self) -> Alert:
        return self.alerts[0]

    @property
    def action(self) -> str:
        return self.intent.action.value if self.intent else "none"

    def to_incident(self) -> Incident:
        p = self.primary
        top = p.xai.get("top_features") or []
        if not top:
            top = [{"feature": f"rule:{p.source}", "value": 1.0, "shap": 0.0}]
        k = kpis(self.attack_started_at, self.detected_at, self.contained_at, self.resolved_at)
        mitre: list[str] = []
        for a in self.alerts:
            for m in a.mitre_ids:
                if m not in mitre:
                    mitre.append(m)
        return Incident(
            incident_id=self.incident_id, exercise_run_id=self.exercise_run_id, asset_id=self.asset_id,
            revision=self.revision, alert_ids=[a.alert_id for a in self.alerts], mitre_ids=mitre,
            xai_explanation={"model": p.xai.get("model") or "blue-rules", "score": round(min(1.0, max(a.confidence for a in self.alerts)), 4),
                             "top_features": top[:10], "summary": p.xai.get("summary", p.name)[:1000]},
            containment_action=self.action, containment_status=self.status, approved_by=self.approved_by,
            attack_started_at=self.attack_started_at, detected_at=self.detected_at,
            contained_at=self.contained_at, resolved_at=self.resolved_at, **k,
            related_finding_ids=self.related_finding_ids, poc_retests=self.poc_retests,
            alert_explanations=[_explanation(a) for a in self.alerts[:20]],
            recommendation_reason=". ".join(
                x for x in (self.plan_note, self.gate.reason if self.gate else "") if x)[:500]
            or "No containment action is recommended for this detection",
        )

    def to_json(self) -> dict:
        inc = None
        if self.asset_id:
            try:
                inc = self.to_incident().payload()
            except ValueError as e:  # keep the record visible even if it cannot be sent yet
                inc = {"error": str(e)}
        return {
            "incident_id": self.incident_id, "asset": {"asset_id": self.asset_id, "hostname": self.asset_hostname,
                                                       "criticality_tier": self.asset_tier},
            "status": self.status, "action": self.action,
            "target": self.intent.describe() if self.intent else None, "plan_note": self.plan_note,
            "brief": self.brief, "brief_engine": self.brief_engine,
            "gate": {"decision": self.gate.decision.value, "reason": self.gate.reason} if self.gate else None,
            "approved_by": self.approved_by, "revision": self.revision,
            "alerts": [a.to_json() for a in self.alerts],
            "drivers": [d.to_json() for d in self.driver_results],
            "kpis": kpis(self.attack_started_at, self.detected_at, self.contained_at, self.resolved_at),
            "related_finding_ids": self.related_finding_ids, "poc_retests": self.poc_retests,
            "history": self.history, "last_post": self.last_post, "contract": inc,
        }


class BlueService:
    def __init__(self, settings: Settings, model: DetectorModel, *, grc=None, replayer: Replayer | None = None,
                 triage: Triage | None = None):
        self.s = settings
        self.model = model
        self.state = settings.state_dir
        self.state.mkdir(parents=True, exist_ok=True)
        if grc is None:
            if settings.mode == "integrated":
                integ = settings.integration
                grc = HttpGrc(settings.grc_base_url, settings.service_token, self.state / "outbox.jsonl",
                              read_timeout=integ["timeout_read_ms"] / 1000, post_timeout=integ["timeout_post_ms"] / 1000,
                              backoff=tuple(integ["retry_backoff_sec"]))
            else:
                grc = FixtureGrc(settings.fixtures_dir, self.state / "sent_incidents.jsonl", settings.exercise_run_id,
                                 shared_fixtures=BLUE_ROOT.parent / "shared" / "fixtures")
        self.grc = grc
        self.assets = AssetRegistry.from_payload(self.grc.assets())
        model.threshold = float(settings.detection.get("ml_threshold", model.threshold))
        model.uncertain_band = tuple(settings.detection.get("uncertain_band", model.uncertain_band))
        soar = settings.soar
        self.unknown_tier = int(soar.get("unknown_target_tier", 1))
        self.engine = DetectionEngine(model, self.assets, settings.detection.get("rules"), unknown_tier=self.unknown_tier)
        self.triage = triage or Triage(settings.ollama_base_url, settings.ollama_model,
                                       usage_log=settings.llm_usage_file or self.state / "llm_usage.jsonl")
        self.gate = SafetyGate(soar, self.assets)
        resolve = lambda h: (self.assets.find(h).ip if self.assets.find(h) else None)  # noqa: E731
        self.lab_proxy = LabProxyDriver(settings.containment_file, resolve_host=resolve)
        self.drivers = {"lab_proxy": self.lab_proxy, "iptables": IptablesDriver(resolve_host=resolve),
                        "cisco_asa": CiscoAsaDriver(resolve_host=resolve),
                        "windows_firewall": WindowsFirewallDriver(resolve_host=resolve),
                        "fortigate": FortiGateDriver(resolve_host=resolve), "active_directory": ActiveDirectoryDriver()}
        self.replayer = replayer or self._default_replayer()
        self.alerts: dict[str, Alert] = {}
        self.incidents: dict[str, IncidentRecord] = {}
        self.ingest_report: IngestReport | None = None
        self.clock_offset = timedelta(0)
        self.events: list[NormalizedEvent] = []
        #: Last exercise GRC reported; incidents raised while it is unknown are held, not sent.
        self.exercise_run_id: str | None = None
        restored = load_state(self.state / "state.json", IncidentRecord)
        if restored:
            self.alerts, self.incidents, self.clock_offset, self.exercise_run_id = restored

    # ------------------------------------------------------------------ helpers
    def _default_replayer(self) -> Replayer:
        """M07-04: the real Red replay engine through the pinned lab transport when
        BLUE_LIVE_REPLAY opts in; otherwise the deterministic lab-twin prediction."""
        if not self.s.live_replay:
            return LabTwinReplayer(lambda: self.lab_proxy.read()["rules"])
        from red_team.scope import PinnedHTTPTransport, ScopeGuard, load_scope_config

        guard = ScopeGuard(load_scope_config(self.s.scope_config_path))
        return RedLibraryReplayer(guard, lambda: PinnedHTTPTransport(guard), live=True)

    def now(self) -> datetime:
        return now_utc() + self.clock_offset

    def _audit(self, rec: IncidentRecord, actor: str, action: str, detail: str) -> None:
        entry = {"ts": fmt_utc(self.now()), "actor": actor, "action": action, "detail": detail,
                 "incident_id": rec.incident_id}
        rec.history.append(entry)
        with (self.state / "audit.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    def save(self) -> None:
        save_state(self.state / "state.json", self.alerts, self.incidents, clock_offset=self.clock_offset,
                   exercise_run_id=self.exercise_run_id)
        write_atomic(self.state / "alerts.json",
                     json.dumps([a.to_json() for a in self.alerts.values()], indent=2) + "\n")
        write_atomic(self.state / "incidents.json",
                     json.dumps([r.to_json() for r in self.incidents.values()], indent=2) + "\n")

    # ------------------------------------------------------------------ GRC reads
    def _current_exercise(self) -> str | None:
        try:
            self.exercise_run_id = self.grc.active_exercise() or None
        except GrcError:
            pass  # GRC is down: keep the last known exercise
        return self.exercise_run_id

    def _findings(self, exercise: str | None) -> list[dict]:
        if not exercise:
            return []
        try:
            return self.grc.findings(exercise)
        except GrcError:
            return []  # picked up by the next sync()

    def sync(self) -> None:
        """Periodic GRC work: resend the queue, send held incidents, attach new findings."""
        try:
            self.assets = AssetRegistry.from_payload(self.grc.assets())
            self.engine.assets = self.gate.assets = self.assets
        except (GrcError, ValueError):
            pass  # keep the last good registry
        self.grc.flush_outbox()
        exercise = self._current_exercise()
        findings = self._findings(exercise)
        for rec in list(self.incidents.values()):
            if rec.unbound and exercise:
                rec.exercise_run_id, rec.unbound = exercise, False
                self._post(rec)
            if rec.exercise_run_id != exercise:
                continue
            new = [f["finding_id"] for f in findings
                   if f.get("asset_id") == rec.asset_id and f["finding_id"] not in rec.related_finding_ids]
            if new and rec.asset_id:
                rec.related_finding_ids += new
                self._audit(rec, "blue-detector", "findings_linked", ", ".join(new))
                rec.revision += 1
                self._post(rec)
        self.save()

    # ------------------------------------------------------------------ pipeline
    def process_directory(self, log_dir: Path | None = None, *, year: int | None = None) -> list[IncidentRecord]:
        t0 = time.monotonic()
        intake = self.state / "intake"  # received over syslog/HTTP
        processed = None if log_dir else receiver.marks(intake)
        events, report = normalize_directory(
            log_dir or self.s.log_dir, year=year, also=() if log_dir else (intake,),
        )
        self.ingest_report = report
        records = self.process_events(events, started=t0)
        if processed:
            receiver.compact(intake, processed)  # only reached when the pass succeeded
        return records

    def process_events(self, events: list[NormalizedEvent], *, started: float | None = None) -> list[IncidentRecord]:
        t0 = started if started is not None else time.monotonic()
        self.events = events
        if events:
            latest = max(e.timestamp_utc for e in events)
            lag = now_utc() - latest
            self.clock_offset = -lag if lag > timedelta(minutes=5) else timedelta(0)
        alerts = self.engine.detect(events)
        delay = timedelta(seconds=max(1, round(time.monotonic() - t0)))
        for a in alerts:
            a.detected_at = a.trigger_at + delay
            asset = self.assets.find(a.asset_hostname) or self.assets.find(a.entity)
            a.triage_brief, a.triage_engine = self.triage.brief(a, asset)
            self.alerts[a.alert_id] = a
        records = self._group(alerts)
        exercise = self._current_exercise()
        findings = self._findings(exercise)
        for rec in (new for group in records for new in self._to_open(group)):
            rec.exercise_run_id = exercise or self.s.exercise_run_id
            rec.unbound = self.s.mode == "integrated" and not exercise
            tagged = None if rec.recurred_from else self._first_tagged_event(rec)
            if tagged is not None:
                rec.attack_started_at = tagged
            rec.related_finding_ids = [f["finding_id"] for f in findings if f.get("asset_id") == rec.asset_id]
            self._brief(rec)
            self.incidents[rec.incident_id] = rec
            self._audit(rec, "blue-detector", "incident_opened",
                        f"{len(rec.alerts)} alert(s): {', '.join(a.name for a in rec.alerts)}")
            self._decide(rec, findings)
            self._post(rec)
        self.save()
        return records

    def _brief(self, rec: IncidentRecord) -> None:
        asset = self.assets.find(rec.asset_hostname) or self.assets.find(rec.primary.entity)
        rec.brief, rec.brief_engine = self.triage.incident_brief(rec.alerts, asset)

    def _to_open(self, new: IncidentRecord) -> list[IncidentRecord]:
        """What a detection pass must still open for one group of alerts.

        A growing log re-reports attacks Blue already has, so an alert that an open incident
        holds is not reported again. A closed incident (resolved, rejected, rolled back)
        never takes anything: new alerts, or evidence newer than what was closed, open a
        fresh incident that a human must approve.
        """
        def same(a: Alert, k: Alert) -> bool:
            # Trimming the intake can move a burst's start: only old evidence means old alert.
            return k.alert_id == a.alert_id or (
                k.source == a.source and {e.event_id for e in a.evidence} <= {e.event_id for e in k.evidence})

        holders = {a.alert_id: [r for r in self.incidents.values() if any(same(a, k) for k in r.alerts)]
                   for a in new.alerts}
        linked = [r for rs in holders.values() for r in rs]
        fresh, after = [], None
        for a in new.alerts:
            held = holders[a.alert_id]
            if not held:
                fresh.append(a)
            elif all(r.closed for r in held):
                until = max(r.covered_until() for r in held)
                if a.last_seen > until:
                    fresh.append(a)
                    after = max(after or until, until)
        if not fresh:
            return []
        plan = new.intent.describe() if new.intent else None
        for rec in linked:
            if not rec.closed and (plan is None or (rec.intent and rec.intent.describe() == plan)):
                self._extend(rec, fresh)
                return []
        opened = [new] if len(fresh) == len(new.alerts) else self._group(fresh)
        closed = next((r for r in linked if r.closed), None)
        for rec in opened:
            if rec.incident_id in self.incidents:  # same alerts as an earlier, closed incident
                rec.incident_id = deterministic_uuid4("incident", rec.incident_id, str(len(self.incidents)))
                if rec.intent:
                    rec.intent = replace(rec.intent, incident_id=rec.incident_id)
            if closed:
                rec.recurred_from = closed.incident_id
                rec.plan_note = f"Activity continued after incident {closed.incident_id[:8]} was closed. {rec.plan_note}"
                if after:  # the same alert kept going: time the new incident from the new evidence
                    later = [e.timestamp_utc for a in rec.alerts for e in a.evidence if e.timestamp_utc > after]
                    rec.attack_started_at = min(later, default=max(a.last_seen for a in rec.alerts))
                    rec.detected_at = max(rec.attack_started_at, self.now())
        return opened

    def _extend(self, rec: IncidentRecord, added: list[Alert]) -> None:
        rec.alerts = [self.alerts.get(a.alert_id, a) for a in rec.alerts] + added
        self._audit(rec, "blue-detector", "incident_extended", ", ".join(a.name for a in added))
        self._brief(rec)
        rec.revision += 1
        self._post(rec)

    def _first_tagged_event(self, rec: IncidentRecord) -> datetime | None:
        """STD s.6.3: attack_started_at = first API-02-tagged event of the exercise on the asset.

        Scoring/KPI use only (allowed by DEP-02); the tag never reaches detection. For
        attacks that are not Red exercise traffic there is no tag, and Blue keeps its own
        best estimate: the first evidence event of the incident.
        """
        if not any(a.exercise_run_ids for a in rec.alerts):
            return None
        def same_host(name: str | None) -> bool:
            # Logs say "dc01"; the registry may say "dc01.corp.lab": compare assets.
            found = self.assets.find(name)
            if found:
                return found.asset_id == rec.asset_id
            return (name or "").lower() == (rec.asset_hostname or "").lower()

        times = [e.timestamp_utc for e in self.events
                 if e.correlation.exercise_run_id == rec.exercise_run_id and same_host(e.host_id)]
        return min(times) if times else None

    def _group(self, alerts: list[Alert]) -> list[IncidentRecord]:
        def actor(a: Alert) -> str:
            # "172.22.0.51" and "web01" are the same machine: compare registered hostnames.
            found = self.assets.find(a.entity)
            return found.hostname if found else a.entity

        groups: list[list[Alert]] = []
        for a in sorted(alerts, key=lambda x: x.first_seen):
            key = (a.asset_id or a.asset_hostname or a.entity, actor(a))
            for g in groups:
                gk = (g[0].asset_id or g[0].asset_hostname or g[0].entity, actor(g[0]))
                # A low-confidence ML alert is never merged into another incident: it gets its
                # own review, so a doubtful window cannot change a real incident's timeline.
                if a.low_confidence or g[0].low_confidence:
                    continue
                if gk == key and a.first_seen - max(x.last_seen for x in g) <= INCIDENT_MERGE_WINDOW:
                    g.append(a)
                    break
            else:
                groups.append([a])
        out = []
        for g in groups:
            g.sort(key=lambda x: -x.priority)
            p = g[0]
            iid = deterministic_uuid4("incident", *sorted(a.alert_id for a in g))
            intent, note = plan_intent(p, iid, self.s.soar.get("playbooks", {}), self.assets, self.unknown_tier)
            out.append(IncidentRecord(
                incident_id=iid, alerts=g, asset_id=p.asset_id, asset_hostname=p.asset_hostname,
                asset_tier=p.asset_tier, exercise_run_id=self.s.exercise_run_id, intent=intent, plan_note=note,
                gate=None, detected_at=min(a.detected_at for a in g),
                attack_started_at=min(a.attack_started_at for a in g)))
        return out

    # ------------------------------------------------------------------ SOAR
    def _decide(self, rec: IncidentRecord, findings: list[dict]) -> None:
        if rec.intent is None:
            rec.status = "not_required"
            self._audit(rec, "blue-soar", "no_containment", rec.plan_note)
            return
        # The playbook follows the primary (highest-priority) alert; only an ML-only primary
        # can be low-confidence, a rule hit is deterministic evidence.
        low = rec.primary.low_confidence
        rec.gate = self.gate.decide(rec.intent, low_confidence=low)
        if rec.recurred_from and rec.gate.decision is Decision.AUTO_EXECUTE:
            rec.gate = GateResult(Decision.PENDING_APPROVAL,
                                  "activity continued after an incident was closed: a human must decide")
        self._audit(rec, "blue-soar", f"gate_{rec.gate.decision.value}", rec.gate.reason)
        if rec.gate.decision is Decision.REFUSED:
            rec.status = "failed"
        elif rec.gate.decision is Decision.PENDING_APPROVAL:
            rec.status = "pending_approval"
        else:
            self._execute(rec, actor="blue-soar (auto)", findings=findings)

    def _execute(self, rec: IncidentRecord, *, actor: str, findings: list[dict] | None = None) -> None:
        intent = rec.intent
        assert intent is not None
        t0 = time.monotonic()
        dry = set(self.s.soar.get("dry_run_drivers", []))
        results = []
        for name in self.s.soar["drivers"].get(intent.action.value, []):
            drv = self.drivers[name]
            results.append(drv.execute(intent, dry_run=name in dry))
        if intent.action is Action.VIRTUAL_PATCH:
            results += self._finding_patches(rec, findings)
        rec.driver_results += results
        live_ok = any(r.status == "executed" for r in results)
        all_sim = results and all(r.status == "simulated" for r in results)
        # "executed" only when a driver really enforced something; dry runs are "simulated".
        rec.status = "executed" if live_ok else "simulated" if all_sim else "failed"
        if rec.status == "executed":
            if actor == "blue-soar (auto)":
                # Automatic: contained right after detection, plus the measured driver time.
                rec.contained_at = rec.detected_at + timedelta(seconds=max(1, round(time.monotonic() - t0)))
            else:
                # Human-approved: contained when the approved action finished.
                rec.contained_at = max(rec.detected_at, self.now())
        self._audit(rec, actor, "containment_" + rec.status,
                    "; ".join(f"{r.driver}:{r.status} {r.detail}" for r in results))

    def _finding_patches(self, rec: IncidentRecord, findings: list[dict] | None) -> list[DriverResult]:
        """M07-04: add an exact virtual patch for each related Red PoC on this asset."""
        if findings is None:
            findings = self.grc.findings(rec.exercise_run_id)
        out = []
        for f in findings:
            if f["finding_id"] not in rec.related_finding_ids:
                continue
            for host, path in attack_paths(f["poc"]):
                vp = ContainmentIntent(Action.VIRTUAL_PATCH, TargetKind.WEB_PATH, f"{host}|{path}",
                                       rec.asset_tier, rec.primary.confidence, rec.incident_id,
                                       rec.primary.alert_id, reason=f"virtual patch for finding {f['finding_id']}",
                                       tags=("exact",))
                if self.gate.is_protected(vp):
                    continue
                dry = "lab_proxy" in self.s.soar.get("dry_run_drivers", [])
                out.append(self.lab_proxy.execute(vp, dry_run=dry))
        return out

    def _post(self, rec: IncidentRecord) -> None:
        if not rec.asset_id:
            rec.last_post = {"status": None, "note": "not sent: the affected address is not a registered asset"}
            return
        if rec.unbound:
            rec.last_post = {"status": None, "held": True, "note": "held: no active exercise known yet"}
            return
        try:
            inc = rec.to_incident()
            inc.validate_tier_rule(rec.asset_tier)
        except ValueError as e:
            rec.last_post = {"status": None, "note": f"not sent: {e}"}
            return
        res = self.grc.post_incident(inc.payload())
        rec.last_post = {"status": res.status, "queued": res.queued, "dead_lettered": res.dead_lettered,
                         "error": res.error, "revision": rec.revision}

    def _bump(self, rec: IncidentRecord) -> None:
        rec.revision += 1
        self._post(rec)
        self.save()

    # ------------------------------------------------------------------ analyst actions
    def approve(self, incident_id: str, analyst_id: str) -> IncidentRecord:
        import re

        rec = self.incidents[incident_id]
        if not re.match(ANALYST_RE, analyst_id):
            raise ValueError("analyst_id must be a synthetic analyst ID like 'soc-analyst-01'")
        if rec.status != "pending_approval" or rec.intent is None:
            raise ValueError(f"incident is {rec.status}; only pending_approval can be approved")
        rec.approved_by = analyst_id
        self._audit(rec, analyst_id, "approved", f"approved {rec.intent.describe()} after reviewing the XAI rationale")
        self._execute(rec, actor=analyst_id)
        self._bump(rec)
        return rec

    def reject(self, incident_id: str, analyst_id: str, reason: str) -> IncidentRecord:
        rec = self.incidents[incident_id]
        if rec.status != "pending_approval":
            raise ValueError("only pending_approval incidents can be rejected")
        rec.status = "not_required"
        rec.approved_by = None
        rec.attack_started_at = None  # a false positive has no attack start, so no MTTD
        rec.resolved_at = self.now()
        rec.close()
        self._audit(rec, analyst_id, "rejected", reason[:300] or "false positive")
        self._bump(rec)
        return rec

    def rollback(self, incident_id: str, analyst_id: str) -> IncidentRecord:
        rec = self.incidents[incident_id]
        if rec.status != "executed":
            raise ValueError("only executed containment can be rolled back")
        dry = set(self.s.soar.get("dry_run_drivers", []))
        undone = [self.drivers[r.driver].rollback(r, dry_run=r.driver in dry) for r in rec.driver_results]
        rec.driver_results += undone
        rec.status = "rolled_back"
        rec.close()
        self._audit(rec, analyst_id, "rolled_back", "; ".join(f"{u.driver}:{u.status}" for u in undone))
        self._bump(rec)
        return rec

    def retest(self, incident_id: str) -> IncidentRecord:
        rec = self.incidents[incident_id]
        findings = {f["finding_id"]: f for f in self.grc.findings(rec.exercise_run_id)}
        results = []
        simulated = getattr(self.replayer, "simulated", False)
        for fid in rec.related_finding_ids:
            f = findings.get(fid)
            if f is None:
                continue
            out = self.replayer.replay(f["poc"], exercise_run_id=rec.exercise_run_id)
            if simulated:  # never evidence: the target was not tested
                self._audit(rec, "blue-retest", "poc_simulation",
                            f"finding {fid[:8]}: target NOT tested, no request sent; "
                            f"{out.replayer} predicts {out.result}")
                continue
            item = out.contract()
            results.append(item)
            self._audit(rec, "blue-retest", "poc_retest",
                        f"finding {fid[:8]}: {out.result} (control {out.control_check}, {out.replayer}"
                        + (f", {out.reason}" if out.reason else "") + ")")
        if results:
            rec.poc_retests = results
            if rec.status == "executed" and all(r["result"] == "patched" for r in results):
                rec.resolved_at = self.now()
                rec.close()
                self._audit(rec, "blue-retest", "resolved", "every related PoC is patched with healthy control checks")
            self._bump(rec)
        elif simulated:
            self.save()
        return rec

    def resolve(self, incident_id: str, analyst_id: str, note: str = "") -> IncidentRecord:
        rec = self.incidents[incident_id]
        if rec.status == "simulated":
            raise ValueError("containment was only simulated (dry run): nothing was enforced, "
                             "so the incident stays open")
        if rec.status not in ("executed", "not_required"):
            raise ValueError("contain or dismiss the incident before resolving it")
        rec.resolved_at = self.now()
        rec.close()
        self._audit(rec, analyst_id, "resolved", note[:300] or "verified clean")
        self._bump(rec)
        return rec
