"""Hybrid detection: rules (M06-01) + ML (M06-02) -> explained alerts (M06-03).

Every alert carries:

* where it came from (``rule:R-...`` and/or ``ml``);
* the XAI block: Shapley contributions of the window's features, the rule's reasons
  in plain words, and the exact log lines (evidence) - never a bare score;
* the asset it affects and that asset's GRC tier (API-01);
* API-02 correlation data, kept in its own field and used for scoring only.

Merge rule: an ML window on the same entity and time as a rule hit enriches that
rule alert instead of creating a second one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

import numpy as np

from blue_team.detection.features import FEATURES, Window, build_windows
from blue_team.detection.ml import DetectorModel, MLVerdict
from blue_team.detection.rules import RuleHit, run_rules
from blue_team.engine_ids import deterministic_uuid4
from blue_team.events import NormalizedEvent
from blue_team.integration.assets import TIER_WEIGHT, AssetRegistry
from blue_team.timeutil import fmt_utc
from blue_team.xai.shapley import explain

SEVERITY_SCORE = {"low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0}
RULE_CONFIDENCE = 0.95  # deterministic rule = strong evidence, but never 1.0
FEATURE_TEXT = {
    "auth_fail_count": "failed logons", "auth_distinct_users": "distinct accounts failing",
    "auth_success_after_fail": "a success right after failures", "kerb_weak_tgs": "RC4 service tickets",
    "kerb_distinct_spns": "distinct service accounts (SPNs)", "dns_query_count": "DNS queries",
    "dns_mean_entropy": "randomness (entropy) of DNS names", "dns_max_label_len": "length of DNS labels",
    "web_request_count": "web requests", "web_error_ratio": "share of HTTP errors",
    "web_payload_hits": "requests with attack payloads", "web_distinct_object_ids": "distinct object IDs requested",
    "priv_esc_events": "root shells via sudo", "persistence_events": "persistence changes",
    "unusual_port_conns": "connections to unusual ports", "arp_changes": "MAC address changes",
    "ids_alerts": "IDS signature hits",
    "lateral_host_fanout": "hosts logged on to", "lateral_new_edges": "new account-to-host paths",
    "lateral_graph_reach": "hosts reached by the same accounts",
}


@dataclass
class Alert:
    alert_id: str
    source: str                      # rule ID or "ML"
    name: str
    mitre_ids: list[str]
    entity: str
    host_id: str | None
    asset_id: str | None
    asset_hostname: str | None
    asset_tier: int
    severity: str
    confidence: float
    priority: float                  # severity x confidence x asset criticality
    detection_sources: list[str]
    first_seen: datetime
    last_seen: datetime
    trigger_at: datetime
    detected_at: datetime
    status: str                      # open | needs_review
    low_confidence: bool
    ml: dict
    xai: dict
    evidence: list[NormalizedEvent] = field(default_factory=list)
    triage_brief: str | None = None
    triage_engine: str | None = None

    @property
    def exercise_run_ids(self) -> list[str]:
        return sorted({e.correlation.exercise_run_id for e in self.evidence if e.correlation.exercise_run_id})

    @property
    def attack_started_at(self) -> datetime:
        return min(e.timestamp_utc for e in self.evidence) if self.evidence else self.first_seen

    def to_json(self) -> dict:
        return {
            "alert_id": self.alert_id, "source": self.source, "name": self.name,
            "mitre_ids": self.mitre_ids, "entity": self.entity, "host_id": self.host_id,
            "asset": {"asset_id": self.asset_id, "hostname": self.asset_hostname, "criticality_tier": self.asset_tier},
            "severity": self.severity, "confidence": round(self.confidence, 3), "priority": round(self.priority, 3),
            "detection_sources": self.detection_sources, "status": self.status,
            "low_confidence": self.low_confidence,
            "first_seen": fmt_utc(self.first_seen), "last_seen": fmt_utc(self.last_seen),
            "trigger_at": fmt_utc(self.trigger_at), "detected_at": fmt_utc(self.detected_at),
            "ml": self.ml, "xai": self.xai,
            "evidence": [{"event_id": e.event_id, "source": e.source_type.value,
                          "timestamp_utc": fmt_utc(e.timestamp_utc), "raw_log": e.raw_log[:400]}
                         for e in self.evidence[:8]],
            "evidence_count": len(self.evidence),
            "triage_brief": self.triage_brief, "triage_engine": self.triage_engine,
            # API-02: scoring only (DEP-02). Never used to decide anything above.
            "correlation": {"exercise_run_ids": self.exercise_run_ids,
                            "correlated": bool(self.exercise_run_ids)},
        }


def _affected_key(hit: RuleHit) -> str | None:
    if hit.rule_id == "R-NET-003":
        return hit.entity  # the IP whose MAC was spoofed (the gateway)
    return hit.host_id


def summarize(name: str, top: list[dict], reasons: list[str]) -> str:
    pushing = [t for t in top if t["shap"] > 0 and t["value"] > 0][:3]
    parts = []
    if reasons:
        parts.append("Rule evidence: " + "; ".join(reasons) + ".")
    if pushing:
        parts.append("ML view: the score is raised mostly by "
                     + ", ".join(f"{FEATURE_TEXT.get(t['feature'], t['feature'])} = {t['value']:g}"
                                 f" (+{t['shap']:.2f})" for t in pushing) + ".")
    text = f"{name}. " + " ".join(parts)
    return text[:1000]


class DetectionEngine:
    def __init__(self, model: DetectorModel, assets: AssetRegistry, rule_config: dict | None = None,
                 *, unknown_tier: int = 4, shap_seed: int = 0):
        self.model = model
        self.assets = assets
        self.rule_config = rule_config or {}
        self.unknown_tier = unknown_tier
        self.shap_seed = shap_seed

    def _window_for(self, windows: dict, entity: str, ts: datetime) -> Window | None:
        start = ts - timedelta(minutes=ts.minute % 5, seconds=ts.second, microseconds=ts.microsecond)
        return windows.get((entity, start))

    def _xai(self, w: Window | None, verdict: MLVerdict | None, reasons: list[str], name: str,
             rule_id: str | None) -> dict:
        top: list[dict] = []
        base = None
        engine = None
        if w is not None and w.vector is not None:
            exp = explain(self.model.clf, w.vector, self.model.background, seed=self.shap_seed)
            top = exp.top(FEATURES, w.vector, k=6)
            base = round(exp.base_value, 4)
            engine = exp.engine
        model, score = self.model.version, round(verdict.score, 4) if verdict else None
        if not top and rule_id:
            # No ML window: the rule is the only contributor, so its Shapley value is the whole
            # confidence (one player: phi = v(rule) - v(nothing)).
            model, score, base, engine = "correlation-rules", RULE_CONFIDENCE, 0.0, "rule-contribution"
            top = [{"feature": f"rule:{rule_id}", "value": 1.0, "shap": RULE_CONFIDENCE}]
        return {
            "model": model, "score": score,
            "base_value": base, "shap_engine": engine, "top_features": top,
            "rule_id": rule_id, "rule_reasons": reasons,
            "summary": summarize(name, top, reasons),
        }

    def detect(self, events: list[NormalizedEvent], *, processing_delay: timedelta = timedelta(0)) -> list[Alert]:
        hits = run_rules(events, self.rule_config)
        windows = build_windows(events)
        verdicts = self.model.predict(np.vstack([w.vector for w in windows])) if windows else []
        by_key = {w.key: (w, v) for w, v in zip(windows, verdicts, strict=True)}
        win_map = {w.key: w for w in windows}
        ev_by_id = {e.event_id: e for e in events}
        alerts: list[Alert] = []
        covered: set[tuple] = set()

        evidence_window: dict[str, tuple] = {i: w.key for w in windows for i in w.event_ids}
        for hit in hits:
            # Every window that holds this rule's evidence is explained by the rule.
            covered.update(evidence_window[e.event_id] for e in hit.evidence if e.event_id in evidence_window)
            w = self._window_for(win_map, hit.entity, hit.trigger_at or hit.start)
            verdict = by_key[w.key][1] if w else None
            # Mark every window of this entity during the hit as covered by the rule.
            t = hit.start - timedelta(minutes=5)
            while t <= hit.end + timedelta(minutes=5):
                cw = self._window_for(win_map, hit.entity, t)
                if cw:
                    covered.add(cw.key)
                t += timedelta(minutes=5)
            key = _affected_key(hit)
            asset = self.assets.find(key)
            tier = asset.criticality_tier if asset else self.unknown_tier
            conf = max(RULE_CONFIDENCE, verdict.score if verdict else 0.0)
            sources = [f"rule:{hit.rule_id}"] + (["ml"] if verdict and verdict.is_alert else [])
            trigger = hit.trigger_at or hit.end
            alerts.append(Alert(
                alert_id=deterministic_uuid4(hit.rule_id, hit.entity, fmt_utc(hit.start)),
                source=hit.rule_id, name=hit.name,
                mitre_ids=sorted({hit.mitre_id, *hit.extra_mitre}),
                entity=hit.entity, host_id=hit.host_id,
                asset_id=asset.asset_id if asset else None, asset_hostname=asset.hostname if asset else key,
                asset_tier=tier, severity=hit.severity, confidence=conf,
                priority=SEVERITY_SCORE[hit.severity] * conf * TIER_WEIGHT[tier],
                detection_sources=sources, first_seen=hit.start, last_seen=hit.end,
                trigger_at=trigger, detected_at=trigger + processing_delay,
                status="open", low_confidence=False,
                ml=self._ml_block(verdict), xai=self._xai(w, verdict, hit.reasons, hit.name, hit.rule_id),
                evidence=hit.evidence,
            ))

        # ML-only windows. Back-to-back windows of the same entity become one alert.
        cands = sorted(((w, v) for (w, v) in by_key.values()
                        if w.key not in covered and (v.is_alert or v.low_confidence)),
                       key=lambda wv: (wv[0].entity, wv[0].start))
        groups: list[list[tuple[Window, MLVerdict]]] = []
        for w, v in cands:
            if groups and groups[-1][-1][0].entity == w.entity and \
                    w.start - groups[-1][-1][0].start <= timedelta(minutes=5):
                groups[-1].append((w, v))
            else:
                groups.append([(w, v)])
        for group in groups:
            w, v = max(group, key=lambda wv: wv[1].score)
            low = all(gv.low_confidence or not gv.is_alert for _, gv in group)
            evs = [ev_by_id[i] for gw, _ in group for i in gw.event_ids if i in ev_by_id]
            mitre = self._ml_mitre(w)
            asset = self.assets.find(w.entity) or self.assets.find(next(iter(sorted(w.hosts)), None))
            tier = asset.criticality_tier if asset else self.unknown_tier
            sev = "high" if v.score >= 0.8 else "medium" if v.score >= self.model.threshold else "low"
            name = "Behavioural anomaly (ML)" + (f" - likely {mitre[0]}" if mitre else "")
            # Detection happens when the first alerting window closes over its last event.
            first_alert = next((gw for gw, gv in group if gv.is_alert or gv.low_confidence), w)
            trig = max(ev_by_id[i].timestamp_utc for i in first_alert.event_ids if i in ev_by_id)
            alerts.append(Alert(
                alert_id=deterministic_uuid4("ML", w.entity, fmt_utc(group[0][0].start)),
                source="ML", name=name, mitre_ids=mitre or ["T1071"],
                entity=w.entity, host_id=next(iter(sorted(w.hosts)), None),
                asset_id=asset.asset_id if asset else None, asset_hostname=asset.hostname if asset else None,
                asset_tier=tier, severity=sev, confidence=v.score,
                priority=SEVERITY_SCORE[sev] * v.score * TIER_WEIGHT[tier],
                detection_sources=["ml"], first_seen=group[0][0].start,
                last_seen=max(e.timestamp_utc for e in evs),
                trigger_at=trig, detected_at=trig + processing_delay,
                status="needs_review" if low else "open", low_confidence=low,
                ml=self._ml_block(v), xai=self._xai(w, v, [], name, None), evidence=evs,
            ))
        alerts.sort(key=lambda a: (-a.priority, a.first_seen))
        return alerts

    @staticmethod
    def _ml_block(v: MLVerdict | None) -> dict:
        if v is None:
            return {"score": None, "novelty": None, "novel": False, "low_confidence": False}
        return {"score": round(v.score, 4), "novelty": round(v.novelty, 4), "novel": v.novel,
                "low_confidence": v.low_confidence}

    @staticmethod
    def _ml_mitre(w: Window) -> list[str]:
        f = dict(zip(FEATURES, w.vector, strict=True))
        if f["dns_mean_entropy"] > 3.5 or f["dns_max_label_len"] > 30:
            return ["T1071.004"]
        if f["kerb_weak_tgs"] > 0:
            return ["T1558.003"]
        if f["auth_fail_count"] > 0:
            return ["T1110.003"]
        if f["lateral_host_fanout"] >= 3:
            return ["T1021"]
        if f["web_payload_hits"] > 0 or f["web_distinct_object_ids"] > 0:
            return ["T1190"]
        if f["persistence_events"] > 0 or f["priv_esc_events"] > 0:
            return ["T1548.003"]
        if f["arp_changes"] > 0:
            return ["T1557.002"]
        return []
