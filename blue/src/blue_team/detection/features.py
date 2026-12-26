"""M06-02 behavioural features, computed per (entity, 5-minute window).

**DEP-02 (no-cheating rule).** The feature extractor accepts event *bodies* only
(:meth:`NormalizedEvent.body`), which never contain ``exercise_run_id`` or
``attack_stage``. As a second lock, :func:`assert_no_correlation_fields` refuses any
record that still carries them, and :data:`FEATURES` is a fixed list that a unit test
checks. So the API-02 tag can be used to *score* detections but can never *cause* one.

Entity = who did it: the source IP for network/auth/web/DNS events, the host for
local Linux/Windows host events.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import numpy as np

from blue_team.detection.rules import payload_kind
from blue_team.events import NormalizedEvent
from blue_team.samples import shannon_entropy

WINDOW = timedelta(minutes=5)

#: Fixed, ordered feature list (the model input). Never add a correlation field here.
FEATURES: tuple[str, ...] = (
    "auth_fail_count",          # failed logons from the entity
    "auth_distinct_users",      # distinct accounts that failed
    "auth_success_after_fail",  # 1 if a success follows failures
    "kerb_weak_tgs",            # RC4/DES service tickets requested
    "kerb_distinct_spns",       # distinct SPNs requested
    "dns_query_count",          # DNS queries sent
    "dns_mean_entropy",         # mean Shannon entropy of the first label
    "dns_max_label_len",        # longest first label
    "web_request_count",        # requests through the lab proxy
    "web_error_ratio",          # share of 4xx/5xx answers
    "web_payload_hits",         # requests with attack payloads (decoded)
    "web_distinct_object_ids",  # distinct numeric IDs requested
    "priv_esc_events",          # sudo to root running a shell
    "persistence_events",       # cron/systemd/run-key/WMI persistence
    "unusual_port_conns",       # outbound connections to rare ports (auditd + firewall)
    "arp_changes",              # MAC changes / flip-flops for an IP
    "ids_alerts",               # IDS signature hits (Suricata / FortiGate IPS)
    # Lateral-movement graph (account -> host edges from successful logons, M06-02).
    "lateral_host_fanout",      # hosts the entity logged on to in this window
    "lateral_new_edges",        # account->host edges never seen before this window
    "lateral_graph_reach",      # hosts reached so far by the accounts used in this window
)

FORBIDDEN_FEATURE_KEYS = frozenset({"exercise_run_id", "attack_stage", "correlation", "x_exercise_run_id"})
_COMMON_PORTS = {53, 80, 88, 123, 135, 389, 443, 445, 636, 3389, 5985, 22}
_OBJ_ID = re.compile(r"/(\d{1,9})/?$")


def assert_no_correlation_fields(record: dict) -> None:
    leaked = FORBIDDEN_FEATURE_KEYS & set(record)
    if leaked:
        raise ValueError(f"DEP-02 violation: correlation field(s) reached feature extraction: {sorted(leaked)}")


def entity_of(body: dict) -> str | None:
    src = body.get("source_type")
    if src in ("linux_auditd", "linux_syslog") and body.get("action") != "arp_change":
        return body.get("host_id")
    if src == "linux_auth" and body.get("event_code") == "sudo":
        return body.get("host_id")
    if src == "windows" and body.get("category") in ("process", "persistence"):
        return body.get("host_id")
    return body.get("src_ip") or body.get("host_id")


@dataclass
class Window:
    entity: str
    start: datetime
    event_ids: list[str] = field(default_factory=list)
    hosts: set[str] = field(default_factory=set)
    vector: np.ndarray | None = None

    @property
    def key(self) -> tuple[str, datetime]:
        return (self.entity, self.start)


def _window_start(ts: datetime) -> datetime:
    return ts - timedelta(minutes=ts.minute % 5, seconds=ts.second, microseconds=ts.microsecond)


def build_windows(events: Iterable[NormalizedEvent]) -> list[Window]:
    """Group events into (entity, 5-min) windows and compute their feature vectors."""
    groups: dict[tuple[str, datetime], list[dict]] = defaultdict(list)
    for ev in events:
        body = ev.body()
        assert_no_correlation_fields(body)
        ent = entity_of(body)
        if not ent:
            continue
        groups[(ent, _window_start(ev.timestamp_utc))].append(body)
    windows = []
    graph: dict[str, set[str]] = defaultdict(set)  # account -> hosts, built up in time order
    for (ent, start), bodies in sorted(groups.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        w = Window(ent, start, [b["event_id"] for b in bodies], {b["host_id"] for b in bodies if b.get("host_id")})
        w.vector = vectorize(bodies)
        edges = {(user, host) for user, host in map(_logon_edge, bodies) if user}
        new = {(user, host) for user, host in edges if host not in graph[user]}
        for user, host in edges:
            graph[user].add(host)
        w.vector[FEATURES.index("lateral_new_edges")] = len(new)
        w.vector[FEATURES.index("lateral_graph_reach")] = len(set().union(*(graph[u] for u, _ in edges)) if edges else ())
        windows.append(w)
    return windows


def _logon_edge(body: dict) -> tuple[str | None, str | None]:
    if body.get("action") == "logon_success" and body.get("user") and body.get("host_id"):
        return body["user"], body["host_id"]
    return None, None


def vectorize(bodies: list[dict]) -> np.ndarray:
    for b in bodies:
        assert_no_correlation_fields(b)
    f = dict.fromkeys(FEATURES, 0.0)
    fail_users: set[str] = set()
    saw_fail = False
    spns: set[str] = set()
    ent: list[float] = []
    web_err = 0
    ids: set[str] = set()
    for b in sorted(bodies, key=lambda x: x["timestamp_utc"]):
        action = b.get("action")
        if action == "logon_failure":
            f["auth_fail_count"] += 1
            fail_users.add(b.get("user") or "?")
            saw_fail = True
        elif action == "logon_success" and saw_fail:
            f["auth_success_after_fail"] = 1.0
        if b.get("event_code") == "4769":
            if (b.get("ticket_encryption") or "") in ("0x17", "0x18", "0x1", "0x3"):
                f["kerb_weak_tgs"] += 1
            spns.add(b.get("service_name") or "?")
        q = b.get("dns_query")
        if q:
            f["dns_query_count"] += 1
            label = q.split(".")[0]
            ent.append(shannon_entropy(label))
            f["dns_max_label_len"] = max(f["dns_max_label_len"], float(len(label)))
        if b.get("source_type") == "lab_proxy":
            f["web_request_count"] += 1
            if (b.get("http_status") or 0) >= 400:
                web_err += 1
            if payload_kind(b.get("url_path")):
                f["web_payload_hits"] += 1
            m = _OBJ_ID.search((b.get("url_path") or "").split("?")[0])
            if m:
                ids.add(m.group(1))
        if b.get("event_code") == "sudo" and b.get("target_user") == "root" and any(
                s in (b.get("process") or "") for s in ("bash", "/sh", "zsh")):
            f["priv_esc_events"] += 1
        if b.get("category") == "persistence":
            f["persistence_events"] += 1
        if action == "outbound_connect" and (b.get("dst_port") or 0) not in _COMMON_PORTS or (b.get("source_type") == "fortigate" and b.get("category") == "network"
              and b.get("outcome") == "success" and (b.get("dst_port") or 0) not in _COMMON_PORTS):
            f["unusual_port_conns"] += 1
        if b.get("category") == "ids":
            f["ids_alerts"] += 1
        if action == "arp_change" and b.get("event_code") != "arpwatch_new_station":
            f["arp_changes"] += 1
    f["lateral_host_fanout"] = float(len({h for u, h in map(_logon_edge, bodies) if u}))
    f["auth_distinct_users"] = float(len(fail_users))
    f["kerb_distinct_spns"] = float(len(spns))
    f["dns_mean_entropy"] = float(np.mean(ent)) if ent else 0.0
    f["web_error_ratio"] = web_err / f["web_request_count"] if f["web_request_count"] else 0.0
    f["web_distinct_object_ids"] = float(len(ids))
    return np.array([f[k] for k in FEATURES], dtype=float)


def label_windows(windows: list[Window], truth: dict[str, str | None]) -> np.ndarray:
    """1 if any event in the window belongs to an attack (ground truth), else 0."""
    return np.array([1 if any(truth.get(i) for i in w.event_ids) else 0 for w in windows], dtype=int)
