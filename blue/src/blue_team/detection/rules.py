"""M06-01 deterministic correlation rules.

Each rule reads normalized events only and returns :class:`RuleHit` objects that carry
the exact events that triggered them (the log evidence the XAI layer shows).

=====================  ==========  =============================================
Rule                   MITRE       Logic
=====================  ==========  =============================================
password_spraying      T1110.003   one source, >= N distinct users failing in a
                                   sliding window, few tries per user; stage 2 =
                                   a success from the same source afterwards
kerberoasting          T1558.003   one account requests RC4 (0x17/0x18) service
                                   tickets for >= N distinct SPNs in a window
arp_spoofing           T1557.002   the MAC of a watched IP changes, or flip-flops
                                   repeatedly (arpwatch), optional IDS confirmation
web_attack_payloads    T1190       >= N requests with SQLi/XSS/SSRF/traversal
                                   payloads (URL-decoded) from one source
idor_enumeration       T1190       one source walks >= N sequential object IDs
linux_privesc_persist  T1548.003   root shell via sudo, then cron/systemd
                                   persistence or a reverse-shell socket on the
                                   same host
=====================  ==========  =============================================

All thresholds live in ``config/blue.yaml`` (generic framework, not one company).
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from blue_team.events import NormalizedEvent, SourceType

DEFAULT_RULE_CONFIG: dict[str, dict] = {
    "password_spraying": {"window_sec": 600, "min_distinct_users": 10, "max_tries_per_user": 3},
    "kerberoasting": {"window_sec": 300, "min_distinct_spns": 3, "weak_encryption": ["0x17", "0x18"]},
    "arp_spoofing": {"window_sec": 300, "min_flip_flops": 2, "watched_ips": ["172.22.0.1"]},
    "web_attack_payloads": {"window_sec": 300, "min_hits": 3},
    "idor_enumeration": {"window_sec": 300, "min_distinct_ids": 8},
    "linux_privesc_persist": {"window_sec": 900, "shells": ["/bin/bash", "/bin/sh", "bash -i", "sh -i", "/bin/zsh"],
                              "suspicious_ports": [4444, 1337, 31337, 9001, 6666]},
}

_SQLI = re.compile(r"('|%27)\s*(or|and)\s|union\s+select|sleep\(|--\s*$|'--|;\s*drop\s", re.I)
_XSS = re.compile(r"<script|onerror\s*=|onload\s*=|javascript:|<svg|<img", re.I)
_SSRF = re.compile(r"169\.254\.169\.254|file://|gopher://|oob-listener|localhost:\d+|127\.0\.0\.1", re.I)
_TRAVERSAL = re.compile(r"\.\./|/etc/passwd|\.git/", re.I)
_OBJ_ID = re.compile(r"^(?P<prefix>/[\w/.-]*?/)(?P<id>\d{1,9})/?$")


def payload_kind(path: str | None) -> str | None:
    """Return the payload family found in a URL (after decoding), or None."""
    if not path:
        return None
    decoded = unquote_plus(unquote_plus(path))
    for name, rx in (("sqli", _SQLI), ("xss", _XSS), ("ssrf", _SSRF), ("traversal", _TRAVERSAL)):
        if rx.search(decoded):
            return name
    return None


@dataclass
class RuleHit:
    rule_id: str
    name: str
    mitre_id: str
    entity: str
    host_id: str | None
    start: datetime
    end: datetime
    severity: str  # low | medium | high | critical
    evidence: list[NormalizedEvent] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    extra_mitre: list[str] = field(default_factory=list)
    #: The moment the rule's condition first became true (used for MTTD).
    trigger_at: datetime | None = None


def _nth_distinct(events: list[NormalizedEvent], key, n: int) -> datetime:
    """Timestamp of the event at which ``n`` distinct ``key`` values were first seen."""
    seen: set = set()
    for e in events:
        seen.add(key(e))
        if len(seen) >= n:
            return e.timestamp_utc
    return events[-1].timestamp_utc


def _bursts(events: list[NormalizedEvent], window: timedelta) -> list[list[NormalizedEvent]]:
    """Every non-overlapping burst, so a second attack from the same key is evaluated too.

    Repeatedly takes the densest window, then looks again in what is left before and after.
    """
    if not events:
        return []
    best = (0, 0)
    j = 0
    for i in range(len(events)):
        while events[i].timestamp_utc - events[j].timestamp_utc > window:
            j += 1
        if i - j > best[1] - best[0]:
            best = (j, i)
    lo, hi = best
    return [*_bursts(events[:lo], window), events[lo: hi + 1], *_bursts(events[hi + 1:], window)]


def password_spraying(events: list[NormalizedEvent], cfg: dict) -> list[RuleHit]:
    window = timedelta(seconds=cfg["window_sec"])
    fails: dict[str, list[NormalizedEvent]] = defaultdict(list)
    successes: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in events:
        if e.category.value != "authentication" or not e.src_ip:
            continue
        if e.action == "logon_failure":
            fails[e.src_ip].append(e)
        elif e.action == "logon_success":
            successes[e.src_ip].append(e)
    hits = []
    for src, evs in fails.items():
        for burst in _bursts(evs, window):
            per_user: dict[str, int] = defaultdict(int)
            for e in burst:
                per_user[e.user or "?"] += 1
            # Spraying = many accounts with only a few tries each. Accounts with many tries are
            # ignored here (that is brute force, or a user who forgot a password), so one noisy
            # user in the same window cannot hide the spray.
            sprayed = {u for u, n in per_user.items() if n <= cfg["max_tries_per_user"]}
            users = len(sprayed)
            if users < cfg["min_distinct_users"]:
                continue
            burst = [e for e in burst if (e.user or "?") in sprayed]
            end = burst[-1].timestamp_utc
            follow = [s for s in successes.get(src, []) if timedelta(0) <= s.timestamp_utc - end <= window]
            reasons = [f"{users} distinct accounts failed from {src} within {cfg['window_sec']}s",
                       f"each of them at most {cfg['max_tries_per_user']} time(s) (spraying, not brute force)"]
            sev = "high"
            if follow:
                reasons.append(f"stage 2: successful logon as '{follow[0].user}' from the same source after the spray")
                sev = "critical"
            hits.append(RuleHit("R-AUTH-001", "Password spraying", "T1110.003", src,
                                burst[0].host_id, burst[0].timestamp_utc, (follow[0] if follow else burst[-1]).timestamp_utc,
                                sev, burst + follow[:1], reasons,
                                trigger_at=_nth_distinct(burst, lambda e: e.user, cfg["min_distinct_users"])))
    return hits


def kerberoasting(events: list[NormalizedEvent], cfg: dict) -> list[RuleHit]:
    window = timedelta(seconds=cfg["window_sec"])
    weak = {x.lower() for x in cfg["weak_encryption"]}
    by_user: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in events:
        if e.event_code == "4769" and (e.ticket_encryption or "").lower() in weak:
            by_user[(e.user or "?").split("@")[0]].append(e)
    hits = []
    for user, evs in by_user.items():
        for burst in _bursts(evs, window):
            spns = {e.service_name for e in burst}
            if len(spns) < cfg["min_distinct_spns"]:
                continue
            src = burst[0].src_ip or user
            hits.append(RuleHit("R-AD-002", "Kerberoasting", "T1558.003", src, burst[0].host_id,
                                burst[0].timestamp_utc, burst[-1].timestamp_utc, "high", burst,
                                [f"account '{user}' requested {len(spns)} service tickets with weak "
                                 f"encryption ({', '.join(sorted({e.ticket_encryption for e in burst}))})",
                                 "RC4 service tickets can be cracked offline (T1558.003)"],
                                trigger_at=_nth_distinct(burst, lambda e: e.service_name, cfg["min_distinct_spns"])))
    return hits


def arp_spoofing(events: list[NormalizedEvent], cfg: dict) -> list[RuleHit]:
    window = timedelta(seconds=cfg["window_sec"])
    watched = set(cfg.get("watched_ips", []))
    by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
    ids_confirm: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in events:
        if e.action == "arp_change" and e.event_code != "arpwatch_new_station":
            by_ip[e.src_ip or "?"].append(e)
        if e.source_type is SourceType.SURICATA and (e.service_name or "").upper().find("ARP") >= 0:
            ids_confirm[e.dst_ip or "?"].append(e)
    hits = []
    for ip, evs in by_ip.items():
        for burst in _bursts(evs, window):
            changed = [e for e in burst if e.event_code == "arpwatch_changed_ethernet_address"]
            flips = [e for e in burst if e.event_code == "arpwatch_flip_flop"]
            if not ((changed and ip in watched) or len(flips) >= cfg["min_flip_flops"]):
                continue
            macs = sorted({e.src_mac for e in burst if e.src_mac} | {e.process for e in burst if e.process})
            reasons = [f"MAC address of {ip} changed {len(changed)} time(s) and flip-flopped {len(flips)} time(s)",
                       f"MACs seen: {', '.join(macs)}"]
            if ip in watched:
                reasons.append(f"{ip} is a watched infrastructure address (gateway)")
            conf = ids_confirm.get(ip, [])
            if conf:
                reasons.append("confirmed by IDS: " + (conf[0].service_name or "ARP alert"))
            hits.append(RuleHit("R-NET-003", "ARP spoofing", "T1557.002", ip, burst[0].host_id,
                                burst[0].timestamp_utc, burst[-1].timestamp_utc, "high",
                                burst + conf[:1], reasons,
                                trigger_at=(changed[0] if (changed and ip in watched) else flips[cfg["min_flip_flops"] - 1]).timestamp_utc))
    return hits


def web_attack_payloads(events: list[NormalizedEvent], cfg: dict) -> list[RuleHit]:
    window = timedelta(seconds=cfg["window_sec"])
    by_src: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for e in events:
        if e.source_type is SourceType.LAB_PROXY and payload_kind(e.url_path):
            by_src[e.src_ip or "?"].append(e)
    hits = []
    for src, evs in by_src.items():
        for burst in _bursts(evs, window):
            if len(burst) < cfg["min_hits"]:
                continue
            kinds = sorted({payload_kind(e.url_path) or "" for e in burst})
            hits.append(RuleHit("R-WEB-004", "Web exploitation payloads", "T1190", src, burst[0].host_id,
                                burst[0].timestamp_utc, burst[-1].timestamp_utc,
                                "high" if len(kinds) > 1 else "medium", burst,
                                [f"{len(burst)} requests carried attack payloads ({', '.join(kinds)}) from {src}",
                                 "payloads are matched after URL-decoding, so encoding does not hide them"],
                                trigger_at=burst[cfg["min_hits"] - 1].timestamp_utc))
    return hits


def idor_enumeration(events: list[NormalizedEvent], cfg: dict) -> list[RuleHit]:
    window = timedelta(seconds=cfg["window_sec"])
    by_key: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for e in events:
        if e.source_type is not SourceType.LAB_PROXY or not e.url_path:
            continue
        m = _OBJ_ID.match(e.url_path.split("?")[0])
        if m:
            by_key[(e.src_ip or "?", m["prefix"])].append(e)
    hits = []
    for (src, prefix), evs in by_key.items():
        for burst in _bursts(evs, window):
            ids = {_OBJ_ID.match(e.url_path.split("?")[0])["id"] for e in burst}  # type: ignore[index]
            if len(ids) < cfg["min_distinct_ids"]:
                continue
            hits.append(RuleHit("R-WEB-005", "Object ID enumeration (IDOR/BOLA probing)", "T1190", src,
                                burst[0].host_id, burst[0].timestamp_utc, burst[-1].timestamp_utc, "medium", burst,
                                [f"{src} requested {len(ids)} different object IDs under {prefix} in {cfg['window_sec']}s",
                                 "sequential object access is typical of IDOR/BOLA testing"],
                                trigger_at=_nth_distinct(burst, lambda e: _OBJ_ID.match(e.url_path.split("?")[0])["id"],
                                                         cfg["min_distinct_ids"])))
    return hits


def linux_privesc_persist(events: list[NormalizedEvent], cfg: dict) -> list[RuleHit]:
    window = timedelta(seconds=cfg["window_sec"])
    shells = cfg["shells"]
    ports = set(cfg["suspicious_ports"])
    hits = []
    sudo_shells = [e for e in events if e.event_code == "sudo" and e.target_user == "root"
                   and any(s in (e.process or "") for s in shells)]
    for s in sudo_shells:
        follow = [e for e in events if e.host_id == s.host_id
                  and timedelta(0) <= e.timestamp_utc - s.timestamp_utc <= window
                  and (e.category.value == "persistence"
                       or (e.action == "outbound_connect" and (e.dst_port or 0) in ports))]
        if not follow:
            continue
        reasons = [f"'{s.user}' opened a root shell with sudo ({s.process})"]
        persist = [e for e in follow if e.category.value == "persistence"]
        conns = [e for e in follow if e.action == "outbound_connect"]
        extra = []
        if persist:
            reasons.append(f"then {len(persist)} persistence change(s): {', '.join(sorted({e.action or '' for e in persist}))}")
            extra += sorted({e.mitre_hint for e in persist if e.mitre_hint})
        if conns:
            reasons.append(f"then {len(conns)} outbound connection(s) to {conns[0].dst_ip}:{conns[0].dst_port} "
                           f"by {conns[0].process} (possible reverse shell)")
            extra.append("T1059.004")
        hits.append(RuleHit("R-LNX-006", "Linux privilege escalation + persistence", "T1548.003",
                            s.host_id or "?", s.host_id, s.timestamp_utc, follow[-1].timestamp_utc,
                            "critical" if conns else "high", [s, *follow], reasons, extra,
                            trigger_at=follow[0].timestamp_utc))
    return hits


RULES = {
    "password_spraying": password_spraying,
    "kerberoasting": kerberoasting,
    "arp_spoofing": arp_spoofing,
    "web_attack_payloads": web_attack_payloads,
    "idor_enumeration": idor_enumeration,
    "linux_privesc_persist": linux_privesc_persist,
}


def run_rules(events: list[NormalizedEvent], config: dict | None = None) -> list[RuleHit]:
    cfg = {**DEFAULT_RULE_CONFIG, **(config or {})}
    hits: list[RuleHit] = []
    for name, fn in RULES.items():
        hits.extend(fn(events, cfg[name]))
    hits.sort(key=lambda h: h.start)
    return hits
