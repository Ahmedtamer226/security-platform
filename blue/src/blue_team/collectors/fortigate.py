"""FortiGate syslog collector (M05-01, perimeter source #1).

FortiOS sends ``key=value`` syslog. We read three log types:

* ``type=traffic``          -> network flow (allow/deny)
* ``type=utm subtype=dns``  -> DNS query (feeds the DNS-entropy feature, T1071.004)
* ``type=utm subtype=ips``  -> IPS signature hit

Example::

    date=2026-12-15 time=10:30:01 devname="fw-edge" logid="0000000013" type="traffic"
    subtype="forward" srcip=172.22.0.71 dstip=172.22.0.40 dstport=88 action="accept"
"""

from __future__ import annotations

from datetime import UTC, datetime

from blue_team.collectors.kv import parse_kv, to_int
from blue_team.events import Category, NormalizedEvent, SourceType, make_event_id


def _timestamp(kv: dict[str, str]) -> datetime | None:
    if "eventtime" in kv and kv["eventtime"].isdigit():
        raw = int(kv["eventtime"])
        # FortiOS 6.x/7.x: seconds or nanoseconds depending on version.
        secs = raw / 1_000_000_000 if raw > 10**12 else raw
        return datetime.fromtimestamp(secs, tz=UTC)
    if "date" in kv and "time" in kv:
        return datetime.fromisoformat(f"{kv['date']}T{kv['time']}").replace(tzinfo=UTC)
    return None


def parse(line: str) -> NormalizedEvent | None:
    line = line.strip()
    if not line or "type=" not in line:
        return None
    kv = parse_kv(line)
    ts = _timestamp(kv)
    if ts is None:
        return None
    log_type = kv.get("type", "")
    subtype = kv.get("subtype", "")
    action = kv.get("action")
    category = Category.NETWORK
    mitre = None
    dns_query = None
    if log_type == "utm" and subtype == "dns":
        category = Category.DNS
        dns_query = kv.get("qname")
    elif log_type == "utm" and subtype == "ips":
        category = Category.IDS
    outcome = "unknown"
    if action in {"accept", "pass", "close", "passthrough"}:
        outcome = "success"
    elif action in {"deny", "block", "dropped", "drop", "reset"}:
        outcome = "failure"
    return NormalizedEvent(
        event_id=make_event_id("fortigate", line),
        timestamp_utc=ts,
        source_type=SourceType.FORTIGATE,
        category=category,
        event_code=kv.get("logid"),
        action=action,
        outcome=outcome,
        src_ip=kv.get("srcip"),
        dst_ip=kv.get("dstip"),
        dst_port=to_int(kv.get("dstport")),
        host_id=kv.get("devname"),
        user=kv.get("user") or kv.get("srcuser"),
        dns_query=dns_query,
        service_name=kv.get("service"),
        mitre_hint=mitre,
        raw_log=line,
    )
