"""Suricata EVE JSON collector (M05-01, perimeter source #2).

Reads ``eve.json`` lines with ``event_type`` = ``alert``, ``dns``, ``flow`` or ``http``.
Other event types are ignored.
"""

from __future__ import annotations

import json
from datetime import datetime

from blue_team.events import Category, NormalizedEvent, SourceType, make_event_id

_TYPES = {"alert": Category.IDS, "dns": Category.DNS, "flow": Category.NETWORK, "http": Category.WEB}


def _ts(value: str) -> datetime:
    # Suricata: 2026-12-15T10:30:01.123456+0000
    if len(value) >= 5 and value[-5] in "+-" and value[-3] != ":":
        value = value[:-2] + ":" + value[-2:]
    return datetime.fromisoformat(value)


def parse(line: str) -> NormalizedEvent | None:
    line = line.strip()
    if not line.startswith("{"):
        return None
    rec = json.loads(line)
    etype = rec.get("event_type")
    if etype not in _TYPES:
        return None
    alert = rec.get("alert") or {}
    dns = rec.get("dns") or {}
    http = rec.get("http") or {}
    dns_query = dns.get("rrname") if dns.get("type", "query") == "query" else None
    mitre = None
    # Suricata rules can carry MITRE metadata (ET rules: mitre_technique_id).
    meta = alert.get("metadata") or {}
    if isinstance(meta.get("mitre_technique_id"), list) and meta["mitre_technique_id"]:
        mitre = meta["mitre_technique_id"][0]
    return NormalizedEvent(
        event_id=make_event_id("suricata", line),
        timestamp_utc=_ts(rec["timestamp"]),
        source_type=SourceType.SURICATA,
        category=_TYPES[etype],
        event_code=str(alert["signature_id"]) if "signature_id" in alert else etype,
        action=alert.get("action") or etype,
        outcome="unknown",
        src_ip=rec.get("src_ip"),
        dst_ip=rec.get("dest_ip"),
        dst_port=rec.get("dest_port"),
        host_id=rec.get("host") or "suricata",
        url_path=http.get("url"),
        http_status=http.get("status"),
        dns_query=dns_query,
        service_name=alert.get("signature"),
        mitre_hint=mitre,
        raw_log=line,
    )
