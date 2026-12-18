"""Lab proxy access-log collector (how Blue sees Red's web traffic).

The nginx lab proxy (STD s.8, owned by Blue) writes one JSON line per request with the
API-02 headers already extracted:

    {"ts": "...", "src_ip": "172.20.0.10", "method": "GET", "host": "juice-shop.lab",
     "path": "/rest/products/search?q=...", "status": 200, "bytes": 512,
     "request_time": 0.004, "user_agent": "...", "exercise_run_id": "<uuid>",
     "attack_stage": "exploit"}

Authorization and Cookie values are never logged by the proxy.
The exercise ID and stage go into :class:`~blue_team.events.Correlation` only.
"""

from __future__ import annotations

import json
from datetime import datetime

from blue_team.events import Category, Correlation, NormalizedEvent, SourceType, make_event_id


def parse(line: str) -> NormalizedEvent | None:
    line = line.strip()
    if not line.startswith("{"):
        return None
    rec = json.loads(line)
    ts = datetime.fromisoformat(rec["ts"].replace("Z", "+00:00"))
    status = rec.get("status")
    status = int(status) if status not in (None, "", "-") else None
    path = rec.get("path") or "/"
    return NormalizedEvent(
        event_id=make_event_id("lab_proxy", line),
        timestamp_utc=ts,
        source_type=SourceType.LAB_PROXY,
        category=Category.WEB,
        event_code=rec.get("method"),
        action=rec.get("method"),
        outcome="failure" if (status or 0) >= 400 else "success",
        src_ip=rec.get("src_ip"),
        host_id=rec.get("host"),
        url_path=path,
        http_status=status,
        process=rec.get("user_agent"),
        raw_log=line,
        correlation=Correlation.from_raw(rec.get("exercise_run_id"), rec.get("attack_stage")),
    )
