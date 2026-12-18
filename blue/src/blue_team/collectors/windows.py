"""Windows Security / Sysmon collector (M05-02).

Input is JSON lines, one event per line, in either of the two common export shapes:

* flat (Winlogbeat-like / ``Get-WinEvent | ConvertTo-Json``)::

    {"TimeCreated": "...Z", "EventID": 4625, "Computer": "DC01.corp.lab",
     "Channel": "Security", "EventData": {"TargetUserName": "...", "IpAddress": "..."}}

* ``evtx_dump`` JSON::

    {"Event": {"System": {"EventID": 4769, "Computer": "...",
                          "TimeCreated": {"#attributes": {"SystemTime": "..."}}},
               "EventData": {...}}}

Only high-signal IDs are kept, so the collector never floods the pipeline
(the SRS asks for "without degrading host performance"; on a real host the same list
is the Winlogbeat ``event_id`` filter).
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from blue_team.events import Category, NormalizedEvent, SourceType, make_event_id

#: Event ID -> (category, action, MITRE hint)
HIGH_SIGNAL: dict[tuple[str, int], tuple[Category, str, str | None]] = {
    ("Security", 4624): (Category.AUTHENTICATION, "logon_success", None),
    ("Security", 4625): (Category.AUTHENTICATION, "logon_failure", "T1110"),
    ("Security", 4768): (Category.AUTHENTICATION, "kerberos_tgt_request", None),
    ("Security", 4769): (Category.AUTHENTICATION, "kerberos_service_ticket", None),
    ("Security", 4688): (Category.PROCESS, "process_created", None),
    ("Security", 4698): (Category.PERSISTENCE, "scheduled_task_created", "T1053.005"),
    ("Security", 4720): (Category.PERSISTENCE, "user_account_created", "T1136.001"),
    ("Security", 4732): (Category.PERSISTENCE, "member_added_to_group", "T1098"),
    ("Microsoft-Windows-Sysmon/Operational", 1): (Category.PROCESS, "process_created", None),
    ("Microsoft-Windows-Sysmon/Operational", 3): (Category.NETWORK, "network_connection", None),
    ("Microsoft-Windows-Sysmon/Operational", 13): (Category.PERSISTENCE, "registry_value_set", None),
    ("Microsoft-Windows-Sysmon/Operational", 19): (Category.PERSISTENCE, "wmi_filter", "T1546.003"),
    ("Microsoft-Windows-Sysmon/Operational", 20): (Category.PERSISTENCE, "wmi_consumer", "T1546.003"),
    ("Microsoft-Windows-Sysmon/Operational", 21): (Category.PERSISTENCE, "wmi_binding", "T1546.003"),
}

_RUN_KEYS = ("\\currentversion\\run", "\\currentversion\\runonce")
_FAILURE_IDS = {4625}


def _flatten(rec: dict[str, Any]) -> tuple[datetime, int, str, str, dict[str, Any]] | None:
    if "Event" in rec:
        ev = rec["Event"]
        sysd = ev.get("System", {})
        eid = sysd.get("EventID")
        if isinstance(eid, dict):
            eid = eid.get("#text")
        tc = sysd.get("TimeCreated", {})
        ts = tc.get("#attributes", {}).get("SystemTime") if isinstance(tc, dict) else tc
        channel = sysd.get("Channel", "Security")
        computer = sysd.get("Computer", "")
        data = ev.get("EventData") or {}
    else:
        eid = rec.get("EventID")
        ts = rec.get("TimeCreated")
        channel = rec.get("Channel", "Security")
        computer = rec.get("Computer", "")
        data = rec.get("EventData") or {}
    if eid is None or not ts:
        return None
    ts_dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    return ts_dt, int(eid), channel, computer, data


def _clean_ip(value: Any) -> str | None:
    if not value or value == "-":
        return None
    v = str(value)
    return v[7:] if v.startswith("::ffff:") else v


def parse(line: str) -> NormalizedEvent | None:
    line = line.strip()
    if not line.startswith("{"):
        return None
    flat = _flatten(json.loads(line))
    if flat is None:
        return None
    ts, eid, channel, computer, data = flat
    spec = HIGH_SIGNAL.get((channel, eid))
    if spec is None:
        return None
    category, action, mitre = spec
    process = data.get("NewProcessName") or data.get("Image")
    target_obj = str(data.get("TargetObject", "")).lower()
    if eid == 13 and any(k in target_obj for k in _RUN_KEYS):
        mitre = "T1547.001"
    elif eid == 13:
        # A registry write outside the Run keys is not persistence by itself.
        category = Category.OTHER
    user = data.get("TargetUserName") or data.get("SubjectUserName") or data.get("User")
    subject = data.get("SubjectUserName")
    if eid == 4769:
        # For a service-ticket request the requesting account is TargetUserName.
        user = data.get("TargetUserName")
    return NormalizedEvent(
        event_id=make_event_id("windows", line),
        timestamp_utc=ts,
        source_type=SourceType.WINDOWS,
        category=category,
        event_code=str(eid),
        action=action,
        outcome="failure" if eid in _FAILURE_IDS else "success",
        src_ip=_clean_ip(data.get("IpAddress") or data.get("SourceIp")),
        dst_ip=_clean_ip(data.get("DestinationIp")),
        dst_port=int(data["DestinationPort"]) if str(data.get("DestinationPort", "")).isdigit() else None,
        host_id=computer.split(".")[0].lower() if computer else None,
        user=(str(user).lower() if user else None),
        target_user=(str(subject).lower() if subject and eid in (4720, 4732) else None),
        process=process,
        service_name=data.get("ServiceName"),
        ticket_encryption=(str(data["TicketEncryptionType"]).lower() if data.get("TicketEncryptionType") else None),
        mitre_hint=mitre,
        raw_log=line,
    )
