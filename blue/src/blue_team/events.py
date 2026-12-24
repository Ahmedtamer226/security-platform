"""The canonical normalized event (M05-04, ECS/OCSF-aligned).

Every collector produces :class:`NormalizedEvent`; nothing downstream (rules, ML,
triage, SOAR) ever reads a raw vendor field again.

The SRS names the core fields: ``timestamp_utc, src_ip, dst_ip, host_id, user,
process, mitre_hint, raw_log``. We add a few typed fields that the rules and the
features need (``event_code``, ``action``, ``outcome``, ...) and keep their ECS
names in :data:`ECS_FIELD_MAP` so the report can show the alignment.

**API-02 correlation fields are kept apart on purpose (DEP-02).**
``exercise_run_id`` and ``attack_stage`` live in :class:`Correlation`, not in the
event body. The feature extractor only ever receives the event body, and a unit
test proves the two fields cannot reach a feature vector.
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blue_team.timeutil import fmt_utc, to_utc

UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
ATTACK_STAGES = ("recon", "exploit", "chain", "verify")


class SourceType(StrEnum):
    FORTIGATE = "fortigate"
    SURICATA = "suricata"
    LAB_PROXY = "lab_proxy"
    WINDOWS = "windows"
    LINUX_AUTH = "linux_auth"
    LINUX_AUDITD = "linux_auditd"
    LINUX_SYSLOG = "linux_syslog"


class Category(StrEnum):
    AUTHENTICATION = "authentication"
    NETWORK = "network"
    WEB = "web"
    PROCESS = "process"
    PERSISTENCE = "persistence"
    DNS = "dns"
    IDS = "ids"
    OTHER = "other"


class Correlation(BaseModel):
    """API-02 metadata. Used for scoring only; never a model feature (DEP-02)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    exercise_run_id: str | None = None
    attack_stage: str | None = None
    #: False when the ID is missing or not a UUID v4: the event is kept and processed,
    #: but it cannot count as a true positive for an exercise (team plan, API-02).
    correlated: bool = False

    @classmethod
    def from_raw(cls, run_id: str | None, stage: str | None) -> Correlation:
        rid = (run_id or "").strip().lower() or None
        st = (stage or "").strip().lower() or None
        ok = bool(rid and UUID4_RE.match(rid))
        return cls(
            exercise_run_id=rid if ok else None,
            attack_stage=st if (ok and st in ATTACK_STAGES) else None,
            correlated=ok,
        )


class NormalizedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    timestamp_utc: datetime
    source_type: SourceType
    category: Category
    #: Vendor event code: Windows Event ID, Suricata signature id, auditd type, ...
    event_code: str | None = None
    action: str | None = None
    outcome: str | None = None  # success | failure | unknown
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    host_id: str | None = None
    user: str | None = None
    target_user: str | None = None
    process: str | None = None
    #: Web: request path + query (lab proxy). DNS: query name.
    url_path: str | None = None
    http_status: int | None = None
    dns_query: str | None = None
    service_name: str | None = None
    ticket_encryption: str | None = None
    src_mac: str | None = None
    mitre_hint: str | None = None
    raw_log: str
    correlation: Correlation = Field(default_factory=Correlation)

    @field_validator("timestamp_utc")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        return to_utc(v)

    def body(self) -> dict[str, Any]:
        """The event without API-02 metadata. This is all the ML layer may see."""
        data = self.model_dump(mode="json")
        data.pop("correlation", None)
        return data

    def to_json(self) -> dict[str, Any]:
        data = self.model_dump(mode="json")
        data["timestamp_utc"] = fmt_utc(self.timestamp_utc)
        return data


def make_event_id(source: str, raw: str) -> str:
    """Stable ID from the raw line, so re-reading a file never duplicates events."""
    return hashlib.sha256(f"{source}|{raw}".encode()).hexdigest()[:20]


#: Our field -> ECS field (for the report and the normalized-event schema).
ECS_FIELD_MAP = {
    "timestamp_utc": "@timestamp",
    "src_ip": "source.ip",
    "dst_ip": "destination.ip",
    "dst_port": "destination.port",
    "host_id": "host.id",
    "user": "user.name",
    "target_user": "user.target.name",
    "process": "process.name",
    "event_code": "event.code",
    "action": "event.action",
    "outcome": "event.outcome",
    "category": "event.category",
    "url_path": "url.original",
    "http_status": "http.response.status_code",
    "dns_query": "dns.question.name",
    "src_mac": "source.mac",
    "mitre_hint": "threat.technique.id",
    "raw_log": "event.original",
}
