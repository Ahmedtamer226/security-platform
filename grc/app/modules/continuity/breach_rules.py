"""Breach-notification deadlines (SRS M12-05). Pure functions.

GDPR (built in): Article 33(1) requires notifying the competent supervisory authority
without undue delay and, where feasible, within 72 hours of becoming aware of a personal
data breach, unless the breach is unlikely to result in a risk to individuals.

Egypt PDPL (Law 151 of 2020): no deadline is built in. An administrator must configure it
from an indexed authorized copy of the law (rule.citation_chunk_id), so the countdown is
always backed by a source the reviewer can open. Until then the breach shows
`deadline_unconfigured`.

Nothing here submits a notification; people record that they have notified.
"""

from __future__ import annotations

from datetime import datetime, timedelta

GDPR_RULE = {
    "regulation": "GDPR",
    "deadline_hours": 72,
    "authority": "Competent supervisory authority (lead authority for cross-border processing)",
    "trigger": "A personal data breach, unless it is unlikely to result in a risk to the "
    "rights and freedoms of natural persons. The 72 hours run from awareness.",
    "citation": "GDPR (Regulation (EU) 2016/679) Article 33(1)",
}
WARNING_HOURS = 24
CRITICAL_HOURS = 6


def assess(
    rule: dict | None, regulation: str, personal_data: bool, risk: str, aware_at: datetime
) -> dict:
    """Return {status, deadline_at, deadline_hours, legal_citation, message}."""
    if not personal_data:
        return {
            "status": "assessment",
            "deadline_at": None,
            "deadline_hours": None,
            "legal_citation": None,
            "message": "No personal data recorded as involved; the breach-notification "
            "rules may not apply. A CISO must record the determination.",
        }
    if rule is None:
        return {
            "status": "deadline_unconfigured",
            "deadline_at": None,
            "deadline_hours": None,
            "legal_citation": None,
            "message": f"No {regulation} notification rule is configured. Configure it from "
            "the indexed authorized text of the law before relying on a "
            "countdown.",
        }
    citation = {
        "reference": rule["citation"],
        "chunk_id": rule.get("citation_chunk_id"),
        "authority": rule["authority"],
        "trigger": rule["trigger"],
    }
    if risk == "unlikely":
        return {
            "status": "assessment",
            "deadline_at": None,
            "deadline_hours": None,
            "legal_citation": citation,
            "message": "Risk to individuals recorded as unlikely: the notification "
            "exception may apply. A CISO must record the determination; until "
            "then treat the deadline as running.",
            "provisional_deadline_at": aware_at + timedelta(hours=rule["deadline_hours"]),
        }
    return {
        "status": "pending_notification",
        "deadline_at": aware_at + timedelta(hours=rule["deadline_hours"]),
        "deadline_hours": rule["deadline_hours"],
        "legal_citation": citation,
        "message": f"Notify {rule['authority']} within {rule['deadline_hours']} hours of "
        "awareness.",
    }


def countdown(
    deadline_at: datetime | None, now: datetime, status: str, notified_at: datetime | None
) -> dict:
    if deadline_at is None:
        return {"remaining_seconds": None, "level": "none"}
    if status == "notified" and notified_at is not None:
        return {
            "remaining_seconds": None,
            "level": "met" if notified_at <= deadline_at else "late",
            "notified_on_time": notified_at <= deadline_at,
        }
    if status == "not_required":
        return {"remaining_seconds": None, "level": "none"}
    remaining = int((deadline_at - now).total_seconds())
    if remaining < 0:
        level = "overdue"
    elif remaining <= CRITICAL_HOURS * 3600:
        level = "critical"
    elif remaining <= WARNING_HOURS * 3600:
        level = "warning"
    else:
        level = "ok"
    return {"remaining_seconds": remaining, "level": level}
