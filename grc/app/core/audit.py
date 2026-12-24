"""Audit logging.

Two ways to write an event:
- `record(db, ...)` adds the event to the CURRENT transaction, so a successful change and
  its audit event are committed together (or not at all).
- `record_now(session_factory, ...)` commits in its own session. Used for failures and
  denials, whose main transaction is rolled back but which must still be audited.

Metadata is scrubbed of anything that looks like a secret before it is stored.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from app.core.redaction import scrub
from app.models.audit import AuditEvent
from app.schemas.common import utcnow

log = logging.getLogger("grc.audit")


@dataclass(frozen=True)
class Actor:
    """Who did something. Built from a Principal, or anonymous for failed logins."""

    name: str
    role: str


ANONYMOUS = Actor(name="anonymous", role="none")


def _event(
    actor: Actor,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: str,
    details: dict[str, Any] | None,
    exercise_run_id: str | None,
    request_id: str | None,
) -> AuditEvent:
    event = AuditEvent(
        event_id=str(uuid.uuid4()),
        timestamp=utcnow(),
        actor=actor.name,
        role=actor.role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        exercise_run_id=exercise_run_id,
        request_id=request_id,
        details=scrub(details or {}),
    )
    log.info(
        "audit",
        extra={
            "event": action,
            "exercise_run_id": exercise_run_id,
            "audit": {
                "actor": actor.name,
                "role": actor.role,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "outcome": outcome,
            },
        },
    )
    return event


def record(
    db: Session,
    actor: Actor,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
    exercise_run_id: str | None = None,
    request_id: str | None = None,
) -> AuditEvent:
    event = _event(
        actor, action, resource_type, resource_id, outcome, details, exercise_run_id, request_id
    )
    db.add(event)
    return event


def record_now(
    session_factory: sessionmaker[Session],
    actor: Actor,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    outcome: str = "failure",
    details: dict[str, Any] | None = None,
    exercise_run_id: str | None = None,
    request_id: str | None = None,
) -> None:
    session = session_factory()
    try:
        session.add(
            _event(
                actor,
                action,
                resource_type,
                resource_id,
                outcome,
                details,
                exercise_run_id,
                request_id,
            )
        )
        session.commit()
    except Exception:  # auditing must never turn a 4xx into a 500
        session.rollback()
        log.exception("failed to write audit event %s", action)
    finally:
        session.close()
