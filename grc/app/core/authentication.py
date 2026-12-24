"""Who is calling, and may they do this?

Two kinds of caller:
- Services (Red, Blue, Admin automation) send `X-Service-Token`.
- Humans (Red Operator, SOC Analyst, CISO, Admin) send `Authorization: Bearer <session>`
  obtained from POST /api/v1/auth/login.

Tokens are bearer headers, never cookies, so CSRF does not apply to this API.
Usage in a route:  principal: Principal = Depends(require(Perm.FINDING_CREATE))
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core import audit
from app.core.exceptions import APIError
from app.core.permissions import Perm, Role, has_permission
from app.core.security import hash_session_token, match_service_token
from app.database.session import get_db
from app.models.user import User, UserSession
from app.schemas.common import utcnow

_SERVICE_ROLES = {"red": Role.RED_SERVICE, "blue": Role.BLUE_SERVICE, "admin": Role.ADMIN_SERVICE}


@dataclass(frozen=True)
class Principal:
    actor: str  # e.g. "service:red" or "user:alice"
    role: Role
    kind: str  # "service" | "human"
    user_id: str | None = None

    @property
    def audit_actor(self) -> audit.Actor:
        return audit.Actor(name=self.actor, role=self.role.value)


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def _fail(request: Request, reason: str) -> APIError:
    audit.record_now(
        request.app.state.session_factory,
        audit.ANONYMOUS,
        "auth.failed",
        "auth",
        details={
            "reason": reason,
            "path": request.url.path,
            "client": request.client.host if request.client else None,
        },
        request_id=_request_id(request),
    )
    return APIError(401, "unauthorized", "Missing or invalid credentials")


def get_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    token = request.headers.get("X-Service-Token")
    if token is not None:
        name = match_service_token(request.app.state.settings, token)
        if name is None:
            raise _fail(request, "invalid_service_token")
        return Principal(actor=f"service:{name}", role=_SERVICE_ROLES[name], kind="service")

    auth_header = request.headers.get("Authorization", "")
    scheme, _, bearer = auth_header.partition(" ")
    if scheme.lower() == "bearer" and bearer:
        session_row = db.get(UserSession, hash_session_token(bearer.strip()))
        if session_row is None or session_row.revoked or session_row.expires_at <= utcnow():
            raise _fail(request, "invalid_or_expired_session")
        user = db.get(User, session_row.user_id)
        if user is None or not user.is_active:
            raise _fail(request, "inactive_user")
        return Principal(
            actor=f"user:{user.username}", role=Role(user.role), kind="human", user_id=user.user_id
        )

    raise _fail(request, "no_credentials")


def require(perm: Perm) -> Callable[..., Principal]:
    """Dependency factory: authenticate, then enforce one permission (403 if missing)."""

    def dependency(request: Request, principal: Principal = Depends(get_principal)) -> Principal:
        if not has_permission(principal.role, perm):
            audit.record_now(
                request.app.state.session_factory,
                principal.audit_actor,
                "auth.denied",
                "auth",
                outcome="denied",
                details={"permission": perm.value, "path": request.url.path},
                request_id=_request_id(request),
            )
            raise APIError(403, "forbidden", "This caller is not permitted to do that")
        return principal

    return dependency
