"""Human accounts: login/logout, user management, bootstrap admin.

All accounts are synthetic lab accounts. Passwords are scrypt-hashed; sessions are random
bearer tokens of which only the SHA-256 is stored.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core import audit
from app.core.authentication import Principal
from app.core.exceptions import APIError, not_found
from app.core.rate_limit import SlidingWindowLimiter
from app.core.security import (
    DUMMY_PASSWORD_HASH,
    hash_password,
    hash_session_token,
    new_session_token,
    verify_password,
)
from app.models.user import User, UserSession
from app.schemas.auth import UserCreate, UserOut, UserUpdate
from app.schemas.common import format_utc, utcnow


def new_login_limiter() -> SlidingWindowLimiter:
    """5 failed logins per username+client within 5 minutes -> refused with 429."""
    return SlidingWindowLimiter(max_events=5, window_seconds=300)


def to_out(user: User) -> UserOut:
    return UserOut(
        user_id=user.user_id,
        username=user.username,
        display_name=user.display_name,
        role=user.role,
        is_active=user.is_active,
    )


def login(
    db: Session,
    settings: Settings,
    limiter: SlidingWindowLimiter,
    username: str,
    password: str,
    client: str,
) -> dict:
    key = f"{username.lower()}|{client}"
    actor = audit.Actor(name=f"user:{username}", role="unknown")
    if limiter.is_blocked(key):
        audit.record(
            db,
            actor,
            "auth.login",
            "auth",
            outcome="denied",
            details={"reason": "rate_limited", "client": client},
        )
        db.commit()
        raise APIError(429, "rate_limited", "Too many failed logins; try again later")

    user = db.scalar(select(User).where(User.username == username))
    # Always run one scrypt verification so timing doesn't reveal whether the user exists.
    valid = verify_password(password, user.password_hash if user else DUMMY_PASSWORD_HASH)
    if user is None or not valid or not user.is_active:
        limiter.hit(key)
        audit.record(db, actor, "auth.login", "auth", outcome="failure", details={"client": client})
        db.commit()
        raise APIError(401, "unauthorized", "Invalid username or password")

    limiter.reset(key)
    token = new_session_token()
    now = utcnow()
    expires = now + timedelta(minutes=settings.session_ttl_minutes)
    db.add(
        UserSession(
            token_hash=hash_session_token(token),
            user_id=user.user_id,
            created_at=now,
            expires_at=expires,
            revoked=False,
        )
    )
    audit.record(
        db,
        audit.Actor(f"user:{user.username}", user.role),
        "auth.login",
        "auth",
        resource_id=user.user_id,
        details={"client": client},
    )
    db.commit()
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": format_utc(expires),
        "user": to_out(user),
    }


def logout(db: Session, principal: Principal, bearer: str) -> None:
    row = db.get(UserSession, hash_session_token(bearer))
    if row is not None and not row.revoked:
        row.revoked = True
        audit.record(
            db, principal.audit_actor, "auth.logout", "auth", resource_id=principal.user_id
        )
        db.commit()


def create_user(db: Session, principal: Principal | None, data: UserCreate) -> User:
    if db.scalar(select(User).where(User.username == data.username)):
        raise APIError(409, "duplicate", "username already exists", "/username")
    user = User(
        user_id=str(uuid.uuid4()),
        username=data.username,
        display_name=data.display_name,
        role=data.role,
        password_hash=hash_password(data.password),
        is_active=True,
        created_at=utcnow(),
    )
    db.add(user)
    actor = principal.audit_actor if principal else audit.Actor("system", "system")
    audit.record(
        db,
        actor,
        "user.created",
        "user",
        user.user_id,
        details={"username": user.username, "role": user.role},
    )
    db.commit()
    return user


def update_user(db: Session, principal: Principal, user_id: str, data: UserUpdate) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise not_found("Unknown user_id", "user_id")
    changes = data.model_dump(exclude_unset=True)
    if user.user_id == principal.user_id and (
        changes.get("is_active") is False or ("role" in changes and changes["role"] != "admin")
    ):
        raise APIError(409, "conflict", "Admins cannot demote or deactivate themselves")
    if "password" in changes:
        user.password_hash = hash_password(changes.pop("password"))
        changes["password_changed"] = True
    for key in ("display_name", "role", "is_active"):
        if key in changes:
            setattr(user, key, changes[key])
    if changes.get("is_active") is False or "role" in changes or "password_changed" in changes:
        # Changing who someone is or what they may do ends their existing sessions.
        for s in db.scalars(select(UserSession).where(UserSession.user_id == user_id)):
            s.revoked = True
    audit.record(db, principal.audit_actor, "user.updated", "user", user_id, details=changes)
    db.commit()
    return user


def list_users(db: Session) -> list[User]:
    return list(db.scalars(select(User).order_by(User.username)))


def ensure_bootstrap_admin(db: Session, settings: Settings) -> bool:
    """Create the first admin from env if no users exist yet. Returns True if created."""
    if settings.bootstrap_admin_password is None:
        return False
    if db.scalar(select(User).limit(1)) is not None:
        return False
    create_user(
        db,
        None,
        UserCreate(
            username=settings.bootstrap_admin_username,
            display_name="Platform Administrator",
            role="admin",
            password=settings.bootstrap_admin_password,
        ),
    )
    return True
