"""Human login, logout, current user, and user management (admin)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.authentication import Principal, get_principal, require
from app.core.exceptions import APIError
from app.core.permissions import Perm
from app.database.session import get_db
from app.schemas.auth import LoginRequest, LoginResponse, UserCreate, UserOut, UserUpdate
from app.services import user_service

router = APIRouter(prefix="/api/v1", tags=["auth"])


@router.post("/auth/login", response_model=LoginResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    client = request.client.host if request.client else "unknown"
    return user_service.login(
        db,
        request.app.state.settings,
        request.app.state.login_limiter,
        body.username,
        body.password,
        client,
    )


@router.post("/auth/logout", status_code=204)
def logout(
    request: Request, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)
) -> None:
    if principal.kind != "human":
        raise APIError(403, "forbidden", "Only human sessions can log out")
    bearer = request.headers.get("Authorization", "").partition(" ")[2].strip()
    user_service.logout(db, principal, bearer)


@router.get("/auth/me")
def me(principal: Principal = Depends(get_principal)) -> dict:
    return {
        "actor": principal.actor,
        "role": principal.role.value,
        "kind": principal.kind,
        "user_id": principal.user_id,
    }


@router.get("/users", response_model=list[UserOut])
def list_users(
    _: Principal = Depends(require(Perm.USER_MANAGE)), db: Session = Depends(get_db)
) -> list[UserOut]:
    return [user_service.to_out(u) for u in user_service.list_users(db)]


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(
    body: UserCreate,
    principal: Principal = Depends(require(Perm.USER_MANAGE)),
    db: Session = Depends(get_db),
) -> UserOut:
    return user_service.to_out(user_service.create_user(db, principal, body))


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: str,
    body: UserUpdate,
    principal: Principal = Depends(require(Perm.USER_MANAGE)),
    db: Session = Depends(get_db),
) -> UserOut:
    return user_service.to_out(user_service.update_user(db, principal, user_id, body))
