from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.core.security import MIN_PASSWORD_LENGTH
from app.schemas.common import ApiModel

HumanRole = Literal["red_operator", "soc_analyst", "ciso", "admin"]


class LoginRequest(ApiModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    user_id: str
    username: str
    display_name: str
    role: str
    is_active: bool


class LoginResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_at: str
    user: UserOut


class UserCreate(ApiModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9_.-]+$")
    display_name: str = Field(min_length=1, max_length=120)
    role: HumanRole
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


class UserUpdate(ApiModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=120)
    role: HumanRole | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=MIN_PASSWORD_LENGTH, max_length=256)
