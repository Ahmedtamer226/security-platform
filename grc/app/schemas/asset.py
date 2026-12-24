"""Asset registry schemas: API-01 profile (frozen contract) and full CRUD (GRC UI)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas.common import ApiModel, Uuid4

AssetType = Literal[
    "web_application",
    "rest_api",
    "llm_chatbot",
    "active_directory",
    "linux_server",
    "windows_server",
    "database_server",
    "firewall",
    "network_device",
]

# Framework identifiers used in applicable_standards (match the API-01 example values).
Standard = Literal[
    "ISO-27001", "ISO-42001", "PCI-DSS", "GDPR", "NIST-800-53", "NIST-800-30", "EG-PDPL"
]

HOSTNAME_PATTERN = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"


def _unique(values: list[str]) -> list[str]:
    if len(set(values)) != len(values):
        raise ValueError("values must be unique")
    return values


class AssetProfile(BaseModel):
    """API-01 response item. Field set frozen in the Shared Technical Standards."""

    asset_id: str
    hostname: str
    ip_or_url: str
    criticality_tier: int
    mtd_minutes: int
    rpo_minutes: int
    applicable_standards: list[str]


class AssetBase(ApiModel):
    hostname: str = Field(min_length=1, max_length=253, pattern=HOSTNAME_PATTERN)
    ip_or_url: str = Field(min_length=1, max_length=2048)
    asset_type: AssetType
    business_owner: str = Field(min_length=1, max_length=120)
    department: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    criticality_tier: int = Field(ge=1, le=4)
    mtd_minutes: int = Field(gt=0, le=525_600)
    rpo_minutes: int = Field(ge=0, le=525_600)
    applicable_standards: list[Standard] = Field(default_factory=list)
    depends_on: list[Uuid4] = Field(default_factory=list)

    _u1 = field_validator("applicable_standards")(_unique)
    _u2 = field_validator("depends_on")(_unique)


class AssetCreate(AssetBase):
    # Optional so fixtures can keep stable IDs; generated as UUID v4 when omitted.
    asset_id: Uuid4 | None = None


class AssetUpdate(ApiModel):
    """PATCH: every field optional; asset_id can never change."""

    hostname: str | None = Field(
        default=None, min_length=1, max_length=253, pattern=HOSTNAME_PATTERN
    )
    ip_or_url: str | None = Field(default=None, min_length=1, max_length=2048)
    asset_type: AssetType | None = None
    business_owner: str | None = Field(default=None, min_length=1, max_length=120)
    department: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    criticality_tier: int | None = Field(default=None, ge=1, le=4)
    mtd_minutes: int | None = Field(default=None, gt=0, le=525_600)
    rpo_minutes: int | None = Field(default=None, ge=0, le=525_600)
    applicable_standards: list[Standard] | None = None
    depends_on: list[Uuid4] | None = None
    status: Literal["active", "inactive"] | None = None


class AssetOut(BaseModel):
    asset_id: str
    hostname: str
    ip_or_url: str
    asset_type: str
    business_owner: str
    department: str
    description: str
    criticality_tier: int
    mtd_minutes: int
    rpo_minutes: int
    applicable_standards: list[str]
    depends_on: list[str]
    status: str
    created_at: str
    updated_at: str


class AssetList(BaseModel):
    items: list[AssetOut]
    total: int
