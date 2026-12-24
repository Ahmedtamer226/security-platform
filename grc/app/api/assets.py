"""M01 asset registry routes, including API-01 (frozen contract)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.authentication import Principal, require
from app.core.permissions import Perm
from app.database.session import get_db
from app.modules.asset_registry import service
from app.repositories import assets as asset_repo
from app.schemas.asset import AssetCreate, AssetList, AssetOut, AssetProfile, AssetUpdate
from app.schemas.common import UUID4_PATTERN

router = APIRouter(prefix="/api/v1/assets", tags=["assets"])

AssetIdQuery = Annotated[str | None, Query(pattern=UUID4_PATTERN)]


@router.get(
    "/profile", response_model=list[AssetProfile], summary="API-01: asset profiles for Red and Blue"
)
def asset_profile(
    asset_id: AssetIdQuery = None,
    _: Principal = Depends(require(Perm.ASSET_PROFILE_READ)),
    db: Session = Depends(get_db),
) -> list[AssetProfile]:
    """Active assets, most critical first. `?asset_id=` narrows to one; unknown -> 404."""
    return service.get_profiles(db, asset_id)


@router.get("", response_model=AssetList, summary="Search and filter the registry")
def list_assets(
    q: Annotated[str | None, Query(max_length=100)] = None,
    tier: Annotated[int | None, Query(ge=1, le=4)] = None,
    department: Annotated[str | None, Query(max_length=120)] = None,
    standard: Annotated[str | None, Query(max_length=20)] = None,
    status: Annotated[str | None, Query(pattern="^(active|inactive)$")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    _: Principal = Depends(require(Perm.ASSET_READ)),
    db: Session = Depends(get_db),
) -> AssetList:
    rows, total = asset_repo.search(
        db,
        q=q,
        tier=tier,
        department=department,
        standard=standard,
        status=status,
        limit=limit,
        offset=offset,
    )
    return AssetList(items=[service.to_out(a) for a in rows], total=total)


@router.post("", response_model=AssetOut, status_code=201)
def create_asset(
    body: AssetCreate,
    principal: Principal = Depends(require(Perm.ASSET_WRITE)),
    db: Session = Depends(get_db),
) -> AssetOut:
    return service.to_out(service.create(db, principal, body))


@router.get("/{asset_id}", response_model=AssetOut)
def get_asset(
    asset_id: str, _: Principal = Depends(require(Perm.ASSET_READ)), db: Session = Depends(get_db)
) -> AssetOut:
    return service.to_out(service.get_or_404(db, asset_id))


@router.patch("/{asset_id}", response_model=AssetOut)
def update_asset(
    asset_id: str,
    body: AssetUpdate,
    principal: Principal = Depends(require(Perm.ASSET_WRITE)),
    db: Session = Depends(get_db),
) -> AssetOut:
    return service.to_out(service.update(db, principal, asset_id, body))


@router.delete("/{asset_id}", response_model=AssetOut, summary="Deactivate (soft delete) an asset")
def deactivate_asset(
    asset_id: str,
    principal: Principal = Depends(require(Perm.ASSET_WRITE)),
    db: Session = Depends(get_db),
) -> AssetOut:
    return service.to_out(service.deactivate(db, principal, asset_id))


@router.get("/{asset_id}/risk-profile")
def asset_risk_profile(
    asset_id: str, _: Principal = Depends(require(Perm.RISK_READ)), db: Session = Depends(get_db)
) -> dict:
    return service.risk_profile(db, asset_id)


@router.get("/{asset_id}/activity", summary="Findings and incidents for one asset")
def asset_activity(
    asset_id: str, _: Principal = Depends(require(Perm.FINDING_READ)), db: Session = Depends(get_db)
) -> dict:
    return service.activity(db, asset_id)
