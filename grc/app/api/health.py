from __future__ import annotations

from fastapi import APIRouter, Request

router = APIRouter(tags=["health"])


@router.get("/health", summary="Liveness check (no authentication)")
def health(request: Request) -> dict:
    settings = request.app.state.settings
    return {"status": "ok", "service": "grc", "version": settings.version, "mode": settings.mode}
