"""GRC service entry point: builds the FastAPI app. Business logic lives in app/modules."""

from __future__ import annotations

import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    ai_models,
    assets,
    auth,
    compliance,
    continuity,
    errors,
    exercises,
    findings,
    health,
    incidents,
    policies,
    regulations,
    risks,
    treatments,
)
from app.config import Settings, load_settings
from app.core.middleware import RequestContextMiddleware, configure_logging
from app.database.init_db import create_schema, seed
from app.database.session import build_engine, build_session_factory
from app.modules.regulatory_rag import baselines
from app.modules.regulatory_rag.backends import build_backends
from app.services import user_service


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    configure_logging(settings.log_level)
    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.auto_create_schema:
            create_schema(engine)
        seed(session_factory, settings)
        stop = threading.Event()

        def load_baselines() -> None:
            # In the background with retries: the embedding model may still be starting.
            while baselines.load(session_factory, app.state.rag, settings):
                if stop.wait(30):
                    return

        loader = None
        if settings.seed_baselines:
            loader = threading.Thread(target=load_baselines, name="baselines", daemon=True)
            loader.start()
        app.state.baseline_loader = loader
        yield
        stop.set()
        if loader is not None:
            loader.join(timeout=10)
        engine.dispose()

    app = FastAPI(
        title="Red-Blue-GRC: GRC service",
        version=settings.version,
        description="Asset registry, findings/incidents gateway, live risk, compliance "
        "and continuity. Contract: Shared Technical Standards v1.0.",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.login_limiter = user_service.new_login_limiter()
    app.state.rag = build_backends(settings)

    app.add_middleware(
        RequestContextMiddleware,
        max_body_bytes=settings.max_body_bytes,
        max_upload_bytes=settings.max_upload_bytes,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,  # bearer tokens in headers, no cookies
    )
    errors.register(app)
    for router in (
        health.router,
        auth.router,
        assets.router,
        exercises.router,
        findings.router,
        incidents.router,
        risks.router,
        regulations.router,
        policies.router,
        ai_models.router,
        compliance.router,
        treatments.router,
        continuity.router,
    ):
        app.include_router(router)
    return app
