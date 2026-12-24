"""Schema creation and startup seeding.

- Assets fixture is loaded into an empty registry in BOTH modes: the registry is GRC's own
  data, which Red and Blue read through API-01.
- The fixed standalone exercise (66f67171-...) is created ONLY in standalone mode, and only
  when no exercise is active. In integrated mode exercises are started through the API.
- The bootstrap admin is created from env when no users exist.
"""

from __future__ import annotations

import logging

from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

import app.models  # noqa: F401  (registers all tables)
from app.config import Settings
from app.core.authentication import Principal
from app.core.permissions import Role
from app.database.base import Base
from app.models.exercise import Exercise
from app.modules.ai_governance import service as ai_service
from app.modules.asset_registry import service as asset_service
from app.modules.continuity import ops_service
from app.modules.gateway import exercise_service
from app.services import user_service

log = logging.getLogger("grc.startup")

SYSTEM = Principal(actor="system", role=Role.ADMIN, kind="service")


def create_schema(engine: Engine) -> None:
    Base.metadata.create_all(engine)


def seed(session_factory: sessionmaker[Session], settings: Settings) -> None:
    with session_factory() as db:
        if settings.seed_fixtures:
            created = asset_service.load_fixture(db, settings.fixtures_dir)
            if created:
                log.info("loaded %d fixture assets", created, extra={"event": "seed.assets"})
            ops_service.load_members_fixture(db, settings.fixtures_dir)
            models = ai_service.load_fixture(db, settings.fixtures_dir)
            if models:
                log.info("loaded %d AI models", models, extra={"event": "seed.ai_models"})
        if settings.mode == "standalone":
            fixed = db.get(Exercise, settings.exercise_run_id)
            if fixed is None and exercise_service.get_active(db) is None:
                exercise_service.start(
                    db,
                    SYSTEM,
                    "Standalone fixture exercise",
                    exercise_run_id=settings.exercise_run_id,
                )
                log.info(
                    "created standalone exercise",
                    extra={"event": "seed.exercise", "exercise_run_id": settings.exercise_run_id},
                )
        ops_service.seed_breach_rules(db)
        if user_service.ensure_bootstrap_admin(db, settings):
            log.info("created bootstrap admin", extra={"event": "seed.admin"})
