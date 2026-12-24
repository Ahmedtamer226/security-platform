"""The Alembic migration must create exactly the tables the ORM models define."""

from __future__ import annotations

import pytest


def test_migration_matches_models(tmp_path, monkeypatch) -> None:
    pytest.importorskip("alembic")
    sqlalchemy = pytest.importorskip("sqlalchemy")
    from alembic.config import Config

    import app.models  # noqa: F401
    from alembic import command
    from app.database.base import Base
    from tests.conftest import GRC_DIR

    url = f"sqlite:///{tmp_path / 'migrated.db'}"
    monkeypatch.setenv("GRC_DATABASE_URL", url)
    monkeypatch.chdir(GRC_DIR)
    command.upgrade(Config(str(GRC_DIR / "alembic.ini")), "head")

    inspector = sqlalchemy.inspect(sqlalchemy.create_engine(url))
    migrated = set(inspector.get_table_names()) - {"alembic_version"}
    assert migrated == set(Base.metadata.tables)
    for name, table in Base.metadata.tables.items():
        assert {c["name"] for c in inspector.get_columns(name)} == {c.name for c in table.columns}
