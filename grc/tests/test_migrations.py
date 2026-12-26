"""The Alembic migration must create exactly the tables the ORM models define."""

from __future__ import annotations

from datetime import datetime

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


def _row(table, **values):
    """A row for a reflected table: every required column gets a type-shaped placeholder."""
    placeholders = {int: 1, float: 1.0, bool: False, str: "x", dict: {}, list: []}
    for column in table.columns:
        if column.name in values or column.nullable or column.server_default is not None:
            continue
        kind = column.type.python_type
        values[column.name] = placeholders.get(kind, datetime(2026, 1, 1))
    return values


def test_0004_keeps_existing_rows_and_does_not_silently_drop_data(tmp_path, monkeypatch) -> None:
    pytest.importorskip("alembic")
    sa = pytest.importorskip("sqlalchemy")
    from alembic.config import Config

    from alembic import command
    from tests.conftest import GRC_DIR

    url = f"sqlite:///{tmp_path / 'populated.db'}"
    monkeypatch.setenv("GRC_DATABASE_URL", url)
    monkeypatch.delenv("GRC_ALLOW_DESTRUCTIVE_DOWNGRADE", raising=False)
    monkeypatch.chdir(GRC_DIR)
    config = Config(str(GRC_DIR / "alembic.ini"))
    engine = sa.create_engine(url)

    def read(name):
        table = sa.Table(name, sa.MetaData(), autoload_with=engine)
        with engine.connect() as db:
            return table, [dict(r._mapping) for r in db.execute(sa.select(table))]

    command.upgrade(config, "0003_phases_4_6")
    for name, key in (("assets", "asset_id"), ("ai_models", "model_id")):
        table, _ = read(name)
        with engine.begin() as db:
            for i in ("a", "b"):
                named = {"name": f"model-{i}"} if name == "ai_models" else {
                    "hostname": f"{i}.lab", "status": "active"}
                db.execute(table.insert().values(**_row(table, **{key: i}, **named)))
    before = {name: read(name)[1] for name in ("assets", "ai_models")}

    command.upgrade(config, "head")
    assert read("assets")[1] == before["assets"]
    table, rows = read("ai_models")
    assert [{k: r[k] for k in before["ai_models"][0]} for r in rows] == before["ai_models"]
    assert rows[0]["data_minimisation"] == "" and rows[0]["privacy_compliance"] == []

    command.downgrade(config, "0003_phases_4_6")  # nothing recorded yet: safe
    assert read("ai_models")[1] == before["ai_models"]

    command.upgrade(config, "head")
    table, _ = read("ai_models")
    with engine.begin() as db:
        db.execute(table.update().values(data_minimisation="prompts are not stored"))
    with pytest.raises(RuntimeError, match="Refusing to downgrade"):
        command.downgrade(config, "0003_phases_4_6")
    assert read("ai_models")[1][0]["data_minimisation"] == "prompts are not stored"
    monkeypatch.setenv("GRC_ALLOW_DESTRUCTIVE_DOWNGRADE", "1")
    command.downgrade(config, "0003_phases_4_6")
    assert read("ai_models")[1] == before["ai_models"]

