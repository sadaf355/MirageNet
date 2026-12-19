"""Alembic upgrade produces every table the ORM expects, and is safe on a database made by create_all."""
import os
import subprocess
import sys
import tempfile

from sqlalchemy import create_engine, inspect

from app.database import Base
import app.models  # noqa: F401

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _upgrade(url):
    env = {**os.environ, "DATABASE_URL": url}
    done = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, env=env,
                          capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def _columns(url):
    engine = create_engine(url)
    try:
        insp = inspect(engine)
        return {t: {c["name"] for c in insp.get_columns(t)} for t in insp.get_table_names() if t != "alembic_version"}
    finally:
        engine.dispose()


def test_upgrade_matches_orm_metadata_on_empty_database():
    with tempfile.TemporaryDirectory() as tmp:
        url = f"sqlite:///{tmp}/fresh.db"
        _upgrade(url)
        expected = {t.name: {c.name for c in t.columns} for t in Base.metadata.sorted_tables}
        assert _columns(url) == expected


def test_upgrade_is_idempotent_on_create_all_database():
    with tempfile.TemporaryDirectory() as tmp:
        url = f"sqlite:///{tmp}/legacy.db"
        engine = create_engine(url)
        try:
            Base.metadata.create_all(engine)
        finally:
            engine.dispose()
        _upgrade(url)   # must not fail with "table already exists"
        assert set(_columns(url)) == {t.name for t in Base.metadata.sorted_tables}
