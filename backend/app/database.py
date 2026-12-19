from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from app.config import settings

if settings.database_url.startswith("sqlite"):
    engine = create_engine(settings.database_url, connect_args={"check_same_thread": False}, future=True)
else:
    # Managed Postgres (Neon) suspends idle compute and drops connections: ping before reuse and recycle often.
    # prepare_threshold=None keeps psycopg compatible with Neon's pooled (pgbouncer) endpoint.
    engine = create_engine(settings.database_url, future=True, pool_pre_ping=True, pool_recycle=300,
                           pool_size=5, max_overflow=5, connect_args={"prepare_threshold": None})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)

class Base(DeclarativeBase):
    pass

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
