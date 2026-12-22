import os
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker, declarative_base

DB_PATH = os.path.join(os.path.dirname(__file__), "threats.db")


def normalize_database_url(raw_url: str) -> str:
    """
    Normalizes PostgreSQL URLs to use psycopg v3 while preserving all query
    parameters (e.g., sslmode=require). Leaves SQLite URLs unchanged.
    """
    url = raw_url.strip()
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


DATABASE_URL = normalize_database_url(os.getenv("DATABASE_URL", f"sqlite:///{DB_PATH}"))

is_sqlite = DATABASE_URL.startswith("sqlite")
is_postgres = DATABASE_URL.startswith("postgresql")

if is_sqlite:
    parsed_db = make_url(DATABASE_URL).database
    if parsed_db and parsed_db != ":memory:":
        parent_dir = os.path.dirname(os.path.abspath(parsed_db))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

engine_kwargs = {}
if is_sqlite:
    engine_kwargs["connect_args"] = {"check_same_thread": False}
elif is_postgres:
    engine_kwargs["pool_pre_ping"] = True
    engine_kwargs["pool_recycle"] = 300

engine = create_engine(DATABASE_URL, **engine_kwargs)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def init_db():
    from database.models import Campaign, ThreatRecord, ThreatEvidence
    Base.metadata.create_all(bind=engine)
    db_kind = "SQLite" if is_sqlite else ("PostgreSQL" if is_postgres else "external DB")
    print(f"[Vigilo] Database initialized ({db_kind})")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
