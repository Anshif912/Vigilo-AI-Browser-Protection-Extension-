import os
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker, declarative_base

DB_PATH = os.path.join(os.path.dirname(__file__), "threats.db")
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DB_PATH}").strip()

is_sqlite = DATABASE_URL.startswith("sqlite")
if is_sqlite:
    parsed_db = make_url(DATABASE_URL).database
    if parsed_db and parsed_db != ":memory:":
        parent_dir = os.path.dirname(os.path.abspath(parsed_db))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if is_sqlite else {}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def init_db():
    from database.models import Campaign, ThreatRecord, ThreatEvidence
    Base.metadata.create_all(bind=engine)
    print(f"[Vigilo] Database initialized ({'SQLite' if is_sqlite else 'external DB'})")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
