"""
Database Configuration Module for YemenScan.

Configures SQLAlchemy engine, session factory, declarative base,
and provides a FastAPI dependency for database session management.

Design rules:
- PostgreSQL is the PRIMARY and ONLY database engine for YemenScan.
- SQLite is completely disabled; any non-PostgreSQL or unreachable
  PostgreSQL configuration fails immediately with a clear error.
- The 'fuzzing:' key in Nuclei DAST templates is a Nuclei DSL section, not a protocol.
"""

import os
from typing import Generator
from core.log_sanitizer import sanitize_log_text
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session

# Load environment variables from .env file
load_dotenv()

# Retrieve database connection string from environment
RAW_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


def _resolve_database_engine():
    global DATABASE_URL
    raw_url = os.getenv("DATABASE_URL", RAW_DATABASE_URL).strip()
    if not raw_url:
        raise RuntimeError(
            "[!] Database Error: DATABASE_URL environment variable is not set. "
            "PostgreSQL is required for YemenScan. Configure DATABASE_URL in .env or environment."
        )

    db_url = raw_url

    if db_url.lower().startswith("sqlite"):
        raise RuntimeError(
            f"[!] Database Error: Unsupported database URL '{sanitize_log_text(db_url)}'. "
            "YemenScan requires PostgreSQL exclusively."
        )

    # Automatically adapt generic postgresql:// to postgresql+psycopg2:// or postgresql+psycopg:// for SQLAlchemy 2.0+
    if db_url.startswith("postgresql://"):
        try:
            import psycopg2
            db_url = db_url.replace("postgresql://", "postgresql+psycopg2://", 1)
        except ImportError:
            try:
                import psycopg
                db_url = db_url.replace("postgresql://", "postgresql+psycopg://", 1)
            except ImportError:
                db_url = db_url.replace("postgresql://", "postgresql+psycopg2://", 1)
    elif "postgresql+psycopg2://" in db_url:
        try:
            import psycopg2
        except ImportError:
            try:
                import psycopg
                db_url = db_url.replace("postgresql+psycopg2://", "postgresql+psycopg://", 1)
            except ImportError:
                pass

    # Auto-adapt localhost -> db ONLY when running inside Docker container network
    if os.path.exists("/.dockerenv") and ("localhost:5432" in db_url or "127.0.0.1:5432" in db_url):
        try:
            import socket
            socket.gethostbyname("db")
            db_url = db_url.replace("localhost:5432", "db:5432").replace("127.0.0.1:5432", "db:5432")
        except Exception:
            pass

    DATABASE_URL = db_url

    # PostgreSQL Connection Pool and Timeout configuration
    engine_kwargs = {
        "echo": False,
        "pool_pre_ping": True,
        "pool_size": 10,
        "max_overflow": 20,
        "pool_recycle": 1800,
        "connect_args": {"connect_timeout": 10},
    }

    try:
        eng = create_engine(db_url, **engine_kwargs)
        with eng.connect() as conn:
            pass
        return eng
    except Exception as err:
        raise RuntimeError(
            f"[!] Database Error: Cannot connect to PostgreSQL at '{sanitize_log_text(db_url)}': "
            f"{sanitize_log_text(err)}. "
            "PostgreSQL is required for YemenScan. "
            "Check Docker container status and DATABASE_URL configuration."
        ) from err


DATABASE_URL = ""
engine = _resolve_database_engine()

# SessionLocal class factory for generating scoped sessions
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

# Base class for all ORM models
Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency yielding a SQLAlchemy database session.
    Ensures that the session is properly closed after each request.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
