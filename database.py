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
import re
from typing import Generator, Iterable
from urllib.parse import unquote
from core.log_sanitizer import sanitize_log_text
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.engine.url import make_url
from sqlalchemy.orm import declarative_base, sessionmaker, Session

# Load environment variables from .env file
load_dotenv()

# Retrieve database connection string from environment
RAW_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()

_SENSITIVE_QUERY_PARAMS = frozenset({
    "password",
    "passwd",
    "pwd",
    "sslpassword",
    "passfile",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "auth",
    "authorization",
})

_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^@\s/]*)@"
)
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|sslpassword|passfile|secret|client_secret|token"
    r"|access_token|refresh_token|api[_-]?key|auth)\b\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s&;,]+)"
)


_INVALID_URL_PLACEHOLDER = "<invalid-database-url>"


def _extract_url_secrets(db_url: str) -> set:
    secrets = set()
    if not db_url:
        return secrets
    try:
        parsed = make_url(db_url)
        if parsed.password:
            secrets.add(parsed.password)
            decoded = unquote(parsed.password)
            if decoded != parsed.password:
                secrets.add(decoded)
        for key, value in parsed.query.items():
            if key.lower() not in _SENSITIVE_QUERY_PARAMS:
                continue
            values = (value,) if isinstance(value, str) else value
            if isinstance(values, (tuple, list)):
                for item in values:
                    if isinstance(item, str) and item:
                        secrets.add(item)
    except Exception:
        pass
    return secrets


def _redact_sensitive_text(text: object, secrets: Iterable[str] = ()) -> str:
    try:
        cleaned = str(text)
    except Exception:
        cleaned = type(text).__name__
    for secret in sorted((s for s in secrets if s), key=len, reverse=True):
        if secret in cleaned:
            cleaned = cleaned.replace(secret, "***REDACTED***")
    cleaned = _URL_USERINFO_RE.sub(r"\1\2:***REDACTED***@", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1REDACTED", cleaned)
    return cleaned


def _redact_database_url(db_url: str) -> str:
    if not db_url:
        return "<empty>"
    try:
        parsed = make_url(db_url)
        safe_query = {
            key: ("REDACTED" if key.lower() in _SENSITIVE_QUERY_PARAMS else value)
            for key, value in parsed.query.items()
        }
        return parsed.set(query=safe_query).render_as_string(hide_password=True)
    except Exception:
        return _INVALID_URL_PLACEHOLDER


def _is_parseable_url(db_url: str) -> bool:
    try:
        make_url(db_url)
        return True
    except Exception:
        return False


def _sanitize_cause(err: Exception, secrets: Iterable[str] = (), db_url: str = "") -> RuntimeError:
    err_type = type(err).__name__
    if db_url and not _is_parseable_url(db_url):
        detail = "details omitted (invalid database URL)"
    else:
        detail = _redact_sensitive_text(err, secrets).strip()
    safe_cause = RuntimeError(f"{err_type}: {detail}" if detail else err_type)
    safe_cause.__suppress_context__ = True
    return safe_cause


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
            f"[!] Database Error: Unsupported database URL '{sanitize_log_text(_redact_database_url(db_url))}'. "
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
    connect_args = {"connect_timeout": 10}
    if "postgresql+psycopg2://" in db_url:
        connect_args.update({
            "keepalives": 1,
            "keepalives_idle": 60,
            "keepalives_interval": 15,
            "keepalives_count": 5,
        })
    engine_kwargs = {
        "echo": False,
        "pool_pre_ping": True,
        "pool_size": 10,
        "max_overflow": 20,
        "pool_recycle": 1800,
        "connect_args": connect_args,
    }

    try:
        eng = create_engine(db_url, **engine_kwargs)
        with eng.connect() as conn:
            pass
        return eng
    except Exception as err:
        secrets = _extract_url_secrets(db_url)
        safe_endpoint = sanitize_log_text(_redact_database_url(db_url))
        safe_cause = _sanitize_cause(err, secrets, db_url)

    # Raised outside the except block so the original exception is not
    # reachable via __context__ or __cause__.
    raise RuntimeError(
        f"[!] Database Error: Cannot connect to PostgreSQL at '{safe_endpoint}': {sanitize_log_text(safe_cause)}. "
        "PostgreSQL is required for YemenScan. "
        "Check Docker container status and DATABASE_URL configuration."
    ) from safe_cause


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
