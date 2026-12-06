"""
Shared PostgreSQL test database utilities for YemenScan.

All database tests run strictly against the isolated PostgreSQL test database
(`yemenscan_test_db`), using per-test ephemeral schemas (`test_<hex>`) so tests
never touch the live `yemenscan_db` catalog or interfere with each other.
"""

import os
import uuid
from typing import Callable, Tuple
from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
load_dotenv(os.path.join(_PROJECT_ROOT, ".env"))


def get_test_postgres_url() -> str:
    """Resolves a safe PostgreSQL connection URL pointing strictly to yemenscan_test_db."""
    explicit = os.getenv("TEST_DATABASE_URL", "").strip()
    if explicit:
        url = explicit
    else:
        base = os.getenv(
            "DATABASE_URL",
            "postgresql+psycopg2://yemenscan_user:yemenscan_secure_password123@localhost:5432/yemenscan_db",
        ).strip()
        if base.lower().startswith("sqlite"):
            raise RuntimeError(f"SQLite URLs are prohibited: {base!r}")
        if "/" in base:
            url = base.rsplit("/", 1)[0] + "/yemenscan_test_db"
        else:
            url = "postgresql+psycopg2://yemenscan_user:yemenscan_secure_password123@localhost:5432/yemenscan_test_db"

    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg2://", 1)

    if "yemenscan_test_db" not in url:
        raise RuntimeError(
            f"Safety abort: test database URL must target 'yemenscan_test_db', got {url!r}"
        )
    return url


def create_isolated_pg_engine(prefix: str = "test") -> Tuple[Engine, str, Callable[[], None]]:
    """
    Creates an isolated schema inside `yemenscan_test_db` and returns
    (engine, schema_name, cleanup_fn).
    Calling cleanup_fn() or engine.dispose() drops the ephemeral schema cleanly.
    """
    url = get_test_postgres_url()
    schema_name = f"{prefix}_{uuid.uuid4().hex[:12]}"

    admin_engine = create_engine(url, isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema_name}"'))
    admin_engine.dispose()

    eng = create_engine(
        url,
        echo=False,
        connect_args={"options": f"-csearch_path={schema_name}"},
    )

    orig_dispose = eng.dispose
    cleaned = {"done": False}

    def cleanup() -> None:
        if cleaned["done"]:
            return
        cleaned["done"] = True
        try:
            orig_dispose()
        finally:
            adm = create_engine(url, isolation_level="AUTOCOMMIT")
            try:
                with adm.connect() as conn:
                    conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
            finally:
                adm.dispose()

    eng.dispose = cleanup  # type: ignore[method-assign]
    return eng, schema_name, cleanup
