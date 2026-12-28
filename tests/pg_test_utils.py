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
from sqlalchemy.engine import Engine, make_url

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
load_dotenv(os.path.join(_PROJECT_ROOT, ".env"))


def get_test_postgres_url() -> str:
    """Resolve a PostgreSQL URL restricted to the test database."""
    explicit = os.getenv("TEST_DATABASE_URL", "").strip()
    base = explicit or os.getenv("DATABASE_URL", "").strip()

    if not base:
        raise RuntimeError("Test database configuration is required")

    try:
        url = make_url(base)

        if url.get_backend_name() != "postgresql":
            raise ValueError("PostgreSQL required")

        if not explicit:
            url = url.set(database="yemenscan_test_db")

        if url.database != "yemenscan_test_db":
            raise ValueError("Non-test database prohibited")

        if url.drivername == "postgresql":
            url = url.set(drivername="postgresql+psycopg2")

    except Exception:
        raise RuntimeError(
            "Invalid or unsafe test database configuration"
        ) from None

    return url.render_as_string(hide_password=False)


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
