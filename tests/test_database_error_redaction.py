"""Security Fix 01 — Synthetic tests for PostgreSQL connection error secret redaction."""

from __future__ import annotations

import importlib.util
import logging
import traceback
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy.exc import ArgumentError, OperationalError

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DATABASE_PATH = _PROJECT_ROOT / "database.py"

_FAKE_USER = "synthetic_db_user"
_FAKE_PASSWORD = "SynTh3t1c_P@ssw0rd!99"
_FAKE_PASSWORD_ENCODED = "SynTh3t1c_P%40ssw0rd%2199"
_FAKE_SSL_PASSWORD = "SynTh3t1c_Ssl_Secret_77"
_FAKE_HOST = "synthetic-pg-host.invalid"
_FAKE_PORT = "5432"
_FAKE_DB = "synthetic_app_db"

_FAKE_URL = (
    f"postgresql://{_FAKE_USER}:{_FAKE_PASSWORD_ENCODED}"
    f"@{_FAKE_HOST}:{_FAKE_PORT}/{_FAKE_DB}?sslpassword={_FAKE_SSL_PASSWORD}&sslmode=require"
)
_FAKE_ADAPTED_URL = _FAKE_URL.replace("postgresql://", "postgresql+psycopg://", 1)


def _fake_secrets() -> tuple[str, ...]:
    return (
        _FAKE_PASSWORD,
        _FAKE_PASSWORD_ENCODED,
        _FAKE_SSL_PASSWORD,
        _FAKE_URL,
        _FAKE_ADAPTED_URL,
        f"{_FAKE_USER}:{_FAKE_PASSWORD}",
        f"{_FAKE_USER}:{_FAKE_PASSWORD_ENCODED}",
    )


def _make_successful_engine_mock() -> MagicMock:
    engine = MagicMock(name="synthetic_engine")
    engine.connect.return_value.__enter__.return_value = MagicMock(name="synthetic_connection")
    return engine


def _load_database_module(
    monkeypatch,
    database_url: str | None = _FAKE_URL,
    create_engine_side_effect=None,
    create_engine_return_value=None,
):
    """Load an isolated copy of database.py without reading the real .env or opening sockets."""
    import dotenv

    monkeypatch.setattr(dotenv, "load_dotenv", lambda *args, **kwargs: False)
    if database_url is None:
        monkeypatch.delenv("DATABASE_URL", raising=False)
    else:
        monkeypatch.setenv("DATABASE_URL", database_url)

    spec = importlib.util.spec_from_file_location("database_redaction_test", _DATABASE_PATH)
    module = importlib.util.module_from_spec(spec)
    with patch(
        "sqlalchemy.create_engine",
        side_effect=create_engine_side_effect,
        return_value=create_engine_return_value or _make_successful_engine_mock(),
    ):
        spec.loader.exec_module(module)
    return module


def _assert_no_fake_secrets(*texts: str) -> None:
    for text in texts:
        for secret in _fake_secrets():
            assert secret not in text, f"Synthetic secret leaked in output: {text!r}"


def test_connection_failure_redacts_url_and_driver_message_in_exception_cause_and_traceback(monkeypatch):
    db = _load_database_module(monkeypatch)

    leaky_driver_message = (
        f'connection to server at "{_FAKE_HOST}", port {_FAKE_PORT} failed: '
        f'FATAL: password authentication failed for user "{_FAKE_USER}" '
        f"(dsn={_FAKE_ADAPTED_URL})"
    )
    failing_engine = MagicMock(name="failing_engine")
    failing_engine.connect.side_effect = OperationalError(leaky_driver_message, None, None)

    with patch.object(db, "create_engine", return_value=failing_engine):
        with pytest.raises(RuntimeError) as exc_info:
            db._resolve_database_engine()

    exc = exc_info.value
    full_traceback = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    rendered_cause = "".join(traceback.format_exception(type(exc.__cause__), exc.__cause__, exc.__cause__.__traceback__))

    _assert_no_fake_secrets(str(exc), repr(exc), str(exc.__cause__), full_traceback, rendered_cause)

    assert "Cannot connect to PostgreSQL" in str(exc)
    assert f"{_FAKE_USER}:***@{_FAKE_HOST}:{_FAKE_PORT}/{_FAKE_DB}" in str(exc)
    assert "OperationalError" in str(exc)
    assert "password authentication failed" in str(exc)
    assert _FAKE_HOST in full_traceback
    assert exc.__cause__ is not None


def test_create_engine_url_parse_error_redacts_credentials_and_sensitive_query_params(monkeypatch):
    leaky_parse_error = ArgumentError(f"Could not parse SQLAlchemy URL from string '{_FAKE_ADAPTED_URL}'")

    with pytest.raises(RuntimeError) as exc_info:
        _load_database_module(monkeypatch, create_engine_side_effect=leaky_parse_error)

    exc = exc_info.value
    full_traceback = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    _assert_no_fake_secrets(str(exc), repr(exc), str(exc.__cause__), full_traceback)

    assert "ArgumentError" in str(exc)
    assert f"{_FAKE_USER}:***@{_FAKE_HOST}:{_FAKE_PORT}/{_FAKE_DB}" in str(exc)
    assert "sslpassword=REDACTED" in str(exc)
    assert "sslmode=require" in str(exc)


def test_module_import_connection_failure_logs_and_traceback_are_redacted(monkeypatch, caplog):
    failing_engine = MagicMock(name="import_failing_engine")
    failing_engine.connect.side_effect = OperationalError(
        f"server closed the connection unexpectedly; url={_FAKE_ADAPTED_URL}; password={_FAKE_PASSWORD}",
        None,
        None,
    )

    with caplog.at_level(logging.DEBUG):
        with pytest.raises(RuntimeError) as exc_info:
            _load_database_module(monkeypatch, create_engine_return_value=failing_engine)

    exc = exc_info.value
    full_traceback = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    _assert_no_fake_secrets(str(exc), full_traceback, caplog.text)

    assert "server closed the connection unexpectedly" in str(exc)
    assert "password=REDACTED" in str(exc)


def test_sqlite_and_missing_database_url_still_fail_closed(monkeypatch):
    with pytest.raises(RuntimeError) as sqlite_exc:
        _load_database_module(monkeypatch, database_url="sqlite:///synthetic_local.db")
    assert "requires PostgreSQL exclusively" in str(sqlite_exc.value)

    with pytest.raises(RuntimeError) as missing_exc:
        _load_database_module(monkeypatch, database_url=None)
    assert "DATABASE_URL environment variable is not set" in str(missing_exc.value)


def test_successful_resolution_keeps_real_credentials_for_engine_connection(monkeypatch):
    db = _load_database_module(monkeypatch)
    assert db.DATABASE_URL == _FAKE_ADAPTED_URL


def _chain(exc):
    seen = []
    stack = [exc]
    while stack:
        e = stack.pop()
        if e is None or any(e is s for s in seen):
            continue
        seen.append(e)
        stack.extend([e.__cause__, e.__context__])
    return seen


def test_raised_error_chain_does_not_expose_original_exception(monkeypatch):
    db = _load_database_module(monkeypatch)
    original = OperationalError(f"fail dsn={_FAKE_ADAPTED_URL} password={_FAKE_PASSWORD}", None, None)
    failing_engine = MagicMock(name="failing_engine")
    failing_engine.connect.side_effect = original

    with patch.object(db, "create_engine", return_value=failing_engine):
        with pytest.raises(RuntimeError) as exc_info:
            db._resolve_database_engine()

    exc = exc_info.value
    assert type(exc) is RuntimeError
    assert exc.__context__ is None
    assert isinstance(exc.__cause__, RuntimeError)
    assert exc.__cause__.__context__ is None
    chain = _chain(exc)
    assert not any(e is original for e in chain)
    _assert_no_fake_secrets(*(str(e) + repr(e) for e in chain))


def test_unparseable_url_is_replaced_with_safe_placeholder(monkeypatch):
    db = _load_database_module(monkeypatch)
    bad_url = f"not a url {_FAKE_USER}:{_FAKE_PASSWORD}@{_FAKE_HOST} sslpassword={_FAKE_SSL_PASSWORD}"
    with pytest.raises(Exception):
        db.make_url(bad_url)

    assert db._redact_database_url(bad_url) == "<invalid-database-url>"

    db_url = bad_url
    failing = MagicMock()
    failing.connect.side_effect = ArgumentError(f"Could not parse URL from string '{db_url}'")
    with patch.object(db, "create_engine", return_value=failing):
        monkeypatch.setenv("DATABASE_URL", bad_url)
        with pytest.raises(RuntimeError) as exc_info:
            db._resolve_database_engine()
    exc = exc_info.value
    assert "<invalid-database-url>" in str(exc)
    texts = [str(e) + repr(e) for e in _chain(exc)]
    texts.append("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
    for text in texts:
        for leaked in (_FAKE_PASSWORD, _FAKE_SSL_PASSWORD, bad_url, db_url, _FAKE_HOST):
            assert leaked not in text


def test_repeated_sensitive_query_params_are_redacted_without_type_error(monkeypatch):
    db = _load_database_module(monkeypatch)
    s1, s2, s3 = "Rep_Secret_One_11", "Rep_Secret_Two_22", "Rep_Token_Three_33"
    url = (
        f"postgresql+psycopg://{_FAKE_USER}:pw_x@{_FAKE_HOST}:{_FAKE_PORT}/{_FAKE_DB}"
        f"?sslpassword={s1}&sslpassword={s2}&token={s3}&sslmode=require"
    )
    assert isinstance(db.make_url(url).query["sslpassword"], tuple)
    secrets = db._extract_url_secrets(url)
    assert {s1, s2, s3} <= secrets
    assert all(isinstance(s, str) for s in secrets)
    text = db._redact_sensitive_text(f"err {s1} {s2} {s3}", secrets)
    for s in (s1, s2, s3):
        assert s not in text
    rendered = db._redact_database_url(url)
    for s in (s1, s2, s3):
        assert s not in rendered
