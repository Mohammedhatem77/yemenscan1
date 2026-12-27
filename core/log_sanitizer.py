"""
Lightweight Operational Log Sanitizer for YemenScan (IAM Phase 01 — IAM.1.8).

Prevents secrets, credentials, JWTs, API keys, database/Redis URIs with passwords,
Authorization headers, cookies, and raw user scan targets from leaking into
operational stdout/stderr or Python logger streams.
"""

from __future__ import annotations

import hashlib
import logging
import re
from typing import Any

_MAX_LOG_CHARS = 2048

# Credentials embedded inside connection URIs (postgresql://user:pass@host, redis://:pass@host, etc.)
_URI_CRED_RE = re.compile(
    r"\b((?:postgresql(?:\+\w+)?|postgres|redis|rediss|amqp|amqps|http|https)://)([^\s/@'\"]+)@",
    re.IGNORECASE,
)

# Bearer tokens & raw JWTs
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{10,}", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")

# Common key=value or JSON "key": "value" credential fields
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|jwt_secret_key|redis_password|postgres_password|"
    r"flower_basic_auth|api_key|apikey|gemini_api_key|access_token|refresh_token|authorization|"
    r"cookie|set-cookie|hmac_key|private_key)\b\s*[:=]\s*['\"]?)([^\s,'\";&}]+)"
)

# Sensitive query-string parameters in URLs
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|jwt|api_key|apikey|key|password|secret)=)([^&\s'\"]+)"
)


def sanitize_log_text(value: Any) -> str:
    """Scrubs credentials, tokens, URIs with passwords, and secrets from operational text."""
    text = value if isinstance(value, str) else str(value)
    if len(text) > _MAX_LOG_CHARS * 2:
        text = text[: _MAX_LOG_CHARS * 2]

    text = _URI_CRED_RE.sub(r"\1[REDACTED]@", text)
    text = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", text)
    text = _JWT_RE.sub("[REDACTED_JWT]", text)
    text = _KV_SECRET_RE.sub(r"\1[REDACTED]", text)
    text = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", text)

    if len(text) > _MAX_LOG_CHARS:
        text = text[: _MAX_LOG_CHARS - 15] + "...[TRUNCATED]"
    return text


def redact_target_ref(target: Any) -> str:
    """
    Returns an opaque, non-reversible correlation tag (`target_ref=<8-hex>`) so operational
    logs can correlate events without exposing customer domains, URLs, or IPs.
    """
    raw = ", ".join(str(x) for x in target) if isinstance(target, (list, tuple, set)) else str(target or "")
    cleaned = raw.strip().lower()
    if not cleaned:
        return "target_ref=none"
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:8]
    return f"target_ref={digest}"


class OperationalLogSanitizerFilter(logging.Filter):
    """Logging filter that scrubs sensitive data from rendered log messages and tracebacks."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = sanitize_log_text(rendered)
        record.args = ()
        if record.exc_text:
            record.exc_text = sanitize_log_text(record.exc_text)
        return True


def install_operational_log_sanitizer(target_logger: logging.Logger) -> None:
    """Idempotently attaches `OperationalLogSanitizerFilter` to `target_logger`."""
    if not any(isinstance(f, OperationalLogSanitizerFilter) for f in target_logger.filters):
        target_logger.addFilter(OperationalLogSanitizerFilter())
