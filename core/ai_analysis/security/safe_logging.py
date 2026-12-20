"""
Secure Logging & Safe Error Sanitization for YemScan ISAE (Phase 4 — Section 14).

Prevents leakage of:
- Passwords, API keys, JWTs, access/refresh tokens, cookies, Authorization headers.
- Raw target domains/IPs, PseudonymizationMap entries, Privacy Attestation keys/tokens.
- Raw evidence excerpts, unredacted internal payloads, and PII.

Provides:
- `sanitize_log_message`: scrubs secrets, attestation tokens, and caller-registered forbidden strings.
- `safe_exception_summary`: emits safe operational `error_code` + sanitized message without secret leak.
- `safe_validation_error_summary`: strips `input_value` from Pydantic `ValidationError` so rejected
  secret inputs NEVER appear in logs, debug traces, or user-facing diagnostics.
- `SafeAuditEvent`: structured operational metadata contract for ISAE audit logs.
- `SafeLogFilter`: stdlib `logging.Filter` scrubbing log messages and args in-place for ISAE loggers.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Iterable, List, Optional, Tuple

from pydantic import Field, ValidationError

from core.ai_analysis.contracts.base import StrictImmutableModel
from core.ai_analysis.exceptions import ISAEError
from core.ai_analysis.privacy.attestation import ATTESTATION_TOKEN_PREFIX
from core.ai_analysis.privacy.redaction import SensitiveDataRedactor

_ATTESTATION_TOKEN_RE = re.compile(rf"\b{re.escape(ATTESTATION_TOKEN_PREFIX)}\.[A-Za-z0-9_-]+\.[0-9a-fA-F]{{64}}\b")
_MAX_SAFE_LOG_LENGTH: int = 1024


class SafeAuditEvent(StrictImmutableModel):
    """Minimal, secret-free operational metadata record for ISAE monitoring & audit trails."""

    event_type: str = Field(..., min_length=2, max_length=100)
    outcome: str = Field(..., min_length=2, max_length=64)
    error_code: Optional[str] = Field(default=None, max_length=120)
    reason_codes: Tuple[str, ...] = ()
    analysis_alias: Optional[str] = Field(default=None, max_length=64)
    scan_alias: Optional[str] = Field(default=None, max_length=64)
    provider_name: Optional[str] = Field(default=None, max_length=100)
    model_id: Optional[str] = Field(default=None, max_length=120)
    detail: str = Field(..., min_length=1, max_length=512)
    timestamp: datetime


def sanitize_log_message(
    message: str,
    *,
    redactor: Optional[SensitiveDataRedactor] = None,
    forbidden_values: Iterable[str] = (),
) -> str:
    """
    Sanitizes operational text for logging/error display:
    - Redacts secrets, credentials, cookies, tokens, PII, and internal paths.
    - Strips any Privacy Attestation token strings.
    - Scrubs explicitly registered sensitive strings (e.g. target domains, canary tokens).
    - Truncates safely to prevent dumping raw evidence payloads into logs.
    """
    if not isinstance(message, str):
        message = str(message)
    red = redactor if redactor is not None else SensitiveDataRedactor()

    # Truncate oversized raw dumps before redaction so logs never carry raw evidence blobs
    clipped = message[: _MAX_SAFE_LOG_LENGTH * 2]
    try:
        cleaned = red.redact_text(clipped, field_path="log_message").redacted_text
    except Exception:
        cleaned = "[REDACTED_UNINSPECTABLE_LOG_CONTENT]"

    cleaned = _ATTESTATION_TOKEN_RE.sub("[REDACTED_ATTESTATION_TOKEN]", cleaned)

    for val in forbidden_values:
        if isinstance(val, str) and len(val) >= 3:
            cleaned = re.sub(re.escape(val), "[REDACTED_SENSITIVE_VALUE]", cleaned, flags=re.IGNORECASE)

    if len(cleaned) > _MAX_SAFE_LOG_LENGTH:
        cleaned = cleaned[: _MAX_SAFE_LOG_LENGTH - 15] + "...[TRUNCATED]"
    return cleaned


def safe_validation_error_summary(exc: ValidationError) -> str:
    """
    Formats a Pydantic `ValidationError` WITHOUT `input_value` (which could contain raw
    secrets, passwords, API keys, or target domains submitted in a rejected object).
    """
    parts: List[str] = []
    for err in exc.errors(include_url=False, include_input=False):
        loc = ".".join(str(x) for x in err.get("loc", ())) or "root"
        err_type = err.get("type", "validation_error")
        parts.append(f"{loc}:{err_type}")
    joined = "; ".join(parts[:15])
    if len(parts) > 15:
        joined += f"; (+{len(parts) - 15} more)"
    return f"VALIDATION_ERROR({joined})"


def safe_exception_summary(
    exc: BaseException,
    *,
    redactor: Optional[SensitiveDataRedactor] = None,
    forbidden_values: Iterable[str] = (),
) -> Tuple[str, str]:
    """
    Returns `(error_code, safe_message)` suitable for logs and API error diagnostics.
    Preserves operational clarity while stripping secrets and raw inputs.
    """
    if isinstance(exc, ValidationError):
        return "CONTRACT_VALIDATION_ERROR", safe_validation_error_summary(exc)
    if isinstance(exc, ISAEError):
        safe_msg = sanitize_log_message(str(exc), redactor=redactor, forbidden_values=forbidden_values)
        return exc.error_code, safe_msg
    safe_msg = sanitize_log_message(
        f"{type(exc).__name__}: {exc}",
        redactor=redactor,
        forbidden_values=forbidden_values,
    )
    return "INTERNAL_ISAE_ERROR", safe_msg


def build_safe_audit_event(
    *,
    event_type: str,
    outcome: str,
    detail: str,
    error_code: Optional[str] = None,
    reason_codes: Tuple[str, ...] = (),
    analysis_alias: Optional[str] = None,
    scan_alias: Optional[str] = None,
    provider_name: Optional[str] = None,
    model_id: Optional[str] = None,
    redactor: Optional[SensitiveDataRedactor] = None,
    forbidden_values: Iterable[str] = (),
) -> SafeAuditEvent:
    """Creates a secret-free structured `SafeAuditEvent`."""
    safe_detail = sanitize_log_message(detail, redactor=redactor, forbidden_values=forbidden_values)[:512]
    return SafeAuditEvent(
        event_type=event_type,
        outcome=outcome,
        error_code=error_code,
        reason_codes=reason_codes,
        analysis_alias=analysis_alias,
        scan_alias=scan_alias,
        provider_name=provider_name,
        model_id=model_id,
        detail=safe_detail,
        timestamp=datetime.now(timezone.utc),
    )


class SafeLogFilter(logging.Filter):
    """
    Logging filter attached to ISAE loggers to scrub secrets, attestation tokens, and
    registered sensitive values from formatted log messages before emission.
    """

    def __init__(
        self,
        *,
        redactor: Optional[SensitiveDataRedactor] = None,
        forbidden_values: Iterable[str] = (),
    ) -> None:
        super().__init__()
        self._redactor = redactor if redactor is not None else SensitiveDataRedactor()
        self._forbidden_values: Tuple[str, ...] = tuple(v for v in forbidden_values if isinstance(v, str) and len(v) >= 3)

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = sanitize_log_message(
            rendered,
            redactor=self._redactor,
            forbidden_values=self._forbidden_values,
        )
        record.args = ()
        if record.exc_info:
            exc_val = record.exc_info[1]
            if exc_val is not None:
                code, summary = safe_exception_summary(
                    exc_val,
                    redactor=self._redactor,
                    forbidden_values=self._forbidden_values,
                )
                record.msg = f"{record.msg} | {code}: {summary}"
            record.exc_info = None
            record.exc_text = None
        elif record.exc_text:
            record.exc_text = sanitize_log_message(
                record.exc_text,
                redactor=self._redactor,
                forbidden_values=self._forbidden_values,
            )
        return True
