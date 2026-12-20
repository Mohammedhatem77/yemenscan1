"""
Model-Independent Provider Error Taxonomy for YemScan ISAE (Phase 8 — Section 24).

Security guarantees:
- NEVER exposes raw provider exception bodies, HTTP headers, or API keys in `safe_message` or `__repr__`.
- Strictly classifies errors into retryable vs non-retryable categories (never retrying auth,
  permission, privacy, attestation, schema, or TLS validation errors).
- Strictly forbids Silent Fallback to deterministic summaries or alternative models.
"""

from __future__ import annotations

from typing import Any, Optional, Tuple

from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.exceptions import ISAEError
from core.ai_analysis.security.safe_logging import sanitize_log_message

NON_RETRYABLE_ERROR_CODES: frozenset[ProviderErrorCode] = frozenset(
    {
        ProviderErrorCode.CONFIGURATION_ERROR,
        ProviderErrorCode.PROVIDER_NOT_CONFIGURED,
        ProviderErrorCode.API_KEY_MISSING,
        ProviderErrorCode.AUTH_ERROR,
        ProviderErrorCode.PERMISSION_DENIED,
        ProviderErrorCode.INVALID_MODEL_ID,
        ProviderErrorCode.MODEL_INCOMPATIBLE,
        ProviderErrorCode.QUOTA_EXHAUSTED,
        ProviderErrorCode.BUDGET_EXCEEDED,
        ProviderErrorCode.TLS_VALIDATION_FAILED,
        ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
        ProviderErrorCode.ATTESTATION_INVALID,
        ProviderErrorCode.CONTEXT_LIMIT_EXCEEDED,
        ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
        ProviderErrorCode.SAFETY_BLOCKED,
    }
)

RETRYABLE_ERROR_CODES: frozenset[ProviderErrorCode] = frozenset(
    {
        ProviderErrorCode.RATE_LIMITED,
        ProviderErrorCode.TIMEOUT,
        ProviderErrorCode.PROVIDER_UNAVAILABLE,
    }
)


class ProviderError(ISAEError):
    """
    Model-independent, safe provider exception.
    All messages are sanitized to guarantee zero secret/API-key/raw-body leakage.
    """

    def __init__(
        self,
        code: ProviderErrorCode,
        message: str,
        *,
        provider_name: str = "unknown",
        retryable: Optional[bool] = None,
        http_status: Optional[int] = None,
        retry_after_seconds: Optional[float] = None,
        reason_codes: Tuple[str, ...] = (),
        token_usage: Optional[Any] = None,
        thinking_tokens: Optional[int] = None,
        cached_tokens: Optional[int] = None,
        finish_reason: Optional[str] = None,
        reported_model_version: Optional[str] = None,
        usage_source: Optional[str] = None,
        attempt_count: Optional[int] = None,
    ) -> None:
        safe_msg = sanitize_log_message(message)[:400]
        super().__init__(safe_msg, error_code=code.value.upper())
        self.provider_error_code: ProviderErrorCode = code
        self.provider_name: str = provider_name
        self.retryable: bool = (
            (code in RETRYABLE_ERROR_CODES) if retryable is None else bool(retryable)
        )
        self.http_status: Optional[int] = http_status
        self.retry_after_seconds: Optional[float] = retry_after_seconds
        self.reason_codes: Tuple[str, ...] = tuple(reason_codes)
        self.safe_message: str = safe_msg
        self.token_usage: Optional[Any] = token_usage
        self.thinking_tokens: Optional[int] = thinking_tokens
        self.cached_tokens: Optional[int] = cached_tokens
        self.finish_reason: Optional[str] = finish_reason
        self.reported_model_version: Optional[str] = reported_model_version
        self.usage_source: Optional[str] = usage_source
        self.attempt_count: Optional[int] = attempt_count

    def __repr__(self) -> str:
        return (
            f"ProviderError(code={self.provider_error_code.value!r}, "
            f"provider={self.provider_name!r}, retryable={self.retryable}, "
            f"http_status={self.http_status!r}, reasons={self.reason_codes!r})"
        )


def classify_http_status_error(
    status_code: int,
    *,
    provider_name: str,
    retry_after_seconds: Optional[float] = None,
    operation: str = "request",
    detail_hint: str = "",
) -> ProviderError:
    """
    Deterministically maps HTTP status codes from an AI provider to `ProviderErrorCode`
    without leaking raw provider error bodies.
    """
    hint_l = detail_hint.lower()
    if status_code == 400:
        if "context" in hint_l or "token" in hint_l and "limit" in hint_l:
            return ProviderError(
                ProviderErrorCode.CONTEXT_LIMIT_EXCEEDED,
                f"Provider rejected {operation}: request exceeded model context/token limit (HTTP 400).",
                provider_name=provider_name,
                retryable=False,
                http_status=400,
                reason_codes=("HTTP_400_CONTEXT_LIMIT",),
            )
        if "schema" in hint_l or "response_json_schema" in hint_l or "responsejsonschema" in hint_l:
            return ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                f"Provider rejected structured output schema for {operation} (HTTP 400).",
                provider_name=provider_name,
                retryable=False,
                http_status=400,
                reason_codes=("HTTP_400_INVALID_SCHEMA",),
            )
        return ProviderError(
            ProviderErrorCode.CONFIGURATION_ERROR,
            f"Provider rejected invalid request parameters for {operation} (HTTP 400).",
            provider_name=provider_name,
            retryable=False,
            http_status=400,
            reason_codes=("HTTP_400_INVALID_REQUEST",),
        )
    if status_code == 401:
        return ProviderError(
            ProviderErrorCode.AUTH_ERROR,
            f"Provider authentication failed for {operation} (HTTP 401).",
            provider_name=provider_name,
            retryable=False,
            http_status=401,
            reason_codes=("HTTP_401_AUTHENTICATION_FAILED",),
        )
    if status_code == 403:
        return ProviderError(
            ProviderErrorCode.PERMISSION_DENIED,
            f"Provider denied permission for {operation} (HTTP 403).",
            provider_name=provider_name,
            retryable=False,
            http_status=403,
            reason_codes=("HTTP_403_PERMISSION_DENIED",),
        )
    if status_code == 404:
        return ProviderError(
            ProviderErrorCode.INVALID_MODEL_ID,
            f"Requested model or endpoint not found by provider during {operation} (HTTP 404).",
            provider_name=provider_name,
            retryable=False,
            http_status=404,
            reason_codes=("HTTP_404_MODEL_OR_ENDPOINT_NOT_FOUND",),
        )
    if status_code == 429:
        if "quota" in hint_l and "daily" in hint_l:
            return ProviderError(
                ProviderErrorCode.QUOTA_EXHAUSTED,
                f"Provider quota exhausted for {operation} (HTTP 429).",
                provider_name=provider_name,
                retryable=False,
                http_status=429,
                retry_after_seconds=retry_after_seconds,
                reason_codes=("HTTP_429_QUOTA_EXHAUSTED",),
            )
        return ProviderError(
            ProviderErrorCode.RATE_LIMITED,
            f"Provider rate limit exceeded for {operation} (HTTP 429).",
            provider_name=provider_name,
            retryable=True,
            http_status=429,
            retry_after_seconds=retry_after_seconds,
            reason_codes=("HTTP_429_RATE_LIMIT_EXCEEDED",),
        )
    if status_code in (500, 502, 503, 504):
        return ProviderError(
            ProviderErrorCode.PROVIDER_UNAVAILABLE,
            f"Provider temporarily unavailable during {operation} (HTTP {status_code}).",
            provider_name=provider_name,
            retryable=True,
            http_status=status_code,
            retry_after_seconds=retry_after_seconds,
            reason_codes=(f"HTTP_{status_code}_PROVIDER_UNAVAILABLE",),
        )
    return ProviderError(
        ProviderErrorCode.PROVIDER_UNAVAILABLE,
        f"Unexpected provider HTTP status {status_code} during {operation}.",
        provider_name=provider_name,
        retryable=False,
        http_status=status_code,
        reason_codes=(f"HTTP_{status_code}_UNEXPECTED",),
    )
