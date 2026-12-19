"""
Model-Independent Provider Contracts for ISAE v2.1 (Section 12.1).

Phase 3 scope:
- Typed Pydantic v2 contract definitions ONLY (ProviderConfig, ModelConfig, ModelCapabilities,
  TokenUsage, ProviderRequest, ProviderResponse).
- ZERO Google/Gemini SDK imports, ZERO HTTP/network logic, ZERO provider adapter execution
  (the GeminiProviderAdapter implementation belongs strictly to Phase 8).
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    StrictImmutableModel,
    reject_bool_as_int,
    reject_bool_or_non_finite_float,
    reject_non_bool,
    require_non_blank_str,
)


class ProviderConfig(StrictImmutableModel):
    """Model-independent provider runtime configuration (holds env var NAME only, never raw key)."""

    provider_name: str = Field(..., min_length=1, max_length=100)
    api_key_env_var: str = Field(..., pattern=r"^[A-Z][A-Z0-9_]{1,63}$")
    account_tier: Literal["paid_zero_retention", "enterprise_dpa", "free_tier", "unverified"]
    base_url: Optional[str] = Field(default=None, max_length=512)
    connect_timeout_sec: float = Field(default=5.0, gt=0.0, le=30.0)
    read_timeout_sec: float = Field(default=60.0, gt=0.0, le=300.0)
    max_retries: int = Field(default=2, ge=0, le=3)
    backoff_base_sec: float = Field(default=2.0, gt=0.0, le=60.0)
    allow_silent_model_fallback: Literal[False] = False

    @field_validator("provider_name")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "provider_name")

    @field_validator("connect_timeout_sec", "read_timeout_sec", "backoff_base_sec", mode="before")
    @classmethod
    def _strict_floats(cls, v):
        return reject_bool_or_non_finite_float(v)

    @field_validator("max_retries", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)

    @field_validator("allow_silent_model_fallback", mode="before")
    @classmethod
    def _strict_false(cls, v):
        val = reject_non_bool(v)
        if val is not False:
            raise ValueError("allow_silent_model_fallback is hard-locked to False.")
        return val


class ModelConfig(StrictImmutableModel):
    """Model-independent configuration allowing model switches via config only (e.g., Gemini 3.8 Flash -> future compatible model)."""

    model_id: str = Field(..., min_length=1, max_length=120)
    temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    top_p: float = Field(default=0.85, gt=0.0, le=1.0)
    max_output_tokens: int = Field(default=8192, gt=256)
    structured_output_mode: Literal["native_json_schema"] = "native_json_schema"

    @field_validator("model_id")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "model_id")

    @field_validator("temperature", "top_p", mode="before")
    @classmethod
    def _strict_floats(cls, v):
        return reject_bool_or_non_finite_float(v)

    @field_validator("max_output_tokens", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)


class ModelCapabilities(StrictImmutableModel):
    """Discovered capabilities contract (populated only during Phase 8 integration verification)."""

    provider_name: str = Field(..., min_length=1, max_length=100)
    model_id: str = Field(..., min_length=1, max_length=120)
    verified_available: bool
    verified_at: datetime
    max_input_tokens: int = Field(..., gt=0)
    max_output_tokens: int = Field(..., gt=0)
    supports_structured_json_schema: bool
    supports_system_instruction: bool
    supports_token_counting: bool
    compatibility_status: Literal["compatible", "incompatible", "unverified"]

    @field_validator(
        "verified_available",
        "supports_structured_json_schema",
        "supports_system_instruction",
        "supports_token_counting",
        mode="before",
    )
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator("max_input_tokens", "max_output_tokens", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)


class TokenUsage(StrictImmutableModel):
    """Observed token usage returned by a provider, explicitly distinguishing actual vs estimated vs unknown."""

    prompt_tokens: int = Field(..., ge=0)
    output_tokens: int = Field(..., ge=0)
    total_tokens: int = Field(..., ge=0)
    thinking_tokens: Optional[int] = Field(default=None, ge=0)
    estimated_before_call: Optional[int] = Field(default=None, ge=0)
    usage_source: Literal["actual_provider_reported", "estimated_local", "unknown"] = "actual_provider_reported"

    @field_validator("prompt_tokens", "output_tokens", "total_tokens", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @field_validator("estimated_before_call", "thinking_tokens", mode="before")
    @classmethod
    def _strict_opt_int(cls, v):
        if v is None:
            return None
        return reject_bool_as_int(v)

    @model_validator(mode="after")
    def _check_total(self) -> "TokenUsage":
        if self.total_tokens < self.prompt_tokens + self.output_tokens:
            raise ValueError("total_tokens cannot be less than prompt_tokens + output_tokens.")
        return self


class ProviderRequest(StrictImmutableModel):
    """Model-independent outbound request contract (requires Privacy Gate attestation token in Phase 4/8)."""

    request_id: str = Field(..., min_length=2, max_length=128)
    request_purpose: Literal["batch_analysis", "synthesis", "repair", "synthetic_model_verification"]
    system_instruction: str = Field(..., min_length=1)
    delimited_user_payload_json: str = Field(..., min_length=2)
    output_json_schema_json: str = Field(..., min_length=2)
    model_config_override: ModelConfig
    privacy_gate_attestation_token: str = Field(..., min_length=8, max_length=256)

    @field_validator(
        "request_id",
        "system_instruction",
        "delimited_user_payload_json",
        "output_json_schema_json",
        "privacy_gate_attestation_token",
    )
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "provider request field")


class ProviderResponse(StrictImmutableModel):
    """Model-independent response contract capturing exact provider-reported actual_model_id."""

    request_id: str = Field(..., min_length=2, max_length=128)
    provider_name: str = Field(..., min_length=1, max_length=100)
    requested_model_id: str = Field(..., min_length=1, max_length=120)
    actual_model_id: str = Field(..., min_length=1, max_length=120)
    finish_reason: Literal["STOP", "MAX_TOKENS", "SAFETY", "RECITATION", "OTHER"]
    raw_json_text: str
    token_usage: TokenUsage
    latency_ms: int = Field(..., ge=0)
    provider_trace_id: Optional[str] = Field(default=None, max_length=256)

    @field_validator("latency_ms", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)
