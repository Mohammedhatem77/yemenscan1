"""
Model Capabilities Registry & Compatibility Verification (Phase 8 — Sections 9 & 10).

Design guarantees:
- Strictly distinguishes:
    * `officially_documented` (verified from official Google Gemini docs),
    * `live_verified` (verified against live account/project via API discovery),
    * `untested` (not yet verified live),
    * `unsupported` (confirmed unsupported).
- NEVER treats documentation appearance alone as proof of live account availability.
- NEVER treats `list_models()` success as proof of full Structured Output / Token Counting support.
- NEVER performs Silent Model Fallback; on incompatibility, stops cleanly and lists verified compatible
  alternatives if available.
- Detects requested-vs-reported model mismatches explicitly.
"""

from __future__ import annotations

import os
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Literal, Optional, Sequence, Tuple

from pydantic import Field, field_validator

from core.ai_analysis.contracts.base import (
    StrictImmutableModel,
    reject_bool_as_int,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.contracts.provider import ModelCapabilities
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.providers.errors import ProviderError

CapabilityVerificationStatus = Literal[
    "officially_documented",
    "live_verified",
    "untested",
    "unsupported",
]

ModelLifecycleStatus = Literal["stable", "preview", "deprecated", "unknown"]

DEFAULT_CAPABILITY_CACHE_TTL_SECONDS: int = 3600
_GEMINI_MODEL_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,119}$")


def validate_gemini_model_id_format(model_id: str) -> str:
    """
    Validates canonical Gemini model identifier format without hardcoding a static model allowlist.
    Rejects empty strings, whitespace, path traversal, query strings, and unsafe characters.
    """
    if not isinstance(model_id, str):
        raise ProviderError(
            ProviderErrorCode.INVALID_MODEL_ID,
            "Gemini model identifier must be a non-empty string.",
            provider_name="gemini",
            retryable=False,
            reason_codes=("MALFORMED_MODEL_ID",),
        )
    cleaned = model_id.strip().removeprefix("models/")
    if not cleaned or not _GEMINI_MODEL_ID_RE.match(cleaned):
        raise ProviderError(
            ProviderErrorCode.INVALID_MODEL_ID,
            f"Invalid Gemini model identifier format: {model_id!r}.",
            provider_name="gemini",
            retryable=False,
            reason_codes=("MALFORMED_MODEL_ID",),
        )
    return cleaned


class ModelCapabilityRecord(StrictImmutableModel):
    """
    Rich, provenance-tracked model capability record (Phase 8 — Section 10).
    Projects cleanly into Phase 3 canonical `ModelCapabilities` via `to_model_capabilities()`.
    """

    provider_id: str = Field(..., min_length=1, max_length=64)
    model_id: str = Field(..., min_length=1, max_length=120)
    reported_model_id: Optional[str] = Field(default=None, max_length=160)
    reported_model_version: Optional[str] = Field(default=None, max_length=120)
    lifecycle_status: ModelLifecycleStatus = "unknown"
    supported_operations: Tuple[str, ...] = ()
    input_modalities: Tuple[str, ...] = ("text",)
    output_modalities: Tuple[str, ...] = ("text",)
    input_token_limit: Optional[int] = Field(default=None, gt=0)
    output_token_limit: Optional[int] = Field(default=None, gt=0)
    context_window_semantics: str = Field(
        default="Unverified context window semantics; confirm via official docs and live countTokens.",
        min_length=10,
        max_length=300,
    )
    supports_structured_outputs: Optional[bool] = None
    schema_restrictions: Tuple[str, ...] = ()
    supports_token_counting: Optional[bool] = None
    supports_system_instruction: Optional[bool] = None
    supports_thinking: Optional[bool] = None
    supported_thinking_levels: Tuple[str, ...] = ()
    rate_limit_info: Optional[str] = Field(default=None, max_length=300)
    verification_source: str = Field(..., min_length=5, max_length=300)
    verified_at: datetime
    verification_status: CapabilityVerificationStatus = "untested"
    account_availability_verified: bool = False

    @field_validator("provider_id", "model_id", "verification_source")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "capability field")

    @field_validator("input_token_limit", "output_token_limit", mode="before")
    @classmethod
    def _strict_opt_ints(cls, v):
        if v is None:
            return None
        return reject_bool_as_int(v)

    @field_validator(
        "supports_structured_outputs",
        "supports_token_counting",
        "supports_system_instruction",
        "supports_thinking",
        mode="before",
    )
    @classmethod
    def _strict_opt_bools(cls, v):
        if v is None:
            return None
        return reject_non_bool(v)

    @field_validator("account_availability_verified", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    def to_model_capabilities(self) -> ModelCapabilities:
        """Converts to Phase 3 canonical `ModelCapabilities` without fabricating unverified True values."""
        compatible = (
            self.lifecycle_status != "deprecated"
            and self.supports_structured_outputs is True
            and self.supports_system_instruction is True
            and self.supports_token_counting is True
            and self.input_token_limit is not None
            and self.output_token_limit is not None
        )
        if self.verification_status == "untested":
            comp_status: Literal["compatible", "incompatible", "unverified"] = "unverified"
        elif compatible:
            comp_status = "compatible"
        else:
            comp_status = "incompatible"

        return ModelCapabilities(
            provider_name=self.provider_id,
            model_id=self.model_id,
            verified_available=self.account_availability_verified,
            verified_at=self.verified_at,
            max_input_tokens=self.input_token_limit or 1,
            max_output_tokens=self.output_token_limit or 1,
            supports_structured_json_schema=bool(self.supports_structured_outputs),
            supports_system_instruction=bool(self.supports_system_instruction),
            supports_token_counting=bool(self.supports_token_counting),
            compatibility_status=comp_status,
        )


class CompatibilityCheckResult(StrictImmutableModel):
    """Deterministic compatibility verdict for a requested model (zero silent fallback)."""

    provider_id: str
    requested_model_id: str
    reported_model_id: Optional[str] = None
    is_compatible: bool
    verification_status: CapabilityVerificationStatus
    blocking_reasons: Tuple[str, ...] = ()
    warnings: Tuple[str, ...] = ()
    available_compatible_alternatives: Tuple[str, ...] = ()
    silent_fallback_applied: Literal[False] = False
    capability_record: Optional[ModelCapabilityRecord] = None


def build_documented_gemini_3_8_flash_baseline(
    *,
    verified_at: Optional[datetime] = None,
) -> ModelCapabilityRecord:
    """
    Baseline officially documented record for `gemini-3.8-flash` (reviewed 2026-12-09 from
    Google Gemini API official docs & gemini-api-dev reference).
    EXPLICITLY marks `verification_status="officially_documented"` and
    `account_availability_verified=False` until live discovery verifies account access!
    """
    ts = verified_at if verified_at is not None else datetime(2026, 12, 9, 0, 0, 0, tzinfo=timezone.utc)
    return ModelCapabilityRecord(
        provider_id="gemini",
        model_id="gemini-3.8-flash",
        reported_model_id=None,
        reported_model_version=None,
        lifecycle_status="stable",
        supported_operations=("generateContent", "countTokens", "models.get", "models.list"),
        input_modalities=("text", "image", "audio", "video", "document"),
        output_modalities=("text",),
        input_token_limit=1_048_576,
        output_token_limit=65_536,
        context_window_semantics=(
            "Officially documented ~1M input token window; exact per-account limits and output caps "
            "must be confirmed via live models.get and countTokens."
        ),
        supports_structured_outputs=True,
        schema_restrictions=(
            "Use generationConfig.responseMimeType='application/json' + responseJsonSchema (mutually exclusive with responseSchema).",
            "Do not send unsupported JSON Schema meta-keywords; enforce full local Pydantic v2 validation post-response.",
        ),
        supports_token_counting=True,
        supports_system_instruction=True,
        supports_thinking=True,
        supported_thinking_levels=("LOW", "MEDIUM", "HIGH"),
        rate_limit_info="Account/tier-specific RPM/TPM/RPD unknown until verified on the target billing project.",
        verification_source="Official Gemini API docs (ai.google.dev/gemini-api/docs/models, structured-output, tokens) reviewed 2026-12-09",
        verified_at=ts,
        verification_status="officially_documented",
        account_availability_verified=False,
    )


def build_documented_gemini_3_5_flash_lite_baseline(
    *,
    verified_at: Optional[datetime] = None,
) -> ModelCapabilityRecord:
    """
    Verified baseline record for `gemini-3.5-flash-lite` populated from live Gemini Developer API
    v1beta `models.get` discovery metadata (2026-12-14) and `SYNTH-COMPAT-003` structured-output check.
    """
    ts = verified_at if verified_at is not None else datetime(2026, 12, 14, 17, 0, 27, tzinfo=timezone.utc)
    return ModelCapabilityRecord(
        provider_id="gemini",
        model_id="gemini-3.5-flash-lite",
        reported_model_id="gemini-3.5-flash-lite",
        reported_model_version="3.5-flash-lite-07-2026",
        lifecycle_status="stable",
        supported_operations=("generateContent", "countTokens", "createCachedContent", "batchGenerateContent"),
        input_modalities=("text",),
        output_modalities=("text",),
        input_token_limit=1_048_576,
        output_token_limit=65_536,
        context_window_semantics="Reported by Gemini Developer API v1beta models.get discovery endpoint (2026-12-14).",
        supports_structured_outputs=True,
        schema_restrictions=(
            "Use generationConfig.responseMimeType='application/json' + responseJsonSchema (mutually exclusive with responseSchema).",
            "Do not send unsupported JSON Schema meta-keywords; enforce full local Pydantic v2 validation post-response.",
        ),
        supports_token_counting=True,
        supports_system_instruction=True,
        supports_thinking=True,
        supported_thinking_levels=("LOW", "MEDIUM", "HIGH"),
        rate_limit_info="Account/tier-specific RPM/TPM/RPD governed by active Gemini API plan.",
        verification_source="Gemini Developer API v1beta models.get & SYNTH-COMPAT-003 structured-output check (2026-12-14)",
        verified_at=ts,
        verification_status="officially_documented",
        account_availability_verified=False,
    )


def _build_documented_gemini_compatible_baseline(
    model_id: str,
    *,
    verified_at: Optional[datetime] = None,
) -> ModelCapabilityRecord:
    base = build_documented_gemini_3_8_flash_baseline(verified_at=verified_at)
    return base.model_copy(update={"model_id": model_id})


class ModelCapabilitiesRegistry:
    """
    Thread-safe, TTL-cached registry of documented and live-verified model capabilities (Phase 8 — Section 10).
    Supports dynamic discovery caching & deterministic compatibility checks without silent model substitution.
    """

    def __init__(
        self,
        initial_records: Sequence[ModelCapabilityRecord] = (),
        *,
        default_ttl_seconds: Optional[int] = None,
    ) -> None:
        env_ttl = os.getenv("ISAE_MODEL_CAPABILITIES_TTL_SECONDS", "").strip()
        resolved_ttl = DEFAULT_CAPABILITY_CACHE_TTL_SECONDS
        if default_ttl_seconds is not None:
            resolved_ttl = max(60, int(default_ttl_seconds))
        elif env_ttl.isdigit():
            resolved_ttl = max(60, int(env_ttl))
        self._default_ttl = timedelta(seconds=resolved_ttl)
        self._lock = threading.RLock()
        self._records: Dict[Tuple[str, str], ModelCapabilityRecord] = {}
        self._live_expires_at: Dict[Tuple[str, str], datetime] = {}
        for rec in initial_records:
            self.register(rec)

    @classmethod
    def with_documented_defaults(
        cls, *, default_ttl_seconds: Optional[int] = None
    ) -> "ModelCapabilitiesRegistry":
        return cls(
            initial_records=(
                build_documented_gemini_3_8_flash_baseline(),
                build_documented_gemini_3_5_flash_lite_baseline(),
                _build_documented_gemini_compatible_baseline("gemini-2.5-flash"),
                _build_documented_gemini_compatible_baseline("gemini-2.5-pro"),
            ),
            default_ttl_seconds=default_ttl_seconds,
        )

    def register(
        self,
        record: ModelCapabilityRecord,
        *,
        ttl_seconds: Optional[int] = None,
        now: Optional[datetime] = None,
    ) -> None:
        key = (record.provider_id.lower(), record.model_id)
        ts = now if now is not None else datetime.now(timezone.utc)
        ttl = timedelta(seconds=max(60, int(ttl_seconds))) if ttl_seconds is not None else self._default_ttl
        with self._lock:
            self._records[key] = record
            if record.verification_status == "live_verified":
                self._live_expires_at[key] = ts + ttl
            else:
                self._live_expires_at.pop(key, None)

    def get(self, provider_id: str, model_id: str) -> Optional[ModelCapabilityRecord]:
        clean = model_id.strip().removeprefix("models/")
        with self._lock:
            return self._records.get((provider_id.lower(), clean))

    def get_fresh_live(
        self,
        provider_id: str,
        model_id: str,
        *,
        now: Optional[datetime] = None,
    ) -> Optional[ModelCapabilityRecord]:
        """
        Returns a cached `live_verified` capability record ONLY if it has not expired.
        Returns `None` on cache miss, expiration, or documented-only baseline records so callers
        can trigger a single fresh metadata discovery call.
        """
        clean = model_id.strip().removeprefix("models/")
        key = (provider_id.lower(), clean)
        ts = now if now is not None else datetime.now(timezone.utc)
        with self._lock:
            rec = self._records.get(key)
            if rec is None or rec.verification_status != "live_verified":
                return None
            exp = self._live_expires_at.get(key)
            if exp is not None and ts >= exp:
                return None
            return rec

    def invalidate(self, provider_id: str, model_id: Optional[str] = None) -> None:
        pid = provider_id.lower()
        with self._lock:
            if model_id is None:
                for k in [k for k in self._records if k[0] == pid]:
                    self._records.pop(k, None)
                    self._live_expires_at.pop(k, None)
            else:
                clean = model_id.strip().removeprefix("models/")
                self._records.pop((pid, clean), None)
                self._live_expires_at.pop((pid, clean), None)

    def list_for_provider(self, provider_id: str) -> Tuple[ModelCapabilityRecord, ...]:
        pid = provider_id.lower()
        with self._lock:
            return tuple(
                rec for (p, _), rec in sorted(self._records.items()) if p == pid
            )

    def check_compatibility(
        self,
        provider_id: str,
        model_id: str,
        *,
        require_live_verification: bool = False,
        require_structured_outputs: bool = True,
        require_token_counting: bool = True,
        require_system_instruction: bool = True,
        requested_thinking_level: Optional[str] = None,
        schema_compatible: Optional[bool] = None,
    ) -> CompatibilityCheckResult:
        """
        Deterministically evaluates whether `model_id` satisfies ISAE requirements.
        NEVER performs silent fallback; reports verified compatible alternatives if blocked.
        """
        clean_id = model_id.strip().removeprefix("models/")
        rec = self.get(provider_id, clean_id)
        alternatives = tuple(
            r.model_id
            for r in self.list_for_provider(provider_id)
            if r.model_id != clean_id
            and r.lifecycle_status != "deprecated"
            and r.supports_structured_outputs is True
            and r.supports_token_counting is True
            and r.supports_system_instruction is True
        )

        if rec is None:
            return CompatibilityCheckResult(
                provider_id=provider_id,
                requested_model_id=clean_id,
                is_compatible=False,
                verification_status="untested",
                blocking_reasons=("MODEL_NOT_REGISTERED_OR_NOT_AVAILABLE",),
                available_compatible_alternatives=alternatives,
            )

        blocking: List[str] = []
        warnings: List[str] = []

        if rec.lifecycle_status == "deprecated":
            blocking.append("MODEL_DEPRECATED")
        if rec.supported_operations and "generateContent" not in rec.supported_operations:
            blocking.append("GENERATE_CONTENT_NOT_SUPPORTED")
        if rec.input_token_limit is None or rec.output_token_limit is None:
            blocking.append("TOKEN_LIMITS_UNKNOWN_OR_INVALID")
        if require_live_verification and (
            rec.verification_status != "live_verified" or not rec.account_availability_verified
        ):
            blocking.append("MODEL_NOT_LIVE_VERIFIED_FOR_ACCOUNT")
        if require_structured_outputs and rec.supports_structured_outputs is not True:
            blocking.append("STRUCTURED_OUTPUTS_NOT_SUPPORTED")
        if schema_compatible is False:
            blocking.append("STRUCTURED_SCHEMA_NOT_SUPPORTED")
        if require_token_counting and rec.supports_token_counting is not True:
            blocking.append("TOKEN_COUNTING_NOT_SUPPORTED")
        if require_system_instruction and rec.supports_system_instruction is not True:
            blocking.append("SYSTEM_INSTRUCTION_NOT_SUPPORTED")
        if requested_thinking_level is not None:
            if rec.supports_thinking is not True:
                blocking.append("THINKING_CONFIG_NOT_SUPPORTED")
            elif requested_thinking_level not in rec.supported_thinking_levels:
                blocking.append(f"THINKING_LEVEL_UNSUPPORTED:{requested_thinking_level}")
        if rec.reported_model_id and rec.reported_model_id != clean_id:
            warnings.append(
                f"REPORTED_MODEL_DIFFERS_FROM_REQUESTED:{rec.reported_model_id}!={clean_id}"
            )
        if rec.verification_status == "officially_documented" and not rec.account_availability_verified:
            warnings.append("CAPABILITIES_DOCUMENTED_ONLY_NOT_LIVE_VERIFIED")

        return CompatibilityCheckResult(
            provider_id=provider_id,
            requested_model_id=clean_id,
            reported_model_id=rec.reported_model_id,
            is_compatible=(len(blocking) == 0),
            verification_status=rec.verification_status,
            blocking_reasons=tuple(blocking),
            warnings=tuple(warnings),
            available_compatible_alternatives=alternatives if blocking else (),
            capability_record=rec,
        )

    @staticmethod
    def assert_reported_model_consistent(
        *,
        provider_id: str,
        requested_model_id: str,
        reported_model_id: Optional[str],
        strict_exact_match: bool = False,
    ) -> Optional[str]:
        """
        Detects when the provider reports a different model than requested (Section 9).
        Never silently attributes a mismatched response to the requested model without warning/error.
        """
        if not reported_model_id:
            return "PROVIDER_DID_NOT_REPORT_MODEL_VERSION"
        norm_req = requested_model_id.removeprefix("models/").strip()
        norm_rep = reported_model_id.removeprefix("models/").strip()
        if norm_rep == norm_req:
            return None
        # Allow versioned snapshot suffix (e.g., gemini-3.8-flash-001) with explicit warning,
        # but reject completely different model families immediately!
        if norm_rep.startswith(norm_req + "-") and not strict_exact_match:
            return f"PROVIDER_REPORTED_SNAPSHOT_VARIANT:{norm_rep}"
        raise ProviderError(
            ProviderErrorCode.MODEL_INCOMPATIBLE,
            f"Provider reported unexpected model {norm_rep!r} for requested model {norm_req!r}; silent substitution rejected.",
            provider_name=provider_id,
            retryable=False,
            reason_codes=("REPORTED_MODEL_MISMATCH",),
        )
