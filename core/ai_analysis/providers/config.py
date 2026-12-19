"""
Central Control-Plane Provider & Model Configuration (Phase 8 — Sections 7, 8, 14, 20, 21).

Design guarantees:
- Centralized, model-independent configuration loaded ONLY from trusted Control Plane / environment.
- External AI (`ai_enabled`) and Live Testing (`live_test_enabled`) are BOTH strictly `False` by default.
- Production mode (`production`) remains blocked during Phase 8 unless all prerequisites are met.
- Holds ONLY the environment variable NAME for the API key (`api_key_env_var="GEMINI_API_KEY"`),
  NEVER storing or logging raw API keys inside Pydantic models or repr strings.
- Provides immutable, system-registered `ReviewedSyntheticFixture` objects for Section 14B
  (`external_synthetic_test`), preventing arbitrary caller data or untrusted `is_synthetic=True` flags.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Dict, Literal, Mapping, Optional, Tuple

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    StrictImmutableModel,
    reject_bool_as_int,
    reject_bool_or_non_finite_float,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.contracts.provider import ModelConfig, ProviderConfig
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.privacy.policy import (
    PRIVACY_POLICY_VERSION,
    AccountTier,
    ExternalTransportPolicy,
)
from core.ai_analysis.privacy.redaction import REDACTION_POLICY_VERSION
from core.ai_analysis.providers.errors import ProviderError

ExecutionMode = Literal["isolated_dev_test", "external_synthetic_test", "production"]

DEFAULT_PROVIDER_NAME: str = "gemini"
DEFAULT_CANDIDATE_MODEL_ID: str = "gemini-3.8-flash"
DEFAULT_GEMINI_API_VERSION: str = "v1beta"
DEFAULT_API_KEY_ENV_VAR: str = "GEMINI_API_KEY"


class ThinkingConfigSpec(StrictImmutableModel):
    """
    Model-aware thinking configuration.
    Official Gemini 3.8 Flash constraint (verified 2026-12-09): supports LOW/MEDIUM/HIGH;
    MINIMAL is NOT supported by Gemini 3.8 Flash and must not be sent.
    """

    enabled: bool = False
    level: Optional[Literal["LOW", "MEDIUM", "HIGH"]] = None

    @field_validator("enabled", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @model_validator(mode="after")
    def _validate_level(self) -> "ThinkingConfigSpec":
        if self.enabled and self.level is None:
            raise ValueError("ThinkingConfigSpec.level ('LOW', 'MEDIUM', or 'HIGH') is required when enabled=True.")
        if not self.enabled and self.level is not None:
            raise ValueError("ThinkingConfigSpec.level must be None when enabled=False.")
        return self


class RetryPolicyConfig(StrictImmutableModel):
    """Bounded, deterministic retry policy with exponential backoff, jitter, and total deadline."""

    max_attempts: int = Field(default=3, ge=1, le=5)
    backoff_base_sec: float = Field(default=2.0, gt=0.0, le=30.0)
    max_backoff_sec: float = Field(default=30.0, gt=0.0, le=120.0)
    jitter_ratio: float = Field(default=0.2, ge=0.0, le=0.5)
    total_deadline_sec: float = Field(default=960.0, gt=1.0, le=1800.0)
    respect_retry_after: bool = True
    max_retry_after_sec: float = Field(default=30.0, gt=0.0, le=120.0)

    @field_validator("max_attempts", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)

    @field_validator("respect_retry_after", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @field_validator(
        "backoff_base_sec",
        "max_backoff_sec",
        "jitter_ratio",
        "total_deadline_sec",
        "max_retry_after_sec",
        mode="before",
    )
    @classmethod
    def _strict_floats(cls, v):
        return reject_bool_or_non_finite_float(v)


class QuotaBudgetConfig(StrictImmutableModel):
    """
    Adapter-level request, token, and concurrency guardrails (Section 21).
    Does NOT claim local estimates are actual billing invoices, and never activates billing.
    """

    max_requests: int = Field(default=8, ge=1, le=100)
    max_input_tokens: int = Field(default=100_000, ge=256, le=5_000_000)
    max_output_tokens: int = Field(default=32_768, ge=128, le=1_000_000)
    max_total_tokens: int = Field(default=132_768, ge=512, le=6_000_000)
    max_concurrent_requests: int = Field(default=2, ge=1, le=8)
    rpm_limit: Optional[int] = Field(default=None, ge=1, le=10_000)
    tpm_limit: Optional[int] = Field(default=None, ge=100, le=100_000_000)
    rpd_limit: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    billing_auto_activation_forbidden: Literal[True] = True
    cost_estimation_disclaimer: str = Field(
        default="Local usage/cost tracking is a technical budget guardrail only and NOT an official billing invoice.",
        min_length=20,
        max_length=300,
    )

    @field_validator(
        "max_requests",
        "max_input_tokens",
        "max_output_tokens",
        "max_total_tokens",
        "max_concurrent_requests",
        mode="before",
    )
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @field_validator("rpm_limit", "tpm_limit", "rpd_limit", mode="before")
    @classmethod
    def _strict_opt_ints(cls, v):
        if v is None:
            return None
        return reject_bool_as_int(v)


class ProviderRuntimeSettings(StrictImmutableModel):
    """
    Trusted Control-Plane runtime settings for Phase 8 AI providers.
    Safe defaults: `ai_enabled=False`, `live_test_enabled=False`, `account_tier='unverified'`,
    `allow_silent_model_fallback=False`, `execution_mode='isolated_dev_test'`.
    """

    provider_name: str = Field(default=DEFAULT_PROVIDER_NAME, min_length=1, max_length=64)
    model_id: str = Field(default=DEFAULT_CANDIDATE_MODEL_ID, min_length=1, max_length=120)
    api_version: Literal["v1", "v1beta"] = DEFAULT_GEMINI_API_VERSION  # type: ignore[assignment]
    ai_enabled: bool = False
    live_test_enabled: bool = False
    execution_mode: ExecutionMode = "isolated_dev_test"
    api_key_env_var: str = Field(default=DEFAULT_API_KEY_ENV_VAR, pattern=r"^[A-Z][A-Z0-9_]{1,63}$")
    account_tier: AccountTier = "unverified"
    endpoint_base_url: str = Field(
        default="https://generativelanguage.googleapis.com",
        min_length=8,
        max_length=512,
    )
    connect_timeout_sec: float = Field(default=15.0, gt=0.0, le=60.0)
    read_timeout_sec: float = Field(default=300.0, gt=0.0, le=600.0)
    max_response_bytes: int = Field(default=2_097_152, ge=4_096, le=16_777_216)
    model_config_params: ModelConfig = Field(default_factory=lambda: ModelConfig(model_id=DEFAULT_CANDIDATE_MODEL_ID))
    thinking_config: ThinkingConfigSpec = Field(default_factory=ThinkingConfigSpec)
    retry_policy: RetryPolicyConfig = Field(default_factory=RetryPolicyConfig)
    quota_budget: QuotaBudgetConfig = Field(default_factory=QuotaBudgetConfig)
    transport_policy: ExternalTransportPolicy = Field(default_factory=ExternalTransportPolicy)
    privacy_policy_version: str = Field(default=PRIVACY_POLICY_VERSION, min_length=1, max_length=64)
    redaction_policy_version: str = Field(default=REDACTION_POLICY_VERSION, min_length=1, max_length=64)
    allow_silent_model_fallback: Literal[False] = False
    control_plane_source: Literal["control_plane"] = "control_plane"

    @field_validator("provider_name", "model_id", "endpoint_base_url")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "provider runtime setting")

    @field_validator("ai_enabled", "live_test_enabled", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator("connect_timeout_sec", "read_timeout_sec", mode="before")
    @classmethod
    def _strict_floats(cls, v):
        return reject_bool_or_non_finite_float(v)

    @field_validator("max_response_bytes", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)

    @model_validator(mode="after")
    def _sync_model_id_and_bounds(self) -> "ProviderRuntimeSettings":
        if self.model_config_params.model_id != self.model_id:
            raise ValueError(
                f"model_config_params.model_id ({self.model_config_params.model_id!r}) "
                f"must match settings.model_id ({self.model_id!r})."
            )
        if not self.endpoint_base_url.lower().startswith("https://"):
            raise ValueError("endpoint_base_url MUST use HTTPS exclusively.")
        return self

    def to_provider_config(self) -> ProviderConfig:
        """Projects into Phase 3 canonical `ProviderConfig` without duplicating contracts."""
        return ProviderConfig(
            provider_name=self.provider_name,
            api_key_env_var=self.api_key_env_var,
            account_tier=self.account_tier,
            base_url=self.endpoint_base_url,
            connect_timeout_sec=self.connect_timeout_sec,
            read_timeout_sec=self.read_timeout_sec,
            max_retries=min(3, max(0, self.retry_policy.max_attempts - 1)),
            backoff_base_sec=self.retry_policy.backoff_base_sec,
            allow_silent_model_fallback=False,
        )

    @classmethod
    def from_environment(
        cls,
        environ: Optional[Mapping[str, str]] = None,
        *,
        execution_mode: ExecutionMode = "isolated_dev_test",
        account_tier: AccountTier = "unverified",
    ) -> "ProviderRuntimeSettings":
        """
        Loads provider configuration from environment variables with Fail-Closed defaults
        (`ISAE_AI_ENABLED=false`, `ISAE_AI_LIVE_TEST_ENABLED=false`).
        NEVER reads or stores the raw API key value inside the settings object.
        """
        env = environ if environ is not None else os.environ
        provider_name = (env.get("ISAE_AI_PROVIDER") or DEFAULT_PROVIDER_NAME).strip().lower()
        model_id = (env.get("ISAE_AI_MODEL") or DEFAULT_CANDIDATE_MODEL_ID).strip()
        api_version_raw = (env.get("ISAE_AI_API_VERSION") or DEFAULT_GEMINI_API_VERSION).strip()
        if api_version_raw not in ("v1", "v1beta"):
            raise ProviderError(
                ProviderErrorCode.CONFIGURATION_ERROR,
                f"Unsupported ISAE_AI_API_VERSION value: {api_version_raw!r}.",
                provider_name=provider_name,
            )
        ai_enabled = (env.get("ISAE_AI_ENABLED") or "false").strip().lower() == "true"
        live_enabled = (env.get("ISAE_AI_LIVE_TEST_ENABLED") or "false").strip().lower() == "true"
        api_key_env_var = (env.get("ISAE_AI_API_KEY_ENV_VAR") or DEFAULT_API_KEY_ENV_VAR).strip()

        return cls(
            provider_name=provider_name,
            model_id=model_id,
            api_version=api_version_raw,  # type: ignore[arg-type]
            ai_enabled=ai_enabled,
            live_test_enabled=live_enabled,
            execution_mode=execution_mode,
            account_tier=account_tier,
            api_key_env_var=api_key_env_var,
            model_config_params=ModelConfig(model_id=model_id),
        )


def resolve_api_key_from_env(
    api_key_env_var: str,
    *,
    environ: Optional[Mapping[str, str]] = None,
    provider_name: str = DEFAULT_PROVIDER_NAME,
) -> str:
    """
    Retrieves API key exclusively from the authorized backend environment mapping.
    NEVER logs, prints, or returns the key in error messages.
    Does NOT validate key validity by prefix alone (Section 8).
    """
    env = environ if environ is not None else os.environ
    raw = env.get(api_key_env_var)
    if not isinstance(raw, str) or not raw.strip():
        raise ProviderError(
            ProviderErrorCode.API_KEY_MISSING,
            f"Required API key environment variable {api_key_env_var!r} is missing or empty.",
            provider_name=provider_name,
            retryable=False,
            reason_codes=("API_KEY_MISSING",),
        )
    return raw.strip()


# ---------------------------------------------------------------------------
# Reviewed Non-Sensitive Synthetic Fixtures for External Compatibility Tests (Section 14B)
# ---------------------------------------------------------------------------


def compute_synthetic_fixture_sha256(
    *,
    fixture_id: str,
    description: str,
    system_instruction: str,
    user_payload_json: str,
    expected_schema_kind: str,
    custom_schema_json: Optional[str],
) -> str:
    """Computes a canonical SHA-256 content digest binding a ReviewedSyntheticFixture to its exact text."""
    h = hashlib.sha256()
    for part in (
        fixture_id,
        description,
        system_instruction,
        user_payload_json,
        expected_schema_kind,
        custom_schema_json or "",
        "contains_real_scan_data=False",
        "contains_unapproved_skb=False",
        "fixture_source=system_trusted_registry",
    ):
        h.update(part.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


class ReviewedSyntheticFixture(StrictImmutableModel):
    """
    Fixed, code-reviewed, content-hash-bound non-sensitive synthetic compatibility fixture (Section 14B).
    Guarantees `external_synthetic_test` NEVER accepts arbitrary caller-supplied data,
    forged fixtures with reused IDs, real scan outputs, real user IDs, or unapproved SKB items.
    """

    fixture_id: str = Field(..., pattern=r"^SYNTH-COMPAT-\d{3}$")
    description: str = Field(..., min_length=10, max_length=300)
    system_instruction: str = Field(..., min_length=20, max_length=4000)
    user_payload_json: str = Field(..., min_length=2, max_length=16_000)
    expected_schema_kind: Literal["ai_analysis_payload", "basic_json_schema", "count_tokens_only"] = (
        "ai_analysis_payload"
    )
    custom_schema_json: Optional[str] = Field(default=None, max_length=8_000)
    content_sha256: str = Field(default="", max_length=64)
    contains_real_scan_data: Literal[False] = False
    contains_unapproved_skb: Literal[False] = False
    fixture_source: Literal["system_trusted_registry"] = "system_trusted_registry"

    @model_validator(mode="after")
    def _bind_and_verify_content_hash(self) -> "ReviewedSyntheticFixture":
        expected = compute_synthetic_fixture_sha256(
            fixture_id=self.fixture_id,
            description=self.description,
            system_instruction=self.system_instruction,
            user_payload_json=self.user_payload_json,
            expected_schema_kind=self.expected_schema_kind,
            custom_schema_json=self.custom_schema_json,
        )
        if not self.content_sha256:
            object.__setattr__(self, "content_sha256", expected)
        elif not hmac.compare_digest(self.content_sha256, expected):
            raise ValueError("ReviewedSyntheticFixture content_sha256 does not match canonical fixture content.")
        if self.expected_schema_kind == "basic_json_schema" and not self.custom_schema_json:
            raise ValueError("basic_json_schema fixture requires custom_schema_json.")
        return self


_BASIC_SYNTHETIC_SCHEMA_JSON: str = (
    '{"type":"object","properties":{"status":{"type":"string","enum":["ok"]},'
    '"synthetic_probe":{"type":"boolean","enum":[true]},'
    '"note":{"type":"string","minLength":5,"maxLength":200}},'
    '"required":["status","synthetic_probe","note"],"additionalProperties":false}'
)


_REVIEWED_SYNTHETIC_FIXTURES: Dict[str, ReviewedSyntheticFixture] = {
    "SYNTH-COMPAT-001": ReviewedSyntheticFixture(
        fixture_id="SYNTH-COMPAT-001",
        description="Minimal non-sensitive synthetic educational finding fixture for AIAnalysisPayload contract compatibility (zero real targets, zero unapproved SKB).",
        system_instruction=(
            "You are a structured JSON compatibility verifier for YemScan ISAE. "
            "Return ONLY valid JSON matching the exact AIAnalysisPayload schema using strictly the synthetic aliases "
            "provided in the user data (A_0001, F_0001, EV_0001). Never invent real CVEs, real domains, or system fields "
            "such as claim_id or publishable. Include at least one atomic claim with draft_claim_key, claim_type, "
            "subject_refs, statement, evidence_refs, uncertainty_level, verification_requirement, and limitations."
        ),
        user_payload_json=(
            '{"synthetic_compatibility_probe":true,"target_alias":"TARGET_DOMAIN_1",'
            '"finding_alias":"F_0001","asset_alias":"A_0001","evidence_alias":"EV_0001",'
            '"observation":"Synthetic educational HTTP 200 header-missing test fixture for ISAE AIAnalysisPayload schema verification only."}'
        ),
        expected_schema_kind="ai_analysis_payload",
    ),
    "SYNTH-COMPAT-002": ReviewedSyntheticFixture(
        fixture_id="SYNTH-COMPAT-002",
        description="Minimal non-sensitive synthetic token-counting probe for countTokens API compatibility.",
        system_instruction="Token counting compatibility check using non-sensitive synthetic text.",
        user_payload_json='{"synthetic_token_probe":true,"note":"Synthetic compatibility fixture."}',
        expected_schema_kind="count_tokens_only",
    ),
    "SYNTH-COMPAT-003": ReviewedSyntheticFixture(
        fixture_id="SYNTH-COMPAT-003",
        description="Minimal non-sensitive synthetic probe for Gemini responseJsonSchema Structured Outputs compatibility.",
        system_instruction=(
            "You are a minimal structured JSON compatibility probe. "
            "Return ONLY valid JSON matching the provided schema with status='ok', synthetic_probe=true, "
            "and a short non-sensitive note."
        ),
        user_payload_json='{"synthetic_minimal_structured_probe":true,"purpose":"minimal_structured_output_check"}',
        expected_schema_kind="basic_json_schema",
        custom_schema_json=_BASIC_SYNTHETIC_SCHEMA_JSON,
    ),
}


def get_reviewed_synthetic_fixture(fixture_id: str) -> ReviewedSyntheticFixture:
    """Retrieves an immutable, system-reviewed synthetic fixture by ID; rejects unknown fixtures."""
    if fixture_id not in _REVIEWED_SYNTHETIC_FIXTURES:
        raise ProviderError(
            ProviderErrorCode.CONFIGURATION_ERROR,
            f"Unknown or unreviewed synthetic fixture ID: {fixture_id!r}. Arbitrary caller payloads are forbidden.",
            provider_name="control_plane",
            retryable=False,
            reason_codes=("UNREVIEWED_SYNTHETIC_FIXTURE_DENIED",),
        )
    return _REVIEWED_SYNTHETIC_FIXTURES[fixture_id]


def verify_reviewed_synthetic_fixture(fixture: object) -> ReviewedSyntheticFixture:
    """
    Cryptographically verifies that `fixture` is an exact, unmodified, system-registered
    `ReviewedSyntheticFixture` matching the immutable registry's SHA-256 content hash.
    Blocks any forged fixture object even if the caller supplies a valid `fixture_id`.
    """
    if not isinstance(fixture, ReviewedSyntheticFixture):
        raise ProviderError(
            ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
            "External synthetic compatibility tests accept ONLY ReviewedSyntheticFixture instances.",
            provider_name="gemini",
            retryable=False,
            reason_codes=("UNREVIEWED_SYNTHETIC_FIXTURE_DENIED",),
        )
    registered = _REVIEWED_SYNTHETIC_FIXTURES.get(fixture.fixture_id)
    if registered is None:
        raise ProviderError(
            ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
            f"Fixture ID {fixture.fixture_id!r} is not present in the immutable system-reviewed registry.",
            provider_name="gemini",
            retryable=False,
            reason_codes=("UNREVIEWED_SYNTHETIC_FIXTURE_DENIED",),
        )
    recomputed = compute_synthetic_fixture_sha256(
        fixture_id=fixture.fixture_id,
        description=fixture.description,
        system_instruction=fixture.system_instruction,
        user_payload_json=fixture.user_payload_json,
        expected_schema_kind=fixture.expected_schema_kind,
        custom_schema_json=fixture.custom_schema_json,
    )
    if (
        not hmac.compare_digest(recomputed, registered.content_sha256)
        or not hmac.compare_digest(fixture.content_sha256, registered.content_sha256)
        or fixture != registered
    ):
        raise ProviderError(
            ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
            f"Fixture {fixture.fixture_id!r} content hash mismatch; forged or mutated synthetic fixtures are forbidden.",
            provider_name="gemini",
            retryable=False,
            reason_codes=("FORGED_OR_MUTATED_SYNTHETIC_FIXTURE_DENIED",),
        )
    return registered


def list_reviewed_synthetic_fixture_ids() -> Tuple[str, ...]:
    return tuple(sorted(_REVIEWED_SYNTHETIC_FIXTURES.keys()))
