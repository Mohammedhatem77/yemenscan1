"""
Model-Independent AI Provider Interface & Fake Multi-Model Provider (Phase 8 — Sections 4 & 26).

Design guarantees:
- ZERO Google SDK, Gemini-specific response/exception types, or hardcoded model IDs.
- Reuses Phase 3/4/7 canonical contracts (`ProviderConfig`, `ModelConfig`, `ModelCapabilities`,
  `ProviderRequest`, `ProviderResponse`, `TokenUsage`, `AIAnalysisPayload`, `PreparedProviderRequest`).
- Keeps EVERY model output strictly marked `validation_state="unvalidated_ai_output"` and
  `publishable=False` (semantic validation `VG-01..VG-15` belongs strictly to Phase 10).
- Includes `FakeAIProvider` supporting arbitrary simulated model capability profiles to prove
  model-switching via configuration alone without modifying PKB/SKB/ContextBuilder.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Dict, Literal, Optional, Sequence, Tuple

from pydantic import Field

from core.ai_analysis.context.contracts import PreparedProviderRequest
from core.ai_analysis.contracts.base import StrictImmutableModel
from core.ai_analysis.contracts.claims import AIAnalysisPayload
from core.ai_analysis.contracts.provider import (
    ModelConfig,
    ProviderResponse,
    TokenUsage,
)
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.privacy.mapping import PseudonymizationMap
from core.ai_analysis.privacy.policy import DataProcessingApproval
from core.ai_analysis.providers.capabilities import (
    CompatibilityCheckResult,
    ModelCapabilitiesRegistry,
    ModelCapabilityRecord,
)
from core.ai_analysis.providers.config import (
    ExecutionMode,
    ProviderRuntimeSettings,
    ReviewedSyntheticFixture,
)
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import canonical_dumps

ResponseProvenance = Literal["fake_provider", "synthetic_fixture", "actual_gemini"]


class ProviderInfo(StrictImmutableModel):
    """Static identity metadata of a registered AI provider adapter."""

    provider_id: str = Field(..., min_length=1, max_length=64)
    display_name: str = Field(..., min_length=1, max_length=128)
    adapter_version: str = Field(..., min_length=1, max_length=32)
    transport_mechanism: str = Field(..., min_length=3, max_length=128)
    is_fake_test_provider: bool = False


class TokenCountResult(StrictImmutableModel):
    """
    Model-independent token counting result separating local conservative heuristics
    from provider-verified input counts (Phase 8 — Section 19).
    """

    provider_id: str
    model_id: str
    estimated_local_tokens: int = Field(..., ge=0)
    provider_verified_input_tokens: Optional[int] = Field(default=None, ge=0)
    uncounted_overhead_margin_tokens: int = Field(default=0, ge=0)
    effective_total_input_tokens: int = Field(..., ge=0)
    model_input_token_limit: Optional[int] = Field(default=None, gt=0)
    is_provider_verified: bool
    exceeds_context_limit: bool
    replan_required: bool
    response_provenance: ResponseProvenance
    notes: Tuple[str, ...] = ()


class ProviderGenerationResult(StrictImmutableModel):
    """
    Model-independent structured generation result (Phase 8 — Sections 22 & 23).
    STRICTLY maintains `validation_state='unvalidated_ai_output'` and `publishable=False`.
    """

    provider_response: ProviderResponse
    parsed_payload: AIAnalysisPayload
    validation_state: Literal["unvalidated_ai_output"] = "unvalidated_ai_output"
    publishable: Literal[False] = False
    response_provenance: ResponseProvenance
    reported_model_version: Optional[str] = None
    thinking_tokens: Optional[int] = Field(default=None, ge=0)
    cached_tokens: Optional[int] = Field(default=None, ge=0)
    attempt_count: int = Field(default=1, ge=1)
    model_mismatch_warning: Optional[str] = None
    safety_status: str = "not_blocked"


class AIProviderInterface(ABC):
    """Abstract model-independent AI Provider Interface (Phase 8 — Section 4)."""

    @abstractmethod
    def get_provider_info(self) -> ProviderInfo:
        """Returns static provider adapter metadata (never secrets)."""

    @abstractmethod
    def list_models(self) -> Tuple[ModelCapabilityRecord, ...]:
        """Discovers or lists available models for this provider."""

    @abstractmethod
    def get_model_capabilities(self, model_id: str) -> ModelCapabilityRecord:
        """Retrieves verified or documented capabilities for `model_id`."""

    @abstractmethod
    def check_compatibility(
        self,
        model_id: str,
        *,
        require_live_verification: bool = False,
    ) -> CompatibilityCheckResult:
        """Checks whether `model_id` meets ISAE requirements without silent fallback."""

    @abstractmethod
    def count_tokens(
        self,
        prepared: PreparedProviderRequest,
        *,
        access: AccessContext,
        approval: Optional[DataProcessingApproval] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        execution_mode: Optional[ExecutionMode] = None,
    ) -> TokenCountResult:
        """Counts input tokens for a prepared request (Privacy-Gate-enforced when external)."""

    @abstractmethod
    def generate_structured(
        self,
        prepared: PreparedProviderRequest,
        *,
        access: AccessContext,
        approval: Optional[DataProcessingApproval] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        execution_mode: Optional[ExecutionMode] = None,
    ) -> ProviderGenerationResult:
        """Generates schema-validated but semantically unvalidated `AIAnalysisPayload`."""

    @abstractmethod
    def close(self) -> None:
        """Cleanly closes underlying connections/resources."""


class FakeAIProvider(AIProviderInterface):
    """
    Pure in-memory, zero-network Fake AI Provider implementing `AIProviderInterface`.
    Used strictly in isolated tests (Group N) to prove multi-model configurability
    without modifying PKB, SKB, ContextBuilder, or calling any external/local LLM.
    """

    def __init__(
        self,
        *,
        settings: ProviderRuntimeSettings,
        capabilities_registry: Optional[ModelCapabilitiesRegistry] = None,
        simulated_models: Sequence[ModelCapabilityRecord] = (),
        tokens_per_char: float = 0.25,
    ) -> None:
        self._settings = settings
        self._caps = capabilities_registry if capabilities_registry is not None else ModelCapabilitiesRegistry()
        for m in simulated_models:
            self._caps.register(m)
        if self._caps.get(settings.provider_name, settings.model_id) is None:
            self._caps.register(
                ModelCapabilityRecord(
                    provider_id=settings.provider_name,
                    model_id=settings.model_id,
                    reported_model_id=settings.model_id,
                    reported_model_version=f"{settings.model_id}-fake",
                    lifecycle_status="stable",
                    supported_operations=("generateContent", "countTokens", "models.list", "models.get"),
                    input_token_limit=128_000,
                    output_token_limit=8_192,
                    supports_structured_outputs=True,
                    supports_token_counting=True,
                    supports_system_instruction=True,
                    supports_thinking=False,
                    verification_source="FakeAIProvider isolated test fixture",
                    verified_at=datetime.now(timezone.utc),
                    verification_status="live_verified",
                    account_availability_verified=True,
                )
            )
        self._tokens_per_char = tokens_per_char
        self._closed = False
        self._call_history: list[Dict[str, str]] = []

    @property
    def call_history(self) -> Tuple[Dict[str, str], ...]:
        return tuple(self._call_history)

    def get_provider_info(self) -> ProviderInfo:
        return ProviderInfo(
            provider_id=self._settings.provider_name,
            display_name="ISAE Fake Isolated Test Provider",
            adapter_version="1.0.0",
            transport_mechanism="in_memory_fake_zero_network",
            is_fake_test_provider=True,
        )

    def list_models(self) -> Tuple[ModelCapabilityRecord, ...]:
        return self._caps.list_for_provider(self._settings.provider_name)

    def get_model_capabilities(self, model_id: str) -> ModelCapabilityRecord:
        rec = self._caps.get(self._settings.provider_name, model_id)
        if rec is None:
            raise ProviderError(
                ProviderErrorCode.INVALID_MODEL_ID,
                f"Fake model {model_id!r} not found in isolated test registry.",
                provider_name=self._settings.provider_name,
                retryable=False,
            )
        return rec

    def check_compatibility(
        self,
        model_id: str,
        *,
        require_live_verification: bool = False,
    ) -> CompatibilityCheckResult:
        return self._caps.check_compatibility(
            self._settings.provider_name,
            model_id,
            require_live_verification=require_live_verification,
            requested_thinking_level=(
                self._settings.thinking_config.level if self._settings.thinking_config.enabled else None
            ),
        )

    def count_tokens(
        self,
        prepared: PreparedProviderRequest,
        *,
        access: AccessContext,
        approval: Optional[DataProcessingApproval] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        execution_mode: Optional[ExecutionMode] = None,
    ) -> TokenCountResult:
        cap = self.get_model_capabilities(self._settings.model_id)
        if cap.supports_token_counting is not True:
            raise ProviderError(
                ProviderErrorCode.MODEL_INCOMPATIBLE,
                f"Model {self._settings.model_id!r} does not support token counting.",
                provider_name=self._settings.provider_name,
                retryable=False,
            )
        req = prepared.gate_approved_request.provider_request
        total_chars = (
            len(req.system_instruction)
            + len(req.delimited_user_payload_json)
            + len(req.output_json_schema_json)
        )
        est = max(1, int(total_chars * self._tokens_per_char))
        limit = cap.input_token_limit
        exceeds = limit is not None and est > limit
        self._call_history.append({"op": "count_tokens", "model_id": self._settings.model_id})
        return TokenCountResult(
            provider_id=self._settings.provider_name,
            model_id=self._settings.model_id,
            estimated_local_tokens=est,
            provider_verified_input_tokens=est,
            uncounted_overhead_margin_tokens=0,
            effective_total_input_tokens=est,
            model_input_token_limit=limit,
            is_provider_verified=False,
            exceeds_context_limit=exceeds,
            replan_required=exceeds,
            response_provenance="fake_provider",
            notes=("Generated by FakeAIProvider in isolated test mode; NOT a live provider count.",),
        )

    def generate_structured(
        self,
        prepared: PreparedProviderRequest,
        *,
        access: AccessContext,
        approval: Optional[DataProcessingApproval] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        execution_mode: Optional[ExecutionMode] = None,
    ) -> ProviderGenerationResult:
        comp = self.check_compatibility(self._settings.model_id)
        if not comp.is_compatible:
            raise ProviderError(
                ProviderErrorCode.MODEL_INCOMPATIBLE,
                f"Model {self._settings.model_id!r} failed compatibility check ({', '.join(comp.blocking_reasons)}).",
                provider_name=self._settings.provider_name,
                retryable=False,
                reason_codes=comp.blocking_reasons,
            )
        req = prepared.gate_approved_request.provider_request
        payload = AIAnalysisPayload(
            claims=(),
            uncertainties_summary=(),
            missing_information=("No real scan evidence executed; FakeAIProvider test mode.",),
            analysis_limitations=("FakeAIProvider isolated response; zero AI inference executed.",),
        )
        raw_json = canonical_dumps(payload.model_dump(mode="json"))
        self._call_history.append({"op": "generate_structured", "model_id": self._settings.model_id})
        prov_resp = ProviderResponse(
            request_id=req.request_id,
            provider_name=self._settings.provider_name,
            requested_model_id=self._settings.model_id,
            actual_model_id=self._settings.model_id,
            finish_reason="STOP",
            raw_json_text=raw_json,
            token_usage=TokenUsage(prompt_tokens=10, output_tokens=5, total_tokens=15),
            latency_ms=0,
            provider_trace_id=f"fake-{req.request_id}",
        )
        return ProviderGenerationResult(
            provider_response=prov_resp,
            parsed_payload=payload,
            validation_state="unvalidated_ai_output",
            publishable=False,
            response_provenance="fake_provider",
            reported_model_version=f"{self._settings.model_id}-fake",
            attempt_count=1,
        )

    def close(self) -> None:
        self._closed = True
