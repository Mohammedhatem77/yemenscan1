"""
Gemini Official Token Counter & Conservative Budget Integration (Phase 8 — Section 19).

Design guarantees:
- Combines Phase 7 local conservative heuristic (`TokenBudgetManager`) with official Gemini
  v1beta `POST /v1beta/models/{model}:countTokens` executed STRICTLY through `GeminiTransportBoundary`
  + `FinalPrivacyPolicyGate` (never calling external `countTokens` before privacy approval!).
- Adds a conservative overhead margin for any request components not guaranteed to be included
  by `countTokens` (such as response JSON schema or thinking config overhead).
- NEVER silently truncates findings, evidence, or mandatory knowledge when over limit;
  returns `TokenCountResult(exceeds_context_limit=True, replan_required=True)`.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Optional

from core.ai_analysis.context.contracts import PreparedProviderRequest, TokenBudgetConfig
from core.ai_analysis.context.token_budget import TokenBudgetManager
from core.ai_analysis.contracts.base import strict_json_loads
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.exceptions import CanonicalSerializationError
from core.ai_analysis.privacy.gate import WireGateEvaluationInput
from core.ai_analysis.privacy.mapping import PseudonymizationMap
from core.ai_analysis.privacy.policy import DataProcessingApproval
from core.ai_analysis.providers.base import ResponseProvenance, TokenCountResult
from core.ai_analysis.providers.capabilities import ModelCapabilityRecord
from core.ai_analysis.providers.config import ExecutionMode, ProviderRuntimeSettings
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.providers.gemini.request_mapper import GeminiRequestMapper
from core.ai_analysis.providers.gemini.transport import GeminiTransportBoundary
from core.ai_analysis.repositories import AccessContext


class GeminiTokenCounter:
    """Privacy-gated official Gemini token counter with conservative uncounted-overhead margin."""

    def __init__(
        self,
        *,
        request_mapper: GeminiRequestMapper,
        transport_boundary: GeminiTransportBoundary,
        local_budget_manager: Optional[TokenBudgetManager] = None,
        uncounted_overhead_margin_tokens: int = 512,
    ) -> None:
        self._mapper = request_mapper
        self._transport = transport_boundary
        self._local_budget = (
            local_budget_manager if local_budget_manager is not None else TokenBudgetManager(TokenBudgetConfig())
        )
        self._margin = max(0, int(uncounted_overhead_margin_tokens))

    def estimate_local_tokens(self, prepared: PreparedProviderRequest) -> int:
        req = prepared.gate_approved_request.provider_request
        return (
            self._local_budget.estimate_text_tokens(req.system_instruction)
            + self._local_budget.estimate_text_tokens(req.delimited_user_payload_json)
            + self._local_budget.estimate_text_tokens(req.output_json_schema_json)
        )

    def count_tokens_via_api(
        self,
        *,
        prepared: PreparedProviderRequest,
        settings: ProviderRuntimeSettings,
        access: AccessContext,
        api_key: str,
        capability: Optional[ModelCapabilityRecord] = None,
        approval: Optional[DataProcessingApproval] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        execution_mode: ExecutionMode = "external_synthetic_test",
        data_origin: str = "synthetic_test",
        data_origin_source: str = "system_trusted",
        response_provenance: ResponseProvenance = "actual_gemini",
        now: Optional[datetime] = None,
    ) -> TokenCountResult:
        """
        Maps the request for `countTokens`, enforces `FinalPrivacyPolicyGate` on the final wire JSON,
        calls Gemini `countTokens`, and compares effective total input against model limits.
        """
        if capability is not None and capability.supports_token_counting is not True:
            raise ProviderError(
                ProviderErrorCode.MODEL_INCOMPATIBLE,
                f"Model {settings.model_id!r} does not support official countTokens.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("TOKEN_COUNTING_UNSUPPORTED",),
            )

        local_est = self.estimate_local_tokens(prepared)
        mapped = self._mapper.map_count_tokens(prepared, settings=settings, capability=capability)
        req = prepared.gate_approved_request.provider_request

        wire_input = WireGateEvaluationInput(
            request_id=f"{req.request_id}-count",
            access=access,
            analysis_id=prepared.context_manifest.analysis_id,
            request_purpose="synthetic_model_verification" if execution_mode == "external_synthetic_test" else prepared.request_purpose,
            request_operation="count_tokens",
            execution_environment=execution_mode,
            knowledge_usage_mode=prepared.context_manifest.usage_mode,
            provider_name="gemini",
            endpoint_url=mapped.endpoint_url,
            model_config_override=req.model_config_override,
            account_tier=settings.account_tier,
            data_origin=data_origin,  # type: ignore[arg-type]
            data_origin_source=data_origin_source,  # type: ignore[arg-type]
            wire_body_json=mapped.wire_body_json,
            privacy_policy_version=settings.privacy_policy_version,
            redaction_policy_version=settings.redaction_policy_version,
            approval=approval,
            max_attestation_uses=1,
        )

        _, http_resp = self._transport.evaluate_and_send_content_request(
            wire_input=wire_input,
            api_key=api_key,
            pseudonymization_map=pseudonymization_map,
            now=now,
        )

        provider_count = self._parse_count_tokens_body(http_resp.body_bytes)
        effective_total = provider_count + self._margin
        limit = capability.input_token_limit if capability is not None else None
        output_reserve = req.model_config_override.max_output_tokens
        exceeds = limit is not None and (effective_total > limit)

        notes = [
            f"Includes conservative +{self._margin} token margin for uncounted protocol/schema/thinking overhead.",
            f"Requested max_output_tokens={output_reserve}.",
        ]
        if exceeds:
            notes.append(
                f"Effective input tokens ({effective_total}) exceed model input limit ({limit}); batch replanning required."
            )

        return TokenCountResult(
            provider_id="gemini",
            model_id=req.model_config_override.model_id,
            estimated_local_tokens=local_est,
            provider_verified_input_tokens=provider_count,
            uncounted_overhead_margin_tokens=self._margin,
            effective_total_input_tokens=effective_total,
            model_input_token_limit=limit,
            is_provider_verified=True,
            exceeds_context_limit=exceeds,
            replan_required=exceeds,
            response_provenance=response_provenance,
            notes=tuple(notes),
        )

    @staticmethod
    def _parse_count_tokens_body(body_bytes: bytes) -> int:
        if not body_bytes or not body_bytes.strip():
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini countTokens returned an empty response body.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("EMPTY_COUNT_TOKENS_RESPONSE",),
            )
        try:
            obj = strict_json_loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, CanonicalSerializationError) as exc:
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                f"Gemini countTokens response is invalid JSON ({type(exc).__name__}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MALFORMED_COUNT_TOKENS_JSON",),
            ) from exc
        if not isinstance(obj, Mapping):
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini countTokens response root must be a JSON object.",
                provider_name="gemini",
                retryable=False,
            )
        total = obj.get("totalTokens")
        if isinstance(total, bool) or not isinstance(total, int) or total < 0:
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini countTokens response is missing a valid non-negative integer 'totalTokens'.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MISSING_TOTAL_TOKENS",),
            )
        return total
