"""
Provider Request Builder & Offline Fake Provider Harness (Phase 7 — Sections 15 & 18).

Strict Phase 7 boundaries:
- `ProviderRequestBuilder` enforces:
    BuiltContextPackage -> FinalPayloadValidator -> Phase 4 FinalPrivacyPolicyGate -> PreparedProviderRequest
  with ZERO bypass, ZERO parallel privacy gate, and strict separation between
  `execution_environment="production"` and `execution_environment="isolated_dev_test"`.
- `FakeProviderHarness` is STRICTLY a local offline test harness (`TEST_ONLY_NON_AI_HARNESS = True`)
  used ONLY to verify attestation enforcement, tamper detection, replay protection, and
  production-vs-dev separation. It performs ZERO AI inference, ZERO network calls, and ZERO
  local LLM loading.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Literal, Optional, Tuple

from core.ai_analysis.contracts.base import CONTRACT_VERSION
from core.ai_analysis.contracts.provider import (
    ModelConfig,
    ProviderRequest,
    ProviderResponse,
    TokenUsage,
)
from core.ai_analysis.exceptions import RequestBuildError
from core.ai_analysis.knowledge import KnowledgeUsagePolicy
from core.ai_analysis.privacy import (
    PRIVACY_POLICY_VERSION,
    REDACTION_POLICY_VERSION,
    DataProcessingApproval,
    FinalPrivacyPolicyGate,
    GateDecision,
    GateEvaluationInput,
    PrivacyAttestationService,
    PseudonymizationMap,
    compute_outbound_request_digest,
)
from core.ai_analysis.privacy.policy import AccountTier, DataOrigin, TaskPurpose
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import canonical_dumps
from core.ai_analysis.context.context_builder import BuiltContextPackage
from core.ai_analysis.context.contracts import PreparedProviderRequest
from core.ai_analysis.context.payload_validator import FinalPayloadValidator


class ProviderRequestBuilder:
    """
    Model-independent builder producing attested `PreparedProviderRequest` objects
    strictly via `FinalPayloadValidator` + Phase 4 `FinalPrivacyPolicyGate`.
    """

    def __init__(
        self,
        *,
        payload_validator: FinalPayloadValidator,
        privacy_gate: FinalPrivacyPolicyGate,
    ) -> None:
        self._validator = payload_validator
        self._gate = privacy_gate

    def build_attested_request(
        self,
        package: BuiltContextPackage,
        *,
        request_id: str,
        access: AccessContext,
        usage_policy: KnowledgeUsagePolicy,
        request_purpose: TaskPurpose,
        provider_name: str,
        model_config_override: ModelConfig,
        account_tier: AccountTier,
        data_origin: DataOrigin,
        data_origin_source: Literal["system_trusted", "untrusted_caller"] = "system_trusted",
        approval: Optional[DataProcessingApproval] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        privacy_policy_version: str = PRIVACY_POLICY_VERSION,
        redaction_policy_version: str = REDACTION_POLICY_VERSION,
        max_attestation_uses: int = 1,
        additional_forbidden_values: Tuple[str, ...] = (),
        require_production_eligible: bool = False,
        raise_on_privacy_block: bool = False,
        now: Optional[datetime] = None,
    ) -> Tuple[GateDecision, Optional[PreparedProviderRequest]]:
        """
        Validates `package`, enforces dev-vs-production eligibility, evaluates Phase 4
        `FinalPrivacyPolicyGate`, and returns `(GateDecision, Optional[PreparedProviderRequest])`.
        """
        # 1. Pre-Privacy-Gate structural, referential, schema, budget & KB governance validation
        val_res = self._validator.assert_valid(package, usage_policy=usage_policy, access=access)

        # 2. Enforce strict Production vs Isolated Dev/Test classification
        is_prod_policy = usage_policy.mode == "production_trusted"
        if is_prod_policy:
            execution_environment: Literal["production", "isolated_dev_test"] = "production"
            is_production_eligible = True
        else:
            execution_environment = "isolated_dev_test"
            is_production_eligible = False

        if require_production_eligible and not is_production_eligible:
            raise RequestBuildError(
                "Cannot build a production-eligible ProviderRequest from an isolated_dev_test context or policy.",
                reason_codes=("DEV_TEST_CONTEXT_FORBIDDEN_IN_PRODUCTION",),
            )

        # 3. Canonicalize allowlisted ExternalAnalysisPayload and submit COMPLETE bundle to FinalPrivacyPolicyGate
        outbound_json = canonical_dumps(package.envelope.external_payload.model_dump(mode="json"))
        gate_input = GateEvaluationInput(
            request_id=request_id,
            access=access,
            analysis_id=package.context_manifest.analysis_id,
            request_purpose=request_purpose,
            provider_name=provider_name,
            model_config_override=model_config_override,
            account_tier=account_tier,
            data_origin=data_origin,
            data_origin_source=data_origin_source,
            system_instruction=package.envelope.system_instruction,
            outbound_payload_json=outbound_json,
            output_json_schema_json=package.envelope.output_json_schema_json,
            privacy_policy_version=privacy_policy_version,
            redaction_policy_version=redaction_policy_version,
            approval=approval,
            max_attestation_uses=max_attestation_uses,
            additional_forbidden_values=additional_forbidden_values,
        )

        decision, approved = self._gate.evaluate_and_attest(
            gate_input,
            pseudonymization_map=pseudonymization_map,
            raise_on_block=raise_on_privacy_block,
            now=now,
        )
        if decision.decision != "APPROVED" or approved is None:
            return decision, None

        prepared = PreparedProviderRequest(
            execution_environment=execution_environment,
            request_purpose=request_purpose,
            gate_approved_request=approved,
            context_manifest=package.context_manifest,
            retrieval_manifest=package.retrieval_manifest,
            is_production_eligible=is_production_eligible,
            prepared_at=now if now is not None else datetime.now(timezone.utc),
        )
        return decision, prepared


class FakeProviderHarness:
    """
    Offline Contract-Testing Harness (Phase 7 — Section 18).

    STRICTLY FOR LOCAL AUTOMATED TESTS:
    - Performs ZERO AI inference and ZERO network I/O.
    - Enforces HMAC-SHA-256 `PrivacyAttestationService.verify(...)` on live request fields
      so post-approval mutation, forged tokens, wrong model/purpose/tenant, expiration, and
      replay attacks are deterministically rejected.
    - When `harness_mode="production_simulator"`, strictly rejects any `PreparedProviderRequest`
      marked `isolated_dev_test` or `is_production_eligible=False`.
    """

    TEST_ONLY_NON_AI_HARNESS: bool = True

    def __init__(
        self,
        *,
        attestation_service: PrivacyAttestationService,
        harness_mode: Literal["isolated_test", "production_simulator"] = "isolated_test",
        provider_name: str = "gemini",
        simulated_actual_model_id: Optional[str] = None,
    ) -> None:
        self._attestation = attestation_service
        self._harness_mode = harness_mode
        self._provider_name = provider_name
        self._simulated_actual_model_id = simulated_actual_model_id
        self._accepted_request_ids: List[str] = []

    @property
    def accepted_request_ids(self) -> Tuple[str, ...]:
        return tuple(self._accepted_request_ids)

    def submit_prepared_request(
        self,
        prepared: PreparedProviderRequest,
        *,
        access: AccessContext,
        expected_purpose: TaskPurpose,
        expected_model_config: Optional[ModelConfig] = None,
        now: Optional[datetime] = None,
    ) -> ProviderResponse:
        """Submits a `PreparedProviderRequest` while enforcing production-vs-dev separation and attestation."""
        if self._harness_mode == "production_simulator":
            if not prepared.is_production_eligible or prepared.execution_environment != "production":
                raise RequestBuildError(
                    "Production simulator rejected an isolated_dev_test PreparedProviderRequest.",
                    reason_codes=("DEV_TEST_REQUEST_FORBIDDEN_IN_PRODUCTION",),
                )
        approved = prepared.gate_approved_request
        return self.submit_provider_request(
            approved.provider_request,
            access=access,
            analysis_id=prepared.context_manifest.analysis_id,
            provider_name=approved.provider_name,
            expected_purpose=expected_purpose,
            privacy_policy_version=approved.privacy_policy_version,
            redaction_policy_version=approved.redaction_policy_version,
            expected_model_config=expected_model_config,
            now=now,
        )

    def submit_provider_request(
        self,
        provider_request: ProviderRequest,
        *,
        access: AccessContext,
        analysis_id: str,
        provider_name: str,
        expected_purpose: TaskPurpose,
        privacy_policy_version: str = PRIVACY_POLICY_VERSION,
        redaction_policy_version: str = REDACTION_POLICY_VERSION,
        expected_model_config: Optional[ModelConfig] = None,
        now: Optional[datetime] = None,
    ) -> ProviderResponse:
        """
        Verifies live payload digest + HMAC Privacy Attestation (consuming 1 use) and returns
        a deterministic structural stub `ProviderResponse` (ZERO AI inference, ZERO network).
        """
        if provider_name != self._provider_name:
            raise RequestBuildError(
                f"Provider mismatch: harness configured for {self._provider_name!r}, got {provider_name!r}.",
                reason_codes=("PROVIDER_NAME_MISMATCH",),
            )

        live_digest = compute_outbound_request_digest(
            system_instruction=provider_request.system_instruction,
            delimited_user_payload_json=provider_request.delimited_user_payload_json,
            output_json_schema_json=provider_request.output_json_schema_json,
        )
        effective_model_cfg = (
            expected_model_config
            if expected_model_config is not None
            else provider_request.model_config_override
        )
        # Re-verify HMAC signature, digest, tenant/scan/analysis scope, model, params, purpose, TTL, and max_uses
        self._attestation.verify(
            token=provider_request.privacy_gate_attestation_token,
            access=access,
            analysis_id=analysis_id,
            payload_sha256=live_digest,
            provider_name=provider_name,
            model_config=effective_model_cfg,
            contract_version=CONTRACT_VERSION,
            privacy_policy_version=privacy_policy_version,
            redaction_policy_version=redaction_policy_version,
            request_purpose=expected_purpose,
            consume_use=True,
            now=now if now is not None else datetime.now(timezone.utc),
        )

        self._accepted_request_ids.append(provider_request.request_id)
        requested_model = provider_request.model_config_override.model_id
        actual_model = self._simulated_actual_model_id or requested_model

        stub_json = canonical_dumps(
            {
                "claims": [],
                "executive_summary_draft": "OFFLINE_CONTRACT_TEST_STUB_NO_AI_INFERENCE",
                "analysis_limitations": [
                    "Generated by Phase 7 offline FakeProviderHarness; zero AI model invoked."
                ],
                "follow_up_verification_checklist": [],
            }
        )
        return ProviderResponse(
            request_id=provider_request.request_id,
            provider_name=self._provider_name,
            requested_model_id=requested_model,
            actual_model_id=actual_model,
            finish_reason="STOP",
            raw_json_text=stub_json,
            token_usage=TokenUsage(
                prompt_tokens=0,
                output_tokens=0,
                total_tokens=0,
                estimated_before_call=None,
            ),
            latency_ms=0,
            provider_trace_id=f"fake-offline-{provider_request.request_id}",
        )
