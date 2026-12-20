"""
Targeted unit & mock tests for ISAE Dynamic Output Token Budget Management,
actual MAX_TOKENS token accounting, and bounded MAX_TOKENS recovery + dynamic batch splitting.
Zero external network calls.
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from core.ai_analysis.context.context_builder import ContextBuilder
from core.ai_analysis.context.contracts import PreparedProviderRequest, RetrievalPolicyConfig
from core.ai_analysis.context.payload_validator import FinalPayloadValidator
from core.ai_analysis.context.request_builder import ProviderRequestBuilder
from core.ai_analysis.context.token_budget import (
    DEFAULT_DYNAMIC_OUTPUT_TOKEN_BASELINE,
    compute_dynamic_output_token_budget,
)
from core.ai_analysis.contracts.provider import ModelConfig, TokenUsage
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.knowledge import (
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.privacy import (
    DataProcessingApproval,
    FinalPrivacyPolicyGate,
    PrivacyAttestationService,
    PrivacyPolicyConfig,
    PrivacyPolicyEngine,
    StrictPseudonymizer,
)
from core.ai_analysis.prompts.registry import AnalysisTaskType, PromptRegistry
from core.ai_analysis.providers.base import ProviderGenerationResult
from core.ai_analysis.providers.capabilities import ModelCapabilityRecord
from core.ai_analysis.providers.config import ProviderRuntimeSettings, QuotaBudgetConfig
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.providers.gemini.adapter import GeminiProviderAdapter
from core.ai_analysis.providers.gemini.response_parser import GeminiResponseParser
from core.ai_analysis.providers.gemini.transport import HttpResponseData, TransportProtocol
from tests.ai_analysis.test_phase9_engine_unit import (
    ConfigurableFakeProvider,
    _make_orchestrator_for_provider,
    build_custom_synthetic_snapshot,
)


class _MockSingleResponseTransport(TransportProtocol):
    def __init__(self, payload_dict: Dict[str, object]) -> None:
        self._body = json.dumps(payload_dict).encode("utf-8")
        self.calls = 0

    def send(
        self,
        *,
        method: str,
        url: str,
        headers,
        body_bytes=None,
        connect_timeout_sec=5.0,
        read_timeout_sec=60.0,
        max_response_bytes=10_485_760,
    ) -> HttpResponseData:
        self.calls += 1
        return HttpResponseData(status_code=200, headers={}, body_bytes=self._body)

    def close(self) -> None:
        return None


def _make_thinking_capability(model_id: str = "gemini-3.5-flash-lite") -> ModelCapabilityRecord:
    return ModelCapabilityRecord(
        provider_id="fake_gemini_test",
        model_id=model_id,
        reported_model_id=model_id,
        reported_model_version=f"{model_id}-mock",
        lifecycle_status="stable",
        supported_operations=("generateContent", "countTokens"),
        input_token_limit=1_048_576,
        output_token_limit=65_536,
        supports_structured_outputs=True,
        supports_token_counting=True,
        supports_system_instruction=True,
        supports_thinking=True,
        supported_thinking_levels=("LOW", "MEDIUM", "HIGH"),
        verification_source="Unit test scripted mock capability",
        verified_at=datetime.now(timezone.utc),
        verification_status="live_verified",
        account_availability_verified=True,
    )


class TestDynamicOutputBudgetAndMaxTokensRecovery(unittest.TestCase):
    def test_dynamic_output_budget_scales_proportionally_and_respects_model_limit(self) -> None:
        # Small coverage batch -> uses 16384 baseline, NOT blindly forcing 65536
        small = compute_dynamic_output_token_budget(
            task_type=AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT,
            findings_count=0,
            assets_count=0,
            stage_count=1,
            obligations_count=1,
            base_output_tokens=DEFAULT_DYNAMIC_OUTPUT_TOKEN_BASELINE,
            model_output_token_limit=65_536,
            supports_thinking=True,
        )
        self.assertEqual(small.requested_output_tokens, 16_384)
        self.assertLess(small.requested_output_tokens, 65_536)

        # Medium/large finding batch (6 findings, 2 assets, 6 evidence, 14 units)
        medium = compute_dynamic_output_token_budget(
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            findings_count=6,
            assets_count=2,
            evidence_count=6,
            obligations_count=14,
            base_output_tokens=DEFAULT_DYNAMIC_OUTPUT_TOKEN_BASELINE,
            model_output_token_limit=65_536,
            supports_thinking=True,
        )
        self.assertGreater(medium.requested_output_tokens, 16_384)
        self.assertLess(medium.requested_output_tokens, 65_536)
        self.assertGreater(medium.thinking_headroom_tokens, 0)

        # Escalation steps strictly increase until capped by model limit
        esc1 = compute_dynamic_output_token_budget(
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            findings_count=6,
            assets_count=2,
            evidence_count=6,
            obligations_count=14,
            base_output_tokens=DEFAULT_DYNAMIC_OUTPUT_TOKEN_BASELINE,
            model_output_token_limit=65_536,
            supports_thinking=True,
            escalation_step=1,
        )
        esc2 = compute_dynamic_output_token_budget(
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            findings_count=6,
            assets_count=2,
            evidence_count=6,
            obligations_count=14,
            base_output_tokens=DEFAULT_DYNAMIC_OUTPUT_TOKEN_BASELINE,
            model_output_token_limit=65_536,
            supports_thinking=True,
            escalation_step=2,
        )
        self.assertGreater(esc1.requested_output_tokens, medium.requested_output_tokens)
        self.assertGreater(esc2.requested_output_tokens, esc1.requested_output_tokens)
        self.assertLessEqual(esc2.requested_output_tokens, 65_536)

        # Model with lower cap (8192) is strictly respected
        capped = compute_dynamic_output_token_budget(
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            findings_count=8,
            assets_count=4,
            evidence_count=8,
            obligations_count=20,
            base_output_tokens=16_384,
            model_output_token_limit=8_192,
            supports_thinking=False,
        )
        self.assertEqual(capped.requested_output_tokens, 8_192)
        self.assertTrue(capped.capped_by_model_limit)

    def test_response_parser_rejects_truncated_json_and_preserves_actual_usage_metadata(self) -> None:
        parser = GeminiResponseParser()
        truncated_envelope = {
            "modelVersion": "gemini-3.5-flash-lite",
            "candidates": [
                {
                    "finishReason": "MAX_TOKENS",
                    "content": {
                        "role": "model",
                        "parts": [{"text": '{"claims": [{"claim_type": "finding_analysis", "statement": "cut off'}],
                    },
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 4200,
                "candidatesTokenCount": 1900,
                "thoughtsTokenCount": 2196,
                "totalTokenCount": 8296,
            },
        }
        with self.assertRaises(ProviderError) as exc_info:
            parser.parse_generate_content_response(
                body_bytes=json.dumps(truncated_envelope).encode("utf-8"),
                request_id="req-trunc-1",
                requested_model_id="gemini-3.5-flash-lite",
                latency_ms=450,
            )
        err = exc_info.exception
        self.assertEqual(err.provider_error_code, ProviderErrorCode.TRUNCATED_RESPONSE)
        self.assertIn("OUTPUT_TRUNCATED_MAX_TOKENS", err.reason_codes)
        self.assertEqual(err.finish_reason, "MAX_TOKENS")
        self.assertEqual(err.reported_model_version, "gemini-3.5-flash-lite")
        self.assertEqual(err.usage_source, "actual_provider_reported")
        self.assertIsNotNone(err.token_usage)
        self.assertEqual(err.token_usage.prompt_tokens, 4200)
        self.assertEqual(err.token_usage.output_tokens, 1900)
        self.assertEqual(err.token_usage.thinking_tokens, 2196)
        self.assertEqual(err.token_usage.total_tokens, 8296)
        self.assertEqual(err.thinking_tokens, 2196)

        # Missing usageMetadata must be tagged 'unknown' (never fabricated!)
        no_usage_envelope = {
            "candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": '{"claims": ['}]}}],
        }
        with self.assertRaises(ProviderError) as exc_info2:
            parser.parse_generate_content_response(
                body_bytes=json.dumps(no_usage_envelope).encode("utf-8"),
                request_id="req-trunc-2",
                requested_model_id="gemini-3.5-flash-lite",
                latency_ms=100,
            )
        self.assertEqual(exc_info2.exception.usage_source, "unknown")
        self.assertEqual(exc_info2.exception.token_usage.usage_source, "unknown")

    def test_gemini_adapter_records_max_tokens_usage_once_without_double_counting(self) -> None:
        pkb = ProjectKnowledgeRegistry.load_default()
        skb = SecurityKnowledgeRegistry.load_default()
        prompts = PromptRegistry.load_default()
        attest = PrivacyAttestationService(signing_key=b"test-signing-key-max-tokens-32bytes!!")
        pol = PrivacyPolicyConfig(
            allow_external_ai=True,
            allowed_providers=("gemini",),
            allowed_models=("gemini-3.5-flash-lite",),
        )
        gate = FinalPrivacyPolicyGate(policy_engine=PrivacyPolicyEngine(policy=pol), attestation_service=attest)
        approval = DataProcessingApproval(
            provider_name="gemini",
            account_tier="paid_zero_retention",
            dpa_or_terms_reviewed=True,
            terms_source_url="https://ai.google.dev/gemini-api/terms",
            terms_reviewed_date="2026-12-14",
            zero_data_retention_confirmed=True,
            allows_real_scan_data=True,
            allows_synthetic_data=True,
        )

        truncated_body = {
            "modelVersion": "gemini-3.5-flash-lite",
            "candidates": [
                {
                    "finishReason": "MAX_TOKENS",
                    "content": {"role": "model", "parts": [{"text": '{"claims": [{"broken'}]},
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 3100,
                "candidatesTokenCount": 1400,
                "thoughtsTokenCount": 1500,
                "totalTokenCount": 6000,
            },
        }
        transport = _MockSingleResponseTransport(truncated_body)
        settings = ProviderRuntimeSettings(
            provider_name="gemini",
            model_id="gemini-3.5-flash-lite",
            ai_enabled=True,
            live_test_enabled=True,
            execution_mode="external_synthetic_test",
            account_tier="paid_zero_retention",
            model_config_params=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            quota_budget=QuotaBudgetConfig(max_requests=10, max_output_tokens=100_000, max_total_tokens=200_000),
        )
        adapter = GeminiProviderAdapter(
            settings=settings,
            privacy_gate=gate,
            attestation_service=attest,
            transport=transport,
            environ={"GEMINI_API_KEY": "test-dummy-key-value-never-sent"},
        )

        access, snap = build_custom_synthetic_snapshot(num_findings=1, num_assets=1, analysis_id="ANL-ADPT-001")
        ctx_builder = ContextBuilder(
            pkb_registry=pkb,
            skb_registry=skb,
            prompt_registry=prompts,
            retrieval_policy=RetrievalPolicyConfig(fail_on_missing_mandatory=False),
        )
        req_builder = ProviderRequestBuilder(
            payload_validator=FinalPayloadValidator(pkb_registry=pkb, skb_registry=skb, prompt_registry=prompts),
            privacy_gate=gate,
        )
        pseudo = StrictPseudonymizer(access=access, analysis_id=snap.analysis_input.analysis_id)
        pkg = ctx_builder.build_context(
            snapshot=snap,
            access=access,
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            pseudonymizer=pseudo,
            usage_policy=KnowledgeUsagePolicy.production_default(),
            privacy_policy_config=pol,
            model_id_for_control_plane="gemini-3.5-flash-lite",
        )
        dec, prepared = req_builder.build_attested_request(
            pkg,
            request_id="req-adapter-trunc-1",
            access=access,
            usage_policy=KnowledgeUsagePolicy.production_default(),
            request_purpose="synthetic_model_verification",
            provider_name="gemini",
            model_config_override=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            account_tier="paid_zero_retention",
            data_origin="synthetic_test",
            data_origin_source="system_trusted",
            approval=approval,
            pseudonymization_map=pseudo.mapping,
            require_production_eligible=False,
        )
        self.assertEqual(dec.decision, "APPROVED")
        self.assertIsNotNone(prepared)

        with self.assertRaises(ProviderError) as exc_info:
            adapter.generate_structured(
                prepared,
                access=access,
                approval=approval,
                pseudonymization_map=pseudo.mapping,
                execution_mode="external_synthetic_test",
                data_origin="synthetic_test",
                enforce_token_limit_precheck=False,
            )
        self.assertEqual(exc_info.exception.provider_error_code, ProviderErrorCode.TRUNCATED_RESPONSE)
        self.assertEqual(transport.calls, 1)
        self.assertEqual(adapter.input_tokens_used, 3100)
        self.assertEqual(adapter.output_tokens_used, 1400)
        self.assertEqual(adapter.thinking_tokens_used, 1500)
        self.assertEqual(adapter.total_tokens_used, 6000)

    def test_max_tokens_recovers_via_budget_escalation_without_rerunning_succeeded_batches(self) -> None:
        access, snap = build_custom_synthetic_snapshot(num_findings=4, num_assets=2, analysis_id="ANL-ESC-001")
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)
        call_log: List[Dict[str, object]] = []
        base_delegate = ConfigurableFakeProvider(model_id="gemini-3.5-flash-lite")

        def _behavior(idx: int, prep: PreparedProviderRequest) -> ProviderGenerationResult:
            req = prep.gate_approved_request.provider_request
            bid = prep.context_manifest.batch_id
            max_out = req.model_config_override.max_output_tokens
            call_log.append(
                {
                    "batch_id": bid,
                    "max_output_tokens": max_out,
                    "attestation_token": req.privacy_gate_attestation_token,
                }
            )
            if bid == "batch_0002" and max_out <= 20_000:
                tu = TokenUsage(
                    prompt_tokens=1000,
                    output_tokens=600,
                    thinking_tokens=400,
                    total_tokens=2000,
                    usage_source="actual_provider_reported",
                )
                raise ProviderError(
                    ProviderErrorCode.TRUNCATED_RESPONSE,
                    "Simulated MAX_TOKENS on batch_0002",
                    provider_name="fake_gemini_test",
                    retryable=False,
                    reason_codes=("OUTPUT_TRUNCATED_MAX_TOKENS",),
                    token_usage=tu,
                    thinking_tokens=400,
                    finish_reason="MAX_TOKENS",
                    usage_source="actual_provider_reported",
                )
            return base_delegate.generate_structured(prep, access=access)

        prov = ConfigurableFakeProvider(model_id="gemini-3.5-flash-lite", behavior=_behavior)
        prov._cap = _make_thinking_capability("gemini-3.5-flash-lite")
        pol = PrivacyPolicyConfig(
            allow_external_ai=True,
            allowed_providers=("fake_gemini_test",),
            allowed_models=("gemini-3.5-flash-lite",),
        )
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=2, policy_config=pol)

        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            usage_policy=dev_policy,
            approval=dpa,
            privacy_policy_config=pol,
        )

        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertTrue(bundle.engine_coverage.all_batches_structurally_received)

        b1_calls = [c for c in call_log if c["batch_id"] == "batch_0001"]
        b2_calls = [c for c in call_log if c["batch_id"] == "batch_0002"]
        self.assertEqual(len(b1_calls), 1, "Succeeded batch_0001 must NEVER be re-executed!")
        self.assertEqual(len(b2_calls), 2, "Truncated batch_0002 must recover on escalated attempt 2!")
        self.assertGreater(int(b2_calls[1]["max_output_tokens"]), int(b2_calls[0]["max_output_tokens"]))
        self.assertNotEqual(
            b2_calls[1]["attestation_token"],
            b2_calls[0]["attestation_token"],
            "Each recovery attempt must mint a fresh PrivacyAttestation!",
        )

        # Single-count cumulative token accounting on batch_0002 (2000 truncated + 180 succeeded = 2180)
        b2_rec = next(r for r in bundle.batch_records if r.batch_id == "batch_0002")
        self.assertEqual(b2_rec.attempt_count, 2)
        self.assertEqual(b2_rec.total_tokens, 2180)
        self.assertEqual(b2_rec.thinking_tokens, 400)

    def test_max_tokens_dynamically_splits_affected_batch_preserving_full_coverage(self) -> None:
        access, snap = build_custom_synthetic_snapshot(num_findings=4, num_assets=2, analysis_id="ANL-SPLIT-001")
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)
        call_log: List[Dict[str, object]] = []
        base_delegate = ConfigurableFakeProvider(model_id="gemini-3.5-flash-lite")

        def _behavior(idx: int, prep: PreparedProviderRequest) -> ProviderGenerationResult:
            req = prep.gate_approved_request.provider_request
            n_findings = len(prep.context_manifest.finding_aliases)
            call_log.append(
                {
                    "batch_id": prep.context_manifest.batch_id,
                    "findings": n_findings,
                    "max_output_tokens": req.model_config_override.max_output_tokens,
                    "attestation_token": req.privacy_gate_attestation_token,
                }
            )
            if n_findings > 2:
                tu = TokenUsage(
                    prompt_tokens=1000,
                    output_tokens=600,
                    thinking_tokens=400,
                    total_tokens=2000,
                    usage_source="actual_provider_reported",
                )
                raise ProviderError(
                    ProviderErrorCode.TRUNCATED_RESPONSE,
                    "Simulated persistent MAX_TOKENS for >2 findings",
                    provider_name="fake_gemini_test",
                    retryable=False,
                    reason_codes=("OUTPUT_TRUNCATED_MAX_TOKENS",),
                    token_usage=tu,
                    thinking_tokens=400,
                    finish_reason="MAX_TOKENS",
                    usage_source="actual_provider_reported",
                )
            return base_delegate.generate_structured(prep, access=access)

        prov = ConfigurableFakeProvider(model_id="gemini-3.5-flash-lite", behavior=_behavior)
        prov._cap = _make_thinking_capability("gemini-3.5-flash-lite")
        pol = PrivacyPolicyConfig(
            allow_external_ai=True,
            allowed_providers=("fake_gemini_test",),
            allowed_models=("gemini-3.5-flash-lite",),
        )
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=4, policy_config=pol)

        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            usage_policy=dev_policy,
            approval=dpa,
            privacy_policy_config=pol,
        )

        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertTrue(bundle.engine_coverage.all_batches_structurally_received)
        self.assertEqual(bundle.engine_coverage.duplicate_unit_keys, ())
        self.assertEqual(bundle.engine_coverage.unexpected_unit_keys, ())

        # Split child batches exist in effective BatchPlan and SynthesisPlanContract
        batch_ids = [b.batch_id for b in bundle.batch_plan.batches]
        self.assertIn("batch_0001_s1a", batch_ids)
        self.assertIn("batch_0001_s1b", batch_ids)
        self.assertNotIn("batch_0001", batch_ids)
        self.assertEqual(tuple(batch_ids), bundle.batch_plan.synthesis_plan.required_prerequisite_batch_ids)

        child_a = next(b for b in bundle.batch_plan.batches if b.batch_id == "batch_0001_s1a")
        child_b = next(b for b in bundle.batch_plan.batches if b.batch_id == "batch_0001_s1b")
        self.assertTrue(set(child_a.finding_ids).isdisjoint(set(child_b.finding_ids)))
        self.assertEqual(
            set(child_a.finding_ids) | set(child_b.finding_ids),
            {"find-0001", "find-0002", "find-0003", "find-0004"},
        )
        self.assertTrue(set(child_a.owned_unit_keys).isdisjoint(set(child_b.owned_unit_keys)))

        # Every attempt minted a unique PrivacyAttestation token
        tokens = [c["attestation_token"] for c in call_log]
        self.assertEqual(len(tokens), len(set(tokens)))

    def test_unsplittable_max_tokens_fails_closed_honestly(self) -> None:
        access, snap = build_custom_synthetic_snapshot(num_findings=1, num_assets=1, analysis_id="ANL-FAIL-001")
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)
        call_log: List[Dict[str, object]] = []

        def _always_truncate(idx: int, prep: PreparedProviderRequest) -> ProviderGenerationResult:
            req = prep.gate_approved_request.provider_request
            call_log.append({"max_output_tokens": req.model_config_override.max_output_tokens})
            tu = TokenUsage(
                prompt_tokens=1000,
                output_tokens=600,
                thinking_tokens=400,
                total_tokens=2000,
                usage_source="actual_provider_reported",
            )
            raise ProviderError(
                ProviderErrorCode.TRUNCATED_RESPONSE,
                "Persistent MAX_TOKENS on single-finding batch",
                provider_name="fake_gemini_test",
                retryable=False,
                reason_codes=("OUTPUT_TRUNCATED_MAX_TOKENS",),
                token_usage=tu,
                thinking_tokens=400,
                finish_reason="MAX_TOKENS",
                usage_source="actual_provider_reported",
            )

        prov = ConfigurableFakeProvider(model_id="gemini-3.5-flash-lite", behavior=_always_truncate)
        prov._cap = _make_thinking_capability("gemini-3.5-flash-lite")
        pol = PrivacyPolicyConfig(
            allow_external_ai=True,
            allowed_providers=("fake_gemini_test",),
            allowed_models=("gemini-3.5-flash-lite",),
        )
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=1, policy_config=pol)

        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            usage_policy=dev_policy,
            approval=dpa,
            privacy_policy_config=pol,
            stop_on_first_failure=True,
        )

        self.assertEqual(bundle.handoff_status, "execution_failed")
        self.assertFalse(bundle.publishable)
        failed_rec = bundle.batch_records[0]
        self.assertEqual(failed_rec.error_code, ProviderErrorCode.TRUNCATED_RESPONSE)
        self.assertEqual(failed_rec.finish_reason, "MAX_TOKENS")
        self.assertIn("OUTPUT_TRUNCATED_MAX_TOKENS", failed_rec.reason_codes)
        self.assertEqual(failed_rec.attempt_count, 3)  # initial + 2 bounded escalations
        self.assertEqual(failed_rec.total_tokens, 6000)  # 3 * 2000 actual truncated tokens recorded!
        budgets = [int(c["max_output_tokens"]) for c in call_log]
        self.assertEqual(budgets, sorted(set(budgets)))
        self.assertEqual(len(budgets), 3)


if __name__ == "__main__":
    unittest.main()
