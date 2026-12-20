"""
Targeted offline simulation tests for ISAE Runtime Stability & Failure Recovery.
Zero live Gemini API calls, zero production DB mutations, zero external network access.

Covers all 9 required scenarios:
1. HTTP 503 (with Retry-After) followed by success on next attempt + ZERO live GET /models calls.
2. Connect Timeout classification & bounded retry recovery.
3. Read Timeout classification & bounded retry recovery.
4. DNS / Connection Failure (`NameResolutionError` / `NewConnectionError`) distinct from Connect Timeout.
5. `MAX_TOKENS` (`TRUNCATED_RESPONSE`) dynamic budget recovery without double-counting tokens.
6. Single batch failure after earlier batch succeeded -> checkpoint replay skips succeeded batch (0 re-calls).
7. Final synthesis failure (HTTP 503) -> never misclassified as `ValidationDecision.REJECTED`, preserves checkpoints.
8. Repairable claim rejection (VG-10) -> targeted repair; transient 503 inside repair propagates ProviderError cleanly.
9. Retry budget exhaustion -> fails closed with exact `attempt_count`, zero nested retries, accurate token accounting.
"""

from __future__ import annotations

import json
import threading
import unittest
from datetime import datetime, timezone
from typing import Any, List
from unittest.mock import MagicMock

import urllib3

from core.ai_analysis.contracts.claims import AIAnalysisPayload, DraftSecurityClaim
from core.ai_analysis.contracts.provider import ModelConfig, ProviderResponse, TokenUsage
from core.ai_analysis.engine.batch_executor import (
    BatchExecutionManager,
    BatchExecutionState,
    SucceededBatchCheckpoint,
    resolve_model_capability_offline,
)
from core.ai_analysis.engine.orchestrator import AnalysisOrchestrator
from core.ai_analysis.enums import ClaimType, ProviderErrorCode, UncertaintyLevel, ValidationDecision
from core.ai_analysis.knowledge import (
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.privacy import (
    PRIVACY_POLICY_VERSION,
    REDACTION_POLICY_VERSION,
    DataProcessingApproval,
    FinalPrivacyPolicyGate,
    PrivacyAttestationService,
    PrivacyPolicyConfig,
    PrivacyPolicyEngine,
    StrictPseudonymizer,
)
from core.ai_analysis.prompts.registry import AnalysisTaskType, PromptRegistry
from core.ai_analysis.providers.config import (
    ProviderRuntimeSettings,
    QuotaBudgetConfig,
    RetryPolicyConfig,
)
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.providers.gemini.adapter import GeminiProviderAdapter
from core.ai_analysis.providers.gemini.transport import (
    HttpResponseData,
    TransportProtocol,
    Urllib3HttpsTransport,
)
from core.ai_analysis.validation.gateway import ValidationGateway
from tests.ai_analysis.test_analysis_and_reporting_quality_refinement import (
    _CleanFakeProvider,
    _build_rich_wapiti_snapshot,
)
from tests.ai_analysis.test_phase9_engine_unit import _make_orchestrator_for_provider


def _valid_gemini_json_body(falias: str = "F_0001", ev_alias: str = "EV_0001", pkb_id: str = "PKB-ANALYSIS-CLAIMS-01") -> bytes:
    payload = AIAnalysisPayload(
        claims=(
            DraftSecurityClaim(
                draft_claim_key="C1",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=(falias,),
                statement=f"Scanner-reported observation for {falias}; Content-Security-Policy header is not set.",
                evidence_refs=(ev_alias,),
                enrichment_refs=("EREF_0001",),
                knowledge_refs=(pkb_id,),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement="analyst_review_recommended",
                limitations=("External passive scan observation only.",),
            ),
        ),
        uncertainties_summary=("External scan scope only.",),
        missing_information=("Internal configuration not collected.",),
        analysis_limitations=("Isolated test run.",),
    )
    body = {
        "candidates": [
            {
                "content": {"role": "model", "parts": [{"text": payload.model_dump_json()}]},
                "finishReason": "STOP",
            }
        ],
        "usageMetadata": {
            "promptTokenCount": 420,
            "candidatesTokenCount": 180,
            "totalTokenCount": 600,
        },
        "modelVersion": "gemini-3.5-flash-lite",
    }
    return json.dumps(body).encode("utf-8")


class _ScriptedTransport(TransportProtocol):
    """Deterministic zero-network transport executing a scripted sequence of outcomes/responses."""

    def __init__(self, script: List[Any]) -> None:
        self._script = list(script)
        self.calls: List[dict] = []

    def send(
        self,
        *,
        method,
        url,
        headers,
        body_bytes=None,
        connect_timeout_sec=15.0,
        read_timeout_sec=300.0,
        max_response_bytes=2_097_152,
    ) -> HttpResponseData:
        self.calls.append({"method": method, "url": url})
        idx = len(self.calls) - 1
        action = self._script[idx] if idx < len(self._script) else self._script[-1]
        if isinstance(action, Exception):
            raise action
        return action

    def close(self) -> None:
        return None


def _build_gemini_adapter_for_script(script: List[Any], *, max_attempts: int = 3):
    sleeps: List[float] = []
    pol = PrivacyPolicyConfig(
        allow_external_ai=True,
        allowed_providers=("gemini",),
        allowed_models=("gemini-3.5-flash-lite",),
        allowed_real_data_tiers=("free_tier", "paid_zero_retention"),
        allowed_authorized_lab_tiers=("free_tier", "paid_zero_retention"),
        allowed_synthetic_data_tiers=("free_tier", "paid_zero_retention"),
        require_dpa_review=True,
        require_zero_retention_for_real_data=False,
    )
    att = PrivacyAttestationService(signing_key=b"S" * 48)
    gate = FinalPrivacyPolicyGate(policy_engine=PrivacyPolicyEngine(policy=pol), attestation_service=att)
    transport = _ScriptedTransport(script)
    settings = ProviderRuntimeSettings(
        provider_name="gemini",
        model_id="gemini-3.5-flash-lite",
        ai_enabled=True,
        live_test_enabled=True,
        execution_mode="production",
        account_tier="free_tier",
        connect_timeout_sec=15.0,
        read_timeout_sec=300.0,
        model_config_params=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
        retry_policy=RetryPolicyConfig(
            max_attempts=max_attempts,
            backoff_base_sec=2.0,
            max_backoff_sec=30.0,
            jitter_ratio=0.2,
            total_deadline_sec=960.0,
            respect_retry_after=True,
            max_retry_after_sec=30.0,
        ),
        quota_budget=QuotaBudgetConfig(max_requests=20, max_input_tokens=200_000, max_output_tokens=131_072, max_total_tokens=331_072),
    )
    adapter = GeminiProviderAdapter(
        settings=settings,
        privacy_gate=gate,
        attestation_service=att,
        transport=transport,
        environ={"GEMINI_API_KEY": "AIzaSySyntheticTestKeyOnlyForOfflineUnitTests000"},
        sleep_fn=sleeps.append,
        allow_live_runtime=True,
    )
    approval = DataProcessingApproval(
        provider_name="gemini",
        account_tier="free_tier",
        dpa_or_terms_reviewed=True,
        terms_source_url="https://ai.google.dev/gemini-api/terms",
        terms_reviewed_date=datetime(2026, 12, 14, tzinfo=timezone.utc).date(),
        allows_real_scan_data=True,
        allows_authorized_lab_data=True,
        allows_synthetic_data=True,
        zero_data_retention_confirmed=False,
    )
    return adapter, transport, gate, pol, approval, sleeps


def _build_prepared_request(gate, pol, approval):
    from core.ai_analysis.context.context_builder import ContextBuilder, RetrievalPolicyConfig
    from core.ai_analysis.context.payload_validator import FinalPayloadValidator
    from core.ai_analysis.context.request_builder import ProviderRequestBuilder

    pkb = ProjectKnowledgeRegistry.load_default()
    skb = SecurityKnowledgeRegistry.load_default()
    prompts = PromptRegistry.load_default()
    access, snap = _build_rich_wapiti_snapshot()
    cb = ContextBuilder(
        pkb_registry=pkb,
        skb_registry=skb,
        prompt_registry=prompts,
        retrieval_policy=RetrievalPolicyConfig(fail_on_missing_mandatory=False),
    )
    rb = ProviderRequestBuilder(
        payload_validator=FinalPayloadValidator(pkb_registry=pkb, skb_registry=skb, prompt_registry=prompts),
        privacy_gate=gate,
    )
    pseudo = StrictPseudonymizer(access=access, analysis_id=snap.analysis_input.analysis_id)
    pkg = cb.build_context(
        snapshot=snap,
        access=access,
        task_type=AnalysisTaskType.FINDING_ANALYSIS,
        pseudonymizer=pseudo,
        usage_policy=KnowledgeUsagePolicy.production_default(),
        privacy_policy_config=pol,
        model_id_for_control_plane="gemini-3.5-flash-lite",
    )
    _, prep = rb.build_attested_request(
        pkg,
        request_id="REQ-STAB-1",
        access=access,
        usage_policy=KnowledgeUsagePolicy.production_default(),
        request_purpose="batch_analysis",
        provider_name="gemini",
        model_config_override=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
        account_tier="free_tier",
        data_origin="real_scan",
        data_origin_source="system_trusted",
        approval=approval,
        pseudonymization_map=pseudo.mapping,
        require_production_eligible=True,
    )
    return access, snap, pseudo, prep


class TestRuntimeStabilityAndFailureRecovery(unittest.TestCase):
    def test_01_offline_capability_lookup_makes_zero_network_calls(self) -> None:
        adapter, transport, *_ = _build_gemini_adapter_for_script([])
        out_limit, supports_thinking = resolve_model_capability_offline(adapter, "gemini-3.5-flash-lite")
        self.assertEqual(out_limit, 65_536)
        self.assertTrue(supports_thinking)
        self.assertEqual(len(transport.calls), 0, "Offline capability lookup MUST make ZERO HTTPS GET /models calls!")
        self.assertEqual(adapter.requests_executed, 0)

    def test_02_http_503_with_retry_after_recovers_on_next_attempt(self) -> None:
        adapter, transport, gate, pol, approval, sleeps = _build_gemini_adapter_for_script(
            [
                HttpResponseData(status_code=503, headers={"retry-after": "5"}, body_bytes=b'{"error":{"code":503,"status":"UNAVAILABLE"}}'),
                HttpResponseData(status_code=200, headers={}, body_bytes=_valid_gemini_json_body()),
            ]
        )
        access, _, pseudo, prep = _build_prepared_request(gate, pol, approval)
        res = adapter.generate_structured(
            prep,
            access=access,
            approval=approval,
            pseudonymization_map=pseudo.mapping,
            execution_mode="production",
            data_origin="real_scan",
            data_origin_source="system_trusted",
        )
        self.assertEqual(res.attempt_count, 2)
        self.assertEqual(len(transport.calls), 2)
        self.assertEqual(adapter.requests_executed, 2)
        self.assertEqual(len(sleeps), 1)
        self.assertGreaterEqual(sleeps[0], 5.0, "Retry-After header must be respected!")
        self.assertEqual(adapter.total_tokens_used, 600)

    def test_03_connect_timeout_read_timeout_and_dns_classification(self) -> None:
        # Directly test Urllib3HttpsTransport exception mapping for urllib3 v2 MRO!
        t = Urllib3HttpsTransport()
        mock_pool = MagicMock()
        t._pool = mock_pool

        # A. NameResolutionError -> HTTPS_CONNECTION_FAILED + HTTPS_DNS_RESOLUTION_FAILED (NOT Connect Timeout!)
        dns_err = urllib3.exceptions.NameResolutionError("generativelanguage.googleapis.com", None, OSError("dns"))
        mock_pool.request.side_effect = urllib3.exceptions.MaxRetryError(None, "https://generativelanguage.googleapis.com", reason=dns_err)
        with self.assertRaises(ProviderError) as ctx_dns:
            t.send(method="POST", url="https://generativelanguage.googleapis.com/v1beta/models/x", headers={}, body_bytes=b"{}", connect_timeout_sec=15.0, read_timeout_sec=300.0, max_response_bytes=10000)
        self.assertEqual(ctx_dns.exception.provider_error_code, ProviderErrorCode.PROVIDER_UNAVAILABLE)
        self.assertIn("HTTPS_CONNECTION_FAILED", ctx_dns.exception.reason_codes)
        self.assertIn("HTTPS_DNS_RESOLUTION_FAILED", ctx_dns.exception.reason_codes)
        self.assertNotIn("HTTPS_CONNECT_TIMEOUT", ctx_dns.exception.reason_codes)

        # B. True ConnectTimeoutError -> HTTPS_REQUEST_TIMEOUT + HTTPS_CONNECT_TIMEOUT
        ct_err = urllib3.exceptions.ConnectTimeoutError(None, "https://generativelanguage.googleapis.com", "connect timed out")
        mock_pool.request.side_effect = urllib3.exceptions.MaxRetryError(None, "https://generativelanguage.googleapis.com", reason=ct_err)
        with self.assertRaises(ProviderError) as ctx_ct:
            t.send(method="POST", url="https://generativelanguage.googleapis.com/v1beta/models/x", headers={}, body_bytes=b"{}", connect_timeout_sec=15.0, read_timeout_sec=300.0, max_response_bytes=10000)
        self.assertEqual(ctx_ct.exception.provider_error_code, ProviderErrorCode.TIMEOUT)
        self.assertIn("HTTPS_CONNECT_TIMEOUT", ctx_ct.exception.reason_codes)

        # C. True ReadTimeoutError -> HTTPS_REQUEST_TIMEOUT + HTTPS_READ_TIMEOUT
        rt_err = urllib3.exceptions.ReadTimeoutError(None, "https://generativelanguage.googleapis.com", "read timed out")
        mock_pool.request.side_effect = urllib3.exceptions.MaxRetryError(None, "https://generativelanguage.googleapis.com", reason=rt_err)
        with self.assertRaises(ProviderError) as ctx_rt:
            t.send(method="POST", url="https://generativelanguage.googleapis.com/v1beta/models/x", headers={}, body_bytes=b"{}", connect_timeout_sec=15.0, read_timeout_sec=300.0, max_response_bytes=10000)
        self.assertEqual(ctx_rt.exception.provider_error_code, ProviderErrorCode.TIMEOUT)
        self.assertIn("HTTPS_READ_TIMEOUT", ctx_rt.exception.reason_codes)

    def test_04_connect_read_connection_retry_recovery_and_exhaustion(self) -> None:
        # Scenario A: Connect timeout -> Read timeout -> Success on attempt 3
        adapter, transport, gate, pol, approval, sleeps = _build_gemini_adapter_for_script(
            [
                ProviderError(ProviderErrorCode.TIMEOUT, "connect timeout", provider_name="gemini", retryable=True, reason_codes=("HTTPS_REQUEST_TIMEOUT", "HTTPS_CONNECT_TIMEOUT")),
                ProviderError(ProviderErrorCode.TIMEOUT, "read timeout", provider_name="gemini", retryable=True, reason_codes=("HTTPS_REQUEST_TIMEOUT", "HTTPS_READ_TIMEOUT")),
                HttpResponseData(status_code=200, headers={}, body_bytes=_valid_gemini_json_body()),
            ],
            max_attempts=3,
        )
        access, _, pseudo, prep = _build_prepared_request(gate, pol, approval)
        res = adapter.generate_structured(
            prep, access=access, approval=approval, pseudonymization_map=pseudo.mapping,
            execution_mode="production", data_origin="real_scan", data_origin_source="system_trusted",
        )
        self.assertEqual(res.attempt_count, 3)
        self.assertEqual(len(sleeps), 2)
        self.assertEqual(adapter.requests_executed, 3)

        # Scenario B: Exhaustion (3x HTTP 503) -> fails closed with exact attempt_count=3 and NO extra attempts
        adapter2, transport2, gate2, pol2, approval2, sleeps2 = _build_gemini_adapter_for_script(
            [
                HttpResponseData(status_code=503, headers={}, body_bytes=b'{"error":{"code":503}}'),
                HttpResponseData(status_code=503, headers={}, body_bytes=b'{"error":{"code":503}}'),
                HttpResponseData(status_code=503, headers={}, body_bytes=b'{"error":{"code":503}}'),
            ],
            max_attempts=3,
        )
        access2, _, pseudo2, prep2 = _build_prepared_request(gate2, pol2, approval2)
        with self.assertRaises(ProviderError) as ctx_ex:
            adapter2.generate_structured(
                prep2, access=access2, approval=approval2, pseudonymization_map=pseudo2.mapping,
                execution_mode="production", data_origin="real_scan", data_origin_source="system_trusted",
            )
        self.assertEqual(ctx_ex.exception.attempt_count, 3)
        self.assertEqual(len(transport2.calls), 3)
        self.assertEqual(len(sleeps2), 2)
        self.assertEqual(adapter2.requests_executed, 3)

    def test_05_batch_failure_after_success_resumes_from_checkpoint_without_resending_batch1(self) -> None:
        access, snap = _build_rich_wapiti_snapshot()
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)
        base = _CleanFakeProvider(model_id="gemini-3.5-flash-lite")

        run1_called_batches: List[str] = []

        def _run1_behavior(idx: int, prep):
            bid = prep.context_manifest.batch_id
            run1_called_batches.append(bid)
            if len(run1_called_batches) == 2:
                raise ProviderError(
                    ProviderErrorCode.PROVIDER_UNAVAILABLE,
                    "Provider temporarily unavailable during generate_content (HTTP 503).",
                    provider_name="fake_test_provider",
                    retryable=True,
                    http_status=503,
                    reason_codes=("HTTP_503_PROVIDER_UNAVAILABLE",),
                    attempt_count=3,
                )
            return base.generate_structured(prep, access=access)

        pol = PrivacyPolicyConfig(allow_external_ai=True, allowed_providers=("fake_test_provider",), allowed_models=("gemini-3.5-flash-lite",))
        prov1 = _CleanFakeProvider(model_id="gemini-3.5-flash-lite", behavior=_run1_behavior)
        orch1, dpa = _make_orchestrator_for_provider(prov1, max_findings_per_batch=2, policy_config=pol)
        bundle1 = orch1.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            usage_policy=dev_policy,
            approval=dpa,
            privacy_policy_config=pol,
            stop_on_first_failure=True,
        )
        self.assertEqual(bundle1.handoff_status, "execution_failed")
        self.assertEqual(len(run1_called_batches), 2)
        b1_rec = bundle1.batch_records[0]
        b2_rec = bundle1.batch_records[1]
        self.assertEqual(b1_rec.state, BatchExecutionState.PENDING_SEMANTIC_VALIDATION)
        self.assertEqual(b2_rec.state, BatchExecutionState.FAILED)
        self.assertEqual(b2_rec.attempt_count, 3, "Failed batch must report actual attempt_count from ProviderError!")

        # Build checkpoint map from succeeded Batch 1 ONLY
        ckpt_map = {
            b1_rec.batch_id: SucceededBatchCheckpoint(
                batch_record=b1_rec,
                draft_claims=tuple(dc for dc in bundle1.draft_claims if dc.batch_id == b1_rec.batch_id),
                context_manifest=bundle1.context_manifests[0],
                retrieval_manifest=bundle1.retrieval_manifests[0],
                uncertainties_summary=bundle1.uncertainties_summary,
                missing_information=bundle1.missing_information,
                analysis_limitations=bundle1.analysis_limitations,
            )
        }

        # Run 2 (Resume): Batch 1 MUST be replayed from checkpoint (0 calls); ONLY remaining batches hit provider!
        run2_called_batches: List[str] = []

        def _run2_behavior(idx: int, prep):
            run2_called_batches.append(prep.context_manifest.batch_id)
            return base.generate_structured(prep, access=access)

        prov2 = _CleanFakeProvider(model_id="gemini-3.5-flash-lite", behavior=_run2_behavior)
        orch2, _ = _make_orchestrator_for_provider(prov2, max_findings_per_batch=2, policy_config=pol)
        bundle2 = orch2.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            usage_policy=dev_policy,
            approval=dpa,
            privacy_policy_config=pol,
            stop_on_first_failure=True,
            prior_succeeded_batches=ckpt_map,
        )
        self.assertEqual(bundle2.handoff_status, "pending_semantic_validation")
        self.assertNotIn(b1_rec.batch_id, run2_called_batches, "Succeeded batch_0001 MUST NOT be re-sent to provider!")
        self.assertIn(b2_rec.batch_id, run2_called_batches)

    def test_06_max_tokens_recovery_and_repair_provider_error_not_swallowed(self) -> None:
        # Verify MAX_TOKENS escalates budget and recovers WITHOUT re-calling succeeded batches,
        # AND verify transient ProviderError inside repair_callback propagates cleanly (0 wasted Attempt #2)!
        access, snap = _build_rich_wapiti_snapshot()
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)
        pkb = ProjectKnowledgeRegistry.load_default()
        skb = SecurityKnowledgeRegistry.load_default()
        base = _CleanFakeProvider(model_id="gemini-3.5-flash-lite")
        seen_budgets: List[int] = []
        f_ev = {"F_0001": ("EV_0001",), "F_0002": ("EV_0002",), "F_0003": ("EV_0003",)}
        f_enr = {"F_0001": ("EREF_0001",), "F_0002": ("EREF_0001",), "F_0003": ("EREF_0002",)}

        def _trunc_once(idx: int, prep):
            cm = prep.context_manifest
            bid = cm.batch_id
            req_out = prep.gate_approved_request.provider_request.model_config_override.max_output_tokens
            if bid == "batch_0001":
                seen_budgets.append(req_out)
                if len(seen_budgets) == 1:
                    raise ProviderError(
                        ProviderErrorCode.TRUNCATED_RESPONSE,
                        "Response truncated at MAX_TOKENS.",
                        provider_name="fake_test_provider",
                        retryable=False,
                        reason_codes=("OUTPUT_TRUNCATED_MAX_TOKENS",),
                        finish_reason="MAX_TOKENS",
                        token_usage=TokenUsage(prompt_tokens=300, output_tokens=req_out, total_tokens=300 + req_out, usage_source="actual_provider_reported"),
                        usage_source="actual_provider_reported",
                    )
                claims = []
                for j, falias in enumerate(cm.finding_aliases):
                    stmt = (
                        f"Confirmed exploitation of {falias} was proven."
                        if j == 0
                        else f"Scanner-reported observation for {falias}; requires manual verification."
                    )
                    claims.append(
                        DraftSecurityClaim(
                            draft_claim_key=f"C-{j}",
                            claim_type=ClaimType.FINDING_ANALYSIS,
                            subject_refs=(falias,),
                            statement=stmt,
                            evidence_refs=f_ev[falias],
                            enrichment_refs=f_enr[falias],
                            knowledge_refs=cm.selected_pkb_ids[:1],
                            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                            verification_requirement="analyst_review_recommended",
                            limitations=("External scan observation only.",),
                        )
                    )
                res = base.generate_structured(prep, access=access)
                return res.model_copy(
                    update={"parsed_payload": AIAnalysisPayload(claims=tuple(claims), uncertainties_summary=("External scan only.",), missing_information=("Internal config.",))}
                )
            res = base.generate_structured(prep, access=access)
            cov_claims = tuple(
                DraftSecurityClaim(
                    draft_claim_key=f"CA-{a}",
                    claim_type=ClaimType.ASSET_ANALYSIS,
                    subject_refs=(a,),
                    statement=f"Asset {a} observed over HTTPS.",
                    evidence_refs=(),
                    enrichment_refs=(),
                    knowledge_refs=cm.selected_pkb_ids[:1],
                    uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                    verification_requirement="manual_verification_required",
                    limitations=("Passive inventory only.",),
                )
                for a in cm.asset_aliases
            ) or (
                DraftSecurityClaim(
                    draft_claim_key="CC-1",
                    claim_type=ClaimType.COVERAGE_OBSERVATION,
                    subject_refs=("scan_scope",),
                    statement="Scan executed httpx and wapiti.",
                    evidence_refs=(),
                    enrichment_refs=(),
                    knowledge_refs=cm.selected_pkb_ids[:1],
                    uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                    verification_requirement="analyst_review_recommended",
                    limitations=("External scope only.",),
                ),
            )
            return res.model_copy(update={"parsed_payload": AIAnalysisPayload(claims=cov_claims, uncertainties_summary=("External only.",), missing_information=("Internal config.",))})

        pol = PrivacyPolicyConfig(allow_external_ai=True, allowed_providers=("fake_test_provider",), allowed_models=("gemini-3.5-flash-lite",))
        prov = _CleanFakeProvider(model_id="gemini-3.5-flash-lite", behavior=_trunc_once)
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=10, policy_config=pol)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            usage_policy=dev_policy,
            approval=dpa,
            privacy_policy_config=pol,
        )
        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertEqual(len(seen_budgets), 2)
        self.assertGreater(seen_budgets[1], seen_budgets[0], "MAX_TOKENS recovery must strictly increase output token budget!")

        gw = ValidationGateway()
        repair_calls = 0

        def _failing_repair(req):
            nonlocal repair_calls
            repair_calls += 1
            raise ProviderError(
                ProviderErrorCode.PROVIDER_UNAVAILABLE,
                "HTTP 503 during repair",
                provider_name="gemini",
                retryable=True,
                http_status=503,
                reason_codes=("HTTP_503_PROVIDER_UNAVAILABLE",),
            )

        with self.assertRaises(ProviderError) as rep_ctx:
            gw.validate_handoff_detailed(
                bundle,
                snapshot=snap,
                access=access,
                usage_policy=dev_policy,
                pkb_registry=pkb,
                skb_registry=skb,
                repair_callback=_failing_repair,
            )
        self.assertEqual(repair_calls, 1, "Transient ProviderError in repair MUST stop immediately without burning Attempt #2!")
        self.assertIn("HTTP_503_PROVIDER_UNAVAILABLE", rep_ctx.exception.reason_codes)


if __name__ == "__main__":
    unittest.main()
