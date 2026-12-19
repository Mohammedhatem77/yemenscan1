"""
Phase 8 Isolated Unit & Architecture Tests — Model-Independent Provider Core (Groups A, B, G, K, L, N)
and Preliminary Phase 7 Verification (Sections 2.1 & 2.2).

Zero live network calls, zero real API keys, zero modification of live PKB/SKB.
"""

from __future__ import annotations

import ast
import json
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from typing import List

from pydantic import ValidationError

from core.ai_analysis import (
    CONTRACT_VERSION,
    PHASE_8_PRODUCTION_MODE_BLOCKED,
    PRIVACY_POLICY_VERSION,
    REDACTION_POLICY_VERSION,
    AccessContext,
    AnalysisOutput,
    AnalysisTaskType,
    BatchPlanner,
    BatchPlanningError,
    ContextBuilder,
    DataProcessingApproval,
    ExternalAnalysisPayload,
    FakeAIProvider,
    FinalPayloadValidator,
    FinalPrivacyPolicyGate,
    GeminiProviderAdapter,
    GeminiSchemaMapper,
    HumanSignoffStatus,
    KnowledgeUsagePolicy,
    ModelCapabilitiesRegistry,
    ModelCapabilityRecord,
    ModelConfig,
    PrivacyAttestationService,
    PrivacyPolicyConfig,
    PrivacyPolicyEngine,
    ProjectKnowledgeRegistry,
    PromptRegistry,
    ProviderError,
    ProviderErrorCode,
    ProviderRegistry,
    ProviderRuntimeSettings,
    QuotaBudgetConfig,
    ReviewedSyntheticFixture,
    SecurityKnowledgeRegistry,
    StrictPseudonymizer,
    ThinkingConfigSpec,
    build_documented_gemini_3_8_flash_baseline,
    create_default_provider_registry,
    get_reviewed_synthetic_fixture,
    list_reviewed_synthetic_fixture_ids,
    resolve_api_key_from_env,
)
from tests.ai_analysis.test_phase7_context_rag import (
    _build_synthetic_bundle,
    _make_approved_dpa,
    _make_privacy_components,
)


# ---------------------------------------------------------------------------
# Section 2.1 & 2.2: Preliminary Verification Tests
# ---------------------------------------------------------------------------


class TestSection2_PreliminaryPayloadAndBatchVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pkb = ProjectKnowledgeRegistry.load_default()
        cls.skb = SecurityKnowledgeRegistry.load_default()
        cls.prompts = PromptRegistry.load_default()
        cls.dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)

    def test_2_1_full_external_payload_valid_and_dangling_or_contradictory_records_rejected(self) -> None:
        access, bundle = _build_synthetic_bundle(pkb=self.pkb, skb=self.skb, num_findings=2, include_cvss_v4_and_v3=True)
        p = StrictPseudonymizer(access=access, analysis_id=bundle.analysis_input.analysis_id)
        pkg = ContextBuilder(pkb_registry=self.pkb, skb_registry=self.skb, prompt_registry=self.prompts).build_context(
            snapshot=bundle.snapshot,
            access=access,
            pseudonymizer=p,
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            usage_policy=self.dev_policy,
        )
        val = FinalPayloadValidator(pkb_registry=self.pkb, skb_registry=self.skb, prompt_registry=self.prompts)
        self.assertTrue(val.validate(pkg, usage_policy=self.dev_policy, access=access).valid)

        full_dict = pkg.envelope.external_payload.model_dump(mode="json")
        # Confirm ALL referenced records are present in the live payload
        self.assertEqual([a["asset_alias"] for a in full_dict["assets"]], ["A_0001", "A_0002"])
        self.assertEqual([e["evidence_alias"] for e in full_dict["evidence"]], ["EV_0001", "EV_0002"])
        self.assertEqual([r["enrichment_ref_alias"] for r in full_dict["enrichment_references"]], ["EREF_0001"])

        # 1. Missing asset A_0002 -> rejected
        bad_asset = json.loads(json.dumps(full_dict))
        bad_asset["assets"] = bad_asset["assets"][:1]
        with self.assertRaises(ValidationError):
            ExternalAnalysisPayload.model_validate(bad_asset)

        # 2. Dangling evidence alias -> rejected
        bad_ev = json.loads(json.dumps(full_dict))
        bad_ev["evidence"] = bad_ev["evidence"][:1]
        with self.assertRaises(ValidationError):
            ExternalAnalysisPayload.model_validate(bad_ev)

        # 3. Missing enrichment reference -> rejected
        bad_eref = json.loads(json.dumps(full_dict))
        bad_eref["enrichment_references"] = []
        with self.assertRaises(ValidationError):
            ExternalAnalysisPayload.model_validate(bad_eref)

        # 4. Contradictory statistics -> rejected
        bad_stats = json.loads(json.dumps(full_dict))
        bad_stats["computed_statistics"]["vulnerability_count"] = 99
        with self.assertRaises(ValidationError):
            ExternalAnalysisPayload.model_validate(bad_stats)

    def test_2_2_content_based_batch_sizing_short_large_and_oversized_single_finding(self) -> None:
        # 1. Short-evidence findings pack dynamically by bytes/tokens without rigid 10-finding ceiling
        _, b_short = _build_synthetic_bundle(
            pkb=self.pkb, skb=self.skb, num_findings=24, include_enrichment=False
        )
        plan_short = BatchPlanner(
            max_findings_per_batch=None,
            max_serialized_payload_bytes=60_000,
            shared_knowledge_bytes_overhead=30_000,
        ).plan(b_short.analysis_input)
        self.assertGreater(len(plan_short.batches[0].finding_ids), 10)
        self.assertEqual(sum(len(b.finding_ids) for b in plan_short.batches), 24)

        # 2. Large-evidence findings split earlier strictly based on UTF-8 content bytes (never exceeding 65,536!)
        large_ev = "HTTP/1.1 500 Internal Server Error " + ("X" * 1700)
        _, b_large_ev = _build_synthetic_bundle(
            pkb=self.pkb,
            skb=self.skb,
            num_findings=12,
            include_enrichment=True,
            malicious_evidence_text=large_ev,
        )
        plan_tight = BatchPlanner(
            max_findings_per_batch=None,
            max_serialized_payload_bytes=48_000,
            shared_knowledge_bytes_overhead=38_000,
        ).plan(b_large_ev.analysis_input)
        self.assertGreater(len(plan_tight.batches), 1)
        self.assertEqual(sum(len(b.finding_ids) for b in plan_tight.batches), 12)

        # 3. Single finding exceeding byte budget NEVER silently omitted: raises fail-closed when configured,
        #    or emits explicit planning_limitations while keeping the finding planned!
        oversized_planner_strict = BatchPlanner(
            max_serialized_payload_bytes=40_000,
            shared_knowledge_bytes_overhead=38_500,
            fail_on_oversized_finding=True,
        )
        with self.assertRaises(BatchPlanningError):
            oversized_planner_strict.plan(b_large_ev.analysis_input)

        oversized_planner_warn = BatchPlanner(
            max_serialized_payload_bytes=40_000,
            shared_knowledge_bytes_overhead=38_500,
            fail_on_oversized_finding=False,
        )
        warn_plan = oversized_planner_warn.plan(b_large_ev.analysis_input)
        self.assertEqual(sum(len(b.finding_ids) for b in warn_plan.batches), 12)
        self.assertTrue(any("exceeds per-batch redaction inspection budget" in lim for lim in warn_plan.planning_limitations))


# ---------------------------------------------------------------------------
# Group A: Configuration
# ---------------------------------------------------------------------------


class TestGroupA_Configuration(unittest.TestCase):
    def test_a1_defaults_disabled_env_loading_and_reject_invalid_configs(self) -> None:
        # Safe defaults: AI & live test BOTH disabled by default!
        default_cfg = ProviderRuntimeSettings.from_environment(environ={})
        self.assertEqual(default_cfg.provider_name, "gemini")
        self.assertEqual(default_cfg.model_id, "gemini-3.8-flash")
        self.assertFalse(default_cfg.ai_enabled)
        self.assertFalse(default_cfg.live_test_enabled)
        self.assertEqual(default_cfg.account_tier, "unverified")
        self.assertEqual(default_cfg.allow_silent_model_fallback, False)

        # Missing API key raises API_KEY_MISSING without leaking anything
        with self.assertRaises(ProviderError) as ctx:
            resolve_api_key_from_env("GEMINI_API_KEY", environ={})
        self.assertEqual(ctx.exception.provider_error_code, ProviderErrorCode.API_KEY_MISSING)

        # Unsupported thinking level 'MINIMAL' rejected by ThinkingConfigSpec!
        with self.assertRaises(ValidationError):
            ThinkingConfigSpec(enabled=True, level="MINIMAL")  # type: ignore[arg-type]

        # Non-HTTPS endpoint rejected
        with self.assertRaises(ValidationError):
            ProviderRuntimeSettings(endpoint_base_url="http://generativelanguage.googleapis.com")

        # Untrusted control_plane_source rejected
        with self.assertRaises(ValidationError):
            ProviderRuntimeSettings(control_plane_source="user_input")  # type: ignore[arg-type]

        # ProviderRegistry rejects unknown provider, disabled provider, and unauthorized endpoint host
        reg = create_default_provider_registry()
        _, _, att, gate = _make_privacy_components()
        with self.assertRaises(ProviderError) as ctx_disabled:
            reg.create_provider(default_cfg, privacy_gate=gate, attestation_service=att)
        self.assertEqual(ctx_disabled.exception.provider_error_code, ProviderErrorCode.PROVIDER_NOT_CONFIGURED)

        unknown_cfg = ProviderRuntimeSettings(provider_name="unknown_llm", ai_enabled=True)
        with self.assertRaises(ProviderError) as ctx_unk:
            reg.create_provider(unknown_cfg, privacy_gate=gate, attestation_service=att)
        self.assertEqual(ctx_unk.exception.provider_error_code, ProviderErrorCode.PROVIDER_NOT_CONFIGURED)

        evil_host_cfg = ProviderRuntimeSettings(
            provider_name="gemini",
            ai_enabled=True,
            endpoint_base_url="https://evil.example.test",
        )
        with self.assertRaises(ProviderError) as ctx_evil:
            reg.create_provider(evil_host_cfg, privacy_gate=gate, attestation_service=att)
        self.assertEqual(ctx_evil.exception.provider_error_code, ProviderErrorCode.CONFIGURATION_ERROR)


# ---------------------------------------------------------------------------
# Group B: Model Discovery & Capabilities
# ---------------------------------------------------------------------------


class TestGroupB_ModelDiscoveryAndCapabilities(unittest.TestCase):
    def test_b1_documented_vs_live_incompatible_deprecated_and_reported_mismatch(self) -> None:
        reg = ModelCapabilitiesRegistry.with_documented_defaults()
        base = build_documented_gemini_3_8_flash_baseline()
        self.assertEqual(base.verification_status, "officially_documented")
        self.assertFalse(base.account_availability_verified)

        # Requiring live verification on documented-only record MUST fail closed!
        res_live_req = reg.check_compatibility("gemini", "gemini-3.8-flash", require_live_verification=True)
        self.assertFalse(res_live_req.is_compatible)
        self.assertIn("MODEL_NOT_LIVE_VERIFIED_FOR_ACCOUNT", res_live_req.blocking_reasons)
        self.assertFalse(res_live_req.silent_fallback_applied)

        # Register deprecated & partial-capability models
        now = datetime.now(timezone.utc)
        reg.register(
            ModelCapabilityRecord(
                provider_id="gemini",
                model_id="gemini-1.5-pro",
                lifecycle_status="deprecated",
                input_token_limit=1_000_000,
                output_token_limit=8_192,
                supports_structured_outputs=True,
                supports_token_counting=True,
                supports_system_instruction=True,
                verification_source="synthetic_test_source",
                verified_at=now,
                verification_status="live_verified",
                account_availability_verified=True,
            )
        )
        reg.register(
            ModelCapabilityRecord(
                provider_id="gemini",
                model_id="gemini-no-struct",
                lifecycle_status="stable",
                input_token_limit=32_000,
                output_token_limit=4_096,
                supports_structured_outputs=False,
                supports_token_counting=False,
                supports_system_instruction=True,
                verification_source="synthetic_test_source",
                verified_at=now,
                verification_status="live_verified",
                account_availability_verified=True,
            )
        )

        # Deprecated rejected, zero silent fallback, lists compatible alternatives
        dep = reg.check_compatibility("gemini", "gemini-1.5-pro")
        self.assertFalse(dep.is_compatible)
        self.assertIn("MODEL_DEPRECATED", dep.blocking_reasons)
        self.assertIn("gemini-3.8-flash", dep.available_compatible_alternatives)

        # Missing structured output & token counting rejected
        no_st = reg.check_compatibility("gemini", "gemini-no-struct")
        self.assertFalse(no_st.is_compatible)
        self.assertIn("STRUCTURED_OUTPUTS_NOT_SUPPORTED", no_st.blocking_reasons)
        self.assertIn("TOKEN_COUNTING_NOT_SUPPORTED", no_st.blocking_reasons)

        # Unknown model rejected
        unk = reg.check_compatibility("gemini", "gemini-does-not-exist")
        self.assertFalse(unk.is_compatible)
        self.assertIn("MODEL_NOT_REGISTERED_OR_NOT_AVAILABLE", unk.blocking_reasons)

        # Reported model completely different from requested -> ProviderError (zero silent attribution!)
        with self.assertRaises(ProviderError) as ctx_mm:
            ModelCapabilitiesRegistry.assert_reported_model_consistent(
                provider_id="gemini",
                requested_model_id="gemini-3.8-flash",
                reported_model_id="gemini-2.0-flash",
            )
        self.assertEqual(ctx_mm.exception.provider_error_code, ProviderErrorCode.MODEL_INCOMPATIBLE)


# ---------------------------------------------------------------------------
# Group G: Schema Compatibility
# ---------------------------------------------------------------------------


class TestGroupG_SchemaCompatibility(unittest.TestCase):
    def test_g1_isae_payload_maps_cleanly_and_forbidden_or_unsupported_schemas_rejected(self) -> None:
        mapper = GeminiSchemaMapper()
        mapped, report = mapper.map_default_isae_model_schema()
        self.assertEqual(mapped["type"], "object")
        self.assertIn("claims", mapped["properties"])
        self.assertNotIn("$defs", mapped)
        self.assertNotIn("$ref", report.mapped_schema_json)
        self.assertGreater(report.refs_inlined_count, 0)
        self.assertGreater(report.nullable_unions_normalized_count, 0)

        # AnalysisOutput (containing system-exclusive fields like publishable, content_hash) MUST be rejected!
        with self.assertRaises(ProviderError) as ctx_sys:
            mapper.map_schema_dict(AnalysisOutput.model_json_schema())
        self.assertEqual(ctx_sys.exception.provider_error_code, ProviderErrorCode.STRUCTURED_OUTPUT_INVALID)
        self.assertIn("SYSTEM_EXCLUSIVE_FIELD_IN_SCHEMA", ctx_sys.exception.reason_codes)

        # Unsupported combinator 'oneOf' rejected fail-closed
        with self.assertRaises(ProviderError):
            mapper.map_schema_dict({"type": "object", "oneOf": [{"type": "string"}, {"type": "integer"}]})

        # Cyclic $ref rejected fail-closed
        cyclic = {
            "type": "object",
            "$defs": {"Node": {"type": "object", "properties": {"next": {"$ref": "#/$defs/Node"}}}},
            "properties": {"root": {"$ref": "#/$defs/Node"}},
        }
        with self.assertRaises(ProviderError) as ctx_cyc:
            mapper.map_schema_dict(cyclic)
        self.assertIn("CYCLIC_SCHEMA_REF", ctx_cyc.exception.reason_codes)


# ---------------------------------------------------------------------------
# Group K: Quotas & Usage
# ---------------------------------------------------------------------------


class TestGroupK_QuotasAndUsage(unittest.TestCase):
    def test_k1_request_and_token_budgets_enforced_fail_closed_no_auto_billing(self) -> None:
        q = QuotaBudgetConfig(max_requests=2, max_input_tokens=1_000, max_output_tokens=500, max_total_tokens=1_500)
        self.assertTrue(q.billing_auto_activation_forbidden)
        self.assertIn("NOT an official billing invoice", q.cost_estimation_disclaimer)

        from core.ai_analysis.providers.gemini.adapter import _AdapterUsageTracker

        tracker = _AdapterUsageTracker(
            max_requests=2, max_input_tokens=1_000, max_output_tokens=500, max_total_tokens=1_500
        )
        tracker.reserve_request_slot(estimated_input_tokens=400)
        tracker.record_tokens(input_tokens=400, output_tokens=100, total_tokens=500)
        tracker.reserve_request_slot(estimated_input_tokens=400)
        # 3rd request exceeds max_requests=2
        with self.assertRaises(ProviderError) as ctx:
            tracker.reserve_request_slot(estimated_input_tokens=10)
        self.assertEqual(ctx.exception.provider_error_code, ProviderErrorCode.BUDGET_EXCEEDED)

        # Token budget exhaustion blocks subsequent calls
        tracker.record_tokens(input_tokens=700, output_tokens=450, total_tokens=1_150)
        with self.assertRaises(ProviderError) as ctx_t:
            tracker.assert_token_budget_remaining()
        self.assertEqual(ctx_t.exception.provider_error_code, ProviderErrorCode.BUDGET_EXCEEDED)


# ---------------------------------------------------------------------------
# Group L: Governance & Environment Isolation
# ---------------------------------------------------------------------------


class TestGroupL_GovernanceAndEnvironmentIsolation(unittest.TestCase):
    def test_l1_production_blocked_and_synthetic_fixtures_strictly_controlled(self) -> None:
        self.assertTrue(PHASE_8_PRODUCTION_MODE_BLOCKED)
        # Live SKB remains strictly 0/55 human-signed-off!
        skb = SecurityKnowledgeRegistry.load_default()
        self.assertEqual(
            sum(
                1
                for i in skb.filter_items(include_all_loaded=True)
                if i.human_signoff_status == HumanSignoffStatus.HUMAN_SIGNED_OFF
            ),
            0,
        )

        # Reviewed synthetic fixtures are fixed & non-sensitive; unknown fixture IDs rejected
        self.assertIn("SYNTH-COMPAT-001", list_reviewed_synthetic_fixture_ids())
        fix = get_reviewed_synthetic_fixture("SYNTH-COMPAT-001")
        self.assertFalse(fix.contains_real_scan_data)
        self.assertFalse(fix.contains_unapproved_skb)
        with self.assertRaises(ProviderError):
            get_reviewed_synthetic_fixture("ARBITRARY-CALLER-FIXTURE")

        # GeminiProviderAdapter blocks production mode and isolated_dev_test live mode
        _, _, att, gate = _make_privacy_components()
        settings = ProviderRuntimeSettings(
            provider_name="gemini",
            model_id="gemini-3.8-flash",
            ai_enabled=True,
            live_test_enabled=False,
            account_tier="paid_zero_retention",
        )
        adapter = GeminiProviderAdapter(
            settings=settings,
            privacy_gate=gate,
            attestation_service=att,
            environ={"GEMINI_API_KEY": "synthetic-unit-test-key-not-real"},
        )
        with self.assertRaises(ProviderError) as ctx_prod:
            adapter._assert_execution_mode_allowed("production")
        self.assertIn("PRODUCTION_BLOCKED_IN_PHASE_8", ctx_prod.exception.reason_codes)

        with self.assertRaises(ProviderError) as ctx_dev:
            adapter._assert_execution_mode_allowed("isolated_dev_test")
        self.assertIn("ISOLATED_DEV_MODE_FORBIDDEN_FOR_LIVE_CALL", ctx_dev.exception.reason_codes)

        with self.assertRaises(ProviderError) as ctx_live_off:
            adapter._assert_execution_mode_allowed("external_synthetic_test")
        self.assertIn("LIVE_TEST_NOT_ENABLED", ctx_live_off.exception.reason_codes)


# ---------------------------------------------------------------------------
# Group N: Model Independence & Static Dependency Audit
# ---------------------------------------------------------------------------


class TestGroupN_ModelIndependence(unittest.TestCase):
    def test_n1_ast_audit_core_provider_layer_isolated_from_sdk_db_crypto_and_local_llm(self) -> None:
        prov_root = Path(__file__).resolve().parents[2] / "core" / "ai_analysis" / "providers"
        py_files = sorted(prov_root.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 10)

        always_forbidden = {
            "google",
            "google_genai",
            "genai",
            "generativeai",
            "sqlalchemy",
            "psycopg2",
            "asyncpg",
            "redis",
            "celery",
            "fastapi",
            "starlette",
            "ollama",
            "llama_cpp",
            "torch",
            "transformers",
            "chromadb",
            "faiss",
            "cryptography",
            "Crypto",
            "nacl",
            "subprocess",
        }
        http_clients = {"urllib3", "requests", "httpx", "aiohttp"}
        transport_file = (prov_root / "gemini" / "transport.py").resolve()

        violations: List[str] = []
        for p in py_files:
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            for node in ast.walk(tree):
                names: List[str] = []
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for top in names:
                    if top in always_forbidden:
                        violations.append(f"{p.name}: forbidden import {top}")
                    if top in http_clients and p.resolve() != transport_file:
                        violations.append(f"{p.name}: HTTP client {top} outside transport.py")
        self.assertEqual(violations, [], f"Provider architecture boundary violations: {violations}")

    def test_n2_switch_between_two_synthetic_models_via_config_without_changing_kb_or_context(self) -> None:
        pkb = ProjectKnowledgeRegistry.load_default()
        skb = SecurityKnowledgeRegistry.load_default()
        prompts = PromptRegistry.load_default()
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)

        access, bundle = _build_synthetic_bundle(pkb=pkb, skb=skb, num_findings=2)
        p = StrictPseudonymizer(access=access, analysis_id=bundle.analysis_input.analysis_id)
        pkg = ContextBuilder(pkb_registry=pkb, skb_registry=skb, prompt_registry=prompts).build_context(
            snapshot=bundle.snapshot,
            access=access,
            pseudonymizer=p,
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            usage_policy=dev_policy,
        )
        val = FinalPayloadValidator(pkb_registry=pkb, skb_registry=skb, prompt_registry=prompts)
        _, _, att, gate = _make_privacy_components()
        from core.ai_analysis import ProviderRequestBuilder

        req_builder = ProviderRequestBuilder(payload_validator=val, privacy_gate=gate)
        reg = create_default_provider_registry()

        for model_id in ("gemini-3.8-flash", "gemini-4-carbon"):
            dec, prepared = req_builder.build_attested_request(
                pkg,
                request_id=f"REQ-SWITCH-{model_id}",
                access=access,
                usage_policy=dev_policy,
                request_purpose="batch_analysis",
                provider_name="gemini",
                model_config_override=ModelConfig(model_id=model_id),
                account_tier="paid_zero_retention",
                data_origin="synthetic_test",
                approval=_make_approved_dpa(),
                pseudonymization_map=p.mapping,
            )
            self.assertEqual(dec.decision, "APPROVED")
            assert prepared is not None

            fake_settings = ProviderRuntimeSettings(
                provider_name="fake",
                model_id=model_id,
                ai_enabled=True,
                model_config_params=ModelConfig(model_id=model_id),
            )
            fake_prov = reg.create_provider(fake_settings)
            tc = fake_prov.count_tokens(prepared, access=access)
            self.assertEqual(tc.model_id, model_id)
            gen = fake_prov.generate_structured(prepared, access=access)
            self.assertEqual(gen.provider_response.requested_model_id, model_id)
            self.assertEqual(gen.validation_state, "unvalidated_ai_output")
            self.assertFalse(gen.publishable)
            fake_prov.close()


if __name__ == "__main__":
    unittest.main()
