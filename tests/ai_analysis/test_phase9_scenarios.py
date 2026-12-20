"""
Phase 9 Integrated End-to-End Scenarios (Section 24 — All 10 Required Local Scenarios).

Uses zero-network `ConfigurableFakeProvider(AIProviderInterface)` strictly for isolated
orchestration verification. Never calls Gemini API and never claims Fake Provider outputs
prove real Gemini analytical quality.
"""

from __future__ import annotations

import unittest
from typing import Tuple

from core.ai_analysis import (
    AnalysisTaskType,
    BatchExecutionState,
    BatchPlanner,
    CoverageStatus,
    ExecutionStatus,
    KnowledgeUsagePolicy,
    ModelConfig,
    ProviderError,
    ProviderErrorCode,
    ToolExecutionSummary,
    ValidationDecision,
)
from tests.ai_analysis.test_phase9_engine_unit import (
    ConfigurableFakeProvider,
    _make_orchestrator_for_provider,
    build_custom_synthetic_snapshot,
)


class TestPhase9IntegratedScenarios(unittest.TestCase):
    def _dev_policy(self) -> KnowledgeUsagePolicy:
        return KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)

    def test_scenario_01_sequential_scan_multi_assets_and_findings(self) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-01-SEQ",
            analysis_id="AN-SCEN-01",
            scan_mode="sequential",
            num_findings=8,
            num_assets=4,
            source_tool="nuclei",
            include_evidence=True,
            include_enrichment=True,
        )
        prov = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=4)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=self._dev_policy(),
            approval=dpa,
        )
        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertEqual(bundle.execution_metadata.status, ExecutionStatus.VALIDATING)
        self.assertGreaterEqual(len(bundle.batch_records), 2)
        covered_fids = [fid for br in bundle.batch_records for fid in br.finding_ids]
        self.assertEqual(len(covered_fids), 8)
        self.assertGreaterEqual(len(bundle.draft_claims), 2)
        self.assertFalse(bundle.publishable)

    def test_scenario_02_independent_nuclei_with_verified_synthetic_references(self) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-02-NUCLEI",
            analysis_id="AN-SCEN-02",
            scan_mode="independent",
            num_findings=3,
            num_assets=1,
            source_tool="nuclei",
            include_evidence=True,
            include_enrichment=True,
            tool_executions=(ToolExecutionSummary(tool_name="nuclei", status="success", duration_sec=4.5),),
        )
        prov = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(prov)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=self._dev_policy(),
            approval=dpa,
        )
        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertEqual(len(bundle.enrichment_references), 1)
        self.assertEqual(bundle.enrichment_references[0].cve_id, "CVE-2024-0001")
        self.assertEqual(bundle.enrichment_references[0].cvss_score, 8.6)
        self.assertFalse(bundle.publishable)

    def test_scenario_03_independent_wapiti_without_cve_or_cvss(self) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-03-WAPITI",
            analysis_id="AN-SCEN-03",
            scan_mode="independent",
            num_findings=3,
            num_assets=1,
            source_tool="wapiti",
            include_evidence=True,
            include_enrichment=False,
            tool_executions=(ToolExecutionSummary(tool_name="wapiti", status="success", duration_sec=6.0),),
        )
        prov = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(prov)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=self._dev_policy(),
            approval=dpa,
        )
        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertEqual(len(bundle.enrichment_references), 0)
        self.assertEqual(snap.analysis_input.computed_statistics.vulnerabilities_with_verified_cvss_count, 0)
        self.assertTrue(any("lack verified CVE/CWE/CVSS" in lim for lim in bundle.task_plan.limitations))
        self.assertFalse(bundle.publishable)

    def test_scenario_04_large_scan_1000_findings_full_orchestration(self) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-04-1000",
            analysis_id="AN-SCEN-04",
            scan_mode="sequential",
            num_findings=1000,
            num_assets=3,
            source_tool="nuclei",
            include_evidence=False,
            include_enrichment=True,
        )
        prov = ConfigurableFakeProvider()
        # Use content-size-aware default BatchPlanner across all 1,000 findings (zero silent drop!)
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=None)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=self._dev_policy(),
            approval=dpa,
        )
        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertEqual(len(bundle.batch_plan.unplanned_unit_keys), 0)
        covered_fids = [fid for br in bundle.batch_records for fid in br.finding_ids]
        self.assertEqual(len(covered_fids), 1000)
        self.assertEqual(len(set(covered_fids)), 1000)
        self.assertTrue(bundle.engine_coverage.all_batches_structurally_received)
        self.assertEqual(len(bundle.engine_coverage.duplicate_unit_keys), 0)
        self.assertFalse(bundle.publishable)

    def test_scenario_05_completed_scan_with_zero_findings(self) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-05-ZERO",
            analysis_id="AN-SCEN-05",
            scan_mode="sequential",
            scan_status="completed",
            num_findings=0,
            num_assets=2,
            source_tool="nuclei",
            tool_executions=(
                ToolExecutionSummary(tool_name="subfinder", status="success", duration_sec=1.0),
                ToolExecutionSummary(tool_name="nuclei", status="empty", duration_sec=2.0),
            ),
        )
        prov = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(prov)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=self._dev_policy(),
            approval=dpa,
        )
        self.assertEqual(bundle.engine_coverage.scan_coverage_preview, CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN)
        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertFalse(bundle.publishable)

    def test_scenario_06_incomplete_scan(self) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-06-INCOMPLETE",
            analysis_id="AN-SCEN-06",
            scan_mode="sequential",
            scan_status="running",
            num_findings=0,
            num_assets=1,
            tool_executions=(
                ToolExecutionSummary(tool_name="subfinder", status="success", duration_sec=1.0),
                ToolExecutionSummary(tool_name="nuclei", status="not_run", duration_sec=0.0),
            ),
        )
        prov = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(prov)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=self._dev_policy(),
            approval=dpa,
        )
        self.assertEqual(bundle.engine_coverage.scan_coverage_preview, CoverageStatus.ZERO_FINDINGS_NO_VULN_SCANNER)
        self.assertTrue(any("non-completed" in lim for lim in bundle.task_plan.limitations))
        self.assertFalse(bundle.publishable)

    def test_scenario_07_batch_failure_http_503_no_silent_fallback(self) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-07-503",
            analysis_id="AN-SCEN-07",
            num_findings=4,
            num_assets=2,
        )

        def _fail_second_with_503(idx, prep):
            if idx == 1:
                raise ProviderError(
                    ProviderErrorCode.PROVIDER_UNAVAILABLE,
                    "Provider temporarily unavailable during generate_content (HTTP 503).",
                    provider_name="fake_gemini_test",
                    http_status=503,
                    retryable=True,
                    reason_codes=("HTTP_503_PROVIDER_UNAVAILABLE",),
                )
            return ConfigurableFakeProvider().generate_structured(prep, access=access)

        prov = ConfigurableFakeProvider(behavior=_fail_second_with_503)
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=2)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=self._dev_policy(),
            approval=dpa,
        )
        self.assertEqual(bundle.execution_metadata.status, ExecutionStatus.FAILED)
        self.assertEqual(bundle.handoff_status, "execution_failed")
        self.assertEqual(bundle.batch_records[0].state, BatchExecutionState.PENDING_SEMANTIC_VALIDATION)
        self.assertEqual(bundle.batch_records[1].state, BatchExecutionState.FAILED)
        self.assertEqual(bundle.batch_records[1].error_code, ProviderErrorCode.PROVIDER_UNAVAILABLE)
        self.assertFalse(bundle.synthesis_readiness.is_synthesis_allowed)
        self.assertFalse(bundle.publishable)

    def test_scenario_08_structurally_invalid_ai_response(self) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-08-BADJSON",
            analysis_id="AN-SCEN-08",
            num_findings=2,
            num_assets=1,
        )

        def _bad_json(idx, prep):
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                "Gemini JSON violated AIAnalysisPayload contract.",
                provider_name="fake_gemini_test",
                retryable=False,
                reason_codes=("AI_ANALYSIS_PAYLOAD_CONTRACT_VIOLATION",),
            )

        prov = ConfigurableFakeProvider(behavior=_bad_json)
        orch, dpa = _make_orchestrator_for_provider(prov)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=self._dev_policy(),
            approval=dpa,
        )
        self.assertEqual(bundle.execution_metadata.status, ExecutionStatus.FAILED)
        self.assertEqual(bundle.batch_records[0].error_code, ProviderErrorCode.STRUCTURED_OUTPUT_INVALID)
        self.assertFalse(bundle.publishable)

    def test_scenario_09_unapproved_skb_blocked_under_production_policy(self) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-09-SKB-GOV",
            analysis_id="AN-SCEN-09",
            num_findings=2,
            num_assets=1,
        )
        prov = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(prov)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            execution_mode="isolated_dev_test",
            usage_policy=KnowledgeUsagePolicy.production_default(),
            approval=dpa,
        )
        self.assertEqual(bundle.handoff_status, "blocked_by_policy")
        self.assertEqual(bundle.execution_metadata.status, ExecutionStatus.FAILED)
        self.assertEqual(len(prov.calls), 0)
        self.assertFalse(bundle.publishable)

    def test_scenario_10_all_batches_received_without_validation_gateway_remain_unvalidated_and_unpublishable(
        self,
    ) -> None:
        access, snap = build_custom_synthetic_snapshot(
            scan_id="SCEN-10-NOVG",
            analysis_id="AN-SCEN-10",
            num_findings=4,
            num_assets=2,
        )
        prov = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=2)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=self._dev_policy(),
            approval=dpa,
        )
        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertEqual(bundle.execution_metadata.status, ExecutionStatus.VALIDATING)
        self.assertEqual(bundle.execution_metadata.validation_status, ValidationDecision.NOT_VALIDATED)
        self.assertFalse(bundle.publishable)
        self.assertFalse(bundle.execution_metadata.publishable)
        self.assertFalse(bundle.engine_coverage.validation_completed)
        self.assertFalse(bundle.synthesis_readiness.is_synthesis_allowed)
        self.assertIn("PENDING_PHASE_10_SEMANTIC_VALIDATION", bundle.synthesis_readiness.blocking_reasons)
        self.assertTrue(all(not c.publishable for c in bundle.draft_claims))


if __name__ == "__main__":
    unittest.main()
