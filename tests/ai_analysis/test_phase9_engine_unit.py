"""
Phase 9 Unit & Governance Tests — Security Analysis Engine (Groups A–L, Section 23).

Zero network, zero real API keys, zero DB/Redis/Celery, zero live Gemini calls.
Uses pure in-memory `ConfigurableFakeProvider(AIProviderInterface)` and synthetic fixtures ONLY.
"""

from __future__ import annotations

import ast
import json
import pathlib
import threading
import unittest
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from core.ai_analysis import (
    CONTRACT_VERSION,
    ENGINE_VERSION,
    PHASE_8_PRODUCTION_MODE_BLOCKED,
    PHASE_9_FORBIDS_PUBLISHABLE,
    PHASE_9_PRODUCTION_MODE_BLOCKED,
    PRIVACY_POLICY_VERSION,
    REDACTION_POLICY_VERSION,
    AIAnalysisPayload,
    AIProviderInterface,
    AccessContext,
    AnalysisInput,
    AnalysisLifecycleManager,
    AnalysisOrchestrator,
    AnalysisService,
    AnalysisTaskPlanner,
    AnalysisTaskType,
    AnalysisUnitType,
    BatchExecutionManager,
    BatchExecutionState,
    BatchPlanner,
    BatchCheckpointRecord,
    ComputedStatistics,
    ContractViolationError,
    CoverageDetails,
    CoverageStatus,
    CrossTenantViolationError,
    DataAvailabilityState,
    DataLimitationRecord,
    DeepImmutableSnapshot,
    DeterministicSummaryService,
    DraftSecurityClaim,
    EngineCoverageTracker,
    EnrichmentReference,
    EnrichmentVerificationStatus,
    EvidenceRecord,
    EvidenceRepresentationType,
    ExecutionMetadata,
    ExecutionStatus,
    FakeAIProvider,
    InMemoryAnalysisRecordStore,
    InMemoryBatchCheckpointStore,
    InternalAssetRecord,
    InternalFindingRecord,
    KnowledgeUsagePolicy,
    LifecycleTransitionError,
    ModelCapabilitiesRegistry,
    ModelCapabilityRecord,
    ModelConfig,
    PreconditionState,
    ProjectKnowledgeRegistry,
    PromptRegistry,
    ProviderError,
    ProviderErrorCode,
    ProviderGenerationResult,
    ProviderInfo,
    ProviderResponse,
    ProviderRuntimeSettings,
    ReferenceQualityFlags,
    SecurityKnowledgeRegistry,
    SensitivityClass,
    SeverityCounts,
    SynthesisPlanner,
    TokenCountResult,
    TokenUsage,
    ToolExecutionSummary,
    ValidationDecision,
    ValidationGatewayProtocol,
    ValidationHandoffBundle,
    ValidationIssue,
    ValidationReport,
    VersionManifest,
    canonical_dumps,
    compute_batch_checkpoint_hash,
    compute_context_version_fingerprint,
    compute_input_fingerprint,
    sha256_canonical,
    sha256_raw_text_utf8,
)
from core.ai_analysis.context.contracts import PreparedProviderRequest
from core.ai_analysis.privacy import DataProcessingApproval, PrivacyPolicyConfig, PrivacyPolicyEngine
from core.ai_analysis.privacy.gate import FinalPrivacyPolicyGate
from core.ai_analysis.privacy.mapping import PseudonymizationMap
from core.ai_analysis.providers.base import ResponseProvenance
from core.ai_analysis.providers.config import ExecutionMode
from tests.ai_analysis.test_phase7_context_rag import (
    _build_synthetic_bundle,
    _make_approved_dpa,
    _make_privacy_components,
)


class ConfigurableFakeProvider(AIProviderInterface):
    """
    Zero-network, deterministic test double implementing `AIProviderInterface` cleanly.
    Supports per-batch scripted successes, ProviderErrors (503, timeout, safety, invalid JSON,
    truncation, budget), and custom provenance testing without any external I/O.
    """

    def __init__(
        self,
        *,
        provider_id: str = "fake_gemini_test",
        model_id: str = "gemini-3.8-flash",
        is_fake: bool = True,
        claimed_provenance: ResponseProvenance = "fake_provider",
        behavior: Optional[Callable[[int, PreparedProviderRequest], ProviderGenerationResult]] = None,
    ) -> None:
        self._provider_id = provider_id
        self._model_id = model_id
        self._is_fake = is_fake
        self._claimed_provenance: ResponseProvenance = claimed_provenance
        self._behavior = behavior
        self.calls: List[str] = []
        self._cap = ModelCapabilityRecord(
            provider_id=provider_id,
            model_id=model_id,
            reported_model_id=model_id,
            reported_model_version=f"{model_id}-fake",
            lifecycle_status="stable",
            supported_operations=("generateContent", "countTokens"),
            input_token_limit=1_048_576,
            output_token_limit=65_536,
            supports_structured_outputs=True,
            supports_token_counting=True,
            supports_system_instruction=True,
            supports_thinking=True,
            supported_thinking_levels=("LOW", "MEDIUM", "HIGH"),
            verification_source="ConfigurableFakeProvider unit test fixture",
            verified_at=datetime.now(timezone.utc),
            verification_status="live_verified",
            account_availability_verified=True,
        )

    def get_provider_info(self) -> ProviderInfo:
        return ProviderInfo(
            provider_id=self._provider_id,
            display_name="Configurable Fake Provider (Isolated Unit Tests)",
            adapter_version="1.0.0",
            transport_mechanism="in_memory_fake_zero_network",
            is_fake_test_provider=self._is_fake,
        )

    def list_models(self) -> Tuple[ModelCapabilityRecord, ...]:
        return (self._cap,)

    def get_model_capabilities(self, model_id: str) -> ModelCapabilityRecord:
        return self._cap

    def check_compatibility(self, model_id: str, *, require_live_verification: bool = False):
        reg = ModelCapabilitiesRegistry()
        reg.register(self._cap)
        return reg.check_compatibility(
            self._provider_id, model_id, require_live_verification=require_live_verification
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
        return TokenCountResult(
            provider_id=self._provider_id,
            model_id=self._model_id,
            estimated_local_tokens=50,
            provider_verified_input_tokens=50,
            uncounted_overhead_margin_tokens=0,
            effective_total_input_tokens=50,
            model_input_token_limit=1_048_576,
            is_provider_verified=False,
            exceeds_context_limit=False,
            replan_required=False,
            response_provenance="fake_provider",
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
        call_idx = len(self.calls)
        req = prepared.gate_approved_request.provider_request
        self.calls.append(req.request_id)
        if self._behavior is not None:
            return self._behavior(call_idx, prepared)

        cm = prepared.context_manifest
        claims: List[DraftSecurityClaim] = []
        if cm.finding_aliases and cm.evidence_aliases:
            for i, falias in enumerate(cm.finding_aliases[:3]):
                claims.append(
                    DraftSecurityClaim(
                        draft_claim_key=f"DRAFT-{call_idx:03d}-{i:03d}",
                        claim_type="finding_analysis",
                        subject_refs=(falias,),
                        statement=(
                            f"Synthetic draft finding analysis for {falias}; requires manual verification "
                            "and Phase 10 semantic validation."
                        ),
                        evidence_refs=cm.evidence_aliases[:1],
                        enrichment_refs=cm.enrichment_ref_aliases[:1],
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level="moderate_uncertainty",
                        verification_requirement="manual_verification_required",
                        limitations=("Synthetic FakeProvider draft output; not validated.",),
                    )
                )
        elif cm.finding_aliases:
            claims.append(
                DraftSecurityClaim(
                    draft_claim_key=f"DRAFT-NOEV-{call_idx:03d}",
                    claim_type="coverage_observation",
                    subject_refs=cm.finding_aliases[:3],
                    statement=(
                        f"Synthetic batch observation for {len(cm.finding_aliases)} finding(s) lacking raw evidence; "
                        "requires manual verification and Phase 10 semantic validation."
                    ),
                    evidence_refs=("TOOL_EXECUTION_METADATA",),
                    enrichment_refs=cm.enrichment_ref_aliases[:1],
                    knowledge_refs=cm.selected_pkb_ids[:1],
                    uncertainty_level="insufficient_evidence",
                    verification_requirement="manual_verification_required",
                    limitations=("Raw evidence not attached in this synthetic batch.",),
                )
            )
        else:
            claims.append(
                DraftSecurityClaim(
                    draft_claim_key=f"DRAFT-COV-{call_idx:03d}",
                    claim_type="coverage_observation",
                    subject_refs=cm.asset_aliases[:2] if cm.asset_aliases else ("SCAN_COVERAGE",),
                    statement="Synthetic scan coverage/exposure observation; zero findings does not guarantee target security.",
                    evidence_refs=("TOOL_EXECUTION_METADATA",),
                    enrichment_refs=(),
                    knowledge_refs=cm.selected_pkb_ids[:1],
                    uncertainty_level="grounded_in_evidence",
                    verification_requirement="none",
                    limitations=("Synthetic coverage observation only.",),
                )
            )

        payload = AIAnalysisPayload(
            claims=tuple(claims),
            uncertainties_summary=("Synthetic draft uncertainty awaiting Phase 10 validation.",),
            missing_information=("Application source code and internal business criticality were not provided.",),
            analysis_limitations=("Generated by ConfigurableFakeProvider in isolated test mode.",),
        )
        pr = ProviderResponse(
            request_id=req.request_id,
            provider_name=self._provider_id,
            requested_model_id=req.model_config_override.model_id,
            actual_model_id=req.model_config_override.model_id,
            finish_reason="STOP",
            raw_json_text=canonical_dumps(payload.model_dump(mode="json")),
            token_usage=TokenUsage(prompt_tokens=120, output_tokens=60, total_tokens=180),
            latency_ms=2,
            provider_trace_id=f"fake-trace-{call_idx}",
        )
        return ProviderGenerationResult(
            provider_response=pr,
            parsed_payload=payload,
            validation_state="unvalidated_ai_output",
            publishable=False,
            response_provenance=self._claimed_provenance,
            reported_model_version=f"{self._model_id}-fake",
            attempt_count=1,
        )

    def close(self) -> None:
        pass


def build_custom_synthetic_snapshot(
    *,
    owner_id: int = 42,
    scan_id: str = "SYNTH-P9-SCAN-001",
    analysis_id: str = "SYNTH-P9-AN-001",
    scan_mode: str = "sequential",
    scan_status: str = "completed",
    num_findings: int = 3,
    num_assets: int = 2,
    source_tool: str = "nuclei",
    include_evidence: bool = True,
    include_enrichment: bool = True,
    tool_executions: Optional[Tuple[ToolExecutionSummary, ...]] = None,
) -> Tuple[AccessContext, DeepImmutableSnapshot]:
    """Deterministic synthetic AnalysisInput & DeepImmutableSnapshot builder (0..1000+ findings)."""
    access = AccessContext(owner_id=owner_id, scan_id=scan_id)
    assets: List[InternalAssetRecord] = []
    for i in range(1, num_assets + 1):
        assets.append(
            InternalAssetRecord(
                asset_id=f"asset-{i:04d}",
                asset_alias=f"A_{i:04d}",
                asset_type="web_service" if i > 1 else "root_target",
                real_value=f"https://svc{i}.synth-target.test",
                pseudonymized_value=f"https://TARGET_SUB_{i}/",
                scope_status="in_scope",
                is_api=(i % 2 == 0),
                open_ports=(443,) if i == 1 else (80, 443),
                status_code=200,
                webserver="nginx",
                technologies=("nginx",) if i == 1 else ("fastapi", "nginx"),
            )
        )

    findings: List[InternalFindingRecord] = []
    evidence_records: List[EvidenceRecord] = []
    enrichment_refs: List[EnrichmentReference] = []

    if include_enrichment and num_findings > 0:
        enrichment_refs.append(
            EnrichmentReference(
                enrichment_ref_alias="EREF_0001",
                cve_id="CVE-2024-0001",
                cve_status=EnrichmentVerificationStatus.VERIFIED,
                cwe_ids=("CWE-89",),
                cwe_status=EnrichmentVerificationStatus.VERIFIED,
                cvss_score=8.6,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                cvss_version="3.1",
                cvss_severity="HIGH",
                cvss_source="NVD",
                cvss_status=EnrichmentVerificationStatus.VERIFIED,
                epss_score=0.42,
                epss_status=EnrichmentVerificationStatus.VERIFIED,
                is_cisa_kev=False,
                kev_status=EnrichmentVerificationStatus.VERIFIED,
                owasp_2021_categories=("A03:2021-Injection",),
                owasp_status=EnrichmentVerificationStatus.VERIFIED,
                enrichment_status=EnrichmentVerificationStatus.VERIFIED,
                quality_flags=ReferenceQualityFlags(),
            )
        )

    vuln_cnt = 0
    tech_cnt = 0
    info_cnt = 0
    sev_high = 0
    sev_med = 0
    sev_info = 0
    verified_cvss_cnt = 0

    for i in range(1, num_findings + 1):
        a = assets[(i - 1) % len(assets)]
        if i % 10 == 0:
            cat = "technology_detection"
            sev = "info"
            tech_cnt += 1
            sev_info += 1
        elif i % 7 == 0:
            cat = "informational"
            sev = "info"
            info_cnt += 1
            sev_info += 1
        else:
            cat = "vulnerability"
            sev = "high" if i % 2 == 1 else "medium"
            vuln_cnt += 1
            if sev == "high":
                sev_high += 1
            else:
                sev_med += 1

        ev_aliases: Tuple[str, ...] = ()
        if include_evidence and i <= 25:
            ev_alias = f"EV_{i:04d}"
            ev_text = f"HTTP/1.1 200 OK synthetic observation #{i} on alias endpoint."
            evidence_records.append(
                EvidenceRecord(
                    evidence_id=f"ev-id-{i:04d}",
                    evidence_alias=ev_alias,
                    scan_id=scan_id,
                    finding_id=f"find-{i:04d}",
                    asset_id=a.asset_id,
                    evidence_source=source_tool,
                    evidence_type="http_response_excerpt",
                    representation_type=EvidenceRepresentationType.EXCERPT,
                    original_data_location=f"scans/{scan_id}/ev_{i:04d}.txt",
                    raw_excerpt_encrypted_ref=f"mem://synthetic-unencrypted-test-ref/{i:04d}",
                    sanitized_pseudonymized_excerpt=ev_text,
                    collection_timestamp=datetime.now(timezone.utc),
                    integrity_hash=sha256_raw_text_utf8(ev_text),
                    sanitized_excerpt_hash=sha256_raw_text_utf8(ev_text),
                    sensitivity_class=SensitivityClass.PSEUDONYMIZED,
                    redaction_applied=True,
                    pseudonymization_applied=True,
                    excerpt_truncated=False,
                )
            )
            ev_aliases = (ev_alias,)

        er_aliases: Tuple[str, ...] = ()
        if include_enrichment and cat == "vulnerability":
            er_aliases = ("EREF_0001",)
            verified_cvss_cnt += 1

        findings.append(
            InternalFindingRecord(
                finding_id=f"find-{i:04d}",
                finding_alias=f"F_{i:04d}",
                asset_id=a.asset_id,
                asset_alias=a.asset_alias,
                finding_category=cat,  # type: ignore[arg-type]
                title_sanitized=f"Synthetic {source_tool} Finding #{i}",
                description_sanitized=f"Synthetic educational test observation #{i}.",
                source_tool=source_tool,
                source_rule=f"synth-rule-{i:04d}",
                template_id=f"synth-tpl-{i:04d}" if source_tool == "nuclei" else None,
                real_affected_url=f"https://svc1.synth-target.test/item/{i}",
                pseudonymized_affected_url=f"https://TARGET_SUB_1/item/{i}",
                scanner_severity=sev,
                effective_severity=sev,
                severity_source="nvd_cvss" if er_aliases else f"{source_tool}_scanner",
                verification_status="open",
                is_api_context=a.is_api,
                api_context_basis="synthetic_api_flag" if a.is_api else None,
                enrichment_ref_aliases=er_aliases,
                evidence_aliases=ev_aliases,
            )
        )

    cvss_pct = round((verified_cvss_cnt / vuln_cnt) * 100.0, 2) if vuln_cnt > 0 else 0.0
    stats = ComputedStatistics(
        statistics_scope="full_scan",
        vulnerability_count=vuln_cnt,
        technology_detection_count=tech_cnt,
        informational_count=info_cnt,
        unknown_severity_count=0,
        vulnerabilities_with_verified_cvss_count=verified_cvss_cnt,
        vulnerabilities_without_verified_cvss_count=vuln_cnt - verified_cvss_cnt,
        vulnerabilities_with_stale_cvss_count=0,
        cvss_coverage_percentage=cvss_pct,
        quarantined_test_count=0,
        total_observations=num_findings,
        severity_counts=SeverityCounts(
            critical=0,
            high=sev_high,
            medium=sev_med,
            low=0,
            none=0,
            informational=sev_info,
            unknown=0,
        ),
    )

    tools = (
        tool_executions
        if tool_executions is not None
        else (
            ToolExecutionSummary(tool_name="subfinder", status="success", duration_sec=1.2),
            ToolExecutionSummary(tool_name="httpx", status="success", duration_sec=1.5),
            ToolExecutionSummary(tool_name=source_tool, status="success" if num_findings > 0 else "empty", duration_sec=3.0),  # type: ignore[arg-type]
        )
    )

    dummy_fp = sha256_canonical({"scan_id": scan_id, "analysis_id": analysis_id, "n": num_findings})
    inp = AnalysisInput(
        analysis_id=analysis_id,
        owner_id=owner_id,
        scan_id=scan_id,
        input_fingerprint=dummy_fp,
        scan_mode=scan_mode,  # type: ignore[arg-type]
        scan_status=scan_status,
        target_domain_real="synth-target.test",
        target_domain_alias="TARGET_DOMAIN_1",
        waf_present=False,
        origin_ip_availability=DataAvailabilityState.UNAVAILABLE,
        assets=tuple(assets),
        findings=tuple(findings),
        enrichment_references=tuple(enrichment_refs),
        evidence_records=tuple(evidence_records),
        computed_statistics=stats,
        tool_executions=tools,
        knowledge_references=(),
        data_limitations=(
            DataLimitationRecord(
                limitation_code="SYNTHETIC_TEST_SCOPE",
                availability_state=DataAvailabilityState.UNAVAILABLE,
                affected_scope="scan",
                detail="Synthetic isolated test fixture only; not a real target scan.",
            ),
        ),
    )
    snap = DeepImmutableSnapshot.create(inp)
    return access, snap


def _make_orchestrator_for_provider(
    provider: AIProviderInterface,
    *,
    allowed_provider_id: Optional[str] = None,
    max_findings_per_batch: Optional[int] = None,
    checkpoint_store: Optional[InMemoryBatchCheckpointStore] = None,
    record_store: Optional[InMemoryAnalysisRecordStore] = None,
    policy_config: Optional[PrivacyPolicyConfig] = None,
) -> Tuple[AnalysisOrchestrator, DataProcessingApproval]:
    pkb = ProjectKnowledgeRegistry.load_default()
    skb = SecurityKnowledgeRegistry.load_default()
    prompts = PromptRegistry.load_default()
    pid = allowed_provider_id or provider.get_provider_info().provider_id
    _, _, att, default_gate = _make_privacy_components()
    if policy_config is not None:
        gate = FinalPrivacyPolicyGate(
            policy_engine=PrivacyPolicyEngine(policy=policy_config),
            attestation_service=att,
        )
    else:
        pol = PrivacyPolicyConfig(
            allow_external_ai=True,
            allowed_providers=(pid, "gemini"),
            allowed_models=("gemini-3.8-flash", "synth-alt-model"),
            allowed_real_data_tiers=("paid_zero_retention", "enterprise_dpa"),
            allowed_synthetic_data_tiers=("paid_zero_retention", "enterprise_dpa"),
        )
        gate = FinalPrivacyPolicyGate(
            policy_engine=PrivacyPolicyEngine(policy=pol),
            attestation_service=att,
        )
    orch = AnalysisOrchestrator(
        pkb_registry=pkb,
        skb_registry=skb,
        prompt_registry=prompts,
        privacy_gate=gate,
        provider=provider,
        batch_planner=BatchPlanner(max_findings_per_batch=max_findings_per_batch),
        checkpoint_store=checkpoint_store,
        record_store=record_store,
    )
    dpa = DataProcessingApproval(
        provider_name=pid,
        account_tier="paid_zero_retention",
        dpa_or_terms_reviewed=True,
        terms_source_url="https://ai.google.dev/gemini-api/terms",
        terms_reviewed_date=datetime(2026, 12, 9, tzinfo=timezone.utc).date(),
        allows_real_scan_data=False,
        allows_synthetic_data=True,
        zero_data_retention_confirmed=True,
    )
    return orch, dpa


# ===========================================================================
# Groups A, B, C: Orchestration, Task Planning, Reference Fidelity
# ===========================================================================


class TestGroupsABC_OrchestrationPlanningFidelity(unittest.TestCase):
    def test_a1_orchestration_happy_path_and_unauthorized_rejection(self) -> None:
        access, snap = build_custom_synthetic_snapshot(num_findings=3, num_assets=2)
        provider = ConfigurableFakeProvider()
        ckpt_store = InMemoryBatchCheckpointStore()
        rec_store = InMemoryAnalysisRecordStore()
        orch, dpa = _make_orchestrator_for_provider(
            provider, checkpoint_store=ckpt_store, record_store=rec_store
        )
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)

        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            execution_mode="isolated_dev_test",
            usage_policy=dev_policy,
            approval=dpa,
        )
        self.assertIsInstance(bundle, ValidationHandoffBundle)
        self.assertEqual(bundle.handoff_status, "pending_semantic_validation")
        self.assertEqual(bundle.execution_metadata.status, ExecutionStatus.VALIDATING)
        self.assertEqual(bundle.execution_metadata.validation_status, ValidationDecision.NOT_VALIDATED)
        self.assertFalse(bundle.publishable)
        self.assertFalse(bundle.execution_metadata.publishable)
        self.assertTrue(bundle.contains_fake_provider_output)
        self.assertGreater(len(bundle.draft_claims), 0)
        self.assertEqual(len(ckpt_store.list_checkpoints(access, snap.analysis_input.analysis_id)), len(bundle.batch_records))
        self.assertIsNotNone(rec_store.get_execution(access, snap.analysis_input.analysis_id))

        # Unauthorized cross-owner MUST fail closed before provider is called!
        wrong_owner = AccessContext(owner_id=999, scan_id=access.scan_id)
        with self.assertRaises(CrossTenantViolationError):
            orch.run_analysis(
                snapshot=snap,
                access=wrong_owner,
                model_config=ModelConfig(model_id="gemini-3.8-flash"),
                execution_mode="isolated_dev_test",
                usage_policy=dev_policy,
                approval=dpa,
            )

    def test_b1_task_planner_covers_all_scan_modes_preconditions_and_relationships(self) -> None:
        planner = AnalysisTaskPlanner()

        # 1. Sequential scan with findings
        _, snap_seq = build_custom_synthetic_snapshot(scan_mode="sequential", num_findings=4, num_assets=2)
        p_seq = planner.build_plan(snap_seq.analysis_input)
        task_types = {t.task_type for t in p_seq.tasks}
        self.assertIn(AnalysisTaskType.FINDING_ANALYSIS, task_types)
        self.assertIn(AnalysisTaskType.ASSET_EXPOSURE_ANALYSIS, task_types)
        self.assertIn(AnalysisTaskType.CROSS_FINDING_CORRELATION, task_types)
        self.assertIn(AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT, task_types)
        self.assertIn(AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS, task_types)
        synth_task = [t for t in p_seq.tasks if t.task_type == AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS][0]
        self.assertFalse(synth_task.is_executable)
        self.assertTrue(all(r.is_confirmed_attack_path is False for r in p_seq.observed_relationships))

        # 2. Independent Wapiti without CVE/CVSS & without evidence -> UNKNOWN (never NOT_SATISFIED!)
        _, snap_wap = build_custom_synthetic_snapshot(
            scan_mode="independent",
            source_tool="wapiti",
            num_findings=2,
            num_assets=1,
            include_evidence=False,
            include_enrichment=False,
            tool_executions=(ToolExecutionSummary(tool_name="wapiti", status="success", duration_sec=4.0),),
        )
        p_wap = planner.build_plan(snap_wap.analysis_input)
        self.assertTrue(all(s.evidence_sufficiency_state == PreconditionState.UNKNOWN for s in p_wap.precondition_seeds))
        self.assertTrue(all(s.enrichment_grounding_state == PreconditionState.UNKNOWN for s in p_wap.precondition_seeds))
        self.assertTrue(any("lack raw evidence" in lim for lim in p_wap.limitations))
        self.assertTrue(any("lack verified CVE/CWE/CVSS" in lim for lim in p_wap.limitations))

        # 3. Asset-Only / Zero Findings & Incomplete Scan
        _, snap_zero = build_custom_synthetic_snapshot(
            scan_mode="sequential",
            scan_status="running",
            num_findings=0,
            num_assets=2,
            tool_executions=(ToolExecutionSummary(tool_name="subfinder", status="success", duration_sec=1.0),),
        )
        p_zero = planner.build_plan(snap_zero.analysis_input)
        self.assertNotIn(AnalysisTaskType.FINDING_ANALYSIS, {t.task_type for t in p_zero.tasks})
        self.assertIn(AnalysisTaskType.ASSET_EXPOSURE_ANALYSIS, {t.task_type for t in p_zero.tasks})
        self.assertTrue(any("non-completed" in lim for lim in p_zero.limitations))

    def test_c1_reference_fidelity_and_statistics_immutability(self) -> None:
        access, snap = build_custom_synthetic_snapshot(num_findings=3, include_enrichment=True)
        orig_stats = snap.analysis_input.computed_statistics.model_dump(mode="json")
        orig_erefs = [r.model_dump(mode="json") for r in snap.analysis_input.enrichment_references]
        provider = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(provider)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True),
            approval=dpa,
        )
        self.assertEqual(snap.analysis_input.computed_statistics.model_dump(mode="json"), orig_stats)
        self.assertEqual([r.model_dump(mode="json") for r in bundle.enrichment_references], orig_erefs)


# ===========================================================================
# Groups D, E: Batch Execution Error Handling & Large-Scale Coverage (0..1000)
# ===========================================================================


class TestGroupsDE_BatchExecutionAndLargeCoverage(unittest.TestCase):
    def test_d1_all_provider_failure_modes_503_timeout_safety_invalid_truncated_budget_cancel_and_impersonation(
        self,
    ) -> None:
        access, snap = build_custom_synthetic_snapshot(num_findings=4, num_assets=2)
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)

        error_cases = [
            (ProviderErrorCode.PROVIDER_UNAVAILABLE, ("HTTP_503_PROVIDER_UNAVAILABLE",)),
            (ProviderErrorCode.TIMEOUT, ("HTTPS_REQUEST_TIMEOUT",)),
            (ProviderErrorCode.SAFETY_BLOCKED, ("CANDIDATE_BLOCKED_SAFETY",)),
            (ProviderErrorCode.STRUCTURED_OUTPUT_INVALID, ("STRUCTURED_JSON_PARSE_FAILED",)),
            (ProviderErrorCode.TRUNCATED_RESPONSE, ("OUTPUT_TRUNCATED_MAX_TOKENS",)),
            (ProviderErrorCode.BUDGET_EXCEEDED, ("REQUEST_BUDGET_EXCEEDED",)),
        ]
        for code, reasons in error_cases:
            def _raise_on_batch_1(idx: int, prep: PreparedProviderRequest, c=code, r=reasons):
                if prep.context_manifest.batch_id.startswith("batch_0001"):
                    raise ProviderError(c, f"Simulated {c.value}", provider_name="fake_gemini_test", reason_codes=r)
                return ConfigurableFakeProvider().generate_structured(prep, access=access)

            prov = ConfigurableFakeProvider(behavior=_raise_on_batch_1)
            orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=2)
            bundle = orch.run_analysis(
                snapshot=snap,
                access=access,
                model_config=ModelConfig(model_id="gemini-3.8-flash"),
                usage_policy=dev_policy,
                approval=dpa,
            )
            self.assertEqual(bundle.execution_metadata.status, ExecutionStatus.FAILED)
            self.assertEqual(bundle.handoff_status, "execution_failed")
            self.assertFalse(bundle.publishable)
            self.assertFalse(bundle.synthesis_readiness.is_synthesis_allowed)
            self.assertTrue(any(br.error_code == code for br in bundle.batch_records))

        # Cooperative Cancellation
        cancel_ev = threading.Event()
        cancel_ev.set()
        prov_cancel = ConfigurableFakeProvider()
        orch_c, dpa_c = _make_orchestrator_for_provider(prov_cancel, max_findings_per_batch=2)
        bundle_c = orch_c.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=dev_policy,
            approval=dpa_c,
            cancel_event=cancel_ev,
        )
        self.assertEqual(bundle_c.execution_metadata.status, ExecutionStatus.CANCELLED)
        self.assertEqual(bundle_c.handoff_status, "execution_cancelled")
        self.assertEqual(len(prov_cancel.calls), 0)
        self.assertFalse(bundle_c.publishable)

        # Fake Provider attempting to masquerade as `actual_gemini` MUST fail closed!
        prov_imp = ConfigurableFakeProvider(is_fake=True, claimed_provenance="actual_gemini")
        orch_i, dpa_i = _make_orchestrator_for_provider(prov_imp, max_findings_per_batch=4)
        bundle_i = orch_i.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=dev_policy,
            approval=dpa_i,
        )
        self.assertEqual(bundle_i.execution_metadata.status, ExecutionStatus.FAILED)
        self.assertTrue(
            any("FAKE_PROVIDER_IMPERSONATION_REJECTED" in br.reason_codes for br in bundle_i.batch_records)
        )

    def test_e1_large_scan_coverage_0_100_500_1000_findings_zero_silent_drops(self) -> None:
        planner = BatchPlanner()
        for count in (0, 100, 500, 1000):
            _, snap = build_custom_synthetic_snapshot(
                scan_id=f"SYNTH-LARGE-{count}",
                analysis_id=f"AN-LARGE-{count}",
                num_findings=count,
                num_assets=3,
                include_evidence=False,
            )
            bplan = planner.plan(
                snap.analysis_input,
                task_type=AnalysisTaskType.FINDING_ANALYSIS if count > 0 else AnalysisTaskType.ASSET_EXPOSURE_ANALYSIS,
            )
            self.assertEqual(len(bplan.unplanned_unit_keys), 0)
            all_finding_ids_planned = [fid for b in bplan.batches for fid in b.finding_ids]
            self.assertEqual(len(all_finding_ids_planned), count)
            self.assertEqual(len(set(all_finding_ids_planned)), count)  # Zero duplicates!

        # Duplicate unit recording MUST NOT inflate coverage!
        _, snap_dup = build_custom_synthetic_snapshot(num_findings=2, num_assets=1, include_evidence=False)
        bp = planner.plan(snap_dup.analysis_input, task_type=AnalysisTaskType.FINDING_ANALYSIS)
        tracker = EngineCoverageTracker(analysis_input=snap_dup.analysis_input, batch_plan=bp)
        tracker.mark_batch_structurally_valid_pending_validation("batch_0001", ("finding_analysis:find-0001",))
        tracker.mark_batch_structurally_valid_pending_validation("batch_0002", ("finding_analysis:find-0001",))
        state = tracker.build_tracker_state()
        self.assertIn("finding_analysis:find-0001", state.duplicate_unit_keys)
        self.assertFalse(state.all_batches_structurally_received)
        self.assertFalse(state.publishable)


# ===========================================================================
# Groups F, G, H, I, J, K, L: Claims, Synthesis, Lifecycle, Isolation,
# Deterministic Summary, Governance, and Zero-External-Dependency Audit
# ===========================================================================


class TestGroupsFGHIJKL_GovernanceLifecycleSummaryIndependence(unittest.TestCase):
    def test_f_and_g_claims_handoff_protocol_and_fail_closed_synthesis(self) -> None:
        access, snap = build_custom_synthetic_snapshot(num_findings=3, num_assets=2)
        provider = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(provider)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True),
            approval=dpa,
        )
        # Claims remain DraftSecurityClaim pending Phase 10 semantic validation
        for rec in bundle.draft_claims:
            self.assertIsInstance(rec.claim, DraftSecurityClaim)
            self.assertEqual(rec.validation_state, "pending_semantic_validation")
            self.assertFalse(rec.publishable)
        # Synthesis is STRICTLY blocked without Phase 10 ValidationReport
        self.assertFalse(bundle.synthesis_readiness.is_synthesis_allowed)
        self.assertIn("PENDING_PHASE_10_SEMANTIC_VALIDATION", bundle.synthesis_readiness.blocking_reasons)

        # Bare forged ACCEPTED ValidationReport WITHOUT verified Phase 10 binding MUST be blocked!
        synth_planner = SynthesisPlanner()
        fake_accepted_vr = ValidationReport(
            overall_decision=ValidationDecision.ACCEPTED,
            gates_executed=("VG-01",),
            repair_attempts_used=0,
            blocking_issue_count=0,
            warning_issue_count=0,
        )
        blocked_forged = synth_planner.evaluate_readiness(
            batch_plan=bundle.batch_plan,
            batch_records=bundle.batch_records,
            validation_report=fake_accepted_vr,
        )
        self.assertFalse(blocked_forged.is_synthesis_allowed)
        self.assertIn("UNBOUND_OR_FORGED_VALIDATION_REPORT", blocked_forged.blocking_reasons)

        # With a genuine gateway-issued ValidationBindingProof from ValidationGateway bound to an
        # exact scan/batches handoff, synthesis readiness unlocks while synthesis_executed remains False.
        from core.ai_analysis.validation import ValidationGateway
        from tests.ai_analysis.golden_validation_dataset import build_golden_analysis_input
        from tests.ai_analysis.test_phase10_gates_and_relational import build_synthetic_handoff_for_claims
        from tests.ai_analysis.test_phase10_repair_review_and_scenarios import TestPhase10All15IntegratedScenarios

        g_inp = build_golden_analysis_input()
        g_claims = TestPhase10All15IntegratedScenarios()._valid_full_golden_claims()
        g_snap, g_acc, g_bundle = build_synthetic_handoff_for_claims(g_inp, g_claims)
        gw_outcome = ValidationGateway().validate_handoff_detailed(
            g_bundle,
            snapshot=g_snap,
            access=g_acc,
        )
        self.assertIn(
            gw_outcome.validation_report.overall_decision,
            (ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS),
        )
        ready = synth_planner.evaluate_readiness(
            batch_plan=g_bundle.batch_plan,
            batch_records=g_bundle.batch_records,
            validation_report=gw_outcome.validation_report,
            validation_binding=gw_outcome.binding_proof,
            expected_analysis_id=g_bundle.analysis_id,
            expected_owner_id=g_bundle.owner_id,
            expected_snapshot_digest=g_bundle.snapshot_digest,
            expected_output_content_hash=gw_outcome.analysis_output.execution_metadata.content_hash,
            expected_execution_environment="isolated_dev_test",
        )
        self.assertTrue(ready.is_synthesis_allowed)
        self.assertFalse(ready.synthesis_executed)

        # Rejected ValidationReport MUST block synthesis!
        fake_rej_vr = ValidationReport(
            overall_decision=ValidationDecision.REJECTED,
            gates_executed=("VG-01",),
            repair_attempts_used=0,
            blocking_issue_count=1,
            warning_issue_count=0,
            rejected_claim_ids=("CLM-001",),
            issues=(
                ValidationIssue(
                    gate_id="VG-01",
                    violation_code="UNSUPPORTED_CLAIM",
                    severity="blocking_reject",
                    claim_id="CLM-001",
                    detail="Synthetic rejection fixture.",
                    repairable=False,
                ),
            ),
        )
        blocked = synth_planner.evaluate_readiness(
            batch_plan=bundle.batch_plan,
            batch_records=bundle.batch_records,
            validation_report=fake_rej_vr,
        )
        self.assertFalse(blocked.is_synthesis_allowed)

        # Protocol conformance check (without implementing VG-01..VG-15!)
        class _DummyGateway:
            def validate_handoff(self, b, *, snapshot, access):
                raise NotImplementedError("Phase 10")

        self.assertIsInstance(_DummyGateway(), ValidationGatewayProtocol)

    def test_h_lifecycle_state_machine_and_phase9_no_publishable_guard(self) -> None:
        versions = VersionManifest(
            project_kb_version="pkb-1.0.0",
            security_kb_version="skb-1.2.0",
            policy_version=PRIVACY_POLICY_VERSION,
            system_prompt_version="prompt-1.0.0",
            privacy_policy_version=PRIVACY_POLICY_VERSION,
            redaction_policy_version=REDACTION_POLICY_VERSION,
        )
        lm = AnalysisLifecycleManager(
            analysis_id="AN-LM-001",
            scan_id="SCAN-LM-001",
            provider_name="gemini",
            model_name="gemini-3.8-flash",
            versions=versions,
            input_fingerprint="a" * 64,
        )
        # Invalid transition PENDING -> ANALYZING rejected
        with self.assertRaises(LifecycleTransitionError):
            lm.transition(ExecutionStatus.ANALYZING)

        lm.transition(ExecutionStatus.PREPARING)
        lm.transition(ExecutionStatus.ANALYZING)
        lm.transition(ExecutionStatus.VALIDATING)
        # Phase 9 strictly forbids transitioning to COMPLETED!
        with self.assertRaises(LifecycleTransitionError):
            lm.transition(ExecutionStatus.COMPLETED)
        self.assertFalse(lm.current_metadata.publishable)
        self.assertEqual(lm.current_metadata.validation_status, ValidationDecision.NOT_VALIDATED)

    def test_i_checkpoint_tenant_scan_fingerprint_and_version_isolation(self) -> None:
        store = InMemoryBatchCheckpointStore()
        acc1 = AccessContext(owner_id=10, scan_id="SCAN-10")
        acc2 = AccessContext(owner_id=20, scan_id="SCAN-10")
        v1 = VersionManifest(
            project_kb_version="pkb-1.0.0",
            security_kb_version="skb-1.2.0",
            policy_version="1.0.0",
            system_prompt_version="prompt-1.0.0",
            privacy_policy_version="1.0.0",
            redaction_policy_version="1.0.0",
        )
        v2 = v1.model_copy(update={"security_kb_version": "skb-1.3.0"})
        cv1 = compute_context_version_fingerprint(v1)
        cv2 = compute_context_version_fingerprint(v2)
        fp1 = "b" * 64
        fp2 = "c" * 64
        h1 = compute_batch_checkpoint_hash(
            owner_id=10,
            scan_id="SCAN-10",
            analysis_id="AN-10",
            batch_index=0,
            unit_keys=("finding_analysis:find-0001",),
            input_fingerprint=fp1,
            context_version_fingerprint=cv1,
        )
        rec = BatchCheckpointRecord(
            checkpoint_id="CKPT-10-0000",
            analysis_id="AN-10",
            scan_id="SCAN-10",
            owner_id=10,
            batch_index=0,
            unit_keys=("finding_analysis:find-0001",),
            input_fingerprint=fp1,
            checkpoint_hash=h1,
            status="saved",
            created_at=datetime.now(timezone.utc),
        )
        store.save_checkpoint(acc1, rec, context_version_fingerprint=cv1)
        self.assertTrue(
            store.verify_reusable_checkpoint(
                access=acc1,
                checkpoint=rec,
                expected_analysis_id="AN-10",
                expected_input_fingerprint=fp1,
                expected_context_version_fingerprint=cv1,
            )
        )
        # Cross-owner reuse MUST raise CrossTenantViolationError
        with self.assertRaises(CrossTenantViolationError):
            store.verify_reusable_checkpoint(
                access=acc2,
                checkpoint=rec,
                expected_analysis_id="AN-10",
                expected_input_fingerprint=fp1,
                expected_context_version_fingerprint=cv1,
            )
        # Changed input_fingerprint or changed KB version MUST invalidate reuse
        self.assertFalse(
            store.verify_reusable_checkpoint(
                access=acc1,
                checkpoint=rec,
                expected_analysis_id="AN-10",
                expected_input_fingerprint=fp2,
                expected_context_version_fingerprint=cv1,
            )
        )
        self.assertFalse(
            store.verify_reusable_checkpoint(
                access=acc1,
                checkpoint=rec,
                expected_analysis_id="AN-10",
                expected_input_fingerprint=fp1,
                expected_context_version_fingerprint=cv2,
            )
        )

    def test_j_deterministic_summary_strictly_non_ai_explicit_only_and_never_silent_fallback(self) -> None:
        access, snap = build_custom_synthetic_snapshot(num_findings=5, num_assets=2)
        svc = DeterministicSummaryService()

        # Implicit call (without explicit_non_ai_request=True) MUST be rejected!
        with self.assertRaises(ContractViolationError):
            svc.generate_summary(snapshot=snap, access=access, explicit_non_ai_request=False)

        summary = svc.generate_summary(
            snapshot=snap,
            access=access,
            explicit_non_ai_request=True,
            raw_observation_count_override=12,
        )
        self.assertEqual(summary.summary_source, "deterministic_non_ai_summary")
        self.assertFalse(summary.is_ai_generated)
        self.assertFalse(summary.is_fallback_for_ai)
        self.assertEqual(summary.raw_observation_count, 12)
        self.assertEqual(summary.unique_finding_count, 5)
        self.assertEqual(summary.computed_statistics, snap.analysis_input.computed_statistics)

        # AnalysisService MUST NOT silently return DeterministicSummary when AI provider throws HTTP 503!
        prov_503 = ConfigurableFakeProvider(
            behavior=lambda i, p: (_ for _ in ()).throw(
                ProviderError(
                    ProviderErrorCode.PROVIDER_UNAVAILABLE,
                    "HTTP 503",
                    provider_name="fake_gemini_test",
                    reason_codes=("HTTP_503_PROVIDER_UNAVAILABLE",),
                )
            )
        )
        orch, dpa = _make_orchestrator_for_provider(prov_503)
        analysis_svc = AnalysisService(orchestrator=orch, deterministic_summary_service=svc)
        res = analysis_svc.run_ai_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            usage_policy=KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True),
            approval=dpa,
        )
        self.assertIsInstance(res, ValidationHandoffBundle)
        self.assertEqual(res.execution_metadata.status, ExecutionStatus.FAILED)
        self.assertFalse(res.publishable)

    def test_k_governance_production_block_unapproved_skb_block_and_privacy_gate_block(self) -> None:
        self.assertTrue(PHASE_8_PRODUCTION_MODE_BLOCKED)
        self.assertTrue(PHASE_9_PRODUCTION_MODE_BLOCKED)
        self.assertTrue(PHASE_9_FORBIDS_PUBLISHABLE)

        access, snap = build_custom_synthetic_snapshot(num_findings=2, num_assets=1)
        provider = ConfigurableFakeProvider()
        orch, dpa = _make_orchestrator_for_provider(provider)

        # 1. Production mode strictly blocked before calling provider
        with self.assertRaises(ProviderError) as ctx_prod:
            orch.run_analysis(
                snapshot=snap,
                access=access,
                model_config=ModelConfig(model_id="gemini-3.8-flash"),
                execution_mode="production",
                usage_policy=KnowledgeUsagePolicy.production_default(),
                approval=dpa,
            )
        self.assertIn("PRODUCTION_BLOCKED_IN_PHASE_9", ctx_prod.exception.reason_codes)
        self.assertEqual(len(provider.calls), 0)

        # 2. Default production_default() KnowledgeUsagePolicy blocks unapproved SKB (0/55 signed off)
        bundle_gov = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            execution_mode="isolated_dev_test",
            usage_policy=KnowledgeUsagePolicy.production_default(),
            approval=dpa,
        )
        self.assertEqual(bundle_gov.execution_metadata.status, ExecutionStatus.FAILED)
        self.assertEqual(bundle_gov.handoff_status, "blocked_by_policy")
        self.assertEqual(len(provider.calls), 0)

        # 3. Privacy Gate blocking real_scan on free_tier stops before provider (`calls == 0`)
        deny_free_pol = PrivacyPolicyConfig(
            allow_external_ai=True,
            allowed_providers=("fake_gemini_test",),
            allowed_models=("gemini-3.8-flash",),
            allowed_real_data_tiers=("paid_zero_retention",),
            allowed_synthetic_data_tiers=("paid_zero_retention",),
        )
        orch_priv, dpa_priv = _make_orchestrator_for_provider(provider, policy_config=deny_free_pol)
        bundle_priv = orch_priv.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.8-flash"),
            execution_mode="isolated_dev_test",
            usage_policy=KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True),
            account_tier="free_tier",
            data_origin="real_scan",
            approval=dpa_priv,
        )
        self.assertEqual(bundle_priv.handoff_status, "blocked_by_policy")
        self.assertEqual(len(provider.calls), 0)

    def test_l_engine_ast_zero_db_web_celery_gemini_http_local_llm_or_crypto_imports(self) -> None:
        engine_dir = pathlib.Path(__file__).resolve().parents[2] / "core" / "ai_analysis" / "engine"
        forbidden_roots = {
            "sqlalchemy",
            "psycopg2",
            "fastapi",
            "starlette",
            "celery",
            "redis",
            "urllib3",
            "requests",
            "httpx",
            "google",
            "genai",
            "generativeai",
            "ollama",
            "llama_cpp",
            "chromadb",
            "faiss",
            "cryptography",
            "subprocess",
        }
        py_files = sorted(engine_dir.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 8)
        for py_file in py_files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, forbidden_roots, f"Forbidden import {alias.name} in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, forbidden_roots, f"Forbidden import {node.module} in {py_file.name}")
                    # Engine MUST NEVER depend directly on Gemini-specific provider modules!
                    self.assertFalse(
                        node.module.startswith("core.ai_analysis.providers.gemini"),
                        f"Engine file {py_file.name} must not import Gemini-specific module {node.module}",
                    )


if __name__ == "__main__":
    unittest.main()
