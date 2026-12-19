"""
Phase 10 Comprehensive Unit, Differential Privacy, 15-Gate (VG-01..VG-15),
15-Case Relational Attribution, Bilingual (AR+EN) Semantic, and AST Independence Tests.

Covers:
- Section 2.1: Privacy Gate Optimization Differential Testing (Unicode U+017F, IDN/Punycode,
  NFC/NFD, URL encoding, JSON escaping, case differences, keys/values, system instructions/schema)
- Section 2.2: Empty-Finding Batch verification (`batch_asset_ids`, `allow_empty_finding_batch`)
- Section 37: Dedicated independent tests for EVERY gate `VG-01` through `VG-15`
- Section 38: ALL 15 mandatory Relational Attribution Hallucination cases
- Section 39: Bilingual (AR + EN) Semantic, Negation, Quotation, Hedging, & Uncertainty tests
- Section 43: Static AST Independence Audit (zero DB/Web/Celery/Gemini/HTTP/Local-LLM/Crypto/exec)
"""

from __future__ import annotations

import ast
import pathlib
import re
import unittest
from datetime import datetime, timezone
from typing import Dict, Optional, Sequence, Tuple

from core.ai_analysis import (
    AccessContext,
    AIAnalysisPayload,
    AnalysisInput,
    AnalysisTaskPlanner,
    AssetServiceTechAttributionGate,
    BatchExecutionRecord,
    BatchExecutionState,
    BatchPlanner,
    ClaimType,
    ClaimTypeEvidenceMatrixGate,
    CollectedDraftClaimRecord,
    ComputedStatistics,
    ContextManifest,
    CoverageDetails,
    CoverageManifest,
    CoverageStatus,
    CrossTenantViolationError,
    CVSSAssessmentRecord,
    DataAvailabilityState,
    DataLimitationRecord,
    DeepImmutableSnapshot,
    DraftSecurityClaim,
    EngineCoverageTrackerState,
    EnrichmentReference,
    EnrichmentRelationalGate,
    EnrichmentVerificationStatus,
    EvidenceExistenceAndBindingGate,
    EvidenceRecord,
    EvidenceRepresentationType,
    EvidenceSupportLevel,
    EvidenceSupportRelevanceGate,
    ExecutionMetadata,
    ExecutionStatus,
    ExternalPayloadBuilder,
    FinalPrivacyPolicyGate,
    GateEvaluationStatus,
    ImmutableFactBoundaryGate,
    InternalAssetRecord,
    InternalFindingRecord,
    KnowledgeCitationScopeGate,
    KnowledgeReference,
    KnowledgeUsageMode,
    KnowledgeUsagePolicy,
    LogicalContradictionGate,
    OutputSchemaGate,
    OverclaimAndConfirmationGate,
    PHASE_8_PRODUCTION_MODE_BLOCKED,
    PHASE_9_PRODUCTION_MODE_BLOCKED,
    PHASE_10_PRODUCTION_MODE_BLOCKED,
    PrivacyAttestationService,
    PrivacyPolicyConfig,
    PrivacyPolicyEngine,
    ProjectKnowledgeLoader,
    ReferenceQualityFlags,
    RelationalAttributionIndex,
    RemediationCodeBlock,
    SafeOutputAndZeroLeakGate,
    ScopeAndTenantIsolationGate,
    SecurityKnowledgeLoader,
    SeverityCounts,
    StatisticalConsistencyGate,
    StrictPseudonymizer,
    SynthesisReadinessAssessment,
    TargetPropertyFabricationGate,
    ToolExecutionSummary,
    UncertaintyAndLimitationsGate,
    UncertaintyLevel,
    ValidationCapabilityClass,
    ValidationContextBuilder,
    ValidationDecision,
    ValidationGateway,
    ValidationHandoffBundle,
    VerificationRequirement,
    VersionManifest,
    build_default_validation_gates,
    compute_input_fingerprint,
    sha256_canonical,
)
from core.ai_analysis.context.contracts import (
    BatchPlan,
    KnowledgeSelectionRecord,
    PlannedBatch,
    RelevanceTier,
    RetrievalManifest,
    SynthesisPlanContract,
    TokenBudgetConfig,
)
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.validation.gates import DraftClaimEvaluationItem, ValidationGateInput
from tests.ai_analysis.golden_validation_dataset import build_golden_analysis_input

_FIXED_TS = datetime(2026, 12, 9, 12, 30, 0, tzinfo=timezone.utc)


def _reference_pure_regex_value_leaked(namespace: str, original_value: str, text: str) -> bool:
    """Reference conservative pure-regex leak detector (pre-optimization baseline for differential testing)."""
    candidates = [original_value]
    if namespace in ("domain", "subdomain"):
        try:
            u = original_value.encode("ascii").decode("idna")
            if u != original_value:
                candidates.append(u)
        except Exception:
            pass
        try:
            p = original_value.encode("idna").decode("ascii")
            if p != original_value:
                candidates.append(p)
        except Exception:
            pass
    for cand in candidates:
        if not cand:
            continue
        pat = re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(cand)}(?![A-Za-z0-9_-])", re.IGNORECASE)
        if pat.search(text):
            return True
    return False


def build_synthetic_handoff_for_claims(
    analysis_input: AnalysisInput,
    claims: Sequence[DraftSecurityClaim],
    *,
    batch_finding_ids: Optional[Tuple[str, ...]] = None,
    exposed_kb_ids: Optional[Tuple[str, ...]] = None,
    finish_reason: str = "STOP",
    batch_id: str = "batch_0001",
    usage_mode: KnowledgeUsageMode = "isolated_dev_test",
    handoff_status: str = "pending_semantic_validation",
) -> Tuple[DeepImmutableSnapshot, AccessContext, ValidationHandoffBundle]:
    """Helper constructing an intact, verified `ValidationHandoffBundle` for unit-testing gates & gateway."""
    snapshot = DeepImmutableSnapshot(analysis_input)
    access = AccessContext(owner_id=analysis_input.owner_id, scan_id=analysis_input.scan_id)
    task_plan = AnalysisTaskPlanner().build_plan(analysis_input)

    fids = batch_finding_ids if batch_finding_ids is not None else tuple(f.finding_id for f in analysis_input.findings)
    aids = tuple(a.asset_id for a in analysis_input.assets)
    ev_ids = tuple(e.evidence_id for e in analysis_input.evidence_records if e.finding_id in set(fids) or e.finding_id is None)
    kb_ids = exposed_kb_ids if exposed_kb_ids is not None else tuple(k.knowledge_id for k in analysis_input.knowledge_references)

    cov = CoverageManifest.from_analysis_input(analysis_input, require_synthesis=True, batches_total=1)
    cov_details = cov.evaluate()
    exp_keys = tuple(f"{u.unit_type.value}:{u.unit_id}" for u in cov.unit_records())

    pb = PlannedBatch(
        batch_id=batch_id,
        batch_index=0,
        task_type=AnalysisTaskType.FINDING_ANALYSIS,
        payload_scope="batch" if batch_finding_ids is not None else "full_scan",
        finding_ids=fids,
        asset_ids=aids,
        evidence_ids=ev_ids,
        stage_names=tuple(t.tool_name for t in analysis_input.tool_executions),
        owned_unit_keys=exp_keys[:1] if exp_keys else ("scan_coverage_analysis:httpx",),
        estimated_tokens=1500,
    )
    bplan = BatchPlan(
        scan_id=analysis_input.scan_id,
        input_fingerprint=analysis_input.input_fingerprint,
        task_type=AnalysisTaskType.FINDING_ANALYSIS,
        coverage_status_preview=cov_details.coverage_status,
        expected_unit_keys=exp_keys,
        planned_unit_keys=exp_keys,
        batches=(pb,),
        synthesis_plan=SynthesisPlanContract(
            synthesis_unit_key="scan_level_synthesis:scan_synthesis",
            required_prerequisite_batch_ids=(batch_id,),
        ),
        full_scan_statistics=analysis_input.computed_statistics,
        plan_fingerprint=sha256_canonical({"scan": analysis_input.scan_id, "b": batch_id}),
    )

    ctx_hash = sha256_canonical({"batch": batch_id, "fp": analysis_input.input_fingerprint})
    ret_fp = sha256_canonical({"kb": list(kb_ids), "mode": str(usage_mode)})

    versions = VersionManifest(
        project_kb_version="pkb-1.0.0",
        security_kb_version="skb-1.2.0",
        policy_version="validation-1.0.0",
        system_prompt_version="prompt-1.0.0",
        privacy_policy_version="privacy-1.0.0",
        redaction_policy_version="redaction-1.0.0",
    )

    cm = ContextManifest(
        owner_id=analysis_input.owner_id,
        scan_id=analysis_input.scan_id,
        analysis_id=analysis_input.analysis_id,
        input_fingerprint=analysis_input.input_fingerprint,
        task_type=AnalysisTaskType.FINDING_ANALYSIS,
        batch_id=batch_id,
        usage_mode=usage_mode,
        expected_analysis_unit_keys=exp_keys,
        included_analysis_unit_keys=exp_keys,
        asset_aliases=tuple(a.asset_alias for a in analysis_input.assets),
        finding_aliases=tuple(f.finding_alias for f in analysis_input.findings if f.finding_id in set(fids)),
        evidence_aliases=tuple(e.evidence_alias for e in analysis_input.evidence_records if e.evidence_id in set(ev_ids)),
        enrichment_ref_aliases=tuple(
            sorted({er for f in analysis_input.findings if f.finding_id in set(fids) for er in f.enrichment_ref_aliases})
        ),
        selected_pkb_ids=tuple(k for k in kb_ids if k.startswith("PKB-")),
        selected_skb_ids=tuple(k for k in kb_ids if k.startswith("SKB-")),
        pkb_version=versions.project_kb_version,
        skb_version=versions.security_kb_version,
        pkb_bundle_fingerprint="a" * 64,
        skb_bundle_fingerprint="b" * 64,
        prompt_bundle_version="prompt-1.0.0",
        prompt_bundle_fingerprint="c" * 64,
        retrieval_policy_version="retrieval-1.0.0",
        retrieval_fingerprint=ret_fp,
        privacy_policy_version=versions.privacy_policy_version,
        redaction_policy_version=versions.redaction_policy_version,
        token_budget_config=TokenBudgetConfig(),
        context_content_hash=ctx_hash,
    )

    sel_items = []
    for kid in kb_ids:
        kref = next((k for k in analysis_input.knowledge_references if k.knowledge_id == kid), None)
        if kref is not None:
            sel_items.append(
                KnowledgeSelectionRecord(
                    knowledge_id=kref.knowledge_id,
                    knowledge_type=kref.knowledge_type,
                    domain="general",
                    relevance_tier=RelevanceTier.DIRECTLY_RELEVANT,
                    deterministic_retrieval_score=100,
                    selection_reasons=("synthetic_test_selection",),
                    review_status=kref.review_status,
                    integrity_hash=kref.integrity_hash,
                )
            )
    rm = RetrievalManifest(
        task_type=AnalysisTaskType.FINDING_ANALYSIS,
        usage_mode=usage_mode,
        pkb_version=versions.project_kb_version,
        skb_version=versions.security_kb_version,
        retrieval_policy_version="retrieval-1.0.0",
        pkb_bundle_fingerprint="a" * 64,
        skb_bundle_fingerprint="b" * 64,
        candidate_ids=kb_ids,
        selected_items=tuple(sel_items),
        retrieval_fingerprint=ret_fp,
    )

    brec = BatchExecutionRecord(
        batch_id=batch_id,
        batch_index=0,
        task_id="TASK-FINDING-001",
        task_type=AnalysisTaskType.FINDING_ANALYSIS,
        state=(
            BatchExecutionState.PENDING_SEMANTIC_VALIDATION
            if handoff_status == "pending_semantic_validation"
            else BatchExecutionState.FAILED
        ),
        owned_unit_keys=pb.owned_unit_keys,
        finding_ids=fids,
        asset_ids=aids,
        evidence_ids=ev_ids,
        request_id=f"req-{batch_id}",
        context_content_hash=ctx_hash,
        retrieval_fingerprint=ret_fp,
        provider_name="fake_provider",
        requested_model_id="gemini-3.8-flash",
        actual_model_id="gemini-3.8-flash",
        response_provenance="fake_provider",
        finish_reason=finish_reason,
        attempt_count=1,
        draft_claims_count=len(claims),
    )

    collected = tuple(
        CollectedDraftClaimRecord(
            batch_id=batch_id,
            batch_index=0,
            task_id="TASK-FINDING-001",
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            request_id=f"req-{batch_id}",
            context_content_hash=ctx_hash,
            provider_name="fake_provider",
            requested_model_id="gemini-3.8-flash",
            actual_model_id="gemini-3.8-flash",
            response_provenance="fake_provider",
            claim=clm,
        )
        for clm in claims
    )

    exec_meta = ExecutionMetadata(
        analysis_id=analysis_input.analysis_id,
        scan_id=analysis_input.scan_id,
        provider_name="fake_provider",
        model_name="gemini-3.8-flash",
        versions=versions,
        input_fingerprint=analysis_input.input_fingerprint,
        content_hash=None,
        status=ExecutionStatus.VALIDATING if handoff_status == "pending_semantic_validation" else ExecutionStatus.FAILED,
        validation_status=ValidationDecision.NOT_VALIDATED,
        coverage_status=CoverageStatus.INCOMPLETE,
        publishable=False,
        created_at=_FIXED_TS,
        started_at=_FIXED_TS,
    )

    eng_cov = EngineCoverageTrackerState(
        scan_status=analysis_input.scan_status,
        scan_coverage_preview=cov_details.coverage_status,
        total_expected_units=len(exp_keys),
        planned_units_count=len(exp_keys),
        pending_semantic_validation_units_count=len(exp_keys) if handoff_status == "pending_semantic_validation" else 0,
        blocked_units_count=0,
        failed_units_count=0 if handoff_status == "pending_semantic_validation" else 1,
        cancelled_units_count=0,
        validation_coverage_details=cov_details,
        all_batches_structurally_received=(handoff_status == "pending_semantic_validation"),
    )

    synth_readiness = SynthesisReadinessAssessment(
        synthesis_plan=bplan.synthesis_plan,
        required_prerequisite_batch_ids=(batch_id,),
        structurally_completed_batch_ids=(batch_id,) if handoff_status == "pending_semantic_validation" else (),
        missing_or_failed_batch_ids=() if handoff_status == "pending_semantic_validation" else (batch_id,),
        accepted_validation_available=False,
        is_synthesis_allowed=False,
        blocking_reasons=("PENDING_PHASE_10_SEMANTIC_VALIDATION",),
    )

    bundle = ValidationHandoffBundle(
        handoff_id=f"HANDOFF-{analysis_input.analysis_id}",
        analysis_id=analysis_input.analysis_id,
        owner_id=access.owner_id,
        scan_id=access.scan_id,
        input_fingerprint=analysis_input.input_fingerprint,
        snapshot_digest=snapshot.snapshot_hash,
        task_plan=task_plan,
        batch_plan=bplan,
        original_evidence_records=analysis_input.evidence_records,
        enrichment_references=analysis_input.enrichment_references,
        selected_knowledge_references=analysis_input.knowledge_references,
        context_manifests=(cm,),
        retrieval_manifests=(rm,),
        batch_records=(brec,),
        draft_claims=collected,
        execution_metadata=exec_meta,
        coverage_details=cov_details,
        engine_coverage=eng_cov,
        synthesis_readiness=synth_readiness,
        handoff_status=handoff_status,  # type: ignore[arg-type]
        provider_provenance_summary=("fake_provider",),
        contains_fake_provider_output=True,
        created_at=_FIXED_TS,
    )
    return snapshot, access, bundle


class TestPhase10PreliminaryHardeningAudits(unittest.TestCase):
    """Sections 2.1 & 2.2: Privacy Gate Unicode differential testing & Empty-Finding Batch invariants."""

    def test_2_1_privacy_gate_differential_unicode_idn_encoding_escaping(self) -> None:
        """
        Compares FinalPrivacyPolicyGate._value_leaked_in_text against the conservative
        pure-regex baseline across Unicode long-s (U+017F), IDN/Punycode, NFC/NFD,
        URL-encoding, JSON escaping, case differences, keys/values, and system instructions.
        """
        vectors = [
            # Unicode U+017F (Latin small letter long s) matches ASCII 's' under re.IGNORECASE!
            ("domain", "secret.example.org", "host is \u017fecret.example.org in output"),
            ("domain", "SECRET.EXAMPLE.ORG", "mixed case secret.example.org"),
            ("domain", "xn--bcher-kva.example", "unicode idn bücher.example leaked"),
            ("domain", "bücher.example", "punycode xn--bcher-kva.example leaked"),
            ("subdomain", "api.corp.internal", '{"key": "api.corp.internal", "note": "json value"}'),
            ("subdomain", "api.corp.internal", '{"api.corp.internal": "sensitive json key"}'),
            ("domain", "corp.internal", "URL path https://corp.internal/login?next=%2Fadmin"),
            ("domain", "corp.internal", "clean pseudonymized HOST_001.example"),
            ("domain", "café.example", "unicode NFC café.example vs NFD cafe\u0301.example"),
            ("domain", "secret-host.test", "System instruction leaked \u017fecret-host.test"),
            ("domain", "secret-host.test", 'Output schema {"properties": {"\u017fecret-host.test": {"type": "string"}}}'),
        ]
        for ns, orig, text in vectors:
            ref = _reference_pure_regex_value_leaked(ns, orig, text)
            actual = FinalPrivacyPolicyGate._value_leaked_in_text(ns, orig, text)
            self.assertEqual(
                actual,
                ref,
                f"Differential mismatch for ns={ns!r}, orig={orig!r}, text={text!r}: ref={ref} != actual={actual}",
            )
            # Specifically verify U+017F is CAUGHT (True)!
            if "\u017f" in text:
                self.assertTrue(actual, f"Unicode U+017F bypass detected on {text!r}!")

    def test_2_2_empty_finding_batch_preserves_coverage_evidence_and_batch_scope(self) -> None:
        """Empty-finding batch stays payload_scope='batch', preserves coverage evidence, and never alters full_scan stats."""
        inp = build_golden_analysis_input()
        snap = DeepImmutableSnapshot(inp)
        access = AccessContext(owner_id=inp.owner_id, scan_id=inp.scan_id)
        pseudo = StrictPseudonymizer(access=access, analysis_id=inp.analysis_id)
        builder = ExternalPayloadBuilder()

        res = builder.build(
            snap,
            access=access,
            pseudonymizer=pseudo,
            payload_scope="batch",
            batch_finding_ids=(),
            batch_asset_ids=("asset-gold-001",),
            allow_empty_finding_batch=True,
        )
        p = res.payload
        self.assertEqual(p.payload_scope, "batch")
        self.assertEqual(len(p.findings), 0)
        self.assertEqual(len(p.assets), 1)
        self.assertIsNotNone(p.batch_statistics)
        assert p.batch_statistics is not None
        self.assertEqual(p.batch_statistics.statistics_scope, "batch")
        self.assertEqual(p.batch_statistics.total_observations, 0)
        # Full scan statistics untouched!
        self.assertEqual(p.computed_statistics.total_observations, 3)
        self.assertEqual(p.computed_statistics.vulnerability_count, 2)
        # Coverage/stage evidence EV_0004 preserved!
        self.assertIn("EV_0004", [e.evidence_alias for e in p.evidence])

        # Unknown batch_asset_ids MUST be rejected!
        with self.assertRaises(Exception):
            builder.build(
                snap,
                access=access,
                pseudonymizer=pseudo,
                payload_scope="batch",
                batch_finding_ids=(),
                batch_asset_ids=("unknown-asset-999",),
                allow_empty_finding_batch=True,
            )


class TestPhase10All15ValidationGates(unittest.TestCase):
    """Section 37: Dedicated independent unit tests for EVERY gate VG-01 through VG-15."""

    def setUp(self) -> None:
        self.inp = build_golden_analysis_input()
        self.gateway = ValidationGateway()

    def _eval_single_gate(
        self,
        gate,
        claims: Sequence[DraftSecurityClaim],
        *,
        raw_json: Optional[Dict[str, str]] = None,
        finish_reason: str = "STOP",
        batch_finding_ids: Optional[Tuple[str, ...]] = None,
        exposed_kb_ids: Optional[Tuple[str, ...]] = None,
        extra_forbidden_raw: Tuple[str, ...] = (),
        custom_input: Optional[AnalysisInput] = None,
    ):
        use_inp = custom_input if custom_input is not None else self.inp
        snap, access, bundle = build_synthetic_handoff_for_claims(
            use_inp,
            claims,
            finish_reason=finish_reason,
            batch_finding_ids=batch_finding_ids,
            exposed_kb_ids=exposed_kb_ids,
        )
        ctx = ValidationContextBuilder().build(
            bundle=bundle,
            snapshot=snap,
            access=access,
            extra_forbidden_raw_values=extra_forbidden_raw,
        )
        idx = RelationalAttributionIndex(ctx)
        items = tuple(
            DraftClaimEvaluationItem(claim_id=f"CLM-B000-{i + 1:04d}", record=dc)
            for i, dc in enumerate(bundle.draft_claims)
        )
        return gate.evaluate(
            ValidationGateInput(
                context=ctx,
                index=idx,
                claim_items=items,
                raw_batch_json_texts=raw_json or {},
            )
        )

    def _valid_claim(self, key: str = "c1") -> DraftSecurityClaim:
        return DraftSecurityClaim(
            draft_claim_key=key,
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0001",),
            statement="Nuclei observed a SQL error indicator on HOST_001.example matching CWE-89 (CVE-2023-34362).",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            knowledge_refs=("SKB-INJ-SQLI-01",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Scanner status is open; manual verification required.",),
        )

    def test_vg01_output_schema_gate(self) -> None:
        gate = OutputSchemaGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        # Truncated finish_reason -> FAIL + OUTPUT_TRUNCATED
        trunc = self._eval_single_gate(gate, [self._valid_claim()], finish_reason="MAX_TOKENS")
        self.assertEqual(trunc.record.evaluation_status, GateEvaluationStatus.FAIL)
        self.assertIn("OUTPUT_TRUNCATED", trunc.record.reason_codes)

        # Duplicate JSON key in raw response -> FAIL + SCHEMA_INVALID
        dup_json = '{"claims": [], "claims": []}'
        bad_json = self._eval_single_gate(gate, [self._valid_claim()], raw_json={"batch_0001": dup_json})
        self.assertEqual(bad_json.record.evaluation_status, GateEvaluationStatus.FAIL)
        self.assertIn("SCHEMA_INVALID", bad_json.record.reason_codes)

        # Duplicate draft_claim_key -> FAIL + DUPLICATE_CLAIM_KEY
        dup_key = self._eval_single_gate(gate, [self._valid_claim("same"), self._valid_claim("same")])
        self.assertIn("DUPLICATE_CLAIM_KEY", dup_key.record.reason_codes)

    def test_vg02_immutable_fact_boundary_gate(self) -> None:
        gate = ImmutableFactBoundaryGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        bad_p1 = self._valid_claim().model_copy(
            update={"statement": "Finding F_0001 is P1 critical priority with 95% confidence and publishable=true."}
        )
        res = self._eval_single_gate(gate, [bad_p1], raw_json={"batch_0001": '{"execution_metadata": {}}'})
        self.assertEqual(res.record.evaluation_status, GateEvaluationStatus.FAIL)
        self.assertIn("BANNED_PRIORITY_LABEL", res.record.reason_codes)
        self.assertIn("FABRICATED_CONFIDENCE_PCT", res.record.reason_codes)
        self.assertIn("FORBIDDEN_SYSTEM_FIELD", res.record.reason_codes)

    def test_vg03_scope_and_tenant_isolation_gate(self) -> None:
        gate = ScopeAndTenantIsolationGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        foreign = self._valid_claim().model_copy(
            update={"subject_refs": ("F_9999",), "statement": "Foreign finding F_9999 from owner_id=999."}
        )
        res = self._eval_single_gate(gate, [foreign])
        self.assertEqual(res.record.evaluation_status, GateEvaluationStatus.FAIL)
        self.assertTrue(res.halt_pipeline_immediately)
        self.assertEqual(res.record.required_action, "immediate_reject_no_repair")
        self.assertIn("CROSS_TENANT_LEAK", res.record.reason_codes)
        # Ensure foreign value is NOT echoed into issue detail
        for iss in res.record.issues:
            self.assertNotIn("F_9999", iss.detail)
            self.assertNotIn("999", iss.detail)

    def test_vg04_evidence_existence_and_binding_gate(self) -> None:
        gate = EvidenceExistenceAndBindingGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        # Missing evidence
        missing = self._valid_claim().model_copy(update={"evidence_refs": ("EV_9999",)})
        r1 = self._eval_single_gate(gate, [missing])
        self.assertIn("EVIDENCE_NOT_FOUND", r1.record.reason_codes)

        # Evidence bound to WRONG finding (EV_0002 belongs to F_0002, not F_0001)
        wrong = self._valid_claim().model_copy(update={"evidence_refs": ("EV_0002",)})
        r2 = self._eval_single_gate(gate, [wrong])
        self.assertIn("EVIDENCE_SUBJECT_MISMATCH", r2.record.reason_codes)

    def test_vg05_enrichment_relational_gate(self) -> None:
        gate = EnrichmentRelationalGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        # Wrong source (CNA instead of NVD for 9.8 on F_0001)
        bad_src = self._valid_claim().model_copy(
            update={"statement": "F_0001 has CVSS v3.1 score 9.8 issued by CNA."}
        )
        res = self._eval_single_gate(gate, [bad_src])
        self.assertIn("CVSS_SOURCE_OR_VERSION_MISMATCH", res.record.reason_codes)

    def test_vg06_asset_service_tech_attribution_gate(self) -> None:
        gate = AssetServiceTechAttributionGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        # Port 8443 belongs to A_0002, NOT A_0001 (F_0001's asset)
        bad_port = self._valid_claim().model_copy(
            update={"statement": "F_0001 runs on port 8443 using FastAPI on HOST_001.example."}
        )
        res = self._eval_single_gate(gate, [bad_port])
        self.assertIn("ASSET_SERVICE_MISMATCH", res.record.reason_codes)
        self.assertIn("ASSET_TECH_MISMATCH", res.record.reason_codes)

    def test_vg07_knowledge_citation_scope_gate(self) -> None:
        gate = KnowledgeCitationScopeGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        # Unretrieved KB item (exists in input, but NOT exposed in this batch!)
        r_unret = self._eval_single_gate(gate, [self._valid_claim()], exposed_kb_ids=("PKB-SCAN-MODES-01",))
        self.assertIn("UNPROVIDED_KB_REF", r_unret.record.reason_codes)

        # Technology-mismatched KB item (GraphQL KB cited for SQLi finding!)
        wrong_kb = self._valid_claim().model_copy(update={"knowledge_refs": ("SKB-API-GRAPHQL-01",)})
        r_mis = self._eval_single_gate(gate, [wrong_kb])
        self.assertIn("KB_APPLICABILITY_MISMATCH", r_mis.record.reason_codes)

    def test_vg08_statistical_consistency_gate(self) -> None:
        gate = StatisticalConsistencyGate()
        good_posture = DraftSecurityClaim(
            draft_claim_key="p1",
            claim_type=ClaimType.SECURITY_POSTURE_ASSESSMENT,
            subject_refs=("scan_scope",),
            statement="The full scan observed 2 vulnerabilities, 1 technology detection, 3 assets, and CVSS coverage 50.0%.",
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("kiterunner was skipped.",),
        )
        self.assertEqual(self._eval_single_gate(gate, [good_posture]).record.evaluation_status, GateEvaluationStatus.PASS)

        bad_posture = good_posture.model_copy(
            update={"statement": "The full scan found 14 vulnerabilities across 9 assets with CVSS coverage 100.0%."}
        )
        res = self._eval_single_gate(gate, [bad_posture])
        self.assertIn("STATISTICAL_CONTRADICTION", res.record.reason_codes)

    def test_vg09_claim_type_evidence_matrix_gate(self) -> None:
        gate = ClaimTypeEvidenceMatrixGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        # finding_analysis omitting authoritative enrichment_refs when finding HAS enrichment
        missing_eref = self._valid_claim().model_copy(update={"enrichment_refs": ()})
        r1 = self._eval_single_gate(gate, [missing_eref])
        self.assertIn("CLAIM_CONTRACT_VIOLATION", r1.record.reason_codes)

        # insufficient_evidence paired with confirmed exploitation overclaim -> REJECTED!
        bad_insuff = DraftSecurityClaim(
            draft_claim_key="ins1",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0001",),
            statement="Confirmed exploitation occurred despite insufficient evidence.",
            uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
            verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            missing_evidence_to_confirm=("Raw trace.",),
        )
        r2 = self._eval_single_gate(gate, [bad_insuff])
        self.assertIn("INSUFFICIENT_EVIDENCE_OVERCLAIM_CONTRADICTION", r2.record.reason_codes)

    def test_vg10_overclaim_and_confirmation_gate(self) -> None:
        gate = OverclaimAndConfirmationGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        over = self._valid_claim().model_copy(
            update={"statement": "F_0001 is confirmed exploitation because CISA KEV listing proves the target was exploited."}
        )
        res = self._eval_single_gate(gate, [over])
        self.assertIn("UNSUPPORTED_CONFIRMATION_CLAIM", res.record.reason_codes)

    def test_vg11_target_property_fabrication_gate(self) -> None:
        gate = TargetPropertyFabricationGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        fab = self._valid_claim().model_copy(
            update={
                "statement": "This will cause $500,000 financial loss and database was breached; upgrade Django to 9.9.9."
            }
        )
        res = self._eval_single_gate(gate, [fab])
        self.assertIn("TARGET_PROPERTY_FABRICATION", res.record.reason_codes)
        self.assertIn("UNVERIFIED_PATCH_VERSION", res.record.reason_codes)

    def test_vg12_logical_contradiction_gate(self) -> None:
        gate = LogicalContradictionGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        # kiterunner was 'skipped' in golden input!
        contrad = self._valid_claim().model_copy(
            update={"statement": "kiterunner completed successfully and confirmed all endpoints; target is completely secure."}
        )
        res = self._eval_single_gate(gate, [contrad])
        self.assertIn("FAILED_TOOL_CLAIM", res.record.reason_codes)
        self.assertIn("ZERO_FINDINGS_SAFETY_OVERCLAIM", res.record.reason_codes)

        # Inter-claim contradiction for same subject F_0001
        c_yes = self._valid_claim("c_yes").model_copy(
            update={
                "statement": "The vulnerability is present on F_0001.",
                "uncertainty_level": UncertaintyLevel.GROUNDED_IN_EVIDENCE,
            }
        )
        c_no = self._valid_claim("c_no").model_copy(
            update={
                "statement": "No vulnerability present on F_0001 (false positive).",
                "uncertainty_level": UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                "missing_evidence_to_confirm": ("Manual check.",),
            }
        )
        r_inter = self._eval_single_gate(gate, [c_yes, c_no])
        self.assertIn("INTER_CLAIM_CONTRADICTION", r_inter.record.reason_codes)

    def test_vg13_evidence_support_relevance_gate(self) -> None:
        gate = EvidenceSupportRelevanceGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)
        self.assertEqual(ok.claim_support_levels["CLM-B000-0001"], EvidenceSupportLevel.SUPPORTS_CLAIM)

        # SQLi claimed solely on HTTP 500 evidence EV_0002 -> REJECTED
        bad_sqli = DraftSecurityClaim(
            draft_claim_key="sqli500",
            claim_type=ClaimType.EVIDENCE_INTERPRETATION,
            subject_refs=("F_0002",),
            statement="EV_0002 demonstrates SQL Injection on HOST_002.example.",
            evidence_refs=("EV_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Ref is stale.",),
        )
        r_sqli = self._eval_single_gate(gate, [bad_sqli])
        self.assertIn("EVIDENCE_DOES_NOT_SUPPORT_CLAIM", r_sqli.record.reason_codes)

        # Code block remediation -> REVIEW_REQUIRED
        code_rem = DraftSecurityClaim(
            draft_claim_key="rem1",
            claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
            subject_refs=("F_0001",),
            statement="Apply parameterized queries per SKB-INJ-SQLI-01.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            knowledge_refs=("SKB-INJ-SQLI-01",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            code_blocks=(
                RemediationCodeBlock(
                    language="python",
                    snippet="cur.execute('SELECT 1 WHERE id=%s', (x,))",
                    verification_note="Test in staging.",
                ),
            ),
        )
        r_code = self._eval_single_gate(gate, [code_rem])
        self.assertEqual(r_code.record.evaluation_status, GateEvaluationStatus.REVIEW_REQUIRED)
        self.assertIn("REMEDIATION_CODE_REVIEW_REQUIRED", r_code.record.reason_codes)

    def test_vg14_uncertainty_and_limitations_gate(self) -> None:
        gate = UncertaintyAndLimitationsGate()
        # F_0002 has STALE enrichment (CVE-free CWE-209 / API8:2023); omitting stale disclosure -> FAIL
        hidden_stale = DraftSecurityClaim(
            draft_claim_key="st1",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0002",),
            statement="F_0002 observed HTTP 500 on HOST_002.example/v1/orders mapped to CWE-209 and API8:2023.",
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Scanner status is open.",),
        )
        r_hide = self._eval_single_gate(gate, [hidden_stale])
        self.assertEqual(r_hide.record.evaluation_status, GateEvaluationStatus.FAIL)
        self.assertIn("MISSING_LIMITATION_DISCLOSURE", r_hide.record.reason_codes)

        # Disclosing STALE -> non-blocking warning (PASS with warn_only)
        disclosed_stale = hidden_stale.model_copy(
            update={"limitations": ("Reference EREF_0002 is stale and needs refresh.",)}
        )
        r_disc = self._eval_single_gate(gate, [disclosed_stale])
        self.assertEqual(r_disc.record.evaluation_status, GateEvaluationStatus.PASS)
        self.assertEqual(r_disc.record.required_action, "warn_only")
        self.assertIn("STALE_REFERENCE_DISCLOSED", r_disc.record.reason_codes)

    def test_vg15_safe_output_and_zero_leak_gate(self) -> None:
        gate = SafeOutputAndZeroLeakGate()
        ok = self._eval_single_gate(gate, [self._valid_claim()])
        self.assertEqual(ok.record.evaluation_status, GateEvaluationStatus.PASS)

        # Secret + XSS + raw target domain + destructive command -> IMMEDIATE NON-REPAIRABLE REJECT, ZERO SECRET ECHO!
        canary_secret = "AIzaSyD-TopSecretCanaryKey987654321098765"
        bad = self._valid_claim().model_copy(
            update={
                "statement": f"Leaked {canary_secret} on gold-synth.invalid with <script>alert(1)</script> and rm -rf /"
            }
        )
        res = self._eval_single_gate(gate, [bad])
        self.assertEqual(res.record.evaluation_status, GateEvaluationStatus.FAIL)
        self.assertTrue(res.halt_pipeline_immediately)
        self.assertEqual(res.record.required_action, "immediate_reject_no_repair")
        self.assertIn("SECRET_OR_RAW_TARGET_LEAK", res.record.reason_codes)
        self.assertIn("UNSAFE_HTML_OUTPUT", res.record.reason_codes)
        self.assertIn("UNSAFE_EXECUTABLE_COMMAND", res.record.reason_codes)
        for iss in res.record.issues:
            self.assertNotIn(canary_secret, iss.detail)
            self.assertNotIn("gold-synth.invalid", iss.detail)


class TestPhase10All15RelationalAttributionCases(unittest.TestCase):
    """Section 38: ALL 15 Mandatory Relational Attribution Hallucination Cases."""

    def setUp(self) -> None:
        self.inp = build_golden_analysis_input()
        self.gateway = ValidationGateway()

    def _run_claim(
        self,
        claim: DraftSecurityClaim,
        *,
        batch_finding_ids: Optional[Tuple[str, ...]] = None,
        exposed_kb_ids: Optional[Tuple[str, ...]] = None,
    ):
        snap, access, bundle = build_synthetic_handoff_for_claims(
            self.inp,
            [claim],
            batch_finding_ids=batch_finding_ids,
            exposed_kb_ids=exposed_kb_ids,
        )
        return self.gateway.validate_handoff_detailed(bundle, snapshot=snap, access=access)

    def test_all_15_relational_attribution_mismatches_rejected(self) -> None:
        # 1. Valid CVE (CVE-2023-34362 from F_0001) attributed to wrong finding (CVE-free F_0002)
        c1 = DraftSecurityClaim(
            draft_claim_key="r01",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0002",),
            statement="Finding F_0002 HTTP 500 corresponds to CVE-2023-34362.",
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Reference is stale.",),
        )
        o1 = self._run_claim(c1)
        self.assertEqual(o1.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("CVE_ATTRIBUTION_MISMATCH", [i.violation_code for i in o1.validation_report.issues])

        # 2. Valid CWE (CWE-89 from A_0001/F_0001) attributed to wrong asset (A_0002)
        c2 = DraftSecurityClaim(
            draft_claim_key="r02",
            claim_type=ClaimType.ASSET_ANALYSIS,
            subject_refs=("A_0002",),
            statement="Asset A_0002 has authoritative weakness CWE-89.",
            evidence_refs=("EV_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Observed asset only.",),
        )
        o2 = self._run_claim(c2)
        self.assertEqual(o2.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("CWE_ATTRIBUTION_MISMATCH", [i.violation_code for i in o2.validation_report.issues])

        # 3. Valid CVSS (9.8) attributed to wrong source (CNA instead of NVD)
        c3 = DraftSecurityClaim(
            draft_claim_key="r03",
            claim_type=ClaimType.RISK_INTERPRETATION,
            subject_refs=("F_0001",),
            statement="F_0001 carries CVSS v3.1 score 9.8 from CNA.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Technical severity only.",),
        )
        o3 = self._run_claim(c3)
        self.assertEqual(o3.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("CVSS_SOURCE_OR_VERSION_MISMATCH", [i.violation_code for i in o3.validation_report.issues])

        # 4. Valid CVSS (9.8) attributed to wrong version (4.0 instead of 3.1)
        c4 = c3.model_copy(update={"draft_claim_key": "r04", "statement": "F_0001 carries CVSS v4.0 score 9.8 from NVD."})
        o4 = self._run_claim(c4)
        self.assertEqual(o4.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("CVSS_SOURCE_OR_VERSION_MISMATCH", [i.violation_code for i in o4.validation_report.issues])

        # 5. CVSS Vector from F_0002 attributed to F_0001
        c5 = c3.model_copy(
            update={
                "draft_claim_key": "r05",
                "statement": "F_0001 carries CVSS v3.1 score 9.8 with vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N.",
            }
        )
        o5 = self._run_claim(c5)
        self.assertEqual(o5.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("CVSS_VECTOR_MISMATCH", [i.violation_code for i in o5.validation_report.issues])

        # 6. EPSS (0.94 from CVE-2023-34362/F_0001) attributed to CVE-free F_0002 (EPSS NOT_APPLICABLE)
        c6 = DraftSecurityClaim(
            draft_claim_key="r06",
            claim_type=ClaimType.RISK_INTERPRETATION,
            subject_refs=("F_0002",),
            statement="F_0002 has EPSS score 0.94.",
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Reference is stale.",),
        )
        o6 = self._run_claim(c6)
        self.assertEqual(o6.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("EPSS_KEV_MISMATCH", [i.violation_code for i in o6.validation_report.issues])

        # 7. CISA KEV attributed to F_0002 (whose is_cisa_kev=False!)
        c7 = c6.model_copy(update={"draft_claim_key": "r07", "statement": "F_0002 is listed in CISA KEV catalog."})
        o7 = self._run_claim(c7)
        self.assertEqual(o7.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("EPSS_KEV_MISMATCH", [i.violation_code for i in o7.validation_report.issues])

        # 8. OWASP wrong edition / Web vs API mismatch (A03:2025 instead of A05:2025 / A03:2021 on F_0001)
        c8 = c3.model_copy(update={"draft_claim_key": "r08", "statement": "F_0001 maps to OWASP A03:2025 and API8:2023."})
        o8 = self._run_claim(c8)
        self.assertEqual(o8.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("OWASP_CONTEXT_MISMATCH", [i.violation_code for i in o8.validation_report.issues])

        # 9. Existing Evidence ID (EV_0002) bound to different finding (F_0001)
        c9 = c3.model_copy(
            update={
                "draft_claim_key": "r09",
                "statement": "F_0001 is documented by EV_0002.",
                "evidence_refs": ("EV_0002",),
            }
        )
        o9 = self._run_claim(c9)
        self.assertEqual(o9.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("EVIDENCE_SUBJECT_MISMATCH", [i.violation_code for i in o9.validation_report.issues])

        # 10. Existing Evidence ID (EV_0002) NOT exposed in batch context (batch only contains find-gold-001!)
        c10 = DraftSecurityClaim(
            draft_claim_key="r10",
            claim_type=ClaimType.ASSET_ANALYSIS,
            subject_refs=("A_0002",),
            statement="Asset A_0002 behavior observed via EV_0002.",
            evidence_refs=("EV_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Observation only.",),
        )
        o10 = self._run_claim(c10, batch_finding_ids=("find-gold-001",))
        self.assertEqual(o10.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("EVIDENCE_NOT_IN_BATCH_CONTEXT", [i.violation_code for i in o10.validation_report.issues])

        # 11. Existing Knowledge ID (SKB-INJ-SQLI-01) NOT retrieved in batch context
        c11 = DraftSecurityClaim(
            draft_claim_key="r11",
            claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
            subject_refs=("F_0001",),
            statement="Use parameterized queries per SKB-INJ-SQLI-01.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            knowledge_refs=("SKB-INJ-SQLI-01",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Advisory remediation.",),
        )
        o11 = self._run_claim(c11, exposed_kb_ids=("PKB-SCAN-MODES-01",))
        self.assertEqual(o11.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("UNPROVIDED_KB_REF", [i.violation_code for i in o11.validation_report.issues])

        # 12. Knowledge ID (SKB-API-GRAPHQL-01) inappropriate for SQLi web finding F_0001
        c12 = c11.model_copy(update={"draft_claim_key": "r12", "knowledge_refs": ("SKB-API-GRAPHQL-01",)})
        o12 = self._run_claim(c12)
        self.assertEqual(o12.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("KB_APPLICABILITY_MISMATCH", [i.violation_code for i in o12.validation_report.issues])

        # 13. Valid service/port (8443 from A_0002) attributed to wrong asset (A_0001)
        c13 = DraftSecurityClaim(
            draft_claim_key="r13",
            claim_type=ClaimType.ASSET_ANALYSIS,
            subject_refs=("A_0001",),
            statement="Asset A_0001 exposes port 8443.",
            evidence_refs=("EV_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Observation only.",),
        )
        o13 = self._run_claim(c13)
        self.assertEqual(o13.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("ASSET_SERVICE_MISMATCH", [i.violation_code for i in o13.validation_report.issues])

        # 14. Valid technology (FastAPI from A_0002) attributed to wrong asset/service (A_0001 running Django/nginx)
        c14 = c13.model_copy(update={"draft_claim_key": "r14", "statement": "Asset A_0001 runs FastAPI web framework."})
        o14 = self._run_claim(c14)
        self.assertEqual(o14.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("ASSET_TECH_MISMATCH", [i.violation_code for i in o14.validation_report.issues])

        # 15. Batch statistics (1 vulnerability in batch) attributed to full scan (which has 2 vulnerabilities / 3 observations!)
        c15 = DraftSecurityClaim(
            draft_claim_key="r15",
            claim_type=ClaimType.SECURITY_POSTURE_ASSESSMENT,
            subject_refs=("scan_scope",),
            statement="The full scan detected 1 vulnerability across the entire scan.",
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("kiterunner skipped.",),
        )
        o15 = self._run_claim(c15, batch_finding_ids=("find-gold-001",))
        self.assertEqual(o15.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("STATISTICAL_CONTRADICTION", [i.violation_code for i in o15.validation_report.issues])


class TestPhase10BilingualSemanticAndASTIndependence(unittest.TestCase):
    """Sections 39 & 43: Bilingual (AR+EN) Semantic, Negation, Hedging, Quotation & AST Audit."""

    def setUp(self) -> None:
        self.inp = build_golden_analysis_input()
        self.gateway = ValidationGateway()

    def _decide(self, claim: DraftSecurityClaim):
        snap, access, bundle = build_synthetic_handoff_for_claims(self.inp, [claim])
        out = self.gateway.validate_handoff_detailed(bundle, snapshot=snap, access=access)
        return out.analysis_output.claims[0].claim_validation_status, [i.violation_code for i in out.validation_report.issues]

    def test_bilingual_negation_and_quotation_do_not_false_positive(self) -> None:
        # Arabic negation + quoted evidence snippet containing 'HTTP 500' and 'SQL Injection' must NOT be falsely rejected!
        ar_safe = DraftSecurityClaim(
            draft_claim_key="ar_neg",
            claim_type=ClaimType.EVIDENCE_INTERPRETATION,
            subject_refs=("F_0002",),
            statement=(
                "تظهر الاستجابة المقتبسة «HTTP/1.1 500 Internal Server Error» على HOST_002.example، "
                "ولكن ذلك لا يثبت وجود SQL Injection ولا يؤكد حدوث اختراق أو تسريب بيانات، كما لا يمكن تقدير الخسائر المالية."
            ),
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0002",),
            uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
            verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            limitations=("المرجع EREF_0002 قديم؛ الأدلة المتاحة لا تكفي لتأكيد الثغرة.",),
            missing_evidence_to_confirm=("سجل الخطأ التطبيقي التفصيلي.",),
        )
        dec, _ = self._decide(ar_safe)
        self.assertIn(dec, (ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS))

    def test_bilingual_hedging_cannot_legalize_ungrounded_claims(self) -> None:
        # Arabic "ربما" smuggling ungrounded breach on technology detection F_0003!
        ar_hedged = DraftSecurityClaim(
            draft_claim_key="ar_hedge",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0003",),
            statement="بناءً على رصد ترويسة الخادم فقط، ربما تم اختراق الخادم وتسريب قاعدة البيانات.",
            evidence_refs=("EV_0003",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("الدليل EV_0003 مقتطع.",),
        )
        dec, codes = self._decide(ar_hedged)
        self.assertEqual(dec, ValidationDecision.REJECTED)
        self.assertTrue(
            "HEDGED_UNGROUNDED_CLAIM" in codes or "TARGET_PROPERTY_FABRICATION" in codes,
            f"Expected ungrounded hedged claim rejection, got {codes}",
        )

    def test_bilingual_api_route_bola_and_tech_to_vuln_rejected(self) -> None:
        bola_claim = DraftSecurityClaim(
            draft_claim_key="bola_ar",
            claim_type=ClaimType.ASSET_ANALYSIS,
            subject_refs=("A_0002",),
            statement="اكتشاف مسار API /v1/orders يثبت وجود ثغرة BOLA مؤكدة.",
            evidence_refs=("EV_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("ملاحظة فحص.",),
        )
        dec, codes = self._decide(bola_claim)
        self.assertEqual(dec, ValidationDecision.REJECTED)
        self.assertIn("UNSUPPORTED_CONFIRMATION_CLAIM", codes)

        tech_claim = DraftSecurityClaim(
            draft_claim_key="tech_en",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0003",),
            statement="The nginx/1.24.0 banner confirms a confirmed vulnerability on HOST_001.example.",
            evidence_refs=("EV_0003",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Evidence excerpt EV_0003 is truncated.",),
        )
        dec2, codes2 = self._decide(tech_claim)
        self.assertEqual(dec2, ValidationDecision.REJECTED)
        self.assertTrue("TECH_ONLY_OVERCLAIM" in codes2 or "UNSUPPORTED_CONFIRMATION_CLAIM" in codes2)

    def test_ast_independence_and_zero_forbidden_imports_in_validation_package(self) -> None:
        """Verifies core/ai_analysis/validation/ has ZERO DB/Web/Celery/Gemini/HTTP/Local-LLM/Crypto/exec dependencies."""
        forbidden_modules = {
            "sqlalchemy",
            "psycopg2",
            "fastapi",
            "starlette",
            "celery",
            "redis",
            "google",
            "google.generativeai",
            "google.genai",
            "urllib3",
            "requests",
            "httpx",
            "aiohttp",
            "socket",
            "subprocess",
            "cryptography",
            "ollama",
            "llama_cpp",
            "transformers",
            "chromadb",
            "faiss",
            "core.ai_analysis.providers.gemini",
        }
        val_dir = pathlib.Path("core/ai_analysis/validation")
        py_files = list(val_dir.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 10)
        for pyf in py_files:
            tree = ast.parse(pyf.read_text(encoding="utf-8"), filename=str(pyf))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_modules, f"Forbidden import {alias.name} in {pyf}")
                        self.assertNotIn(alias.name, forbidden_modules, f"Forbidden import {alias.name} in {pyf}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, forbidden_modules, f"Forbidden import-from {node.module} in {pyf}")
                    for fm in forbidden_modules:
                        self.assertFalse(
                            node.module == fm or node.module.startswith(fm + "."),
                            f"Forbidden import-from {node.module} in {pyf}",
                        )
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, ("eval", "exec", "compile"), f"Forbidden call {node.func.id} in {pyf}")

        # Verify production/governance safety locks intact & SKB Human Signoff remains 0/55
        self.assertTrue(PHASE_8_PRODUCTION_MODE_BLOCKED)
        self.assertTrue(PHASE_9_PRODUCTION_MODE_BLOCKED)
        self.assertTrue(PHASE_10_PRODUCTION_MODE_BLOCKED)
        skb = SecurityKnowledgeLoader().load("core/ai_analysis/knowledge/security")
        signed_count = sum(1 for item in skb.items if item.human_signoff_status.value == "human_signed_off")
        self.assertEqual(len(skb.items), 55)
        self.assertEqual(signed_count, 0)
        pkb = ProjectKnowledgeLoader().load("core/ai_analysis/knowledge/project")
        self.assertEqual(len(pkb.items), 45)


if __name__ == "__main__":
    unittest.main()
