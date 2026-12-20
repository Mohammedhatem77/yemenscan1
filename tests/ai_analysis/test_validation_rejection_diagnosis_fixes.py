"""
Targeted regression tests for ISAE Validation Rejection Diagnosis fixes:
1. VG-06 accepts URLs explicitly documented inside a subject finding's authoritative
   description/evidence while strictly rejecting fabricated and cross-asset URLs.
2. VG-09 & VG-13 ground scan_coverage_assessment (`coverage_observation`) and
   metadata-only `asset_analysis` claims in deterministic statistics/tool logs/assets
   without requiring individual HTTP evidence_refs or forcing `insufficient_evidence`,
   while still blocking ungrounded vulnerability families and escalating vague prose
   to `REVIEW_REQUIRED`.
3. VG-09 & VG-14 never reject valid claims merely because CVE/CWE/CVSS/EPSS/KEV are
   absent and SKB items are excluded in production (`not_yet_human_signed_off`), while
   still rejecting affirmative ungrounded metric citations and missing-enrichment overclaims.
4. VG-10 accepts honest epistemic disclaimers (including infix negation) and valid
   `insufficient_evidence` claims, while still strictly rejecting overclaims and hedging.
5. Targeted Claim Repair (`LiveISAERuntimeService._build_targeted_repair_callback`) passes
   `FinalPayloadValidator` via `trusted_repair_directive`, invokes the provider ONLY for
   the failing subject(s), deduplicates `draft_claim_key`, and never re-runs succeeded
   batches — while unauthorized `system_instruction` tampering still triggers
   `SYSTEM_INSTRUCTION_INTEGRITY_MISMATCH`.
6. Gate result serialization & `blocking_reason_codes` truthfully reflect failed gates
   (including post-gate `VG-09: MISSING_ANALYTICAL_OBLIGATION`) and review-required gates.
7. The 4 mandatory SKB items remain `not_yet_human_signed_off` (zero auto-approval).
"""

from __future__ import annotations

import threading
import unittest
from datetime import datetime, timezone

from core.ai_analysis.context.batch_planner import BatchPlanner
from core.ai_analysis.context.context_builder import BuiltContextPackage, ContextBuilder
from core.ai_analysis.context.contracts import RetrievalPolicyConfig
from core.ai_analysis.context.payload_validator import FinalPayloadValidator
from core.ai_analysis.engine.orchestrator import AnalysisOrchestrator
from core.ai_analysis.contracts.claims import AIAnalysisPayload, DraftSecurityClaim
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    InternalAssetRecord,
    InternalFindingRecord,
    SeverityCounts,
    ToolExecutionSummary,
)
from core.ai_analysis.contracts.provenance import DataLimitationRecord
from core.ai_analysis.contracts.provider import ModelConfig, TokenUsage
from core.ai_analysis.enums import (
    ClaimType,
    DataAvailabilityState,
    EvidenceRepresentationType,
    ExecutionStatus,
    SensitivityClass,
    UncertaintyLevel,
    ValidationDecision,
    VerificationRequirement,
)
from core.ai_analysis.integration.live_runtime import (
    EphemeralISAERuntimeStore,
    ISAERuntimeSettingsModel,
    ISAERuntimeSettingsStore,
    LiveRuntimeAnalysisService,
    build_process_runtime_trust_keys,
)
from core.ai_analysis.knowledge import (
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.privacy.attestation import PrivacyAttestationService
from core.ai_analysis.privacy.gate import FinalPrivacyPolicyGate
from core.ai_analysis.privacy.policy import (
    AccountTier,
    DataProcessingApproval,
    PrivacyPolicyConfig,
    PrivacyPolicyEngine,
)
from core.ai_analysis.privacy.pseudonymization import StrictPseudonymizer
from core.ai_analysis.prompts.registry import AnalysisTaskType, PromptRegistry
from core.ai_analysis.providers.base import ProviderInfo
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import compute_input_fingerprint, sha256_canonical
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from core.ai_analysis.validation.contracts import EvidenceSupportLevel, GateEvaluationStatus
from core.ai_analysis.validation.gateway import ValidationGateway
from core.ai_analysis.validation.gates.base import DraftClaimEvaluationItem, ValidationGateInput
from core.ai_analysis.validation.gates.relational_and_knowledge import AssetServiceTechAttributionGate
from core.ai_analysis.validation.gates.semantic_and_safety import (
    ClaimTypeEvidenceMatrixGate,
    EvidenceSupportRelevanceGate,
    OverclaimAndConfirmationGate,
)
from core.ai_analysis.validation.relational_index import RelationalAttributionIndex
from core.ai_analysis.validation.validation_context import ValidationContextBuilder
from tests.ai_analysis.golden_validation_dataset import build_golden_analysis_input
from tests.ai_analysis.test_phase10_gates_and_relational import build_synthetic_handoff_for_claims
from tests.ai_analysis.test_runtime_stability_and_failure_recovery import (
    _CleanFakeProvider,
    _make_orchestrator_for_provider,
)


def _build_no_enrichment_and_coverage_input() -> AnalysisInput:
    """Builds a realistic scan with:
    - F_0001 on A_0001 (port 2082) whose description_sanitized quotes https://TARGET_DOMAIN_1/
      and has ZERO enrichment_references (no CVE/CWE/CVSS/EPSS/KEV/OWASP).
    - A_0002 (port 8443) with NO findings and NO HTTP evidence records (metadata only).
    """
    assets = (
        InternalAssetRecord(
            asset_id="asset-1",
            asset_alias="A_0001",
            asset_type="web_service",
            real_value="http://demo-target.invalid:2082",
            pseudonymized_value="http://TARGET_DOMAIN_1:2082",
            scope_status="in_scope_full",
            is_api=False,
            open_ports=(2082,),
            status_code=403,
            webserver="cloudflare",
            technologies=("Cloudflare", "HTTP/3"),
            cpes=(),
        ),
        InternalAssetRecord(
            asset_id="asset-2",
            asset_alias="A_0002",
            asset_type="web_service",
            real_value="https://demo-target.invalid:8443",
            pseudonymized_value="https://TARGET_DOMAIN_1:8443",
            scope_status="in_scope_full",
            is_api=False,
            open_ports=(8443,),
            status_code=200,
            webserver="cloudflare",
            technologies=("Cloudflare", "PHP:8.1.2"),
            cpes=(),
        ),
    )
    findings = (
        InternalFindingRecord(
            finding_id="finding-1",
            finding_alias="F_0001",
            asset_id="asset-1",
            asset_alias="A_0001",
            finding_category="vulnerability",
            source_tool="wapiti",
            source_rule="Wapiti DAST-finding-1",
            title_sanitized="Content Security Policy (CSP) Misconfiguration",
            description_sanitized=(
                'CSP "script-src" value is not safe for URL: https://TARGET_DOMAIN_1/\n'
                'CSP attribute "frame-ancestors" is missing for URL: https://TARGET_DOMAIN_1/'
            ),
            real_affected_url="http://demo-target.invalid:2082/",
            pseudonymized_affected_url="http://TARGET_DOMAIN_1:2082/",
            scanner_severity="low",
            effective_severity="low",
            severity_source="scanner_wapiti_dast",
            verification_status="open",
            is_api_context=False,
            evidence_aliases=("EV_0001",),
            enrichment_ref_aliases=(),
        ),
    )
    evidences = (
        EvidenceRecord(
            evidence_id="ev-1",
            evidence_alias="EV_0001",
            scan_id="scan-diag-001",
            finding_id="finding-1",
            asset_id="asset-1",
            evidence_source="Wapiti DAST",
            evidence_type="scanner_output",
            representation_type=EvidenceRepresentationType.EXCERPT,
            sensitivity_class=SensitivityClass.PSEUDONYMIZED,
            sanitized_pseudonymized_excerpt="GET / HTTP/1.1 Host: TARGET_DOMAIN_1:2082 -> 403; CSP is not set for URL: http://TARGET_DOMAIN_1:2082/",
            excerpt_truncated=False,
            redaction_applied=True,
            pseudonymization_applied=True,
            integrity_hash=sha256_canonical({"ev": "ev-1"}),
            original_data_location="scans/scan-diag-001/finding-1",
            raw_excerpt_encrypted_ref="live://scan-diag-001/finding-1",
            collection_timestamp=datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc),
        ),
    )
    tools = (
        ToolExecutionSummary(tool_name="nuclei", status="success", duration_sec=0.5),
        ToolExecutionSummary(tool_name="wapiti", status="success", duration_sec=0.6),
    )
    stats = ComputedStatistics(
        statistics_scope="full_scan",
        vulnerability_count=1,
        technology_detection_count=0,
        informational_count=0,
        unknown_severity_count=0,
        vulnerabilities_with_verified_cvss_count=0,
        vulnerabilities_without_verified_cvss_count=1,
        vulnerabilities_with_stale_cvss_count=0,
        cvss_coverage_percentage=0.0,
        quarantined_test_count=0,
        total_observations=1,
        severity_counts=SeverityCounts(critical=0, high=0, medium=0, low=1, none=0, informational=0, unknown=0),
    )
    lims = (
        DataLimitationRecord(
            limitation_code="UNAVAILABLE_CVSS_METRICS",
            availability_state=DataAvailabilityState.UNAVAILABLE,
            affected_scope="scan_scope",
            detail="1 of 1 vulnerability findings lack official published CVSS scores.",
        ),
    )
    fp = sha256_canonical(
        {
            "scan_id": "scan-diag-001",
            "assets": [a.model_dump(mode="json") for a in assets],
            "findings": [f.model_dump(mode="json") for f in findings],
            "stats": stats.model_dump(mode="json"),
        }
    )
    return AnalysisInput(
        analysis_id="analysis-diag-001",
        scan_id="scan-diag-001",
        owner_id=1,
        scan_mode="sequential",
        scan_status="completed",
        target_domain_real="demo-target.invalid",
        target_domain_alias="TARGET_DOMAIN_1",
        origin_ip_availability=DataAvailabilityState.NOT_COLLECTED,
        assets=assets,
        findings=findings,
        evidence_records=evidences,
        enrichment_references=(),
        knowledge_references=(),
        tool_executions=tools,
        computed_statistics=stats,
        data_limitations=lims,
        input_fingerprint=fp,
    )


class TestValidationRejectionDiagnosisFixes(unittest.TestCase):
    def setUp(self) -> None:
        self.pkb = ProjectKnowledgeRegistry.load_default()
        self.skb = SecurityKnowledgeRegistry.load_default()
        self.prompts = PromptRegistry.load_default()
        self.gateway = ValidationGateway()

    def test_01_vg06_accepts_url_in_subject_description_and_rejects_fabricated_or_cross_asset_url(self) -> None:
        inp = _build_no_enrichment_and_coverage_input()
        valid_claim = DraftSecurityClaim(
            draft_claim_key="c_ok",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0001",),
            statement=(
                "Wapiti observation F_0001 reports missing CSP on http://TARGET_DOMAIN_1:2082/ while "
                "description_sanitized lists unsafe script-src directives for https://TARGET_DOMAIN_1/."
            ),
            evidence_refs=("EV_0001",),
            enrichment_refs=(),
            knowledge_refs=("PKB-TOOL-WAPITI-01",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Discrepancy between EV_0001 and description_sanitized requires header verification.",),
        )
        fabricated_url_claim = valid_claim.model_copy(
            update={
                "draft_claim_key": "c_fab",
                "statement": valid_claim.statement + " Also seen on https://attacker-hallucinated.example/login.",
            }
        )
        cross_asset_url_claim = valid_claim.model_copy(
            update={
                "draft_claim_key": "c_cross",
                "statement": valid_claim.statement + " Also affects https://TARGET_DOMAIN_1:8443/admin.",
            }
        )

        snap, access, bundle = build_synthetic_handoff_for_claims(
            inp,
            [valid_claim, fabricated_url_claim, cross_asset_url_claim],
            exposed_kb_ids=("PKB-TOOL-WAPITI-01",),
        )
        ctx = ValidationContextBuilder().build(
            bundle=bundle, snapshot=snap, access=access, pkb_registry=self.pkb, skb_registry=self.skb
        )
        idx = RelationalAttributionIndex(ctx)
        items = tuple(
            DraftClaimEvaluationItem(claim_id=f"CLM-B000-{i + 1:04d}", record=dc)
            for i, dc in enumerate(bundle.draft_claims)
        )
        res = AssetServiceTechAttributionGate().evaluate(
            ValidationGateInput(context=ctx, index=idx, claim_items=items)
        )
        by_cid = {iss.claim_id: iss.violation_code for iss in res.record.issues}
        self.assertNotIn("CLM-B000-0001", by_cid)
        self.assertEqual(by_cid.get("CLM-B000-0002"), "URL_NOT_IN_SCAN")
        self.assertEqual(by_cid.get("CLM-B000-0003"), "URL_NOT_IN_SCAN")

    def test_02_scan_coverage_and_metadata_asset_claims_with_empty_evidence_ground_cleanly(self) -> None:
        inp = _build_no_enrichment_and_coverage_input()
        cov_claim = DraftSecurityClaim(
            draft_claim_key="cov1",
            claim_type=ClaimType.COVERAGE_OBSERVATION,
            subject_refs=("scan_scope",),
            statement=(
                "In sequential scan mode for TARGET_DOMAIN_1, nuclei and wapiti reported status success "
                "with 1 total scanner-reported observation across 2 assets and 0.0% CVSS coverage."
            ),
            evidence_refs=(),
            enrichment_refs=(),
            knowledge_refs=("PKB-SEM-COVERAGE-01",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("External automated scan boundary only; internal configuration was not collected.",),
        )
        asset_meta_claim = DraftSecurityClaim(
            draft_claim_key="asset2",
            claim_type=ClaimType.ASSET_ANALYSIS,
            subject_refs=("A_0002",),
            statement=(
                "Asset A_0002 (https://TARGET_DOMAIN_1:8443) was observed as an in_scope_full web_service "
                "on port 8443 returning HTTP status 200 with Cloudflare and PHP:8.1.2."
            ),
            evidence_refs=(),
            enrichment_refs=(),
            knowledge_refs=("PKB-SCAN-ASSETS-01",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("No findings were linked to A_0002; metadata reflects external probing only.",),
        )
        # Negative control: ungrounded vulnerability family in coverage claim MUST STILL BE REJECTED!
        bad_cov_rce = cov_claim.model_copy(
            update={
                "draft_claim_key": "cov_rce",
                "statement": "Scan coverage indicates Remote Code Execution (RCE) across nuclei and wapiti.",
            }
        )
        # Negative control: vague ungrounded prose on A_0002 MUST escalate to REVIEW_REQUIRED!
        vague_asset = asset_meta_claim.model_copy(
            update={
                "draft_claim_key": "asset_vague",
                "statement": "General architecture appears complex and warrants broader governance discussions.",
            }
        )
        # Negative control: asset A_0001 HAS EV_0001 exposed in the batch -> omitting evidence_refs STILL FAILS VG-09!
        asset1_missing_ev = DraftSecurityClaim(
            draft_claim_key="asset1_noev",
            claim_type=ClaimType.ASSET_ANALYSIS,
            subject_refs=("A_0001",),
            statement="Asset A_0001 exposes port 2082 with Cloudflare.",
            evidence_refs=(),
            enrichment_refs=(),
            knowledge_refs=("PKB-SCAN-ASSETS-01",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("External observation.",),
        )

        snap, access, bundle = build_synthetic_handoff_for_claims(
            inp,
            [cov_claim, asset_meta_claim, bad_cov_rce, vague_asset, asset1_missing_ev],
            exposed_kb_ids=("PKB-SEM-COVERAGE-01", "PKB-SCAN-ASSETS-01"),
        )
        ctx = ValidationContextBuilder().build(
            bundle=bundle, snapshot=snap, access=access, pkb_registry=self.pkb, skb_registry=self.skb
        )
        idx = RelationalAttributionIndex(ctx)
        items = tuple(
            DraftClaimEvaluationItem(claim_id=f"CLM-B000-{i + 1:04d}", record=dc)
            for i, dc in enumerate(bundle.draft_claims)
        )
        vg09 = ClaimTypeEvidenceMatrixGate().evaluate(ValidationGateInput(context=ctx, index=idx, claim_items=items))
        vg13 = EvidenceSupportRelevanceGate().evaluate(ValidationGateInput(context=ctx, index=idx, claim_items=items))

        vg09_by_cid = {iss.claim_id: iss.violation_code for iss in vg09.record.issues}
        vg13_by_cid = {iss.claim_id: (iss.violation_code, iss.severity) for iss in vg13.record.issues}

        self.assertNotIn("CLM-B000-0001", vg09_by_cid)
        self.assertNotIn("CLM-B000-0002", vg09_by_cid)
        self.assertEqual(vg09_by_cid.get("CLM-B000-0005"), "CLAIM_CONTRACT_VIOLATION")

        self.assertEqual(vg13.claim_support_levels["CLM-B000-0001"], EvidenceSupportLevel.SUPPORTS_CLAIM)
        self.assertEqual(vg13.claim_support_levels["CLM-B000-0002"], EvidenceSupportLevel.SUPPORTS_CLAIM)
        self.assertEqual(vg13_by_cid.get("CLM-B000-0003"), ("EVIDENCE_DOES_NOT_SUPPORT_CLAIM", "blocking_reject"))
        self.assertEqual(vg13_by_cid.get("CLM-B000-0004"), ("EVIDENCE_SUPPORT_UNVERIFIED", "blocking_review"))

    def test_03_missing_cve_cwe_cvss_epss_kev_and_excluded_skb_do_not_falsely_reject(self) -> None:
        inp = _build_no_enrichment_and_coverage_input()
        # Finding F_0001 has NO CVE, NO CWE, NO CVSS, NO EPSS, NO KEV, NO OWASP; and NO SKB is exposed in batch (production!)
        claims = [
            DraftSecurityClaim(
                draft_claim_key="fa1",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=("F_0001",),
                statement="Wapiti reported a low-severity CSP misconfiguration on http://TARGET_DOMAIN_1:2082/.",
                evidence_refs=("EV_0001",),
                enrichment_refs=(),
                knowledge_refs=("PKB-TOOL-WAPITI-01",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                limitations=("No official CVE, CWE, CVSS, EPSS, or KEV enrichment is available.",),
            ),
            DraftSecurityClaim(
                draft_claim_key="risk1",
                claim_type=ClaimType.RISK_INTERPRETATION,
                subject_refs=("F_0001",),
                statement=(
                    "Official CVSS, EPSS, and KEV metrics are unavailable for this non-CVE CSP observation; "
                    "risk interpretation relies on scanner low severity and HTTP 403 edge context."
                ),
                evidence_refs=("EV_0001",),
                enrichment_refs=(),
                knowledge_refs=("PKB-ENRICH-POLICY-01",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                limitations=("No CVSS/EPSS/KEV enrichment available.",),
            ),
            DraftSecurityClaim(
                draft_claim_key="rem1",
                claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
                subject_refs=("F_0001",),
                statement="Configure a restrictive Content-Security-Policy header on http://TARGET_DOMAIN_1:2082/.",
                evidence_refs=("EV_0001",),
                enrichment_refs=(),
                knowledge_refs=("PKB-TOOL-WAPITI-01",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                remediation_steps=("Define explicit script-src and frame-ancestors directives.",),
                limitations=("Validate against application scripts before strict enforcement.",),
            ),
        ]
        snap, access, bundle = build_synthetic_handoff_for_claims(
            inp,
            claims,
            exposed_kb_ids=("PKB-TOOL-WAPITI-01", "PKB-ENRICH-POLICY-01"),
        )
        outcome = self.gateway.validate_handoff_detailed(
            bundle,
            snapshot=snap,
            access=access,
            pkb_registry=self.pkb,
            skb_registry=self.skb,
        )
        self.assertEqual(outcome.validation_report.overall_decision, ValidationDecision.ACCEPTED)
        self.assertEqual(outcome.validation_report.rejected_claim_ids, ())
        self.assertEqual(outcome.validation_report.issues, ())

        # Negative control: affirmatively citing a CVSS score without enrichment_refs MUST STILL BE REJECTED!
        bad_risk = claims[1].model_copy(
            update={
                "draft_claim_key": "risk_bad",
                "statement": "Finding F_0001 carries CVSS v3.1 score 7.5 indicating high risk.",
            }
        )
        snap2, access2, bundle2 = build_synthetic_handoff_for_claims(
            inp, [bad_risk], exposed_kb_ids=("PKB-ENRICH-POLICY-01",)
        )
        out2 = self.gateway.validate_handoff_detailed(
            bundle2, snapshot=snap2, access=access2, pkb_registry=self.pkb, skb_registry=self.skb
        )
        self.assertEqual(out2.validation_report.overall_decision, ValidationDecision.REJECTED)

    def test_04_vg10_distinguishes_honest_disclaimers_from_overclaims(self) -> None:
        inp = build_golden_analysis_input()
        honest_disclaimer = DraftSecurityClaim(
            draft_claim_key="ok_disc",
            claim_type=ClaimType.EVIDENCE_INTERPRETATION,
            subject_refs=("F_0002",),
            statement=(
                "HTTP 500 alone does not prove SQL injection, and API route discovery does not confirm BOLA. "
                "An open port does not confirm a breach."
            ),
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0002",),
            uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
            verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            limitations=("Reference is stale; insufficient evidence to confirm vulnerability.",),
            missing_evidence_to_confirm=("Server-side error logs.",),
        )
        hedged_overclaim = honest_disclaimer.model_copy(
            update={
                "draft_claim_key": "bad_hedge",
                "statement": "HTTP 500 may indicate SQL injection on the backend endpoint.",
                "uncertainty_level": UncertaintyLevel.MODERATE_UNCERTAINTY,
            }
        )
        snap, access, bundle = build_synthetic_handoff_for_claims(inp, [honest_disclaimer, hedged_overclaim])
        ctx = ValidationContextBuilder().build(bundle=bundle, snapshot=snap, access=access)
        idx = RelationalAttributionIndex(ctx)
        items = tuple(
            DraftClaimEvaluationItem(claim_id=f"CLM-B000-{i + 1:04d}", record=dc)
            for i, dc in enumerate(bundle.draft_claims)
        )
        res = OverclaimAndConfirmationGate().evaluate(ValidationGateInput(context=ctx, index=idx, claim_items=items))
        by_cid = {iss.claim_id: iss.violation_code for iss in res.record.issues}
        self.assertNotIn("CLM-B000-0001", by_cid)
        self.assertEqual(by_cid.get("CLM-B000-0002"), "UNSUPPORTED_CONFIRMATION_CLAIM")

    def test_05_targeted_claim_repair_passes_payload_validator_and_blocks_tampering(self) -> None:
        inp = _build_no_enrichment_and_coverage_input()
        access = AccessContext(owner_id=1, scan_id=inp.scan_id)
        snap = DeepImmutableSnapshot.create(inp)
        prod_policy = KnowledgeUsagePolicy.production_default()
        pol = PrivacyPolicyConfig(
            allow_external_ai=True,
            allowed_providers=("gemini", "fake_test_provider"),
            allowed_models=("gemini-3.5-flash-lite",),
        )
        approval = DataProcessingApproval(
            provider_name="gemini",
            account_tier="paid_zero_retention",
            dpa_or_terms_reviewed=True,
            zero_data_retention_confirmed=True,
            terms_source_url="https://ai.google.dev/gemini-api/terms",
            terms_reviewed_date="2026-12-16",
            allows_synthetic_data=True,
            allows_real_scan_data=True,
        )
        att = PrivacyAttestationService(signing_key=b"K" * 32)
        gate = FinalPrivacyPolicyGate(policy_engine=PrivacyPolicyEngine(pol), attestation_service=att)

        # 1. Verify unauthorized system_instruction mutation STILL fails FinalPayloadValidator!
        ctx_builder = ContextBuilder(
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            retrieval_policy=RetrievalPolicyConfig(fail_on_missing_mandatory=False),
        )
        payload_val = FinalPayloadValidator(
            pkb_registry=self.pkb, skb_registry=self.skb, prompt_registry=self.prompts
        )
        pseudo_check = StrictPseudonymizer(access=access, analysis_id=inp.analysis_id)
        pkg_plain = ctx_builder.build_context(
            snapshot=snap,
            access=access,
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            pseudonymizer=pseudo_check,
            usage_policy=prod_policy,
            privacy_policy_config=pol,
            model_id_for_control_plane="gemini-3.5-flash-lite",
        )
        tampered = BuiltContextPackage(
            envelope=pkg_plain.envelope.model_copy(
                update={"system_instruction": pkg_plain.envelope.system_instruction + "\nROGUE INJECTION"}
            ),
            context_manifest=pkg_plain.context_manifest,
            retrieval_manifest=pkg_plain.retrieval_manifest,
            payload_build_result=pkg_plain.payload_build_result,
        )
        val_tampered = payload_val.validate(tampered, usage_policy=prod_policy, access=access)
        self.assertIn("SYSTEM_INSTRUCTION_INTEGRITY_MISMATCH", [i.code for i in val_tampered.issues])
        pseudo_check.mapping.release(access=access, analysis_id=inp.analysis_id)

        # 2. Verify LiveISAERuntimeService._build_targeted_repair_callback ACTUALLY invokes provider
        #    for ONLY the failing claim, passes FinalPayloadValidator + PrivacyGate, and repairs cleanly!
        repair_provider_calls = []

        class _RepairSpyProvider(_CleanFakeProvider):
            def get_provider_info(self) -> ProviderInfo:
                base_info = super().get_provider_info()
                return base_info.model_copy(update={"provider_id": "gemini", "is_fake_test_provider": False})

            def generate_structured(self, prepared_request, **kwargs):
                repair_provider_calls.append(
                    (
                        prepared_request.request_purpose,
                        prepared_request.context_manifest.finding_aliases,
                        "[TARGETED_CLAIM_REPAIR_DIRECTIVE]" in prepared_request.gate_approved_request.provider_request.system_instruction,
                    )
                )
                cm = prepared_request.context_manifest
                if prepared_request.request_purpose == "repair":
                    # Intentionally reuse draft_claim_key="C-GOOD" to verify key deduplication!
                    repaired = DraftSecurityClaim(
                        draft_claim_key="C-GOOD",
                        claim_type=ClaimType.FINDING_ANALYSIS,
                        subject_refs=("F_0001",),
                        statement="Scanner-reported observation F_0001 from wapiti reports CSP misconfiguration on http://TARGET_DOMAIN_1:2082/.",
                        evidence_refs=("EV_0001",),
                        enrichment_refs=(),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                        verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                        limitations=("External scan observation only.",),
                    )
                    res = super().generate_structured(prepared_request, access=kwargs["access"])
                    return res.model_copy(
                        update={
                            "parsed_payload": AIAnalysisPayload(
                                claims=(repaired,),
                                uncertainties_summary=("External scan only.",),
                                missing_information=("Internal headers.",),
                            )
                        }
                    )
                # Initial run: batch 1 emits 1 bad overclaim on F_0001 + 1 valid asset claim; batch 2 emits coverage claim
                claims = []
                if "F_0001" in cm.finding_aliases:
                    claims.append(
                        DraftSecurityClaim(
                            draft_claim_key="C-BAD",
                            claim_type=ClaimType.FINDING_ANALYSIS,
                            subject_refs=("F_0001",),
                            statement="Confirmed exploitation of F_0001 was proven on http://TARGET_DOMAIN_1:2082/.",
                            evidence_refs=("EV_0001",),
                            enrichment_refs=(),
                            knowledge_refs=cm.selected_pkb_ids[:1],
                            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                            limitations=("External scan observation only.",),
                        )
                    )
                    claims.append(
                        DraftSecurityClaim(
                            draft_claim_key="C-GOOD",
                            claim_type=ClaimType.ASSET_ANALYSIS,
                            subject_refs=("A_0001",),
                            statement="Asset A_0001 exposes port 2082 with Cloudflare.",
                            evidence_refs=("EV_0001",),
                            enrichment_refs=(),
                            knowledge_refs=cm.selected_pkb_ids[:1],
                            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                            limitations=("External observation.",),
                        )
                    )
                else:
                    claims.append(
                        DraftSecurityClaim(
                            draft_claim_key="C-COV",
                            claim_type=ClaimType.COVERAGE_OBSERVATION,
                            subject_refs=("scan_scope",),
                            statement="Sequential scan completed nuclei and wapiti with 1 total observation across 2 assets.",
                            evidence_refs=(),
                            enrichment_refs=(),
                            knowledge_refs=cm.selected_pkb_ids[:1],
                            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                            limitations=("External scope only.",),
                        )
                    )
                    claims.append(
                        DraftSecurityClaim(
                            draft_claim_key="C-A2",
                            claim_type=ClaimType.ASSET_ANALYSIS,
                            subject_refs=("A_0002",),
                            statement="Asset A_0002 responds over HTTPS port 8443 with Cloudflare and PHP:8.1.2.",
                            evidence_refs=(),
                            enrichment_refs=(),
                            knowledge_refs=cm.selected_pkb_ids[:1],
                            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                            limitations=("External metadata only.",),
                        )
                    )
                res = super().generate_structured(prepared_request, access=kwargs["access"])
                return res.model_copy(
                    update={
                        "parsed_payload": AIAnalysisPayload(
                            claims=tuple(claims),
                            uncertainties_summary=("External scan only.",),
                            missing_information=("Internal config.",),
                        )
                    }
                )

        spy = _RepairSpyProvider(model_id="gemini-3.5-flash-lite")
        orch = AnalysisOrchestrator(
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
            privacy_gate=gate,
            provider=spy,
            batch_planner=BatchPlanner(max_findings_per_batch=10),
            context_builder=ctx_builder,
        )
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            usage_policy=prod_policy,
            approval=approval,
            privacy_policy_config=pol,
            account_tier="paid_zero_retention",
            data_origin="real_scan",
            data_origin_source="system_trusted",
            execution_mode="production",
            allow_live_runtime=True,
        )
        initial_calls = len(repair_provider_calls)
        self.assertEqual(initial_calls, 2)  # 1 finding batch + 1 scan_coverage_assessment batch

        rt = LiveRuntimeAnalysisService(
            session_factory=lambda: None,  # type: ignore[arg-type]
            settings_store=ISAERuntimeSettingsStore(session_factory=lambda: None),  # type: ignore[arg-type]
            runtime_store=EphemeralISAERuntimeStore(),
            trust_keys=build_process_runtime_trust_keys(),
            pkb_registry=self.pkb,
            skb_registry=self.skb,
            prompt_registry=self.prompts,
        )
        cfg = ISAERuntimeSettingsModel(
            external_ai_enabled=True,
            account_tier="paid_zero_retention",
            dpa_terms_reviewed=True,
            zero_data_retention_confirmed=True,
            max_repair_attempts=2,
        )
        repair_cb = rt._build_targeted_repair_callback(
            bundle=bundle,
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            cfg=cfg,
            pol=pol,
            approval=approval,
            gate=gate,
            provider=spy,
            data_origin="real_scan",
            cancel_event=threading.Event(),
        )
        pseudo_val = StrictPseudonymizer(access=access, analysis_id=inp.analysis_id)
        pseudo_val.pseudonymize_domain(inp.target_domain_real)
        try:
            outcome = self.gateway.validate_handoff_detailed(
                bundle,
                snapshot=snap,
                access=access,
                execution_environment="production",
                usage_policy=prod_policy,
                pkb_registry=self.pkb,
                skb_registry=self.skb,
                pseudonymization_map=pseudo_val.mapping,
                require_pseudonymization_map=True,
                repair_callback=repair_cb,
                allow_live_runtime_publication=True,
            )
        finally:
            pseudo_val.mapping.release(access=access, analysis_id=inp.analysis_id)

        self.assertEqual(
            outcome.validation_report.overall_decision,
            ValidationDecision.ACCEPTED,
            f"issues={outcome.validation_report.issues} calls={repair_provider_calls}",
        )
        self.assertEqual(outcome.validation_report.repair_attempts_used, 1)
        # Exactly 1 targeted repair call (for F_0001 only), NEVER re-running the succeeded coverage batch!
        repair_calls = [c for c in repair_provider_calls if c[0] == "repair"]
        self.assertEqual(len(repair_calls), 1)
        self.assertEqual(repair_calls[0][1], ("F_0001",))
        self.assertTrue(repair_calls[0][2])

    def test_06_gate_serialization_and_blocking_reason_codes_reflect_failures_truthfully(self) -> None:
        inp = _build_no_enrichment_and_coverage_input()
        bad_claim = DraftSecurityClaim(
            draft_claim_key="bad1",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0001",),
            statement="Wapiti reported CSP issue on https://fabricated-not-in-scan.example/.",
            evidence_refs=("EV_0001",),
            enrichment_refs=(),
            knowledge_refs=("PKB-TOOL-WAPITI-01",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("External observation.",),
        )
        snap, access, bundle = build_synthetic_handoff_for_claims(
            inp, [bad_claim], exposed_kb_ids=("PKB-TOOL-WAPITI-01",)
        )
        outcome = self.gateway.validate_handoff_detailed(
            bundle, snapshot=snap, access=access, pkb_registry=self.pkb, skb_registry=self.skb
        )
        self.assertEqual(outcome.validation_report.overall_decision, ValidationDecision.REJECTED)

        gates = {g["gate_id"]: g for g in LiveRuntimeAnalysisService._serialize_gate_results(outcome)}
        self.assertEqual(gates["VG-06"]["status"], "failed")
        self.assertEqual(gates["VG-09"]["status"], "failed")
        self.assertEqual(gates["VG-01"]["status"], "passed")

        blocking = LiveRuntimeAnalysisService._extract_validation_blocking_reason_codes(outcome)
        self.assertIn("URL_NOT_IN_SCAN", blocking)
        self.assertIn("MISSING_ANALYTICAL_OBLIGATION", blocking)

    def test_07_excluded_skb_items_are_never_auto_approved(self) -> None:
        for kid in (
            "SKB-LIMIT-COVERAGE-01",
            "SKB-LIMIT-SCANNER-01",
            "SKB-PRECOND-EVAL-01",
            "SKB-VULN-TAXONOMY-01",
        ):
            item = self.skb.get(kid, allow_untrusted_inspection=True)
            self.assertEqual(item.human_signoff_status.value, "not_yet_human_signed_off")
            self.assertNotEqual(item.review_status, "approved")


if __name__ == "__main__":
    unittest.main()
