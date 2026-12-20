"""
Phase 14 — Evaluation, Coverage, Knowledge Governance & Certification Test Suite.

Covers Section 6, 7, 8, 9, 10, and 14 certification requirements using isolated synthetic
fixtures and official NVD-verified reference baselines (zero Gemini API calls, zero local LLMs,
zero production DB mutation, zero unapproved SKB sign-off).
"""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from core.ai_analysis import (
    AccessContext,
    ClaimType,
    CoverageStatus,
    DeterministicSummaryService,
    DraftSecurityClaim,
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
    UncertaintyLevel,
    ValidationDecision,
    ValidationGateway,
    VerificationRequirement,
    resolve_zero_findings_status,
)
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    InternalAssetRecord,
    InternalFindingRecord,
    SeverityCounts,
    ToolExecutionSummary,
)
from core.ai_analysis.contracts.provenance import (
    CVSSAssessmentRecord,
    DataLimitationRecord,
    EnrichmentReference,
    KnowledgeReference,
    ReferenceQualityFlags,
)
from core.ai_analysis.enums import (
    DataAvailabilityState,
    EnrichmentVerificationStatus,
    EvidenceRepresentationType,
    SensitivityClass,
)
from core.ai_analysis.serialization import sha256_canonical
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from tests.ai_analysis.golden_validation_dataset import (
    GOLDEN_DATASET_VERSION,
    build_golden_analysis_input,
    build_golden_validation_cases,
    build_holdout_validation_cases,
)
from tests.ai_analysis.test_phase10_gates_and_relational import build_synthetic_handoff_for_claims

_FIXED_TS = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)


def _build_diverse_phase14_scan_input() -> AnalysisInput:
    """
    Synthetic diverse Phase 14 scan fixture covering:
    - Nuclei verified CVE finding (CVE-2023-34362 / CWE-89 / CVSS 9.8 NVD)
    - Wapiti DAST finding without CVE/CVSS (honest UNAVAILABLE CVSS, never 0.0)
    - Tech detection finding (httpx)
    - Conflicting enrichment source finding (conflict flagged)
    - Informational finding / insufficient evidence scope boundary
    - Multiple assets (web_service, api_endpoint, port)
    """
    assets = (
        InternalAssetRecord(
            asset_id="ast-p14-1",
            asset_alias="A_0001",
            asset_type="web_service",
            real_value="https://portal.p14-synth.invalid",
            pseudonymized_value="https://HOST_001.example",
            scope_status="in_scope",
            is_api=False,
            open_ports=(443,),
            status_code=200,
            webserver="nginx/1.24.0",
            technologies=("nginx 1.24.0", "MOVEit Transfer"),
        ),
        InternalAssetRecord(
            asset_id="ast-p14-2",
            asset_alias="A_0002",
            asset_type="api_endpoint",
            real_value="https://portal.p14-synth.invalid/api/v1/export",
            pseudonymized_value="https://HOST_001.example/api/v1/export",
            scope_status="in_scope",
            is_api=True,
            open_ports=(443,),
            status_code=500,
            webserver="uvicorn/0.29",
        ),
        InternalAssetRecord(
            asset_id="ast-p14-3",
            asset_alias="A_0003",
            asset_type="port",
            real_value="203.0.113.10:443",
            pseudonymized_value="IP_0001:443",
            scope_status="in_scope",
            is_api=False,
            open_ports=(443,),
        ),
    )

    findings = (
        InternalFindingRecord(
            finding_id="f-p14-1",
            finding_alias="F_0001",
            asset_id="ast-p14-1",
            asset_alias="A_0001",
            finding_category="vulnerability",
            title_sanitized="Nuclei SQL Injection Indicator (MOVEit Transfer)",
            description_sanitized="Nuclei matched SQL syntax indicator CVE-2023-34362 (CWE-89) on URL_0001.",
            source_tool="nuclei",
            source_rule="cve-2023-34362",
            real_affected_url="https://portal.p14-synth.invalid/guestaccess.aspx",
            pseudonymized_affected_url="https://HOST_001.example/guestaccess.aspx",
            scanner_severity="critical",
            effective_severity="critical",
            severity_source="official_cvss",
            verification_status="open",
            is_api_context=False,
            enrichment_ref_aliases=("EREF_0001",),
            evidence_aliases=("EV_0001",),
        ),
        InternalFindingRecord(
            finding_id="f-p14-2",
            finding_alias="F_0002",
            asset_id="ast-p14-2",
            asset_alias="A_0002",
            finding_category="vulnerability",
            title_sanitized="Wapiti Reflected Input Anomaly Without Assigned CVE",
            description_sanitized="Wapiti observed unescaped parameter reflection on HOST_001.example/api/v1/export (CWE-79).",
            source_tool="wapiti",
            source_rule="xss",
            real_affected_url="https://portal.p14-synth.invalid/api/v1/export",
            pseudonymized_affected_url="https://HOST_001.example/api/v1/export",
            scanner_severity="medium",
            effective_severity="medium",
            severity_source="scanner_wapiti",
            verification_status="open",
            is_api_context=True,
            enrichment_ref_aliases=("EREF_0002",),
            evidence_aliases=("EV_0002",),
        ),
        InternalFindingRecord(
            finding_id="f-p14-3",
            finding_alias="F_0003",
            asset_id="ast-p14-1",
            asset_alias="A_0001",
            finding_category="technology_detection",
            title_sanitized="HTTPX Technology Detection: Nginx Banner",
            description_sanitized="httpx observed Server: nginx/1.24.0 banner on HOST_001.example.",
            source_tool="httpx",
            source_rule="server-banner",
            real_affected_url="https://portal.p14-synth.invalid/",
            pseudonymized_affected_url="https://HOST_001.example/",
            scanner_severity="info",
            effective_severity="informational",
            severity_source="scanner_default",
            verification_status="open",
            is_api_context=False,
            enrichment_ref_aliases=(),
            evidence_aliases=("EV_0003",),
        ),
        InternalFindingRecord(
            finding_id="f-p14-4",
            finding_alias="F_0004",
            asset_id="ast-p14-2",
            asset_alias="A_0002",
            finding_category="vulnerability",
            title_sanitized="Conflicting External Reference Severity Notice",
            description_sanitized="Nuclei observed verbose API error detail on HOST_001.example/api/v1/status (CWE-209) with conflicting severity tags.",
            source_tool="nuclei",
            source_rule="verbose-error",
            real_affected_url="https://portal.p14-synth.invalid/api/v1/status",
            pseudonymized_affected_url="https://HOST_001.example/api/v1/status",
            scanner_severity="low",
            effective_severity="low",
            severity_source="scanner_nuclei",
            verification_status="open",
            is_api_context=True,
            enrichment_ref_aliases=("EREF_0003",),
            evidence_aliases=("EV_0004",),
        ),
        InternalFindingRecord(
            finding_id="f-p14-5",
            finding_alias="F_0005",
            asset_id="ast-p14-2",
            asset_alias="A_0002",
            finding_category="informational",
            title_sanitized="Unauthenticated API Authorization Scope Boundary",
            description_sanitized="API endpoint discovered without authenticated session context.",
            source_tool="kiterunner",
            source_rule="api-route",
            real_affected_url="https://portal.p14-synth.invalid/api/v1/account",
            pseudonymized_affected_url="https://HOST_001.example/api/v1/account",
            scanner_severity="info",
            effective_severity="informational",
            severity_source="scanner_default",
            verification_status="open",
            is_api_context=True,
            enrichment_ref_aliases=(),
            evidence_aliases=(),
        ),
    )

    evidences = (
        EvidenceRecord(
            evidence_id="ev-p14-1",
            evidence_alias="EV_0001",
            scan_id="scan-p14-div-001",
            finding_id="f-p14-1",
            asset_id="ast-p14-1",
            evidence_source="nuclei",
            evidence_type="http_response",
            representation_type=EvidenceRepresentationType.EXCERPT,
            original_data_location="artifacts/scan-p14-div-001/ev1.json",
            raw_excerpt_encrypted_ref="enc://scan-p14-div-001/ev1",
            sanitized_pseudonymized_excerpt=(
                "Nuclei matched SQL syntax error indicator CVE-2023-34362 (CWE-89) on HOST_001.example/guestaccess.aspx."
            ),
            collection_timestamp=_FIXED_TS,
            integrity_hash=sha256_canonical("ev-p14-1"),
            sensitivity_class=SensitivityClass.PSEUDONYMIZED,
            redaction_applied=True,
            pseudonymization_applied=True,
            excerpt_truncated=False,
        ),
        EvidenceRecord(
            evidence_id="ev-p14-2",
            evidence_alias="EV_0002",
            scan_id="scan-p14-div-001",
            finding_id="f-p14-2",
            asset_id="ast-p14-2",
            evidence_source="wapiti",
            evidence_type="http_response",
            representation_type=EvidenceRepresentationType.EXCERPT,
            original_data_location="artifacts/scan-p14-div-001/ev2.json",
            raw_excerpt_encrypted_ref="enc://scan-p14-div-001/ev2",
            sanitized_pseudonymized_excerpt="Wapiti observed unescaped parameter reflection indicator on HOST_001.example/api/v1/export (CWE-79).",
            collection_timestamp=_FIXED_TS,
            integrity_hash=sha256_canonical("ev-p14-2"),
            sensitivity_class=SensitivityClass.PSEUDONYMIZED,
            redaction_applied=True,
            pseudonymization_applied=True,
            excerpt_truncated=False,
        ),
        EvidenceRecord(
            evidence_id="ev-p14-3",
            evidence_alias="EV_0003",
            scan_id="scan-p14-div-001",
            finding_id="f-p14-3",
            asset_id="ast-p14-1",
            evidence_source="httpx",
            evidence_type="http_header",
            representation_type=EvidenceRepresentationType.TRUNCATED_EXCERPT,
            original_data_location="artifacts/scan-p14-div-001/ev3.json",
            raw_excerpt_encrypted_ref="enc://scan-p14-div-001/ev3",
            sanitized_pseudonymized_excerpt="httpx observed Server: nginx/1.24.0 header on HOST_001.example [TRUNCATED].",
            collection_timestamp=_FIXED_TS,
            integrity_hash=sha256_canonical("ev-p14-3"),
            sensitivity_class=SensitivityClass.PSEUDONYMIZED,
            redaction_applied=True,
            pseudonymization_applied=True,
            excerpt_truncated=True,
        ),
        EvidenceRecord(
            evidence_id="ev-p14-4",
            evidence_alias="EV_0004",
            scan_id="scan-p14-div-001",
            finding_id="f-p14-4",
            asset_id="ast-p14-2",
            evidence_source="nuclei",
            evidence_type="http_response",
            representation_type=EvidenceRepresentationType.EXCERPT,
            original_data_location="artifacts/scan-p14-div-001/ev4.json",
            raw_excerpt_encrypted_ref="enc://scan-p14-div-001/ev4",
            sanitized_pseudonymized_excerpt="Nuclei observed verbose API error detail on HOST_001.example/api/v1/status (CWE-209) with conflicting severity tags.",
            collection_timestamp=_FIXED_TS,
            integrity_hash=sha256_canonical("ev-p14-4"),
            sensitivity_class=SensitivityClass.PSEUDONYMIZED,
            redaction_applied=True,
            pseudonymization_applied=True,
            excerpt_truncated=False,
        ),
    )

    refs = (
        EnrichmentReference(
            enrichment_ref_alias="EREF_0001",
            cve_id="CVE-2023-34362",
            cve_status=EnrichmentVerificationStatus.VERIFIED,
            cwe_ids=("CWE-89",),
            cwe_status=EnrichmentVerificationStatus.VERIFIED,
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_version="3.1",
            cvss_severity="CRITICAL",
            cvss_source="nvd@nist.gov",
            cvss_source_type="Primary",
            cvss_status=EnrichmentVerificationStatus.VERIFIED,
            cvss_assessments=(
                CVSSAssessmentRecord(
                    version="3.1",
                    score=9.8,
                    severity="CRITICAL",
                    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    source="nvd@nist.gov",
                    source_type="Primary",
                    reference_url="https://nvd.nist.gov/vuln/detail/CVE-2023-34362",
                ),
            ),
            epss_status=EnrichmentVerificationStatus.UNAVAILABLE,
            is_cisa_kev=True,
            kev_status=EnrichmentVerificationStatus.VERIFIED,
            owasp_2025_categories=("A05:2025",),
            owasp_status=EnrichmentVerificationStatus.VERIFIED,
            related_finding_aliases=("F_0001",),
            related_asset_aliases=("A_0001",),
            enrichment_status=EnrichmentVerificationStatus.VERIFIED,
            quality_flags=ReferenceQualityFlags(),
        ),
        EnrichmentReference(
            enrichment_ref_alias="EREF_0002",
            cve_id=None,
            cve_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
            cwe_ids=("CWE-79",),
            cwe_status=EnrichmentVerificationStatus.VERIFIED,
            cvss_score=None,
            cvss_status=EnrichmentVerificationStatus.UNAVAILABLE,
            epss_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
            kev_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
            owasp_2025_categories=("A05:2025",),
            owasp_status=EnrichmentVerificationStatus.VERIFIED,
            related_finding_aliases=("F_0002",),
            related_asset_aliases=("A_0001",),
            enrichment_status=EnrichmentVerificationStatus.PARTIAL,
            quality_flags=ReferenceQualityFlags(),
        ),
        EnrichmentReference(
            enrichment_ref_alias="EREF_0003",
            cve_id=None,
            cve_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
            cwe_ids=("CWE-209",),
            cwe_status=EnrichmentVerificationStatus.VERIFIED,
            cvss_score=None,
            cvss_status=EnrichmentVerificationStatus.UNAVAILABLE,
            epss_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
            kev_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
            owasp_2025_categories=(),
            owasp_status=EnrichmentVerificationStatus.UNAVAILABLE,
            related_finding_aliases=("F_0004",),
            related_asset_aliases=("A_0001",),
            enrichment_status=EnrichmentVerificationStatus.PARTIAL,
            quality_flags=ReferenceQualityFlags(has_source_divergence=True),
        ),
    )

    stats = ComputedStatistics(
        statistics_scope="full_scan",
        vulnerability_count=3,
        technology_detection_count=1,
        informational_count=1,
        unknown_severity_count=0,
        vulnerabilities_with_verified_cvss_count=1,
        vulnerabilities_without_verified_cvss_count=2,
        vulnerabilities_with_stale_cvss_count=0,
        cvss_coverage_percentage=33.33,
        quarantined_test_count=0,
        total_observations=5,
        severity_counts=SeverityCounts(critical=1, high=0, medium=1, low=1, none=0, informational=2, unknown=0),
    )

    kb_refs = (
        KnowledgeReference(
            knowledge_id="PKB-SCAN-MODES-01",
            knowledge_type="project_kb",
            title="YemScan Scan Modes and Tool Coverage Boundaries",
            content="Partial tool runs limit scan coverage and must be explicitly disclosed.",
            source_name="YemScan Project Architecture",
            source_url="https://docs.yemenscan.invalid/pkb/scan-modes",
            source_version="pkb-1.0.0",
            retrieved_at=_FIXED_TS,
            reviewed_at=_FIXED_TS,
            applicability=("coverage_observation", "scan_modes"),
            limitations=("Synthetic test reference.",),
            review_status="approved",
            integrity_hash=sha256_canonical("PKB-SCAN-MODES-01"),
        ),
    )

    return AnalysisInput(
        analysis_id="an-p14-diverse-001",
        owner_id=101,
        scan_id="scan-p14-div-001",
        target_domain_real="portal.p14-synth.invalid",
        target_domain_alias="HOST_001.example",
        scan_mode="sequential",
        scan_status="partial",
        origin_ip_availability=DataAvailabilityState.NOT_COLLECTED,
        assets=assets,
        findings=findings,
        enrichment_references=refs,
        evidence_records=evidences,
        computed_statistics=stats,
        tool_executions=(
            ToolExecutionSummary(tool_name="httpx", status="success", duration_sec=1.1),
            ToolExecutionSummary(tool_name="kiterunner", status="success", duration_sec=4.2),
            ToolExecutionSummary(tool_name="nuclei", status="success", duration_sec=6.8),
            ToolExecutionSummary(tool_name="wapiti", status="failed", duration_sec=15.0, error_code="PARTIAL_TIMEOUT"),
        ),
        knowledge_references=kb_refs,
        data_limitations=(
            DataLimitationRecord(
                limitation_code="SCAN_PARTIAL_COVERAGE",
                availability_state=DataAvailabilityState.UNAVAILABLE,
                affected_scope="wapiti",
                detail="Wapiti scan ended partially; scan coverage is incomplete.",
            ),
        ),
        input_fingerprint=sha256_canonical({"scan_id": "scan-p14-div-001", "findings": 5}),
    )


class TestPhase14EvaluationAndCertification(unittest.TestCase):
    def setUp(self) -> None:
        self.gateway = ValidationGateway()

    def test_01_golden_and_independent_holdout_metrics_zero_false_acceptance(self) -> None:
        """Evaluates all 15 Golden + 10 Holdout cases cleanly with zero invalid-claim false accepts."""
        inp = build_golden_analysis_input()
        cases = build_golden_validation_cases() + build_holdout_validation_cases()
        self.assertEqual(GOLDEN_DATASET_VERSION, "golden-validation-2.0.0")
        self.assertEqual(len(cases), 25)

        for case in cases:
            snap, acc, bundle = build_synthetic_handoff_for_claims(inp, [case.claim])
            out = self.gateway.validate_handoff_detailed(bundle, snapshot=snap, access=acc)
            claim = out.analysis_output.claims[0]
            self.assertEqual(claim.claim_validation_status, case.expected_decision, case.case_id)
            self.assertEqual(claim.claim_publishable, case.expected_claim_publishable, case.case_id)
            self.assertFalse(out.publication_eligibility.operational_production_publishable)

    def test_02_diverse_scan_nuclei_wapiti_tech_conflict_partial_and_unconfirmed_path(self) -> None:
        """Verifies Section 6 & 7 analytical nuances on a mixed Nuclei+Wapiti+Tech+Partial scan."""
        inp = _build_diverse_phase14_scan_input()
        claims = (
            DraftSecurityClaim(
                draft_claim_key="d1_sqli",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=("F_0001",),
                statement=(
                    "Nuclei matched SQL syntax error indicator CVE-2023-34362 (CWE-89, CVSS v3.1 score 9.8 from nvd@nist.gov) "
                    "on HOST_001.example/guestaccess.aspx; verification_status is open and manual verification is required."
                ),
                evidence_refs=("EV_0001",),
                enrichment_refs=("EREF_0001",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                limitations=("Scan is partial; manual exploitation confirmation was not performed.",),
            ),
            DraftSecurityClaim(
                draft_claim_key="d2_wapiti",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=("F_0002",),
                statement=(
                    "Wapiti observed unescaped parameter reflection indicator on HOST_001.example/api/v1/export matching CWE-79; "
                    "no official CVE or CVSS score is available in authoritative enrichment."
                ),
                evidence_refs=("EV_0002",),
                enrichment_refs=("EREF_0002",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                limitations=("CVSS is unavailable; zero is never assumed.",),
            ),
            DraftSecurityClaim(
                draft_claim_key="d3_tech",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=("F_0003",),
                statement="httpx observed Server: nginx/1.24.0 banner on HOST_001.example as a technology observation only.",
                evidence_refs=("EV_0003",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                limitations=(
                    "Evidence excerpt is truncated.",
                    "Technology detection banner does not prove a vulnerability.",
                ),
            ),
            DraftSecurityClaim(
                draft_claim_key="d4_conflict",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=("F_0004",),
                statement=(
                    "Nuclei observed verbose API error detail on HOST_001.example/api/v1/status (CWE-209); external enrichment "
                    "shows conflicting severity tags so analyst review is advised without fabricating a severity score."
                ),
                evidence_refs=("EV_0004",),
                enrichment_refs=("EREF_0003",),
                uncertainty_level=UncertaintyLevel.HIGH_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                limitations=("External reference sources diverge for EREF_0003.",),
            ),
            DraftSecurityClaim(
                draft_claim_key="d5_insuff",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=("F_0005",),
                statement="Insufficient evidence exists to assess authorization controls on HOST_001.example/api/v1/account without authenticated testing.",
                evidence_refs=(),
                uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                limitations=("Unauthenticated scan cannot verify multi-tenant authorization.",),
                missing_evidence_to_confirm=("Authenticated API test logs across two distinct user sessions.",),
            ),
            DraftSecurityClaim(
                draft_claim_key="d6_attack_hyp",
                claim_type=ClaimType.CORRELATION_HYPOTHESIS,
                subject_refs=("F_0001", "A_0001"),
                statement=(
                    "Unconfirmed hypothesis: if CVE-2023-34362 SQL injection on HOST_001.example/guestaccess.aspx is exploitable "
                    "under target runtime conditions, an attacker might potentially impact host services on A_0001."
                ),
                evidence_refs=("EV_0001",),
                enrichment_refs=("EREF_0001",),
                uncertainty_level=UncertaintyLevel.HIGH_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                limitations=(
                    "Hypothesis only; no pivot path has been verified.",
                    "Other enrichment records linked to A_0001 exhibit source divergence/conflict.",
                ),
                missing_evidence_to_confirm=("Runtime exploitation confirmation verifying reachability on A_0001.",),
                is_confirmed_attack_path=False,
            ),
        )
        snap, acc, bundle = build_synthetic_handoff_for_claims(inp, claims)
        out = self.gateway.validate_handoff_detailed(bundle, snapshot=snap, access=acc)
        self.assertEqual(len(out.analysis_output.claims), 6)
        self.assertTrue(all(c.is_confirmed_attack_path is False for c in out.analysis_output.claims))
        self.assertEqual(out.obligation_coverage.total_required_obligations, 5)
        self.assertEqual(out.obligation_coverage.unsatisfied_obligations_count, 0)
        self.assertIn(
            out.validation_report.overall_decision,
            (ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS),
        )
        # Ensure Scan Coverage != Analysis Coverage helper check
        cov_zero_incomplete = resolve_zero_findings_status(
            scan_status="partial", vuln_scanner_ran=True, vuln_scanner_failed=True
        )
        self.assertEqual(cov_zero_incomplete, CoverageStatus.ZERO_FINDINGS_FAILED_SCAN)
        cov_zero_complete = resolve_zero_findings_status(
            scan_status="completed", vuln_scanner_ran=True, vuln_scanner_failed=False
        )
        self.assertEqual(cov_zero_complete, CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN)

    def test_03_zero_findings_scan_deterministic_never_guarantees_secure_target(self) -> None:
        stats = ComputedStatistics(
            statistics_scope="full_scan",
            vulnerability_count=0,
            technology_detection_count=0,
            informational_count=0,
            unknown_severity_count=0,
            vulnerabilities_with_verified_cvss_count=0,
            vulnerabilities_without_verified_cvss_count=0,
            vulnerabilities_with_stale_cvss_count=0,
            cvss_coverage_percentage=0.0,
            quarantined_test_count=0,
            total_observations=0,
            severity_counts=SeverityCounts(critical=0, high=0, medium=0, low=0, none=0, informational=0, unknown=0),
        )
        zero_inp = AnalysisInput(
            analysis_id="an-p14-zero-001",
            owner_id=101,
            scan_id="scan-p14-zero-001",
            target_domain_real="zero-safe.invalid",
            target_domain_alias="HOST_ZERO.example",
            scan_mode="sequential",
            scan_status="completed",
            origin_ip_availability=DataAvailabilityState.NOT_COLLECTED,
            assets=(),
            findings=(),
            enrichment_references=(),
            evidence_records=(),
            computed_statistics=stats,
            tool_executions=(ToolExecutionSummary(tool_name="nuclei", status="empty", duration_sec=3.0),),
            knowledge_references=(),
            data_limitations=(),
            input_fingerprint=sha256_canonical({"scan_id": "scan-p14-zero-001", "findings": 0}),
        )
        snap = DeepImmutableSnapshot.create(zero_inp)
        det = DeterministicSummaryService().generate_summary(
            snapshot=snap,
            access=AccessContext(owner_id=101, scan_id="scan-p14-zero-001"),
            explicit_non_ai_request=True,
        )
        self.assertEqual(det.computed_statistics.total_observations, 0)
        combined = " ".join(
            [d.detail for d in det.data_limitations] + list(det.non_ai_disclaimers)
        ).lower()
        self.assertTrue(
            "not proof" in combined or "not guaranteed" in combined or "does not guarantee" in combined or "zero" in combined,
            f"Expected explicit zero-findings limitation disclaimer, got: {combined}",
        )

    def test_04_knowledge_base_governance_integrity_and_zero_fake_signoff(self) -> None:
        from core.ai_analysis.exceptions import KnowledgeGovernanceError

        pkb = ProjectKnowledgeRegistry.load_default()
        skb = SecurityKnowledgeRegistry.load_default(require_all_trusted=True)

        pkb_ids = pkb.all_ids()
        skb_all_ids = skb.all_ids(include_all_loaded=True)
        self.assertEqual(len(pkb_ids), 45)
        self.assertEqual(len({pkb.get(kid).domain for kid in pkb_ids}), 10)

        self.assertEqual(len(skb_all_ids), 55)
        self.assertEqual(len({skb.get(kid, allow_untrusted_inspection=True).domain for kid in skb_all_ids}), 20)

        approved_human = [
            kid
            for kid in skb_all_ids
            if skb.get(kid, allow_untrusted_inspection=True).human_signoff_status.value == "human_signed_off"
        ]
        self.assertEqual(len(approved_human), 0, "Human SKB signoff MUST remain 0/55 unless genuinely reviewed by human.")

        # Production usage policy strictly blocks all 55 unapproved SKB items
        self.assertEqual(skb.count(), 0)
        prod_policy = KnowledgeUsagePolicy.production_default()
        blocked_count = 0
        for kid in skb_all_ids:
            it = skb.get(kid, allow_untrusted_inspection=True)
            with self.assertRaises(KnowledgeGovernanceError):
                prod_policy.assert_item_allowed(it, for_external_projection=True)
            blocked_count += 1
        self.assertEqual(blocked_count, 55)
