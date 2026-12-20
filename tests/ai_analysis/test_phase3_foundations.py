"""
Phase 3 — Contracts & Core Foundations Comprehensive Unit & Isolation Test Suite.

Covers all 8 mandatory test groups from Phase 3 specification (Section 15.أ through 15.ح):
- Group A: Data Contracts, Enums, Trust Model, Separation of AnalysisInput vs ExternalAnalysisPayload, JSON Schema
- Group B: Deep Immutable Snapshot, mutation resistance, validated round-trip, tamper detection
- Group C: Versioned Canonical Serialization & Deterministic Input Fingerprinting (Unicode/Arabic, UTC, NaN/Inf, versions)
- Group D: Evidence Registry & Relational Ownership Chain (Owner -> Scan -> Asset -> Finding -> Evidence)
- Group E: Atomic Claim Architecture across all 11 ClaimTypes, INSUFFICIENT_EVIDENCE, banned fields/labels
- Group F: CoverageManifest (all 5 unit types), Strict Fail-Closed, 4-state Zero Findings classifier
- Group G: Analysis Lifecycle State Machine, terminal states, four-axis consistency, system-computed publishable
- Group H: Offline / DB-free / Network-free / SDK-free independence & Fake Repository Protocol tests

Uses 100% synthetic non-sensitive data ONLY. Requires ZERO database, ZERO network, ZERO API keys.
"""

from __future__ import annotations

import copy
import json
import os
import socket
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from pydantic import ValidationError

from core.ai_analysis import (
    ALLOWED_TRANSITIONS,
    CANONICAL_SERIALIZATION_VERSION,
    CONTRACT_VERSION,
    SNAPSHOT_FORMAT_VERSION,
    SYNTHESIS_UNIT_ID,
    TERMINAL_STATUSES,
    AccessContext,
    AIAnalysisPayload,
    AnalysisInput,
    AnalysisOutput,
    AnalysisRecordRepository,
    AnalysisUnitType,
    AuthorizedScanDataRepository,
    BatchCheckpointRecord,
    BatchCheckpointRepository,
    CanonicalSerializationError,
    ClaimType,
    ComputedStatistics,
    ContractViolationError,
    CoverageDetails,
    CoverageManifest,
    CoverageStatus,
    CoverageViolationError,
    CrossTenantViolationError,
    CVSSAssessmentRecord,
    DataAvailabilityState,
    DataLimitationRecord,
    DeepImmutabilityError,
    DeepImmutableSnapshot,
    DraftSecurityClaim,
    EnrichmentReference,
    EnrichmentVerificationStatus,
    EvidenceRecord,
    EvidenceRegistry,
    EvidenceRegistryError,
    EvidenceRepresentationType,
    EvidenceSnapshotRepository,
    ExecutionMetadata,
    ExecutionStatus,
    ExternalAnalysisPayload,
    ExternalAssetView,
    ExternalEvidenceView,
    ExternalFindingView,
    ExternalKnowledgeSnippet,
    InformationTrustCategory,
    InternalAssetRecord,
    InternalFindingRecord,
    KnowledgeReference,
    LifecycleTransitionError,
    ModelCapabilities,
    ModelConfig,
    ModelFingerprintParams,
    ProviderConfig,
    ProviderErrorCode,
    ProviderRequest,
    ProviderResponse,
    ReferenceQualityFlags,
    RemediationCodeBlock,
    SecurityClaim,
    SensitivityClass,
    SeverityCounts,
    TokenUsage,
    ToolExecutionSummary,
    UncertaintyLevel,
    ValidationDecision,
    ValidationIssue,
    ValidationReport,
    VerificationRequirement,
    VersionManifest,
    assert_valid_transition,
    canonical_dumps,
    canonicalize_value,
    compute_content_hash,
    compute_execution_identity_hash,
    compute_input_fingerprint_from_model,
    compute_output_content_hash,
    compute_publishable,
    deep_freeze,
    is_terminal_status,
    is_transition_allowed,
    make_unit_key,
    resolve_zero_findings_status,
    sha256_canonical,
    validate_four_axis_state,
)
from tests.ai_analysis.fake_repositories import (
    InMemoryAnalysisRecordRepository,
    InMemoryBatchCheckpointRepository,
    InMemoryEvidenceSnapshotRepository,
    InMemoryScanDataRepository,
)

# ---------------------------------------------------------------------------
# 100% Synthetic Non-Sensitive Fixture Builders
# ---------------------------------------------------------------------------

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64
UTC_T0 = datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)
UTC_T1 = datetime(2026, 12, 8, 10, 5, 0, tzinfo=timezone.utc)


def make_versions(**overrides) -> VersionManifest:
    data = {
        "contract_version": CONTRACT_VERSION,
        "project_kb_version": "1.0.0",
        "security_kb_version": "1.0.0",
        "policy_version": "1.0.0",
        "system_prompt_version": "1.0.0",
        "privacy_policy_version": "1.0.0",
        "redaction_policy_version": "1.0.0",
    }
    data.update(overrides)
    return VersionManifest(**data)


def make_model_params(**overrides) -> ModelFingerprintParams:
    data = {
        "provider_name": "gemini",
        "model_id": "gemini-3.8-flash",
        "temperature": 0.1,
        "top_p": 0.85,
        "max_output_tokens": 8192,
        "structured_output_mode": "native_json_schema",
    }
    data.update(overrides)
    return ModelFingerprintParams(**data)


def make_statistics(**overrides) -> ComputedStatistics:
    data = {
        "statistics_scope": "full_scan",
        "vulnerability_count": 2,
        "technology_detection_count": 0,
        "informational_count": 0,
        "unknown_severity_count": 0,
        "vulnerabilities_with_verified_cvss_count": 1,
        "vulnerabilities_without_verified_cvss_count": 1,
        "vulnerabilities_with_stale_cvss_count": 0,
        "cvss_coverage_percentage": 50.0,
        "quarantined_test_count": 0,
        "total_observations": 2,
        "severity_counts": SeverityCounts(
            critical=0, high=1, medium=1, low=0, none=0, informational=0, unknown=0
        ),
    }
    data.update(overrides)
    return ComputedStatistics(**data)


def make_enrichment_ref(alias: str = "EREF_0001", **overrides) -> EnrichmentReference:
    data = {
        "enrichment_ref_alias": alias,
        "cve_id": "CVE-2024-99999",
        "cve_status": EnrichmentVerificationStatus.VERIFIED,
        "cwe_ids": ("CWE-89",),
        "cwe_status": EnrichmentVerificationStatus.VERIFIED,
        "cvss_score": 8.6,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "cvss_version": "3.1",
        "cvss_severity": "HIGH",
        "cvss_source": "NVD",
        "cvss_source_type": "Primary",
        "cvss_status": EnrichmentVerificationStatus.VERIFIED,
        "cvss_assessments": (
            CVSSAssessmentRecord(
                version="3.1",
                score=8.6,
                severity="HIGH",
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                source="NVD",
                source_type="Primary",
                reference_url="https://nvd.nist.gov/vuln/detail/CVE-2024-99999",
                is_stale=False,
            ),
            CVSSAssessmentRecord(
                version="4.0",
                score=8.7,
                severity="HIGH",
                vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
                source="CNA-SYNTHETIC",
                source_type="Secondary",
                reference_url="https://cve.org/CVERecord?id=CVE-2024-99999",
                is_stale=False,
            ),
        ),
        "epss_score": 0.42,
        "epss_percentile": 0.89,
        "epss_date": "2026-12-01",
        "epss_status": EnrichmentVerificationStatus.VERIFIED,
        "is_cisa_kev": False,
        "kev_status": EnrichmentVerificationStatus.VERIFIED,
        "owasp_2025_categories": ("A03:2025",),
        "owasp_2021_categories": ("A03:2021",),
        "owasp_api_2023_categories": ("API8:2023",),
        "owasp_status": EnrichmentVerificationStatus.VERIFIED,
        "enrichment_status": EnrichmentVerificationStatus.VERIFIED,
        "quality_flags": ReferenceQualityFlags(
            is_stale=False,
            has_internal_conflict=False,
            has_source_divergence=True,
            is_disputed=False,
        ),
        "official_source_urls": ("https://nvd.nist.gov/vuln/detail/CVE-2024-99999",),
        "availability_state": DataAvailabilityState.AVAILABLE,
        "retrieved_at": UTC_T0,
        "applicability_scope": ("web_application", "api_endpoint"),
        "limitations": ("Official reference does not automatically confirm target exploitability.",),
        "related_finding_aliases": ("F_0001",),
        "related_asset_aliases": ("A_0001",),
    }
    data.update(overrides)
    return EnrichmentReference(**data)


def make_kb_ref(knowledge_id: str = "SKB-OWASP-A03", knowledge_type: str = "security_kb", **overrides) -> KnowledgeReference:
    data = {
        "knowledge_id": knowledge_id,
        "knowledge_type": knowledge_type,
        "title": "Parameterized Query Guidance",
        "content": "Use parameterized queries or prepared statements to separate SQL syntax from untrusted input.",
        "source_name": "OWASP Cheat Sheet Series",
        "source_url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        "source_version": "2026.1",
        "retrieved_at": UTC_T0,
        "reviewed_at": UTC_T0,
        "applicability": ("CWE-89", "web_application"),
        "limitations": ("Requires validation against the target database driver.",),
        "integrity_hash": SHA_C,
        "review_status": "approved",
    }
    data.update(overrides)
    return KnowledgeReference(**data)


def make_evidence(
    evidence_id: str = "ev-0001",
    evidence_alias: str = "EV_0001",
    scan_id: str = "scan-synth-001",
    finding_id: str | None = "f-0001",
    asset_id: str | None = "a-0001",
    **overrides,
) -> EvidenceRecord:
    data = {
        "evidence_id": evidence_id,
        "evidence_alias": evidence_alias,
        "scan_id": scan_id,
        "finding_id": finding_id,
        "asset_id": asset_id,
        "evidence_source": "nuclei",
        "evidence_type": "http_response_excerpt",
        "representation_type": EvidenceRepresentationType.EXCERPT,
        "original_data_location": "internal://scans/scan-synth-001/nuclei.jsonl#line=12",
        "raw_excerpt_encrypted_ref": "enc://vault/ev-0001",
        "sanitized_pseudonymized_excerpt": "HTTP/1.1 500 Internal Server Error on https://TARGET_DOMAIN_1/api/items",
        "collection_timestamp": UTC_T0,
        "integrity_hash": SHA_B,
        "source_reference_id": "tpl-synth-sqli",
        "sensitivity_class": SensitivityClass.PSEUDONYMIZED,
        "redaction_applied": True,
        "pseudonymization_applied": True,
        "excerpt_truncated": False,
    }
    data.update(overrides)
    return EvidenceRecord(**data)


def make_analysis_input(**overrides) -> AnalysisInput:
    assets = (
        InternalAssetRecord(
            asset_id="a-0001",
            asset_alias="A_0001",
            asset_type="api_endpoint",
            real_value="https://api.synthetic.example/v1/items",
            pseudonymized_value="https://TARGET_DOMAIN_1/v1/items",
            scope_status="in_scope",
            is_api=True,
            open_ports=(443,),
            status_code=200,
            webserver="nginx",
            technologies=("nginx", "fastapi"),
        ),
        InternalAssetRecord(
            asset_id="a-0002",
            asset_alias="A_0002",
            asset_type="web_service",
            real_value="https://portal.synthetic.example",
            pseudonymized_value="https://TARGET_DOMAIN_1/portal",
            scope_status="in_scope",
            is_api=False,
            open_ports=(443, 8443),
            status_code=200,
        ),
    )
    findings = (
        InternalFindingRecord(
            finding_id="f-0001",
            finding_alias="F_0001",
            asset_id="a-0001",
            asset_alias="A_0001",
            finding_category="vulnerability",
            title_sanitized="Potential SQL Injection Signal on Query Parameter",
            description_sanitized="Automated scanner observed database error marker.",
            source_tool="wapiti",
            source_rule="sql",
            real_affected_url="https://api.synthetic.example/v1/items?id=1",
            pseudonymized_affected_url="https://TARGET_DOMAIN_1/v1/items?id=1",
            scanner_severity="high",
            effective_severity="high",
            severity_source="nvd_cvss_v31",
            verification_status="open",
            is_api_context=True,
            api_context_basis="url_pattern:/v1/",
            enrichment_ref_aliases=("EREF_0001",),
            evidence_aliases=("EV_0001",),
        ),
        InternalFindingRecord(
            finding_id="f-0002",
            finding_alias="F_0002",
            asset_id="a-0002",
            asset_alias="A_0002",
            finding_category="vulnerability",
            title_sanitized="Missing Strict-Transport-Security Header",
            source_tool="nuclei",
            template_id="http-missing-security-headers",
            real_affected_url="https://portal.synthetic.example/",
            pseudonymized_affected_url="https://TARGET_DOMAIN_1/portal/",
            scanner_severity="medium",
            effective_severity="medium",
            severity_source="scanner_native",
            verification_status="open",
            is_api_context=False,
            enrichment_ref_aliases=(),
            evidence_aliases=("EV_0002",),
        ),
    )
    evidences = (
        make_evidence("ev-0001", "EV_0001", "scan-synth-001", "f-0001", "a-0001"),
        make_evidence("ev-0002", "EV_0002", "scan-synth-001", "f-0002", "a-0002", integrity_hash=SHA_D),
    )
    data = {
        "contract_version": CONTRACT_VERSION,
        "analysis_id": "anl-synth-001",
        "owner_id": 42,
        "scan_id": "scan-synth-001",
        "input_fingerprint": SHA_A,
        "scan_mode": "sequential",
        "scan_status": "completed",
        "target_domain_real": "synthetic.example",
        "target_domain_alias": "TARGET_DOMAIN_1",
        "waf_present": True,
        "waf_provider": "SyntheticWAF",
        "waf_bypassed": False,
        "origin_ip_availability": DataAvailabilityState.NOT_COLLECTED,
        "assets": assets,
        "findings": findings,
        "enrichment_references": (make_enrichment_ref(),),
        "evidence_records": evidences,
        "computed_statistics": make_statistics(),
        "tool_executions": (
            ToolExecutionSummary(tool_name="subfinder", status="success", duration_sec=4.2),
            ToolExecutionSummary(tool_name="httpx", status="success", duration_sec=2.1),
            ToolExecutionSummary(tool_name="nuclei", status="success", duration_sec=18.5),
            ToolExecutionSummary(tool_name="wapiti", status="success", duration_sec=25.0),
        ),
        "knowledge_references": (
            make_kb_ref("SKB-OWASP-A03", "security_kb"),
            make_kb_ref(
                "PKB-SCAN-PIPELINE",
                "project_kb",
                title="YemScan Sequential Scan Coverage Semantics",
                content="Sequential mode executes discovery before active vulnerability scanning.",
                source_name="YemScan Architecture Spec",
                source_url="https://docs.synthetic.example/yemenscan/pipeline",
                integrity_hash=SHA_A,
            ),
        ),
        "data_limitations": (
            DataLimitationRecord(
                limitation_code="ORIGIN_IP_NOT_COLLECTED",
                availability_state=DataAvailabilityState.NOT_COLLECTED,
                affected_scope="scan_scope",
                detail="Origin IP behind WAF was not collected in this scan.",
            ),
        ),
    }
    data.update(overrides)
    return AnalysisInput(**data)


def make_external_payload(**overrides) -> ExternalAnalysisPayload:
    data = {
        "contract_version": CONTRACT_VERSION,
        "scan_alias": "SCAN_01",
        "target_domain_alias": "TARGET_DOMAIN_1",
        "scan_mode": "sequential",
        "scan_status": "completed",
        "waf_present": True,
        "waf_provider": "SyntheticWAF",
        "waf_bypassed": False,
        "assets": (
            ExternalAssetView(
                asset_alias="A_0001",
                asset_type="api_endpoint",
                pseudonymized_value="https://TARGET_DOMAIN_1/v1/items",
                scope_status="in_scope",
                is_api=True,
                open_ports=(443,),
                status_code=200,
                webserver="nginx",
                technologies=("nginx", "fastapi"),
            ),
        ),
        "findings": (
            ExternalFindingView(
                finding_alias="F_0001",
                asset_alias="A_0001",
                finding_category="vulnerability",
                title_sanitized="Potential SQL Injection Signal",
                source_tool="wapiti",
                pseudonymized_affected_url="https://TARGET_DOMAIN_1/v1/items?id=1",
                scanner_severity="high",
                effective_severity="high",
                severity_source="nvd_cvss_v31",
                verification_status="open",
                is_api_context=True,
                enrichment_ref_aliases=("EREF_0001",),
                evidence_aliases=("EV_0001",),
            ),
        ),
        "enrichment_references": (make_enrichment_ref(),),
        "evidence": (
            ExternalEvidenceView(
                evidence_alias="EV_0001",
                finding_alias="F_0001",
                asset_alias="A_0001",
                evidence_source="wapiti",
                evidence_type="http_response_excerpt",
                sanitized_pseudonymized_excerpt="HTTP/1.1 500 error marker observed.",
                excerpt_truncated=False,
            ),
        ),
        "computed_statistics": make_statistics(
            vulnerability_count=1,
            vulnerabilities_with_verified_cvss_count=1,
            vulnerabilities_without_verified_cvss_count=0,
            cvss_coverage_percentage=100.0,
            total_observations=1,
            severity_counts=SeverityCounts(
                critical=0, high=1, medium=0, low=0, none=0, informational=0, unknown=0
            ),
        ),
        "tool_executions": (ToolExecutionSummary(tool_name="wapiti", status="success", duration_sec=10.0),),
        "knowledge_snippets": (
            ExternalKnowledgeSnippet(
                knowledge_id="SKB-OWASP-A03",
                knowledge_type="security_kb",
                title="Parameterized Queries",
                content="Always separate query structure from untrusted parameters.",
                source_name="OWASP",
                source_version="2026.1",
            ),
        ),
        "data_limitations": (
            DataLimitationRecord(
                limitation_code="NO_AUTH_SESSION",
                availability_state=DataAvailabilityState.NOT_COLLECTED,
                affected_scope="scan_scope",
                detail="Unauthenticated scan only.",
            ),
        ),
    }
    data.update(overrides)
    return ExternalAnalysisPayload(**data)


def make_valid_security_claim(**overrides) -> SecurityClaim:
    data = {
        "claim_id": "CLM-B01-0001",
        "claim_type": ClaimType.FINDING_ANALYSIS,
        "subject_refs": ("F_0001",),
        "statement": "Scanner evidence EV_0001 indicates an error response consistent with potential input handling weakness; manual verification is required.",
        "evidence_refs": ("EV_0001",),
        "enrichment_refs": ("EREF_0001",),
        "knowledge_refs": ("SKB-OWASP-A03",),
        "uncertainty_level": UncertaintyLevel.MODERATE_UNCERTAINTY,
        "verification_requirement": VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
        "limitations": ("Automated scanner signal only; exploitability not manually verified.",),
        "is_confirmed_attack_path": False,
        "claim_validation_status": ValidationDecision.ACCEPTED,
        "claim_publishable": True,
    }
    data.update(overrides)
    return SecurityClaim(**data)


# ===========================================================================
# GROUP A: Data Contracts, Enums, Trust Model, Allowlist Separation & Schemas
# ===========================================================================
class TestGroupAContractsAndEnums(unittest.TestCase):
    def test_v21_section_8_4_draft_claim_and_payload_examples(self):
        """Exact JSON structures from ISAE v2.1 Section 8.4 must validate cleanly."""
        v21_payload = {
            "claims": [
                {
                    "draft_claim_key": "DC-001",
                    "claim_type": "finding_analysis",
                    "subject_refs": ["F_0001"],
                    "statement": "تشير إشارة الفحص في EV_0001 إلى احتمال وجود مدخل غير معقّم، ويتطلب التحقق اليدوي.",
                    "evidence_refs": ["EV_0001"],
                    "enrichment_refs": ["EREF_0001"],
                    "knowledge_refs": ["SKB-OWASP-A03"],
                    "uncertainty_level": "moderate_uncertainty",
                    "verification_requirement": "manual_verification_required",
                    "limitations": ["إشارة فحص آلي وليست تأكيدًا للاستغلال."],
                    "is_confirmed_attack_path": False,
                    "missing_evidence_to_confirm": ["اختبار يدوي مصرح به لتأكيد سلوك الخادم."],
                }
            ],
            "uncertainties_summary": ["بعض النتائج تتطلب تحققًا يدويًا."],
            "missing_information": ["لم تتوفر جلسة مصادقة أثناء الفحص."],
            "analysis_limitations": ["التحليل مبني على مقتطفات أدلة الفحص المتاحة فقط."],
        }
        parsed = AIAnalysisPayload.model_validate(v21_payload)
        self.assertEqual(len(parsed.claims), 1)
        self.assertEqual(parsed.claims[0].trust_category, InformationTrustCategory.AI_INFERENCE)
        self.assertEqual(parsed.trust_category, InformationTrustCategory.AI_INFERENCE)

    def test_information_trust_model_five_tiers_distinct(self):
        self.assertEqual(
            {t.value for t in InformationTrustCategory},
            {"observed_fact", "enriched_fact", "computed_fact", "knowledge_fact", "ai_inference"},
        )
        self.assertEqual(AnalysisInput.trust_category, InformationTrustCategory.OBSERVED_FACT)
        self.assertEqual(EnrichmentReference.trust_category, InformationTrustCategory.ENRICHED_FACT)
        self.assertEqual(ComputedStatistics.trust_category, InformationTrustCategory.COMPUTED_FACT)
        self.assertEqual(KnowledgeReference.trust_category, InformationTrustCategory.KNOWLEDGE_FACT)
        self.assertEqual(SecurityClaim.trust_category, InformationTrustCategory.AI_INFERENCE)

    def test_data_availability_separated_from_verification_and_quality_flags(self):
        ref = make_enrichment_ref(
            availability_state=DataAvailabilityState.AVAILABLE,
            enrichment_status=EnrichmentVerificationStatus.PARTIAL,
            quality_flags=ReferenceQualityFlags(is_stale=True, has_internal_conflict=True, has_source_divergence=True, is_disputed=True),
        )
        self.assertEqual(ref.availability_state, DataAvailabilityState.AVAILABLE)
        self.assertEqual(ref.enrichment_status, EnrichmentVerificationStatus.PARTIAL)
        self.assertTrue(ref.quality_flags.is_stale)
        self.assertTrue(ref.quality_flags.has_internal_conflict)
        self.assertEqual(len(ref.cvss_assessments), 2)
        # Missing enrichment must remain None, never coerced to 0
        unmapped = make_enrichment_ref(
            cve_id=None,
            cve_status=EnrichmentVerificationStatus.UNMAPPED,
            cvss_score=None,
            cvss_version=None,
            cvss_severity=None,
            cvss_status=EnrichmentVerificationStatus.UNAVAILABLE,
            epss_score=None,
            epss_percentile=None,
            epss_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
            is_cisa_kev=None,
            kev_status=EnrichmentVerificationStatus.UNAVAILABLE,
        )
        self.assertIsNone(unmapped.cvss_score)
        self.assertIsNone(unmapped.epss_score)
        self.assertIsNone(unmapped.is_cisa_kev)

    def test_reject_unknown_top_level_and_nested_fields(self):
        with self.assertRaises(ValidationError):
            make_analysis_input(rogue_top_field="forbidden")

        with self.assertRaises(ValidationError):
            SeverityCounts(critical=0, high=0, medium=0, low=0, none=0, informational=0, unknown=0, extra_sev=1)

        with self.assertRaises(ValidationError):
            ReferenceQualityFlags(is_stale=False, extra_flag=True)

    def test_strict_type_validation_rejects_bool_as_int_and_out_of_range(self):
        with self.assertRaises(ValidationError):
            SeverityCounts(critical=True, high=0, medium=0, low=0, none=0, informational=0, unknown=0)
        with self.assertRaises(ValidationError):
            make_analysis_input(owner_id=True)
        with self.assertRaises(ValidationError):
            make_enrichment_ref(cvss_score=10.5)
        with self.assertRaises(ValidationError):
            make_enrichment_ref(epss_score=1.2)
        with self.assertRaises(ValidationError):
            make_enrichment_ref(is_cisa_kev="yes")
        with self.assertRaises(ValidationError):
            InternalAssetRecord(
                asset_id="a-1",
                asset_alias="A_0001",
                asset_type="port",
                real_value="10.0.0.1:70000",
                pseudonymized_value="IP_1:70000",
                scope_status="in_scope",
                is_api=False,
                open_ports=(70000,),
            )

    def test_strict_separation_analysis_input_cannot_serialize_as_external_payload(self):
        internal = make_analysis_input()
        dumped_internal = internal.model_dump(mode="python")
        # Attempting to pass internal AnalysisInput dict into ExternalAnalysisPayload MUST fail
        with self.assertRaises(ValidationError):
            ExternalAnalysisPayload.model_validate(dumped_internal)

        # Explicitly injecting restricted fields into ExternalAnalysisPayload MUST fail
        valid_ext = make_external_payload().model_dump(mode="python")
        for forbidden_key, val in [
            ("owner_id", 42),
            ("scan_id", "scan-synth-001"),
            ("target_domain_real", "synthetic.example"),
            ("api_key", "dummy-key"),
            ("pseudonymization_map", {"A_0001": "synthetic.example"}),
        ]:
            tampered = dict(valid_ext)
            tampered[forbidden_key] = val
            with self.assertRaises(ValidationError, msg=f"ExternalAnalysisPayload must reject {forbidden_key}"):
                ExternalAnalysisPayload.model_validate(tampered)

    def test_ai_analysis_payload_rejects_system_and_execution_fields(self):
        base = {
            "claims": [],
            "uncertainties_summary": [],
            "missing_information": [],
            "analysis_limitations": [],
        }
        for forbidden in [
            "execution_metadata",
            "publishable",
            "validation_status",
            "coverage_status",
            "input_fingerprint",
            "content_hash",
        ]:
            tampered = dict(base)
            tampered[forbidden] = "injected"
            with self.assertRaises(ValidationError, msg=f"AIAnalysisPayload must reject {forbidden}"):
                AIAnalysisPayload.model_validate(tampered)

    def test_json_schema_generation_for_all_12_contracts_and_provider_contracts(self):
        all_contracts = [
            AnalysisInput,
            ExternalAnalysisPayload,
            AnalysisOutput,
            AIAnalysisPayload,
            SecurityClaim,
            EvidenceRecord,
            KnowledgeReference,
            EnrichmentReference,
            ValidationReport,
            ValidationIssue,
            ExecutionMetadata,
            CoverageDetails,
            ProviderConfig,
            ModelConfig,
            ModelCapabilities,
            TokenUsage,
            ProviderRequest,
            ProviderResponse,
        ]
        for model_cls in all_contracts:
            schema = model_cls.model_json_schema()
            self.assertIsInstance(schema, dict)
            self.assertIn("properties", schema)
            self.assertEqual(schema.get("additionalProperties"), False, f"{model_cls.__name__} must forbid additionalProperties")

    def test_provider_contracts_forbid_inline_secret_keys(self):
        cfg = ProviderConfig(
            provider_name="gemini",
            api_key_env_var="GEMINI_API_KEY",
            account_tier="paid_zero_retention",
        )
        self.assertEqual(cfg.api_key_env_var, "GEMINI_API_KEY")
        self.assertFalse(cfg.allow_silent_model_fallback)

        # Passing an API-key-like value instead of env var name must fail
        with self.assertRaises(ValidationError):
            ProviderConfig(
                provider_name="gemini",
                api_key_env_var="AIzaSyFakeKeyNotAnEnvVarName",
                account_tier="paid_zero_retention",
            )
        # Silent model fallback is hard-locked to False
        with self.assertRaises(ValidationError):
            ProviderConfig(
                provider_name="gemini",
                api_key_env_var="GEMINI_API_KEY",
                account_tier="paid_zero_retention",
                allow_silent_model_fallback=True,  # type: ignore[arg-type]
            )

        mcfg = ModelConfig(model_id="gemini-3.8-flash")
        caps = ModelCapabilities(
            provider_name="gemini",
            model_id="gemini-3.8-flash",
            verified_available=False,
            verified_at=UTC_T0,
            max_input_tokens=1000000,
            max_output_tokens=16384,
            supports_structured_json_schema=True,
            supports_system_instruction=True,
            supports_token_counting=True,
            compatibility_status="unverified",
        )
        self.assertEqual(caps.compatibility_status, "unverified")

        req = ProviderRequest(
            request_id="req-001",
            request_purpose="batch_analysis",
            system_instruction="Analyze strictly from provided evidence.",
            delimited_user_payload_json='{"scan_alias":"SCAN_01"}',
            output_json_schema_json='{"type":"object"}',
            model_config_override=mcfg,
            privacy_gate_attestation_token="pg-attest-token-001",
        )
        self.assertEqual(req.model_config_override.model_id, "gemini-3.8-flash")

        usage = TokenUsage(prompt_tokens=100, output_tokens=50, total_tokens=150)
        resp = ProviderResponse(
            request_id="req-001",
            provider_name="gemini",
            requested_model_id="gemini-3.8-flash",
            actual_model_id="gemini-3.8-flash",
            finish_reason="STOP",
            raw_json_text="{}",
            token_usage=usage,
            latency_ms=120,
        )
        self.assertEqual(resp.finish_reason, "STOP")
        self.assertIn(ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED, set(ProviderErrorCode))

    def test_knowledge_reference_13_fields_and_prefix_mismatch(self):
        kb = make_kb_ref("PKB-YEMSCAN-01", "project_kb")
        self.assertEqual(kb.knowledge_id, "PKB-YEMSCAN-01")
        with self.assertRaises(ValidationError):
            make_kb_ref("SKB-WRONG-PREFIX", "project_kb")
        with self.assertRaises(ValidationError):
            make_kb_ref("PKB-WRONG-PREFIX", "security_kb")
        with self.assertRaises(ValidationError):
            make_kb_ref("SKB-BAD-URL", "security_kb", source_url="javascript:alert(1)")

    def test_validation_report_rejects_inconsistent_counts_and_decisions(self):
        issue = ValidationIssue(
            gate_id="VG-05",
            violation_code="BROKEN_EVIDENCE_REF",
            severity="blocking_reject",
            claim_id="CLM-B01-0001",
            detail="Evidence alias does not exist in registry.",
            repairable=True,
        )
        with self.assertRaises(ValidationError):
            ValidationReport(
                overall_decision=ValidationDecision.ACCEPTED,
                gates_executed=("VG-01", "VG-05"),
                repair_attempts_used=0,
                blocking_issue_count=1,
                warning_issue_count=0,
                issues=(issue,),
            )
        with self.assertRaises(ValidationError):
            ValidationReport(
                overall_decision=ValidationDecision.REJECTED,
                gates_executed=("VG-05",),
                repair_attempts_used=0,
                blocking_issue_count=0,  # mismatched!
                warning_issue_count=0,
                issues=(issue,),
            )


# ===========================================================================
# GROUP B: Deep Immutable Snapshot & Mutation Resistance
# ===========================================================================
class TestGroupBDeepImmutability(unittest.TestCase):
    def test_frozen_model_and_nested_mutation_blocked(self):
        inp = make_analysis_input()
        with self.assertRaises(ValidationError):
            inp.scan_status = "tampered"  # type: ignore[misc]
        with self.assertRaises(ValidationError):
            inp.assets[0].real_value = "evil.example"  # type: ignore[misc]
        with self.assertRaises(TypeError):
            inp.assets[0].open_ports[0] = 80  # type: ignore[index]

    def test_model_copy_always_revalidates(self):
        claim = make_valid_security_claim()
        # Cannot bypass validation via model_copy(update=...)
        with self.assertRaises(ValidationError):
            claim.model_copy(update={"is_confirmed_attack_path": True})
        with self.assertRaises(ValidationError):
            claim.model_copy(
                update={
                    "claim_validation_status": ValidationDecision.REJECTED,
                    "claim_publishable": True,
                }
            )

    def test_deep_immutable_snapshot_defensive_copy_and_index_protection(self):
        source_dict = make_analysis_input().model_dump(mode="python")
        original_domain = source_dict["target_domain_real"]
        inp = AnalysisInput.model_validate(source_dict)
        snapshot = DeepImmutableSnapshot.create(inp)

        # Mutate original raw dict deeply after snapshot creation
        source_dict["target_domain_real"] = "mutated.example"
        source_dict["assets"][0]["real_value"] = "https://mutated.example"

        self.assertEqual(snapshot.analysis_input.target_domain_real, original_domain)
        self.assertEqual(snapshot.analysis_input.assets[0].real_value, "https://api.synthetic.example/v1/items")
        self.assertEqual(snapshot.sensitivity_class, SensitivityClass.SENSITIVE_TARGET)
        self.assertTrue(snapshot.verify_integrity())

        # Direct attribute assignment or deletion raises DeepImmutabilityError
        with self.assertRaises(DeepImmutabilityError):
            snapshot.snapshot_hash = "0" * 64  # type: ignore[misc]
        with self.assertRaises(DeepImmutabilityError):
            del snapshot._snapshot_hash

        # MappingProxyType indexes block item assignment
        with self.assertRaises(TypeError):
            snapshot.assets_by_id["a-hack"] = inp.assets[0]  # type: ignore[index]
        with self.assertRaises(TypeError):
            snapshot.findings_by_alias["F_9999"] = inp.findings[0]  # type: ignore[index]

    def test_snapshot_roundtrip_and_tamper_detection(self):
        snapshot = DeepImmutableSnapshot.create(make_analysis_input())
        serialized = snapshot.to_canonical_json()
        restored = DeepImmutableSnapshot.from_canonical_json(serialized)

        self.assertEqual(restored.snapshot_hash, snapshot.snapshot_hash)
        self.assertEqual(restored.snapshot_version, SNAPSHOT_FORMAT_VERSION)
        self.assertEqual(restored.analysis_input, snapshot.analysis_input)
        self.assertTrue(restored.verify_integrity())

        # Tampering with serialized payload without recomputing hash MUST raise DeepImmutabilityError
        raw_obj = json.loads(serialized)
        raw_obj["analysis_input"]["scan_status"] = "corrupted"
        with self.assertRaises(DeepImmutabilityError):
            DeepImmutableSnapshot.from_canonical_json(json.dumps(raw_obj))

        # Injecting unknown envelope key MUST raise ContractViolationError
        raw_obj2 = json.loads(serialized)
        raw_obj2["injected"] = True
        with self.assertRaises(ContractViolationError):
            DeepImmutableSnapshot.from_canonical_json(json.dumps(raw_obj2))

    def test_deep_freeze_helper_blocks_nested_container_mutation(self):
        src = {"k": [1, {"nested": {3, 2}}]}
        frozen = deep_freeze(src)
        src["k"].append(999)
        self.assertEqual(len(frozen["k"]), 2)
        with self.assertRaises(TypeError):
            frozen["k"] = "nope"


# ===========================================================================
# GROUP C: Canonical Serialization & Deterministic Input Fingerprinting
# ===========================================================================
class TestGroupCCanonicalSerializationAndFingerprint(unittest.TestCase):
    def test_key_order_invariance_and_arabic_unicode_nfc(self):
        d1 = {"b": 1, "a": "تحليل أمني", "c": {"z": True, "y": False}}
        d2 = {"c": {"y": False, "z": True}, "a": "تحليل أمني", "b": 1}
        self.assertEqual(canonical_dumps(d1), canonical_dumps(d2))
        self.assertEqual(sha256_canonical(d1), sha256_canonical(d2))

        # Unicode NFC equivalence (composed vs decomposed Latin/accents)
        composed = "caf\u00e9"
        decomposed = "cafe\u0301"
        self.assertNotEqual(composed, decomposed)
        self.assertEqual(canonical_dumps({"t": composed}), canonical_dumps({"t": decomposed}))

    def test_datetime_utc_normalization_and_naive_rejection(self):
        dt_utc = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
        dt_plus3 = datetime(2026, 12, 8, 15, 0, 0, tzinfo=timezone(timedelta(hours=3)))
        self.assertEqual(canonical_dumps({"ts": dt_utc}), canonical_dumps({"ts": dt_plus3}))
        self.assertIn("2026-12-08T12:00:00Z", canonical_dumps({"ts": dt_plus3}))

        naive = datetime(2026, 12, 8, 12, 0, 0)
        with self.assertRaises(CanonicalSerializationError):
            canonical_dumps({"ts": naive})

    def test_nan_infinity_rejected_and_ordered_vs_unordered_collections(self):
        with self.assertRaises(CanonicalSerializationError):
            canonical_dumps({"x": float("nan")})
        with self.assertRaises(CanonicalSerializationError):
            canonical_dumps({"x": float("inf")})
        with self.assertRaises(CanonicalSerializationError):
            canonical_dumps({"x": float("-inf")})

        # -0.0 normalizes to 0.0
        self.assertEqual(canonical_dumps({"v": -0.0}), canonical_dumps({"v": 0.0}))

        # Ordered list preserves order; unordered set sorts canonically
        self.assertNotEqual(canonical_dumps([1, 2]), canonical_dumps([2, 1]))
        self.assertEqual(canonical_dumps({"s": {"b", "a"}}), canonical_dumps({"s": {"a", "b"}}))
        self.assertEqual(CANONICAL_SERIALIZATION_VERSION, "1.1.0")

    def test_input_fingerprint_determinism_sensitivity_and_transient_exclusion(self):
        inp1 = make_analysis_input(analysis_id="anl-run-001")
        inp2 = make_analysis_input(analysis_id="anl-run-999")  # transient analysis_id differs!
        # Also reverse order of assets/findings/tools in inp2 to prove order invariance of unordered sets
        inp2 = inp2.model_copy(
            update={
                "assets": tuple(reversed(inp1.assets)),
                "findings": tuple(reversed(inp1.findings)),
                "tool_executions": tuple(reversed(inp1.tool_executions)),
            }
        )
        v1 = make_versions()
        m1 = make_model_params()

        fp1 = compute_input_fingerprint_from_model(inp1, v1, m1)
        fp2 = compute_input_fingerprint_from_model(inp2, v1, m1)
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64)

        # Changing analytical data changes fingerprint
        inp_changed = inp1.model_copy(update={"scan_status": "partial"})
        self.assertNotEqual(fp1, compute_input_fingerprint_from_model(inp_changed, v1, m1))

        # Changing ANY version in VersionManifest changes fingerprint
        for field in (
            "project_kb_version",
            "security_kb_version",
            "policy_version",
            "system_prompt_version",
            "privacy_policy_version",
            "redaction_policy_version",
        ):
            v_changed = make_versions(**{field: "2.0.0"})
            self.assertNotEqual(
                fp1,
                compute_input_fingerprint_from_model(inp1, v_changed, m1),
                f"Changing {field} must change input_fingerprint",
            )

        # Changing analytical model params changes fingerprint and execution identity hash
        m_changed = make_model_params(model_id="gemini-4-carbon")
        self.assertNotEqual(fp1, compute_input_fingerprint_from_model(inp1, v1, m_changed))

        exec_id_1 = compute_execution_identity_hash(
            scan_id=inp1.scan_id, input_fingerprint=fp1, versions=v1, model_params=m1
        )
        exec_id_2 = compute_execution_identity_hash(
            scan_id=inp1.scan_id, input_fingerprint=fp1, versions=v1, model_params=m_changed
        )
        self.assertNotEqual(exec_id_1, exec_id_2)


# ===========================================================================
# GROUP D: Evidence Registry & Relational Ownership Chain
# ===========================================================================
class TestGroupDEvidenceRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = EvidenceRegistry(
            owner_id=42,
            scan_id="scan-synth-001",
            authorized_asset_ids=("a-0001", "a-0002"),
            authorized_finding_to_asset={"f-0001": "a-0001", "f-0002": "a-0002"},
        )

    def test_register_and_retrieve_by_id_alias_finding_asset_and_scan_wide(self):
        ev1 = make_evidence("ev-0001", "EV_0001", "scan-synth-001", "f-0001", "a-0001")
        ev_wide = make_evidence(
            "ev-wide",
            "EV_0099",
            "scan-synth-001",
            finding_id=None,
            asset_id=None,
            evidence_source="httpx",
            evidence_type="tool_coverage_log",
            representation_type=EvidenceRepresentationType.TRUNCATED_EXCERPT,
            excerpt_truncated=True,
            sensitivity_class=SensitivityClass.INTERNAL,
        )
        self.registry.register(ev1, owner_id=42)
        self.registry.register(ev_wide, owner_id=42, is_scan_wide=True)

        self.assertEqual(self.registry.get_by_id("ev-0001", owner_id=42, scan_id="scan-synth-001"), ev1)
        self.assertEqual(self.registry.get_by_alias("EV_0001", owner_id=42, scan_id="scan-synth-001"), ev1)
        self.assertEqual(self.registry.get_for_finding("f-0001", owner_id=42, scan_id="scan-synth-001"), (ev1,))
        self.assertEqual(self.registry.get_for_asset("a-0001", owner_id=42, scan_id="scan-synth-001"), (ev1,))
        self.assertEqual(self.registry.get_scan_wide(owner_id=42, scan_id="scan-synth-001"), (ev_wide,))
        self.assertTrue(self.registry.is_bound_to_finding("ev-0001", "f-0001", owner_id=42, scan_id="scan-synth-001"))
        self.assertFalse(self.registry.is_bound_to_finding("ev-0001", "f-0002", owner_id=42, scan_id="scan-synth-001"))
        self.assertTrue(self.registry.is_scan_wide("ev-wide", owner_id=42, scan_id="scan-synth-001"))
        self.assertEqual(len(self.registry), 2)

        # Representation & sensitivity preserved
        got_wide = self.registry.get_by_id("ev-wide", owner_id=42, scan_id="scan-synth-001")
        self.assertEqual(got_wide.representation_type, EvidenceRepresentationType.TRUNCATED_EXCERPT)
        self.assertEqual(got_wide.sensitivity_class, SensitivityClass.INTERNAL)

    def test_explicit_multi_finding_binding(self):
        ev_shared = make_evidence("ev-multi", "EV_0050", "scan-synth-001", finding_id=None, asset_id=None)
        self.registry.register(ev_shared, owner_id=42, finding_ids=("f-0001", "f-0002"))
        self.assertEqual(
            self.registry.get_finding_bindings("ev-multi", owner_id=42, scan_id="scan-synth-001"),
            ("f-0001", "f-0002"),
        )
        self.assertTrue(self.registry.is_bound_to_finding("ev-multi", "f-0001", owner_id=42, scan_id="scan-synth-001"))
        self.assertTrue(self.registry.is_bound_to_finding("ev-multi", "f-0002", owner_id=42, scan_id="scan-synth-001"))
        self.assertTrue(self.registry.is_bound_to_asset("ev-multi", "a-0001", owner_id=42, scan_id="scan-synth-001"))
        self.assertTrue(self.registry.is_bound_to_asset("ev-multi", "a-0002", owner_id=42, scan_id="scan-synth-001"))

    def test_reject_duplicates_missing_cross_scan_cross_owner_and_mismatched_relations(self):
        ev1 = make_evidence("ev-0001", "EV_0001", "scan-synth-001", "f-0001", "a-0001")
        self.registry.register(ev1, owner_id=42)

        # Duplicate evidence_id
        with self.assertRaises(EvidenceRegistryError):
            self.registry.register(
                make_evidence("ev-0001", "EV_0002", "scan-synth-001", "f-0001", "a-0001"), owner_id=42
            )
        # Duplicate evidence_alias
        with self.assertRaises(EvidenceRegistryError):
            self.registry.register(
                make_evidence("ev-0002", "EV_0001", "scan-synth-001", "f-0001", "a-0001"), owner_id=42
            )
        # Cross-owner registration & retrieval
        with self.assertRaises(CrossTenantViolationError):
            self.registry.register(
                make_evidence("ev-0003", "EV_0003", "scan-synth-001", "f-0001", "a-0001"), owner_id=999
            )
        with self.assertRaises(CrossTenantViolationError):
            self.registry.get_by_id("ev-0001", owner_id=999, scan_id="scan-synth-001")

        # Cross-scan registration & retrieval
        with self.assertRaises(CrossTenantViolationError):
            self.registry.register(
                make_evidence("ev-0004", "EV_0004", "scan-OTHER-999", "f-0001", "a-0001"), owner_id=42
            )
        with self.assertRaises(CrossTenantViolationError):
            self.registry.get_by_id("ev-0001", owner_id=42, scan_id="scan-OTHER-999")

        # Finding belonging to a-0002 bound to a-0001 MUST fail
        with self.assertRaises(EvidenceRegistryError):
            self.registry.register(
                make_evidence("ev-bad-rel", "EV_0005", "scan-synth-001", "f-0002", "a-0001"), owner_id=42
            )

        # Unauthorized finding_id or asset_id MUST fail
        with self.assertRaises(EvidenceRegistryError):
            self.registry.register(
                make_evidence("ev-bad-f", "EV_0006", "scan-synth-001", "f-UNKNOWN", "a-0001"), owner_id=42
            )
        with self.assertRaises(EvidenceRegistryError):
            self.registry.register(
                make_evidence("ev-bad-a", "EV_0007", "scan-synth-001", None, "a-UNKNOWN"), owner_id=42
            )

        # Missing evidence_id retrieval fails
        with self.assertRaises(EvidenceRegistryError):
            self.registry.get_by_id("ev-nonexistent", owner_id=42, scan_id="scan-synth-001")

    def test_from_analysis_input_factory(self):
        reg = EvidenceRegistry.from_analysis_input(make_analysis_input())
        self.assertEqual(len(reg), 2)
        self.assertTrue(reg.contains_alias("EV_0001", owner_id=42, scan_id="scan-synth-001"))
        self.assertTrue(reg.contains_alias("EV_0002", owner_id=42, scan_id="scan-synth-001"))


# ===========================================================================
# GROUP E: Atomic Claim Architecture (All 11 ClaimTypes & Policies)
# ===========================================================================
class TestGroupEAtomicClaims(unittest.TestCase):
    def test_all_11_claim_types_valid_structures(self):
        valid_drafts = [
            DraftSecurityClaim(
                draft_claim_key="D-01",
                claim_type=ClaimType.EVIDENCE_INTERPRETATION,
                subject_refs=("EV_0001",),
                statement="Evidence EV_0001 shows an unhandled HTTP 500 error marker.",
                evidence_refs=("EV_0001",),
                uncertainty_level=UncertaintyLevel.GROUNDED_IN_EVIDENCE,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            ),
            DraftSecurityClaim(
                draft_claim_key="D-02",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=("F_0001",),
                statement="Finding F_0001 reflects a scanner signal requiring verification.",
                evidence_refs=("EV_0001",),
                enrichment_refs=("EREF_0001",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            ),
            DraftSecurityClaim(
                draft_claim_key="D-03",
                claim_type=ClaimType.POTENTIAL_IMPACT,
                subject_refs=("F_0001",),
                statement="If verified, this weakness could allow unauthorized data disclosure.",
                evidence_refs=("EV_0001",),
                enrichment_refs=("EREF_0001",),
                uncertainty_level=UncertaintyLevel.HIGH_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            ),
            DraftSecurityClaim(
                draft_claim_key="D-04",
                claim_type=ClaimType.RISK_INTERPRETATION,
                subject_refs=("F_0001",),
                statement="CVSS 8.6 and EPSS 0.42 indicate elevated priority for verification.",
                enrichment_refs=("EREF_0001",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            ),
            DraftSecurityClaim(
                draft_claim_key="D-05",
                claim_type=ClaimType.ASSET_ANALYSIS,
                subject_refs=("A_0001",),
                statement="API endpoint A_0001 exposes query parameters on port 443.",
                evidence_refs=("EV_0001",),
                uncertainty_level=UncertaintyLevel.GROUNDED_IN_EVIDENCE,
                verification_requirement=VerificationRequirement.NONE,
            ),
            DraftSecurityClaim(
                draft_claim_key="D-06",
                claim_type=ClaimType.SECURITY_OBSERVATION,
                subject_refs=("A_0002",),
                statement="Web service A_0002 lacks HSTS in the observed response.",
                evidence_refs=("EV_0002",),
                uncertainty_level=UncertaintyLevel.GROUNDED_IN_EVIDENCE,
                verification_requirement=VerificationRequirement.NONE,
            ),
            DraftSecurityClaim(
                draft_claim_key="D-07",
                claim_type=ClaimType.CORRELATION_HYPOTHESIS,
                subject_refs=("F_0001", "A_0002"),
                statement="Hypothetical correlation between API parameter handling and missing transport hardening.",
                evidence_refs=("EV_0001", "EV_0002"),
                uncertainty_level=UncertaintyLevel.HIGH_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                is_confirmed_attack_path=False,
                missing_evidence_to_confirm=("Authorized manual verification of cross-component session reuse.",),
            ),
            DraftSecurityClaim(
                draft_claim_key="D-08",
                claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
                subject_refs=("F_0001",),
                statement="Adopt parameterized SQL queries per OWASP guidance and verify manually.",
                evidence_refs=("EV_0001",),
                knowledge_refs=("SKB-OWASP-A03",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                remediation_steps=("Replace string concatenation with bound parameters.",),
                code_blocks=(
                    RemediationCodeBlock(
                        language="python",
                        snippet="cursor.execute('SELECT * FROM items WHERE id = %s', (item_id,))",
                        verification_note="Verify table/column names and test in staging before deploying.",
                    ),
                ),
            ),
            DraftSecurityClaim(
                draft_claim_key="D-09",
                claim_type=ClaimType.REMEDIATION_PRIORITY,
                subject_refs=("F_0001",),
                statement="Prioritize verification and remediation of F_0001 as high.",
                evidence_refs=("EV_0001",),
                enrichment_refs=("EREF_0001",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                remediation_priority="high",
                priority_rationale="Elevated CVSS 8.6 and external API exposure justify high remediation priority.",
            ),
            DraftSecurityClaim(
                draft_claim_key="D-10",
                claim_type=ClaimType.COVERAGE_OBSERVATION,
                subject_refs=("scan_scope",),
                statement="Sequential pipeline completed discovery and active scanning without authenticated sessions.",
                evidence_refs=("EV_0001",),
                knowledge_refs=("PKB-SCAN-PIPELINE",),
                uncertainty_level=UncertaintyLevel.GROUNDED_IN_EVIDENCE,
                verification_requirement=VerificationRequirement.NONE,
            ),
            DraftSecurityClaim(
                draft_claim_key="D-11",
                claim_type=ClaimType.SECURITY_POSTURE_ASSESSMENT,
                subject_refs=("scan_scope",),
                statement="Observed findings are limited to unauthenticated external surfaces and require analyst triage.",
                evidence_refs=("EV_0001", "EV_0002"),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            ),
        ]
        payload = AIAnalysisPayload(claims=tuple(valid_drafts))
        self.assertEqual(len(payload.claims), 11)
        self.assertEqual({c.claim_type for c in payload.claims}, set(ClaimType))

    def test_insufficient_evidence_allowed_without_forced_conclusion(self):
        claim = DraftSecurityClaim(
            draft_claim_key="D-INSUF",
            claim_type=ClaimType.POTENTIAL_IMPACT,
            subject_refs=("F_0002",),
            statement="Available evidence is insufficient to estimate concrete business impact.",
            evidence_refs=(),
            enrichment_refs=(),
            uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
            verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            missing_evidence_to_confirm=("Application session handling and deployment architecture.",),
        )
        self.assertEqual(claim.uncertainty_level, UncertaintyLevel.INSUFFICIENT_EVIDENCE)

        # Without missing_evidence_to_confirm or limitations, INSUFFICIENT_EVIDENCE must fail
        with self.assertRaises(ValidationError):
            DraftSecurityClaim(
                draft_claim_key="D-INSUF-BAD",
                claim_type=ClaimType.POTENTIAL_IMPACT,
                subject_refs=("F_0002",),
                statement="Not enough evidence to determine impact right now.",
                uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            )

    def test_reject_invalid_claim_rules_confidence_attack_path_priority_and_code_verification(self):
        # 1. Structured numeric confidence fields rejected
        with self.assertRaises(ValidationError):
            DraftSecurityClaim(
                draft_claim_key="D-CONF",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=("F_0001",),
                statement="Scanner observed error response on endpoint.",
                evidence_refs=("EV_0001",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                confidence_score=0.92,  # forbidden!
            )

        # 2. is_confirmed_attack_path=True MUST fail
        with self.assertRaises(ValidationError):
            DraftSecurityClaim(
                draft_claim_key="D-PATH",
                claim_type=ClaimType.CORRELATION_HYPOTHESIS,
                subject_refs=("F_0001", "F_0002"),
                statement="Claiming a confirmed attack path is strictly forbidden.",
                evidence_refs=("EV_0001",),
                uncertainty_level=UncertaintyLevel.HIGH_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                is_confirmed_attack_path=True,  # type: ignore[arg-type]
                missing_evidence_to_confirm=("manual check",),
            )

        # 3. correlation_hypothesis with <2 subjects or missing missing_evidence_to_confirm fails
        with self.assertRaises(ValidationError):
            DraftSecurityClaim(
                draft_claim_key="D-CORR-1",
                claim_type=ClaimType.CORRELATION_HYPOTHESIS,
                subject_refs=("F_0001",),
                statement="Only one subject provided for correlation.",
                evidence_refs=("EV_0001",),
                uncertainty_level=UncertaintyLevel.HIGH_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                missing_evidence_to_confirm=("manual check",),
            )
        with self.assertRaises(ValidationError):
            DraftSecurityClaim(
                draft_claim_key="D-CORR-2",
                claim_type=ClaimType.CORRELATION_HYPOTHESIS,
                subject_refs=("F_0001", "F_0002"),
                statement="Missing evidence list omitted on correlation hypothesis.",
                evidence_refs=("EV_0001",),
                uncertainty_level=UncertaintyLevel.HIGH_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            )

        # 4. Banned P1-P5 label in priority_rationale fails
        with self.assertRaises(ValidationError):
            DraftSecurityClaim(
                draft_claim_key="D-PRI-BAD",
                claim_type=ClaimType.REMEDIATION_PRIORITY,
                subject_refs=("F_0001",),
                statement="Prioritize remediation of this finding.",
                evidence_refs=("EV_0001",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                remediation_priority="high",
                priority_rationale="Assigning P1 risk_priority due to high severity.",
            )

        # 5. Code block without manual_verification_required fails
        with self.assertRaises(ValidationError):
            DraftSecurityClaim(
                draft_claim_key="D-CODE-BAD",
                claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
                subject_refs=("F_0001",),
                statement="Apply this code snippet immediately.",
                evidence_refs=("EV_0001",),
                knowledge_refs=("SKB-OWASP-A03",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.NONE,
                code_blocks=(
                    RemediationCodeBlock(
                        language="python",
                        snippet="x = 1",
                        verification_note="Must be reviewed in staging.",
                    ),
                ),
            )

        # 6. DraftSecurityClaim rejects system-only validation fields
        with self.assertRaises(ValidationError):
            DraftSecurityClaim(
                draft_claim_key="D-SYS",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=("F_0001",),
                statement="Attempting to self-approve claim in draft.",
                evidence_refs=("EV_0001",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                claim_publishable=True,  # forbidden!
            )

        # 7. SecurityClaim rejects claim_publishable=True when REVIEW_REQUIRED or REJECTED
        with self.assertRaises(ValidationError):
            make_valid_security_claim(
                claim_validation_status=ValidationDecision.REVIEW_REQUIRED,
                claim_publishable=True,
            )
        with self.assertRaises(ValidationError):
            make_valid_security_claim(
                claim_validation_status=ValidationDecision.REJECTED,
                claim_publishable=True,
            )


# ===========================================================================
# GROUP F: CoverageManifest & 4-State Zero Findings Classifier
# ===========================================================================
class TestGroupFCoverageManifest(unittest.TestCase):
    def test_complete_coverage_across_all_5_unit_types(self):
        manifest = CoverageManifest(
            expected_finding_ids=("f-0001", "f-0002"),
            expected_asset_ids=("a-0001", "a-0002"),
            expected_stage_names=("subfinder", "nuclei"),
            expected_evidence_ids=("ev-0001",),
            require_synthesis=True,
            batches_total=2,
        )
        self.assertEqual(manifest.evaluate().coverage_status, CoverageStatus.NOT_STARTED)

        manifest.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-0001", "accepted")
        manifest.record_unit_outcome(
            AnalysisUnitType.FINDING_ANALYSIS, "f-0002", "accepted", insufficient_evidence=True
        )
        manifest.record_unit_outcome(AnalysisUnitType.ASSET_ANALYSIS, "a-0001", "accepted")
        manifest.record_unit_outcome(AnalysisUnitType.ASSET_ANALYSIS, "a-0002", "accepted")
        manifest.record_unit_outcome(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, "subfinder", "accepted")
        manifest.record_unit_outcome(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, "nuclei", "accepted")
        manifest.record_unit_outcome(AnalysisUnitType.EVIDENCE_INTERPRETATION, "ev-0001", "accepted")
        manifest.record_unit_outcome(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID, "accepted")
        manifest.record_batch_outcome(succeeded=True)
        manifest.record_batch_outcome(succeeded=True)

        details = manifest.evaluate()
        self.assertEqual(details.coverage_status, CoverageStatus.COMPLETE)
        self.assertEqual(details.missing_finding_ids, ())
        self.assertEqual(details.duplicate_finding_ids, ())
        self.assertTrue(details.synthesis_completed)
        self.assertIn(
            make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, "f-0002"),
            manifest.insufficient_evidence_unit_keys,
        )

    def test_strict_fail_closed_missing_duplicate_unexpected_rejected_failed_and_incomplete_axes(self):
        # 1. Findings complete, but asset & stage missing -> INCOMPLETE
        m1 = CoverageManifest(
            expected_finding_ids=("f-1",),
            expected_asset_ids=("a-1",),
            expected_stage_names=("nuclei",),
            require_synthesis=True,
        )
        m1.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-1", "accepted")
        m1.record_unit_outcome(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID, "accepted")
        d1 = m1.evaluate()
        self.assertEqual(d1.coverage_status, CoverageStatus.INCOMPLETE)
        self.assertIn(make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, "a-1"), d1.missing_unit_keys)

        # 2. Duplicate unit NEVER inflates coverage and blocks COMPLETE
        m2 = CoverageManifest(
            expected_finding_ids=("f-1", "f-2"),
            expected_asset_ids=("a-1",),
            expected_stage_names=("nuclei",),
            require_synthesis=True,
        )
        m2.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-1", "accepted")
        m2.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-1", "accepted")  # duplicate!
        m2.record_unit_outcome(AnalysisUnitType.ASSET_ANALYSIS, "a-1", "accepted")
        m2.record_unit_outcome(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, "nuclei", "accepted")
        m2.record_unit_outcome(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID, "accepted")
        d2 = m2.evaluate()
        self.assertEqual(d2.coverage_status, CoverageStatus.INCOMPLETE)
        self.assertEqual(d2.processed_finding_ids, ("f-1",))
        self.assertEqual(d2.missing_finding_ids, ("f-2",))
        self.assertEqual(d2.duplicate_finding_ids, ("f-1",))

        # Even if f-2 is also accepted afterwards, duplicate blocks COMPLETE (Strict Fail-Closed)
        m2.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-2", "accepted")
        self.assertEqual(m2.evaluate().coverage_status, CoverageStatus.INCOMPLETE)

        # 3. Unexpected unit blocks COMPLETE
        m3 = CoverageManifest(expected_finding_ids=("f-1",), require_synthesis=False)
        m3.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-1", "accepted")
        m3.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-GHOST", "accepted")
        d3 = m3.evaluate()
        self.assertEqual(d3.coverage_status, CoverageStatus.INCOMPLETE)
        self.assertIn(make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, "f-GHOST"), d3.unexpected_unit_keys)

        # 4. Failed batch or rejected unit blocks COMPLETE
        m4 = CoverageManifest(expected_finding_ids=("f-1",), require_synthesis=False, batches_total=1)
        m4.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-1", "accepted")
        m4.record_batch_outcome(succeeded=False)
        self.assertEqual(m4.evaluate().coverage_status, CoverageStatus.INCOMPLETE)

        m5 = CoverageManifest(expected_finding_ids=("f-1",), require_synthesis=False)
        m5.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-1", "rejected")
        d5 = m5.evaluate()
        self.assertEqual(d5.coverage_status, CoverageStatus.INCOMPLETE)
        self.assertEqual(d5.rejected_unit_keys, (make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, "f-1"),))

        # 5. Missing synthesis blocks COMPLETE
        m6 = CoverageManifest(expected_finding_ids=("f-1",), require_synthesis=True)
        m6.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-1", "accepted")
        self.assertEqual(m6.evaluate().coverage_status, CoverageStatus.INCOMPLETE)
        self.assertFalse(m6.evaluate().synthesis_completed)

    def test_zero_findings_four_states_classifier_and_manifest(self):
        self.assertEqual(
            resolve_zero_findings_status("completed", vuln_scanner_ran=True, vuln_scanner_failed=False),
            CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN,
        )
        self.assertEqual(
            resolve_zero_findings_status("running", vuln_scanner_ran=True, vuln_scanner_failed=False),
            CoverageStatus.ZERO_FINDINGS_INCOMPLETE_SCAN,
        )
        self.assertEqual(
            resolve_zero_findings_status("failed", vuln_scanner_ran=True, vuln_scanner_failed=False),
            CoverageStatus.ZERO_FINDINGS_FAILED_SCAN,
        )
        self.assertEqual(
            resolve_zero_findings_status("completed", vuln_scanner_ran=True, vuln_scanner_failed=True),
            CoverageStatus.ZERO_FINDINGS_FAILED_SCAN,
        )
        self.assertEqual(
            resolve_zero_findings_status("completed", vuln_scanner_ran=False, vuln_scanner_failed=False),
            CoverageStatus.ZERO_FINDINGS_NO_VULN_SCANNER,
        )

        # Clean completed zero-findings scan still requires assets/stages/synthesis to finish before ZERO_FINDINGS_COMPLETED_SCAN
        m_zero = CoverageManifest(
            expected_finding_ids=(),
            expected_asset_ids=("a-1",),
            expected_stage_names=("nuclei",),
            require_synthesis=True,
            scan_status="completed",
            vuln_scanner_ran=True,
        )
        self.assertEqual(m_zero.evaluate().coverage_status, CoverageStatus.NOT_STARTED)
        m_zero.record_unit_outcome(AnalysisUnitType.ASSET_ANALYSIS, "a-1", "accepted")
        self.assertEqual(m_zero.evaluate().coverage_status, CoverageStatus.INCOMPLETE)
        m_zero.record_unit_outcome(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, "nuclei", "accepted")
        m_zero.record_unit_outcome(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID, "accepted")
        self.assertEqual(m_zero.evaluate().coverage_status, CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN)

        # Non-completed zero-findings scan exposes exact non-publishable zero-findings state
        m_no_scanner = CoverageManifest(
            expected_finding_ids=(),
            expected_stage_names=("subfinder",),
            require_synthesis=True,
            scan_status="completed",
            vuln_scanner_ran=False,
        )
        self.assertEqual(m_no_scanner.evaluate().coverage_status, CoverageStatus.ZERO_FINDINGS_NO_VULN_SCANNER)

    def test_from_analysis_input_factory(self):
        manifest = CoverageManifest.from_analysis_input(make_analysis_input())
        details = manifest.evaluate()
        self.assertEqual(details.expected_finding_ids, ("f-0001", "f-0002"))
        self.assertEqual(details.expected_asset_ids, ("a-0001", "a-0002"))
        self.assertEqual(details.expected_stage_names, ("subfinder", "httpx", "nuclei", "wapiti"))


# ===========================================================================
# GROUP G: Analysis Lifecycle State Machine & Four-Axis Publishability
# ===========================================================================
class TestGroupGLifecycleAndPublishability(unittest.TestCase):
    def test_all_allowed_and_disallowed_transitions(self):
        # Every allowed transition succeeds
        for src, targets in ALLOWED_TRANSITIONS.items():
            for dst in targets:
                self.assertTrue(is_transition_allowed(src, dst))
                assert_valid_transition(src, dst)

        # Disallowed jumps fail
        disallowed_pairs = [
            (ExecutionStatus.PENDING, ExecutionStatus.ANALYZING),
            (ExecutionStatus.PENDING, ExecutionStatus.COMPLETED),
            (ExecutionStatus.PREPARING, ExecutionStatus.VALIDATING),
            (ExecutionStatus.PREPARING, ExecutionStatus.COMPLETED),
            (ExecutionStatus.ANALYZING, ExecutionStatus.COMPLETED),
            (ExecutionStatus.ANALYZING, ExecutionStatus.PENDING),
            (ExecutionStatus.VALIDATING, ExecutionStatus.PREPARING),
        ]
        for src, dst in disallowed_pairs:
            self.assertFalse(is_transition_allowed(src, dst))
            with self.assertRaises(LifecycleTransitionError):
                assert_valid_transition(src, dst)

        # Terminal states cannot transition to ANY state (including themselves)
        for term in TERMINAL_STATUSES:
            self.assertTrue(is_terminal_status(term))
            for dst in ExecutionStatus:
                self.assertFalse(is_transition_allowed(term, dst))
                with self.assertRaises(LifecycleTransitionError):
                    assert_valid_transition(term, dst)

    def test_system_computed_publishable_strict_rules(self):
        # True ONLY when all 5 criteria hold
        self.assertTrue(
            compute_publishable(
                status=ExecutionStatus.COMPLETED,
                validation_status=ValidationDecision.ACCEPTED,
                coverage_status=CoverageStatus.COMPLETE,
                content_hash=SHA_A,
                completed_at=UTC_T1,
            )
        )
        self.assertTrue(
            compute_publishable(
                status=ExecutionStatus.COMPLETED,
                validation_status=ValidationDecision.ACCEPTED_WITH_WARNINGS,
                coverage_status=CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN,
                content_hash=SHA_A,
                completed_at=UTC_T1,
            )
        )

        # False in EVERY other scenario
        non_publishable_cases = [
            (ExecutionStatus.FAILED, ValidationDecision.ACCEPTED, CoverageStatus.COMPLETE, SHA_A, UTC_T1),
            (ExecutionStatus.REJECTED, ValidationDecision.REJECTED, CoverageStatus.COMPLETE, SHA_A, UTC_T1),
            (ExecutionStatus.CANCELLED, ValidationDecision.NOT_VALIDATED, CoverageStatus.INCOMPLETE, None, UTC_T1),
            (ExecutionStatus.COMPLETED, ValidationDecision.REVIEW_REQUIRED, CoverageStatus.COMPLETE, SHA_A, UTC_T1),
            (ExecutionStatus.COMPLETED, ValidationDecision.NOT_VALIDATED, CoverageStatus.COMPLETE, SHA_A, UTC_T1),
            (ExecutionStatus.COMPLETED, ValidationDecision.ACCEPTED, CoverageStatus.INCOMPLETE, SHA_A, UTC_T1),
            (ExecutionStatus.COMPLETED, ValidationDecision.ACCEPTED, CoverageStatus.ZERO_FINDINGS_INCOMPLETE_SCAN, SHA_A, UTC_T1),
            (ExecutionStatus.COMPLETED, ValidationDecision.ACCEPTED, CoverageStatus.ZERO_FINDINGS_FAILED_SCAN, SHA_A, UTC_T1),
            (ExecutionStatus.COMPLETED, ValidationDecision.ACCEPTED, CoverageStatus.ZERO_FINDINGS_NO_VULN_SCANNER, SHA_A, UTC_T1),
            (ExecutionStatus.COMPLETED, ValidationDecision.ACCEPTED, CoverageStatus.COMPLETE, None, UTC_T1),
            (ExecutionStatus.COMPLETED, ValidationDecision.ACCEPTED, CoverageStatus.COMPLETE, SHA_A, None),
            (ExecutionStatus.COMPLETED, ValidationDecision.ACCEPTED, CoverageStatus.COMPLETE, SHA_A, datetime(2026, 12, 8, 10, 5)),
        ]
        for st, val, cov, ch, dt in non_publishable_cases:
            self.assertFalse(
                compute_publishable(
                    status=st, validation_status=val, coverage_status=cov, content_hash=ch, completed_at=dt
                )
            )

    def test_four_axis_validation_and_analysis_output_consistency(self):
        with self.assertRaises(LifecycleTransitionError):
            validate_four_axis_state(
                status=ExecutionStatus.COMPLETED,
                validation_status=ValidationDecision.REVIEW_REQUIRED,
                coverage_status=CoverageStatus.COMPLETE,
                publishable=True,
                content_hash=SHA_A,
                completed_at=UTC_T1,
            )

        # Valid publishable AnalysisOutput + deterministic content_hash
        cov = CoverageDetails(
            coverage_status=CoverageStatus.COMPLETE,
            expected_finding_ids=("f-0001",),
            processed_finding_ids=("f-0001",),
            expected_asset_ids=("a-0001",),
            processed_asset_ids=("a-0001",),
            expected_stage_names=("nuclei",),
            processed_stage_names=("nuclei",),
            synthesis_completed=True,
            batches_total=1,
            batches_succeeded=1,
            batches_failed=0,
        )
        vrep = ValidationReport(
            overall_decision=ValidationDecision.ACCEPTED,
            gates_executed=("VG-01", "VG-05", "VG-14"),
            repair_attempts_used=0,
            blocking_issue_count=0,
            warning_issue_count=0,
        )
        claims = (make_valid_security_claim(),)
        real_content_hash = compute_output_content_hash(
            input_fingerprint=SHA_A,
            versions=make_versions(),
            claims=claims,
            uncertainties_summary=(),
            missing_information=(),
            analysis_limitations=(),
            validation_report=vrep,
            coverage_details=cov,
        )
        meta = ExecutionMetadata(
            analysis_id="anl-synth-001",
            scan_id="scan-synth-001",
            provider_name="gemini",
            model_name="gemini-3.8-flash",
            versions=make_versions(),
            input_fingerprint=SHA_A,
            content_hash=real_content_hash,
            status=ExecutionStatus.COMPLETED,
            validation_status=ValidationDecision.ACCEPTED,
            coverage_status=CoverageStatus.COMPLETE,
            publishable=True,
            created_at=UTC_T0,
            started_at=UTC_T0,
            completed_at=UTC_T1,
        )
        out = AnalysisOutput(
            execution_metadata=meta,
            coverage_details=cov,
            validation_report=vrep,
            claims=claims,
        )
        ch = compute_content_hash(out)
        self.assertEqual(len(ch), 64)
        self.assertEqual(ch, real_content_hash)

        # Publishable AnalysisOutput containing a non-publishable claim MUST fail
        with self.assertRaises(ValidationError):
            AnalysisOutput(
                execution_metadata=meta,
                coverage_details=cov,
                validation_report=vrep,
                claims=(
                    make_valid_security_claim(
                        claim_validation_status=ValidationDecision.REVIEW_REQUIRED,
                        claim_publishable=False,
                    ),
                ),
            )


# ===========================================================================
# GROUP H: Offline / DB-Free / SDK-Free Independence & Repository Protocols
# ===========================================================================
class TestGroupHIndependenceAndRepositories(unittest.TestCase):
    def test_clean_import_without_db_api_keys_or_forbidden_dependencies(self):
        """Spawns a clean Python subprocess with empty DATABASE_URL and GEMINI_API_KEY."""
        env = dict(os.environ)
        env["DATABASE_URL"] = ""
        env["GEMINI_API_KEY"] = ""
        env["GOOGLE_API_KEY"] = ""
        check_script = (
            "import sys, json\n"
            "import core.ai_analysis as isae\n"
            "forbidden = ['sqlalchemy', 'psycopg2', 'fastapi', 'starlette', 'celery', 'redis', "
            "'google.generativeai', 'google.genai', 'requests', 'httpx', 'urllib3']\n"
            "loaded = [m for m in forbidden if m in sys.modules]\n"
            "print(json.dumps({'contract_version': isae.CONTRACT_VERSION, 'loaded_forbidden': loaded}))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", check_script],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        result = json.loads(proc.stdout.strip())
        self.assertEqual(result["contract_version"], CONTRACT_VERSION)
        self.assertEqual(result["loaded_forbidden"], [])

    def test_zero_network_calls_during_full_phase3_workflow(self):
        """Patches socket.create_connection to guarantee zero network activity."""
        with mock.patch.object(socket, "create_connection", side_effect=AssertionError("Network call forbidden!")):
            inp = make_analysis_input()
            snap = DeepImmutableSnapshot.create(inp)
            self.assertTrue(snap.verify_integrity())
            fp = compute_input_fingerprint_from_model(inp, make_versions(), make_model_params())
            self.assertEqual(len(fp), 64)
            reg = EvidenceRegistry.from_analysis_input(inp)
            self.assertEqual(len(reg), 2)
            cov = CoverageManifest.from_analysis_input(inp).evaluate()
            self.assertEqual(cov.coverage_status, CoverageStatus.NOT_STARTED)

    def test_repository_protocols_and_tenant_isolation_with_fake_repos(self):
        scan_repo = InMemoryScanDataRepository()
        ev_repo = InMemoryEvidenceSnapshotRepository()
        anl_repo = InMemoryAnalysisRecordRepository()
        cp_repo = InMemoryBatchCheckpointRepository()

        # Verify runtime_checkable Protocol conformance
        self.assertIsInstance(scan_repo, AuthorizedScanDataRepository)
        self.assertIsInstance(ev_repo, EvidenceSnapshotRepository)
        self.assertIsInstance(anl_repo, AnalysisRecordRepository)
        self.assertIsInstance(cp_repo, BatchCheckpointRepository)

        owner_ctx = AccessContext(owner_id=42, scan_id="scan-synth-001")
        attacker_ctx = AccessContext(owner_id=99, scan_id="scan-synth-001")
        other_scan_ctx = AccessContext(owner_id=42, scan_id="scan-OTHER-002")

        inp = make_analysis_input()
        scan_repo.seed(inp)
        snap = scan_repo.get_immutable_snapshot(owner_ctx, analysis_id="anl-synth-001")
        self.assertTrue(snap.verify_integrity())

        # Cross-owner access blocked
        with self.assertRaises(CrossTenantViolationError):
            scan_repo.get_analysis_input(attacker_ctx, analysis_id="anl-synth-001")

        # Evidence snapshot repo isolation
        ev_repo.save_evidence_records(owner_ctx, inp.evidence_records)
        self.assertEqual(len(ev_repo.list_evidence_records(owner_ctx)), 2)
        with self.assertRaises(CrossTenantViolationError):
            ev_repo.list_evidence_records(attacker_ctx)

        # Execution lifecycle & analysis repo isolation (cannot fetch by analysis_id alone)
        meta_pending = ExecutionMetadata(
            analysis_id="anl-synth-001",
            scan_id="scan-synth-001",
            provider_name="gemini",
            model_name="gemini-3.8-flash",
            versions=make_versions(),
            input_fingerprint=SHA_A,
            status=ExecutionStatus.PENDING,
            validation_status=ValidationDecision.NOT_VALIDATED,
            coverage_status=CoverageStatus.NOT_STARTED,
            publishable=False,
            created_at=UTC_T0,
        )
        anl_repo.create_execution(owner_ctx, meta_pending)
        meta_prep = meta_pending.model_copy(update={"status": ExecutionStatus.PREPARING, "started_at": UTC_T0})
        anl_repo.transition_execution(owner_ctx, "anl-synth-001", meta_prep)
        self.assertEqual(anl_repo.get_execution(owner_ctx, "anl-synth-001").status, ExecutionStatus.PREPARING)

        with self.assertRaises(CrossTenantViolationError):
            anl_repo.get_execution(attacker_ctx, "anl-synth-001")
        with self.assertRaises(CrossTenantViolationError):
            anl_repo.get_execution(other_scan_ctx, "anl-synth-001")

        # Invalid transition rejected through repository
        meta_bad_jump = meta_prep.model_copy(update={"status": ExecutionStatus.VALIDATING})
        with self.assertRaises(LifecycleTransitionError):
            anl_repo.transition_execution(owner_ctx, "anl-synth-001", meta_bad_jump)

        # Batch checkpoint repo save, list, invalidate, and isolation
        cp = BatchCheckpointRecord(
            checkpoint_id="cp-001",
            analysis_id="anl-synth-001",
            scan_id="scan-synth-001",
            owner_id=42,
            batch_index=0,
            unit_keys=(make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, "f-0001"),),
            input_fingerprint=SHA_A,
            checkpoint_hash=SHA_B,
            created_at=UTC_T0,
        )
        cp_repo.save_checkpoint(owner_ctx, cp)
        self.assertEqual(len(cp_repo.list_checkpoints(owner_ctx, "anl-synth-001")), 1)
        with self.assertRaises(CrossTenantViolationError):
            cp_repo.list_checkpoints(attacker_ctx, "anl-synth-001")
        invalidated = cp_repo.invalidate_checkpoints(owner_ctx, "anl-synth-001", reason="policy_version_changed")
        self.assertEqual(invalidated, 1)
        self.assertEqual(cp_repo.list_checkpoints(owner_ctx, "anl-synth-001")[0].status, "invalidated")


if __name__ == "__main__":
    unittest.main()
