"""
Focused offline tests for YemScan Final Reporting Quality & Rendering Fix:
1. Structured Wapiti/JSON evidence parsing (including collection-truncated dict lists) + truncation distinction.
2. Alias-normalized claim deduplication preserving all IDs & never merging differing confidence/priority.
3. 3-tier semantic limitation grouping (scan-wide vs finding-specific vs batch-scoped).
4. Separate Arabic presentation layer preserving original claims & disclosing untranslated free-form text.
5. Analysis ID vs Report ID separation, discovered vs affected assets, tool coverage disclosure, version bump.
6. SVG zero-truncation + RTL layout & PDF metric-accurate wrapping without mid-word breaks or margin overflow.
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone

from core.ai_analysis.contracts.claims import SecurityClaim
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    InternalAssetRecord,
    InternalFindingRecord,
    SeverityCounts,
    ToolExecutionSummary,
    VersionManifest,
)
from core.ai_analysis.contracts.lifecycle import (
    AnalysisOutput,
    CoverageDetails,
    ExecutionMetadata,
)
from core.ai_analysis.contracts.validation import ValidationReport
from core.ai_analysis.contracts.provenance import (
    DataLimitationRecord,
    EnrichmentReference,
    ReferenceQualityFlags,
)
from core.ai_analysis.enums import (
    ClaimType,
    CoverageStatus,
    DataAvailabilityState,
    EnrichmentVerificationStatus,
    EvidenceRepresentationType,
    ExecutionStatus,
    UncertaintyLevel,
    ValidationDecision,
    VerificationRequirement,
)
from core.ai_analysis.reporting.builder import ReportDataBuilder, _parse_structured_evidence
from core.ai_analysis.reporting.charts import render_chart_svg
from core.ai_analysis.reporting.contracts import REPORT_TEMPLATE_VERSION, REPORTING_ENGINE_VERSION
from core.ai_analysis.reporting.i18n import classify_and_localize_limitation, localize_claim_presentation
from core.ai_analysis.reporting.pdf_engine import CONTENT_W, _RichPdfBuilder
from core.ai_analysis.reporting.renderers import render_report
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import canonical_dumps, sha256_canonical
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from core.ai_analysis.validation.contracts import ValidationBindingProof


def _build_realistic_alixye_like_bundle(include_unseen_freeform: bool = False):
    ts = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    access = AccessContext(owner_id=1, scan_id="scan_test_final_render_001")

    assets = (
        InternalAssetRecord(
            asset_id="a-1",
            asset_alias="A_0001",
            asset_type="web_service",
            real_value="https://one.lab.test/",
            pseudonymized_value="https://TARGET_DOMAIN_1/",
            scope_status="in_scope_full",
            is_api=False,
            open_ports=(443,),
            status_code=200,
            webserver="Vercel",
            technologies=("Vercel", "HSTS"),
        ),
        InternalAssetRecord(
            asset_id="a-4",
            asset_alias="A_0004",
            asset_type="web_service",
            real_value="https://www.lab.test/",
            pseudonymized_value="https://SUBDOMAIN_01.TARGET_DOMAIN_1/",
            scope_status="in_scope_full",
            is_api=False,
            open_ports=(443,),
            status_code=200,
            webserver="Vercel",
            technologies=("Vercel", "HSTS", "reCAPTCHA"),
        ),
        InternalAssetRecord(
            asset_id="a-7",
            asset_alias="A_0007",
            asset_type="web_service",
            real_value="https://admin.lab.test/",
            pseudonymized_value="https://SUBDOMAIN_02.TARGET_DOMAIN_1/",
            scope_status="in_scope_full",
            is_api=False,
            open_ports=(443,),
            status_code=200,
            webserver="Vercel",
            technologies=("Vercel", "HSTS", "reCAPTCHA"),
        ),
    )

    truncated_wapiti_1 = (
        "[{'method': 'GET', 'path': '/', 'parameter': '', 'module': 'csp', "
        "'wstg': ['WSTG-CONF-12', 'OSHP-Content-Security-Policy'], "
        "'subkey': 'GET|csp|OSHP-CONTENT-SECURITY-POLICY,WSTG-CONF-12|csp:object-src', "
        "'severity': 'MEDIUM', 'curl_command': 'curl \"https://SUBDOMAIN_02.TARGET_DOMAIN_1/\"', "
        "'info': 'CSP \"object-src\" value is not safe for URL: https://SUBDOMAIN_02.TARGET_DOMAIN_1/', "
        "'response_status_code': 200}, "
        "{'method': 'GET', 'path': '/', 'module': 'csp', 'wstg': ['WSTG-CONF-12'], "
        "'subkey': 'GET|csp|csp:frame-ancestors', 'http_request': 'GET / HTTP/1.1\\nuser-agent: Mozilla/5"
    )
    truncated_wapiti_2 = truncated_wapiti_1.replace("SUBDOMAIN_02", "SUBDOMAIN_01")

    evidences = (
        EvidenceRecord(
            evidence_id="ev-1",
            evidence_alias="EV_0001",
            scan_id=access.scan_id,
            finding_id="f-1",
            asset_id="a-7",
            evidence_source="Wapiti DAST",
            evidence_type="scanner_output",
            representation_type=EvidenceRepresentationType.TRUNCATED_EXCERPT,
            excerpt_truncated=True,
            original_data_location="scan/1",
            raw_excerpt_encrypted_ref="live://1",
            sanitized_pseudonymized_excerpt=truncated_wapiti_1,
            collection_timestamp=ts,
            integrity_hash=sha256_canonical({"e": 1}),
            sensitivity_class="pseudonymized",
            redaction_applied=True,
            pseudonymization_applied=True,
        ),
        EvidenceRecord(
            evidence_id="ev-2",
            evidence_alias="EV_0002",
            scan_id=access.scan_id,
            finding_id="f-2",
            asset_id="a-4",
            evidence_source="Wapiti DAST",
            evidence_type="scanner_output",
            representation_type=EvidenceRepresentationType.TRUNCATED_EXCERPT,
            excerpt_truncated=True,
            original_data_location="scan/2",
            raw_excerpt_encrypted_ref="live://2",
            sanitized_pseudonymized_excerpt=truncated_wapiti_2,
            collection_timestamp=ts,
            integrity_hash=sha256_canonical({"e": 2}),
            sensitivity_class="pseudonymized",
            redaction_applied=True,
            pseudonymization_applied=True,
        ),
    )

    enr = EnrichmentReference(
        enrichment_ref_alias="EREF_0001",
        cve_id=None,
        cve_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
        cwe_ids=(),
        cwe_status=EnrichmentVerificationStatus.UNMAPPED,
        cvss_score=None,
        cvss_status=EnrichmentVerificationStatus.UNAVAILABLE,
        epss_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
        kev_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
        owasp_2025_categories=("A02:2025-Security Misconfiguration",),
        owasp_2021_categories=("A05:2021-Security Misconfiguration",),
        owasp_status=EnrichmentVerificationStatus.VERIFIED,
        enrichment_status=EnrichmentVerificationStatus.PARTIAL,
        enrichment_source="evidence_based_owasp_top10_2025_doc+evidence_based_owasp_top10_2021_doc",
        enrichment_version="OWASP Top 10:2025/2021",
        quality_flags=ReferenceQualityFlags(),
        official_source_urls=("https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",),
        related_finding_aliases=("F_0001", "F_0002"),
        related_asset_aliases=("A_0007", "A_0004"),
    )

    findings = (
        InternalFindingRecord(
            finding_id="f-1",
            finding_alias="F_0001",
            asset_id="a-7",
            asset_alias="A_0007",
            finding_category="vulnerability",
            source_tool="Wapiti DAST",
            source_rule="Wapiti DAST-finding-2526",
            title_sanitized="Content Security Policy (CSP) Misconfiguration",
            description_sanitized="CSP is not set",
            real_affected_url="https://admin.lab.test/",
            pseudonymized_affected_url="https://SUBDOMAIN_02.TARGET_DOMAIN_1/",
            scanner_severity="medium",
            effective_severity="medium",
            severity_source="scanner_default",
            verification_status="open",
            is_api_context=False,
            evidence_aliases=("EV_0001",),
            enrichment_ref_aliases=("EREF_0001",),
        ),
        InternalFindingRecord(
            finding_id="f-2",
            finding_alias="F_0002",
            asset_id="a-4",
            asset_alias="A_0004",
            finding_category="vulnerability",
            source_tool="Wapiti DAST",
            source_rule="Wapiti DAST-finding-2527",
            title_sanitized="Content Security Policy (CSP) Misconfiguration",
            description_sanitized="CSP is not set",
            real_affected_url="https://www.lab.test/",
            pseudonymized_affected_url="https://SUBDOMAIN_01.TARGET_DOMAIN_1/",
            scanner_severity="medium",
            effective_severity="medium",
            severity_source="scanner_default",
            verification_status="open",
            is_api_context=False,
            evidence_aliases=("EV_0002",),
            enrichment_ref_aliases=("EREF_0001",),
        ),
    )

    stats = ComputedStatistics(
        total_observations=2,
        vulnerability_count=2,
        technology_detection_count=0,
        informational_count=0,
        quarantined_test_count=0,
        severity_counts=SeverityCounts(critical=0, high=0, medium=2, low=0, none=0, informational=0, unknown=0),
        unknown_severity_count=0,
        vulnerabilities_with_verified_cvss_count=0,
        vulnerabilities_without_verified_cvss_count=2,
        vulnerabilities_with_stale_cvss_count=0,
        cvss_coverage_percentage=0.0,
    )

    inp = AnalysisInput(
        analysis_id="ANL-FINAL-RENDER-001",
        scan_id=access.scan_id,
        owner_id=access.owner_id,
        target_domain_real="lab.test",
        target_domain_alias="TARGET_DOMAIN_1",
        scan_mode="sequential",
        scan_status="completed",
        waf_present=None,
        origin_ip_availability=DataAvailabilityState.NOT_COLLECTED,
        computed_statistics=stats,
        tool_executions=(ToolExecutionSummary(tool_name="wapiti", status="success", duration_sec=0.17),),
        assets=assets,
        findings=findings,
        evidence_records=evidences,
        enrichment_references=(enr,),
        knowledge_references=(),
        data_limitations=(
            DataLimitationRecord(
                limitation_code="UNAVAILABLE_CVSS_METRICS",
                availability_state=DataAvailabilityState.UNAVAILABLE,
                affected_scope="enrichment",
                detail="2 of 2 vulnerability finding(s) have no published official CVSS score; missing scores remain unavailable and are never fabricated or treated as 0.0.",
            ),
        ),
        input_fingerprint=sha256_canonical({"scan": access.scan_id}),
    )
    snapshot = DeepImmutableSnapshot(inp)

    claims = [
        SecurityClaim(
            claim_id="CLM-B000-0001",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0001",),
            statement="For finding F_0001 on asset A_0007 (https://SUBDOMAIN_02.TARGET_DOMAIN_1/), Wapiti DAST reported Content Security Policy (CSP) Misconfiguration, noting permissive script-src, object-src, and default-src values alongside missing frame-ancestors, base-uri, and form-action directives. Enrichment EREF_0001 maps this configuration issue to OWASP A02:2025-Security Misconfiguration and A05:2021-Security Misconfiguration.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            claim_validation_status=ValidationDecision.ACCEPTED,
            claim_publishable=True,
            limitations=(
                "Supporting evidence excerpt is truncated.",
                "Wapiti DAST findings are automated black-box observations and do not prove active exploitation.",
            ),
        ),
        SecurityClaim(
            claim_id="CLM-B000-0006",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0002",),
            statement="For finding F_0002 on asset A_0004 (https://SUBDOMAIN_01.TARGET_DOMAIN_1/), Wapiti DAST reported Content Security Policy (CSP) Misconfiguration, noting permissive script-src, object-src, and default-src values alongside missing frame-ancestors, base-uri, and form-action directives. Enrichment EREF_0001 maps this configuration issue to OWASP A02:2025-Security Misconfiguration and A05:2021-Security Misconfiguration.",
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            claim_validation_status=ValidationDecision.ACCEPTED,
            claim_publishable=True,
            limitations=("Supporting evidence excerpt is truncated.",),
        ),
        SecurityClaim(
            claim_id="CLM-B000-0002",
            claim_type=ClaimType.POTENTIAL_IMPACT,
            subject_refs=("F_0001",),
            statement="Based on scanner-reported observations in F_0001 for A_0007 (https://SUBDOMAIN_02.TARGET_DOMAIN_1/), overly permissive script-src, object-src, and default-src directives combined with absent frame-ancestors, base-uri, and form-action attributes may weaken browser-level defense-in-depth controls.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            claim_validation_status=ValidationDecision.ACCEPTED,
            claim_publishable=True,
            limitations=("Supporting evidence excerpt is truncated.",),
        ),
        SecurityClaim(
            claim_id="CLM-B000-0007",
            claim_type=ClaimType.POTENTIAL_IMPACT,
            subject_refs=("F_0002",),
            statement="Based on scanner-reported observations in F_0002 for A_0004 (https://SUBDOMAIN_01.TARGET_DOMAIN_1/), overly permissive script-src, object-src, and default-src directives combined with absent frame-ancestors, base-uri, and form-action attributes may weaken browser-level defense-in-depth controls.",
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            claim_validation_status=ValidationDecision.ACCEPTED,
            claim_publishable=True,
            limitations=("Supporting evidence excerpt is truncated.",),
        ),
        SecurityClaim(
            claim_id="CLM-B000-0004",
            claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
            subject_refs=("F_0001",),
            statement="To address the scanner-reported CSP misconfiguration in F_0001 on A_0007 (https://SUBDOMAIN_02.TARGET_DOMAIN_1/), harden the Content-Security-Policy response header by restricting script-src, object-src, and default-src and explicitly defining frame-ancestors, base-uri, and form-action directives.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            claim_validation_status=ValidationDecision.ACCEPTED,
            claim_publishable=True,
            remediation_steps=(
                "Inspect the full Content-Security-Policy response header returned by https://SUBDOMAIN_02.TARGET_DOMAIN_1/ on Vercel.",
                "Restrict default-src, script-src, and object-src to explicitly trusted origins or nonces/hashes, setting object-src to 'none' where plugins are unnecessary.",
                "Define explicit frame-ancestors, base-uri, and form-action directives aligned with application requirements and reCAPTCHA usage.",
                "Validate the updated policy in report-only mode before enforcing it in production to prevent functional regressions.",
            ),
            limitations=("Specific directive allowlists must be tailored to legitimate application dependencies such as reCAPTCHA on Vercel hosting.",),
        ),
        SecurityClaim(
            claim_id="CLM-B000-0009",
            claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
            subject_refs=("F_0002",),
            statement="To address the scanner-reported CSP misconfiguration in F_0002 on A_0004 (https://SUBDOMAIN_01.TARGET_DOMAIN_1/), harden the Content-Security-Policy response header by restricting script-src, object-src, and default-src and explicitly defining frame-ancestors, base-uri, and form-action directives.",
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            claim_validation_status=ValidationDecision.ACCEPTED,
            claim_publishable=True,
            remediation_steps=(
                "Inspect the full Content-Security-Policy response header returned by https://SUBDOMAIN_01.TARGET_DOMAIN_1/ on Vercel.",
                "Restrict default-src, script-src, and object-src to explicitly trusted origins or nonces/hashes, setting object-src to 'none' where plugins are unnecessary.",
                "Define explicit frame-ancestors, base-uri, and form-action directives aligned with application requirements and reCAPTCHA usage.",
                "Validate the updated policy in report-only mode before enforcing it in production to prevent functional regressions.",
            ),
            limitations=("Specific directive allowlists must be tailored to legitimate application dependencies such as reCAPTCHA on Vercel hosting.",),
        ),
        SecurityClaim(
            claim_id="CLM-B000-0005",
            claim_type=ClaimType.REMEDIATION_PRIORITY,
            subject_refs=("F_0001",),
            statement="Remediation priority for F_0001 on A_0007 is assessed as medium, reflecting the scanner-reported medium severity for Content Security Policy (CSP) Misconfiguration on an externally exposed HTTPS service without available official CVSS or KEV indicators.",
            remediation_priority="medium",
            priority_rationale="Wapiti reports medium severity for F_0001 on internet-facing web service A_0007 (OWASP A02:2025-Security Misconfiguration / A05:2021-Security Misconfiguration), while official CVSS/EPSS/KEV metrics are unavailable or not applicable and CSP misconfiguration is a defense-in-depth weakness rather than direct remote compromise.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            claim_validation_status=ValidationDecision.ACCEPTED,
            claim_publishable=True,
        ),
        SecurityClaim(
            claim_id="CLM-B000-0010",
            claim_type=ClaimType.REMEDIATION_PRIORITY,
            subject_refs=("F_0002",),
            statement="Remediation priority for F_0002 on A_0004 is assessed as medium, reflecting the scanner-reported medium severity for Content Security Policy (CSP) Misconfiguration on an externally exposed HTTPS service without available official CVSS or KEV indicators.",
            remediation_priority="medium",
            priority_rationale="Wapiti reports medium severity for F_0002 on internet-facing web service A_0004 (OWASP A02:2025-Security Misconfiguration / A05:2021-Security Misconfiguration), while official CVSS/EPSS/KEV metrics are unavailable or not applicable and CSP misconfiguration is a defense-in-depth weakness rather than direct remote compromise.",
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            claim_validation_status=ValidationDecision.ACCEPTED,
            claim_publishable=True,
        ),
    ]
    if include_unseen_freeform:
        claims.append(
            SecurityClaim(
                claim_id="CLM-B000-0099",
                claim_type=ClaimType.RISK_INTERPRETATION,
                subject_refs=("F_0001",),
                statement="Custom edge proxy caching interactions with dynamic GraphQL mutations require bespoke architectural review.",
                evidence_refs=("EV_0001",),
                uncertainty_level=UncertaintyLevel.HIGH_UNCERTAINTY,
                verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
                claim_validation_status=ValidationDecision.ACCEPTED,
            claim_publishable=True,
            )
        )

    versions = VersionManifest(
        project_kb_version="pkb-1.0.0",
        security_kb_version="skb-1.2.0",
        system_prompt_version="prompt-1.0.0",
        policy_version="1.0.0",
        privacy_policy_version="1.0.0",
        redaction_policy_version="1.0.0",
    )
    cov_details = CoverageDetails(
        coverage_status=CoverageStatus.COMPLETE,
        expected_finding_ids=("F_0001", "F_0002"),
        processed_finding_ids=("F_0001", "F_0002"),
        missing_finding_ids=(),
        expected_asset_ids=("A_0001", "A_0004", "A_0007"),
        processed_asset_ids=("A_0001", "A_0004", "A_0007"),
        expected_stage_names=("wapiti",),
        processed_stage_names=("wapiti",),
        batches_total=2,
        batches_succeeded=2,
        batches_failed=0,
        synthesis_completed=True,
    )
    val_rep = ValidationReport(
        overall_decision=ValidationDecision.ACCEPTED,
        gates_executed=("VG-01", "VG-15"),
        repair_attempts_used=0,
        blocking_issue_count=0,
        warning_issue_count=0,
    )
    from core.ai_analysis.serialization import compute_content_hash

    meta_draft = ExecutionMetadata(
        analysis_id="ANL-FINAL-RENDER-001",
        scan_id=access.scan_id,
        provider_name="google_gemini",
        model_name="gemini-4-hydrogen",
        status=ExecutionStatus.COMPLETED,
        validation_status=ValidationDecision.ACCEPTED,
        coverage_status=CoverageStatus.COMPLETE,
        publishable=False,
        versions=versions,
        created_at=ts,
        completed_at=ts,
        input_fingerprint=inp.input_fingerprint,
        content_hash=None,
    )
    output_pre = AnalysisOutput(
        execution_metadata=meta_draft,
        coverage_details=cov_details,
        validation_report=val_rep,
        claims=tuple(claims),
        uncertainties_summary=(
            "Supporting evidence excerpts EV_0001 and EV_0002 are truncated in the payload.",
            "No official CVSS score is available to quantify technical severity beyond the scanner medium classification.",
        ),
        missing_information=(
            "Internal application logic, server-side Vercel configuration, and business criticality were not collected.",
            "WAF presence, WAF bypass status, and WAF provider are null, limiting visibility into edge filtering effects.",
        ),
        analysis_limitations=(
            "Only wapiti (status success, duration 0.17s) appears in tool_executions; other sequential pipeline tools are not recorded.",
            "No supporting evidence items (EV_xxxx) are linked to A_0001 in this batch.",
            "No supporting evidence items (EV_xxxx) are linked to A_0004 in this batch.",
            "Supporting evidence excerpt is truncated.",
            "Supporting evidence excerpts EV_0001 and EV_0002 are truncated in the payload.",
        ),
    )
    from core.ai_analysis.validation.contracts import (
        VALIDATION_POLICY_VERSION,
        _GATEWAY_ISSUANCE_SENTINEL,
        _mint_validation_binding_proof,
    )

    claims_digest = sha256_canonical([c.model_dump(mode="json") for c in claims])
    all_gates = tuple(f"VG-{i:02d}" for i in range(1, 16))
    val_rep_full = val_rep.model_copy(update={"gates_executed": all_gates})
    output_pre = output_pre.model_copy(update={"validation_report": val_rep_full})
    content_hash = compute_content_hash(output_pre)
    meta = meta_draft.model_copy(update={"publishable": True, "content_hash": content_hash})
    output = output_pre.model_copy(update={"execution_metadata": meta})
    proof = _mint_validation_binding_proof(
        _issuer_sentinel=_GATEWAY_ISSUANCE_SENTINEL,
        validation_id="VAL-FINAL-001",
        analysis_id=meta.analysis_id,
        owner_id=access.owner_id,
        scan_id=access.scan_id,
        input_fingerprint=inp.input_fingerprint,
        snapshot_digest=snapshot.snapshot_hash,
        context_hashes=(snapshot.snapshot_hash,),
        evaluated_batch_ids=("B000", "B001"),
        draft_claims_digest=claims_digest,
        finalized_claims_digest=claims_digest,
        validated_output_content_hash=content_hash,
        validation_report=val_rep_full,
        gate_versions=tuple((g, "1.0.0") for g in all_gates),
        validation_policy_version=VALIDATION_POLICY_VERSION,
        execution_environment="production",
        provider_provenance_summary=("actual_gemini",),
        contains_fake_provider_output=False,
        issued_at=ts,
    )
    return access, snapshot, output, proof


class TestReportingFinalRendering(unittest.TestCase):
    def test_01_structured_evidence_parser_handles_truncated_wapiti_dicts_without_fabrication(self) -> None:
        raw = (
            "[{'method': 'GET', 'path': '/', 'module': 'csp', 'wstg': ['WSTG-CONF-12'], "
            "'info': 'CSP \"object-src\" value is not safe', 'response_status_code': 200}, "
            "{'method': 'GET', 'path': '/', 'module': 'csp', 'subkey': 'csp:frame-ancestors', "
            "'http_request': 'GET / HTTP/1.1\\nuser-agent: Mozilla/5"
        )
        items = _parse_structured_evidence(raw)
        self.assertEqual(len(items), 2)
        self.assertFalse(items[0].partial_item)
        self.assertEqual(items[0].method, "GET")
        self.assertEqual(items[0].status_code, 200)
        self.assertEqual(items[0].wstg_tags, ("WSTG-CONF-12",))
        self.assertTrue(items[1].partial_item)
        self.assertEqual(items[1].subkey, "csp:frame-ancestors")
        # Never fabricates fields that were truncated away
        self.assertIsNone(items[1].status_code)
        self.assertIsNone(items[1].curl_command)

    def test_02_semantic_dedup_limitation_tiers_and_arabic_localization_honesty(self) -> None:
        access, snapshot, output, proof = _build_realistic_alixye_like_bundle(include_unseen_freeform=True)
        builder = ReportDataBuilder()

        doc_ar = builder.build_ai_validated_report(
            access=access,
            snapshot=snapshot,
            analysis_output=output,
            binding_proof=proof,
            audience="executive",
            language="ar",
            de_pseudonymize_for_owner=True,
            allow_live_runtime_reporting=True,
            execution_environment="production",
        )
        # Version bump & counts integrity
        self.assertEqual(REPORTING_ENGINE_VERSION, "reporting-2.0.0")
        self.assertEqual(REPORT_TEMPLATE_VERSION, "template-2.0.0")
        self.assertEqual(len(doc_ar.assets), 3)
        self.assertEqual(doc_ar.assets_with_findings_count, 2)
        self.assertEqual(doc_ar.unique_finding_count, 2)
        self.assertEqual(doc_ar.distinct_issue_type_count, 1)

        # Deduplication merged identical F_0001 + F_0002 impacts, recommendations, priorities, analysis
        self.assertEqual(len(doc_ar.dedup_impact_claims), 1)
        self.assertEqual(doc_ar.dedup_impact_claims[0].merged_claim_ids, ("CLM-B000-0002", "CLM-B000-0007"))
        self.assertEqual(set(doc_ar.dedup_impact_claims[0].subject_refs), {"F_0001", "F_0002"})
        self.assertEqual(set(doc_ar.dedup_impact_claims[0].affected_asset_aliases), {"A_0007", "A_0004"})
        self.assertEqual(len(doc_ar.key_recommendations), 1)
        self.assertEqual(doc_ar.key_recommendations[0].merged_claim_ids, ("CLM-B000-0004", "CLM-B000-0009"))
        self.assertEqual(len(doc_ar.remediation_priorities), 1)
        self.assertEqual(doc_ar.remediation_priorities[0].merged_claim_ids, ("CLM-B000-0005", "CLM-B000-0010"))

        # Original statement preserved untouched; recognized claims localized to Arabic; unseen free-form disclosed honestly!
        self.assertEqual(doc_ar.key_recommendations[0].translation_status, "deterministic_arabic")
        self.assertIn("لمعالجة سوء تهيئة سياسة أمان المحتوى", doc_ar.key_recommendations[0].statement)
        self.assertIn("To address the scanner-reported CSP misconfiguration", doc_ar.key_recommendations[0].original_statement or "")
        self.assertEqual(doc_ar.dedup_risk_claims[0].translation_status, "original_preserved")
        self.assertIn("GraphQL mutations", doc_ar.dedup_risk_claims[0].statement)
        self.assertIsNotNone(doc_ar.translation_disclosure)

        # 3-tier limitations: concise scan-wide (<= 7), finding-specific separated, batch-scoped separated!
        self.assertLessEqual(len(doc_ar.scan_wide_limitations), 7)
        self.assertEqual(len(doc_ar.finding_specific_limitations), 1)
        self.assertEqual(len(doc_ar.batch_scoped_notes), 1)
        self.assertIn("A_0001", doc_ar.batch_scoped_notes[0])
        self.assertIn("لا تعني غياب الأدلة على مستوى الفحص الكامل", doc_ar.batch_scoped_notes[0])
        # Zero raw schema keys leaked into Executive Summary!
        joined_summary = " ".join(doc_ar.executive_summary_points)
        for bad_tok in ("SCAN_01", "tool_executions", "computed_statistics", "total_observations", "waf_present"):
            self.assertNotIn(bad_tok, joined_summary)

    def test_03_report_id_vs_analysis_id_svg_no_truncation_and_pdf_wrapping(self) -> None:
        access, snapshot, output, proof = _build_realistic_alixye_like_bundle(include_unseen_freeform=False)
        builder = ReportDataBuilder()
        doc_exec_ar = builder.build_ai_validated_report(
            access=access,
            snapshot=snapshot,
            analysis_output=output,
            binding_proof=proof,
            audience="executive",
            language="ar",
            de_pseudonymize_for_owner=True,
            allow_live_runtime_reporting=True,
            execution_environment="production",
            report_id="RPT-EXACT-999",
        )
        html_exec = render_report(doc_exec_ar, "html").content_bytes.decode("utf-8")
        # Report ID and Analysis ID clearly separated!
        self.assertIn("معرف التقرير", html_exec)
        self.assertIn("معرف التحليل", html_exec)
        self.assertIn("RPT-EXACT-999", html_exec)
        self.assertIn("ANL-FINAL-RENDER-001", html_exec)
        # SVG charts localize web_service -> خدمة ويب & zero silent clipping!
        svg_assets = render_chart_svg(doc_exec_ar.charts.asset_service_distribution, language="ar")
        self.assertIn("خدمة ويب", svg_assets)
        self.assertNotIn("web_service", svg_assets)
        self.assertNotIn("Technology Detecti<", html_exec)
        self.assertNotIn("Failed/Tim<", html_exec)

        # Technical AR supports HTML only; Technical EN supports all 4 formats (HTML, PDF, Markdown, JSON)
        from core.ai_analysis.exceptions import ContractViolationError

        for lang in ("ar", "en"):
            doc_tech = builder.build_ai_validated_report(
                access=access,
                snapshot=snapshot,
                analysis_output=output,
                binding_proof=proof,
                audience="technical",
                language=lang,
                de_pseudonymize_for_owner=True,
                allow_live_runtime_reporting=True,
                execution_environment="production",
            )
            tech_html = render_report(doc_tech, "html").content_bytes.decode("utf-8")
            self.assertIn("WSTG-CONF-12", tech_html)
            self.assertTrue(doc_tech.findings[0].evidence_entries[0].collection_truncated)
            self.assertFalse(doc_tech.findings[0].evidence_entries[0].display_truncated)
            if lang == "ar":
                for non_html_fmt in ("pdf", "markdown", "json"):
                    with self.assertRaises(ContractViolationError):
                        render_report(doc_tech, non_html_fmt)  # type: ignore[arg-type]
            else:
                tech_pdf = render_report(doc_tech, "pdf").content_bytes
                tech_md = render_report(doc_tech, "markdown").content_bytes.decode("utf-8")
                tech_json = json.loads(render_report(doc_tech, "json").content_bytes.decode("utf-8"))
                self.assertIn("WSTG-CONF-12", tech_md)
                self.assertTrue(tech_pdf.startswith(b"%PDF-1.4\n"))
                self.assertIn(b"/CIDFontType2", tech_pdf)
                self.assertEqual(tech_json["assets_with_findings_count"], 2)

        # Verify PDF metric-aware smart wrapping never breaks short tokens mid-word & wraps long URLs at delimiters
        pdf = _RichPdfBuilder(is_ar=False, running_title="Test", running_footer="Footer")
        self.assertEqual(pdf.wrap_text("Web/Host", 55.0, 7.8), ["Web/Host"])
        self.assertEqual(pdf.wrap_text("Vulnerability", 60.0, 7.8), ["Vulnerability"])
        self.assertEqual(pdf.wrap_text("EREF_0001", 55.0, 7.8), ["EREF_0001"])
        self.assertEqual(pdf.wrap_text("PKB-ANALYSIS-TRUST-01", 120.0, 7.8), ["PKB-ANALYSIS-TRUST-01"])
        url_lines = pdf.wrap_text("https://admin.alixye.com/api/v1/security/check", 95.0, 7.8)
        for ln in url_lines:
            self.assertLessEqual(pdf.measure(ln, 7.8), 96.0)
        # Ensure header line wraps cleanly inside CONTENT_W (never overflows right margin!)
        long_hdr = "EV_0001 | Wapiti DAST/scanner_output (truncated_excerpt) | SHA-256: 0123456789abcdef... [INGESTION_TRUNCATED_EXCERPT]"
        hdr_lines = pdf.wrap_text(long_hdr, CONTENT_W - 4.0, 8.0, bold=True)
        for ln in hdr_lines:
            self.assertLessEqual(pdf.measure(ln, 8.0, bold=True), CONTENT_W)


if __name__ == "__main__":
    unittest.main()
