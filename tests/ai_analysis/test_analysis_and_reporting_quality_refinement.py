"""
Targeted offline tests for ISAE Analysis & Reporting Quality Refinement:
1. Real technology extraction (zero metadata keys) & accurate tool attribution (Wapiti vs Nuclei).
2. Enrichment reference provenance (CWE name, source, version, dict/string official URLs).
3. Distinct issue type count vs total finding count.
4. Targeted claim repair recovery for VG-10 without re-running succeeded batches or weakening gates.
5. Token consumption accounting (unknown/unreported thinking tokens stay None, never coerced to 0).
6. Unified HTML / PDF / Markdown / JSON parity, claim deduplication with original IDs,
   Not Applicable / Insufficient Evidence / Not Analyzed distinction, and Arabic RTL + English PDF.
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone

from core.ai_analysis.contracts.claims import AIAnalysisPayload, DraftSecurityClaim
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    InternalAssetRecord,
    InternalFindingRecord,
    SeverityCounts,
    ToolExecutionSummary,
    VersionManifest,
)
from core.ai_analysis.contracts.provenance import (
    CVSSAssessmentRecord,
    DataLimitationRecord,
    EnrichmentReference,
    ReferenceQualityFlags,
)
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.enums import (
    ClaimType,
    DataAvailabilityState,
    EnrichmentVerificationStatus,
    EvidenceRepresentationType,
    UncertaintyLevel,
    ValidationDecision,
)
from core.ai_analysis.scan_normalizers import (
    _extract_tech_and_webserver,
    _normalize_tool_name,
    _safe_http_urls,
)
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
)
from core.ai_analysis.prompts.registry import AnalysisTaskType, PromptRegistry
from core.ai_analysis.providers.config import ProviderRuntimeSettings, QuotaBudgetConfig
from core.ai_analysis.providers.gemini.adapter import GeminiProviderAdapter
from core.ai_analysis.providers.gemini.transport import HttpResponseData, TransportProtocol
from core.ai_analysis.reporting.builder import ReportDataBuilder
from core.ai_analysis.reporting.pdf_engine import shape_arabic_word, to_visual_bidi_line
from core.ai_analysis.reporting.renderers import render_report
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import sha256_canonical
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from core.ai_analysis.validation.gateway import ValidationGateway
from tests.ai_analysis.test_phase9_engine_unit import (
    ConfigurableFakeProvider,
    _make_orchestrator_for_provider,
    build_custom_synthetic_snapshot,
)


class _CleanFakeProvider(ConfigurableFakeProvider):
    """Fake provider whose provider_id does NOT falsely claim Gemini provenance."""

    def __init__(self, **kwargs):
        kwargs.setdefault("provider_id", "fake_test_provider")
        super().__init__(**kwargs)


class _MockSingleRespTransport(TransportProtocol):
    def __init__(self, body_dict):
        self._body = json.dumps(body_dict).encode("utf-8")

    def send(self, *, method, url, headers, body_bytes=None, connect_timeout_sec=5.0, read_timeout_sec=60.0, max_response_bytes=10_485_760):
        return HttpResponseData(status_code=200, headers={}, body_bytes=self._body)

    def close(self):
        return None


def _build_rich_wapiti_snapshot() -> tuple[AccessContext, DeepImmutableSnapshot]:
    """Builds a realistic Wapiti + HTTPX synthetic snapshot with repeated issue types and CWE/OWASP enrichment."""
    access = AccessContext(owner_id=7, scan_id="scan_refinement_wapiti_001")
    ts = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)
    assets = (
        InternalAssetRecord(
            asset_id="asset-1",
            asset_alias="A_0001",
            asset_type="web_service",
            real_value="https://app.example-lab.test/",
            pseudonymized_value="https://TARGET_DOMAIN_1/",
            scope_status="in_scope_full",
            is_api=False,
            open_ports=(443,),
            status_code=200,
            webserver="cloudflare",
            technologies=("Nginx", "React", "Cloudflare"),
        ),
        InternalAssetRecord(
            asset_id="asset-2",
            asset_alias="A_0002",
            asset_type="api_endpoint",
            real_value="https://app.example-lab.test/api/v1/status",
            pseudonymized_value="https://TARGET_DOMAIN_1/api/v1/status",
            scope_status="in_scope_full",
            is_api=True,
            open_ports=(443,),
            status_code=200,
            webserver="cloudflare",
            technologies=("FastAPI", "Cloudflare"),
        ),
    )
    enr_csp = EnrichmentReference(
        enrichment_ref_alias="EREF_0001",
        cve_id=None,
        cve_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
        cwe_ids=("CWE-693",),
        cwe_name="Protection Mechanism Failure",
        cwe_status=EnrichmentVerificationStatus.VERIFIED,
        cvss_score=None,
        cvss_vector=None,
        cvss_version=None,
        cvss_severity=None,
        cvss_source=None,
        cvss_status=EnrichmentVerificationStatus.UNAVAILABLE,
        epss_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
        kev_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
        owasp_2025_categories=("A05:2025 - Security Misconfiguration",),
        owasp_status=EnrichmentVerificationStatus.VERIFIED,
        enrichment_status=EnrichmentVerificationStatus.VERIFIED,
        enrichment_source="MITRE CWE Official; OWASP Top 10:2025",
        enrichment_version="CWE v4.16; OWASP 2025",
        quality_flags=ReferenceQualityFlags(),
        official_source_urls=("https://cwe.mitre.org/data/definitions/693.html",),
        related_finding_aliases=("F_0001", "F_0002"),
        related_asset_aliases=("A_0001", "A_0002"),
    )
    enr_hsts = EnrichmentReference(
        enrichment_ref_alias="EREF_0002",
        cve_id=None,
        cve_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
        cwe_ids=("CWE-319",),
        cwe_name="Cleartext Transmission of Sensitive Information",
        cwe_status=EnrichmentVerificationStatus.VERIFIED,
        cvss_score=None,
        cvss_status=EnrichmentVerificationStatus.UNAVAILABLE,
        epss_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
        kev_status=EnrichmentVerificationStatus.NOT_APPLICABLE,
        owasp_2025_categories=("A02:2025 - Cryptographic Failures",),
        owasp_status=EnrichmentVerificationStatus.VERIFIED,
        enrichment_status=EnrichmentVerificationStatus.VERIFIED,
        enrichment_source="MITRE CWE Official; OWASP Top 10:2025",
        enrichment_version="CWE v4.16; OWASP 2025",
        quality_flags=ReferenceQualityFlags(),
        official_source_urls=("https://cwe.mitre.org/data/definitions/319.html",),
        related_finding_aliases=("F_0003",),
        related_asset_aliases=("A_0001",),
    )
    evidences = (
        EvidenceRecord(
            evidence_id="ev-1",
            evidence_alias="EV_0001",
            scan_id=access.scan_id,
            finding_id="find-0001",
            asset_id="asset-1",
            evidence_source="wapiti",
            evidence_type="scanner_output",
            representation_type=EvidenceRepresentationType.EXCERPT,
            original_data_location="scan_sessions/scan_refinement_wapiti_001/findings/1",
            raw_excerpt_encrypted_ref="live://scan/1",
            sanitized_pseudonymized_excerpt="GET https://TARGET_DOMAIN_1/ HTTP/1.1 -> 200 OK; Content-Security-Policy header is not set.",
            collection_timestamp=ts,
            integrity_hash=sha256_canonical({"ev": 1}),
            sensitivity_class="pseudonymized",
            redaction_applied=True,
            pseudonymization_applied=True,
        ),
        EvidenceRecord(
            evidence_id="ev-2",
            evidence_alias="EV_0002",
            scan_id=access.scan_id,
            finding_id="find-0002",
            asset_id="asset-2",
            evidence_source="wapiti",
            evidence_type="scanner_output",
            representation_type=EvidenceRepresentationType.EXCERPT,
            original_data_location="scan_sessions/scan_refinement_wapiti_001/findings/2",
            raw_excerpt_encrypted_ref="live://scan/2",
            sanitized_pseudonymized_excerpt="GET https://TARGET_DOMAIN_1/api/v1/status HTTP/1.1 -> 200 OK; Content-Security-Policy header is not set.",
            collection_timestamp=ts,
            integrity_hash=sha256_canonical({"ev": 2}),
            sensitivity_class="pseudonymized",
            redaction_applied=True,
            pseudonymization_applied=True,
        ),
        EvidenceRecord(
            evidence_id="ev-3",
            evidence_alias="EV_0003",
            scan_id=access.scan_id,
            finding_id="find-0003",
            asset_id="asset-1",
            evidence_source="wapiti",
            evidence_type="scanner_output",
            representation_type=EvidenceRepresentationType.EXCERPT,
            original_data_location="scan_sessions/scan_refinement_wapiti_001/findings/3",
            raw_excerpt_encrypted_ref="live://scan/3",
            sanitized_pseudonymized_excerpt="GET https://TARGET_DOMAIN_1/ HTTP/1.1 -> 200 OK; Strict-Transport-Security header is not set.",
            collection_timestamp=ts,
            integrity_hash=sha256_canonical({"ev": 3}),
            sensitivity_class="pseudonymized",
            redaction_applied=True,
            pseudonymization_applied=True,
        ),
    )
    findings = (
        InternalFindingRecord(
            finding_id="find-0001",
            finding_alias="F_0001",
            asset_id="asset-1",
            asset_alias="A_0001",
            finding_category="vulnerability",
            title_sanitized="CSP is not set",
            description_sanitized="Content-Security-Policy HTTP response header is missing on root web service.",
            source_tool="wapiti",
            source_rule="wapiti-csp",
            real_affected_url="https://app.example-lab.test/",
            pseudonymized_affected_url="https://TARGET_DOMAIN_1/",
            scanner_severity="medium",
            effective_severity="medium",
            severity_source="wapiti_scanner",
            verification_status="open",
            is_api_context=False,
            enrichment_ref_aliases=("EREF_0001",),
            evidence_aliases=("EV_0001",),
        ),
        InternalFindingRecord(
            finding_id="find-0002",
            finding_alias="F_0002",
            asset_id="asset-2",
            asset_alias="A_0002",
            finding_category="vulnerability",
            title_sanitized="CSP is not set",
            description_sanitized="Content-Security-Policy HTTP response header is missing on API endpoint.",
            source_tool="wapiti",
            source_rule="wapiti-csp",
            real_affected_url="https://app.example-lab.test/api/v1/status",
            pseudonymized_affected_url="https://TARGET_DOMAIN_1/api/v1/status",
            scanner_severity="medium",
            effective_severity="medium",
            severity_source="wapiti_scanner",
            verification_status="open",
            is_api_context=True,
            enrichment_ref_aliases=("EREF_0001",),
            evidence_aliases=("EV_0002",),
        ),
        InternalFindingRecord(
            finding_id="find-0003",
            finding_alias="F_0003",
            asset_id="asset-1",
            asset_alias="A_0001",
            finding_category="vulnerability",
            title_sanitized="Strict-Transport-Security is not set",
            description_sanitized="HTTP Strict Transport Security (HSTS) response header is missing.",
            source_tool="wapiti",
            source_rule="wapiti-hsts",
            real_affected_url="https://app.example-lab.test/",
            pseudonymized_affected_url="https://TARGET_DOMAIN_1/",
            scanner_severity="low",
            effective_severity="low",
            severity_source="wapiti_scanner",
            verification_status="open",
            is_api_context=False,
            enrichment_ref_aliases=("EREF_0002",),
            evidence_aliases=("EV_0003",),
        ),
    )
    stats = ComputedStatistics(
        statistics_scope="full_scan",
        vulnerability_count=3,
        technology_detection_count=0,
        informational_count=0,
        unknown_severity_count=0,
        vulnerabilities_with_verified_cvss_count=0,
        vulnerabilities_without_verified_cvss_count=3,
        vulnerabilities_with_stale_cvss_count=0,
        cvss_coverage_percentage=0.0,
        quarantined_test_count=0,
        total_observations=3,
        severity_counts=SeverityCounts(
            critical=0,
            high=0,
            medium=2,
            low=1,
            none=0,
            informational=0,
            unknown=0,
        ),
    )
    tools = (
        ToolExecutionSummary(tool_name="httpx", status="success", duration_sec=4.2),
        ToolExecutionSummary(tool_name="wapiti", status="success", duration_sec=38.5),
    )
    limitations = (
        DataLimitationRecord(
            limitation_code="EXTERNAL_SCAN_BOUNDARY",
            availability_state=DataAvailabilityState.NOT_COLLECTED,
            affected_scope="scan_session",
            detail="Assessment is restricted to external automated scanner observations; internal source code, server-side configuration, and business criticality were not collected.",
        ),
        DataLimitationRecord(
            limitation_code="UNAVAILABLE_CVSS_METRICS",
            availability_state=DataAvailabilityState.UNAVAILABLE,
            affected_scope="enrichment",
            detail="3 of 3 vulnerability finding(s) have no published official CVSS score; missing scores remain unavailable and are never fabricated or treated as 0.0.",
        ),
    )
    inp = AnalysisInput(
        analysis_id="ANL-REFINE-001",
        owner_id=access.owner_id,
        scan_id=access.scan_id,
        input_fingerprint=sha256_canonical({"scan_id": access.scan_id, "v": 1}),
        scan_mode="sequential",
        scan_status="completed",
        target_domain_real="app.example-lab.test",
        target_domain_alias="TARGET_DOMAIN_1",
        waf_present=False,
        origin_ip_availability=DataAvailabilityState.NOT_COLLECTED,
        assets=assets,
        findings=findings,
        enrichment_references=(enr_csp, enr_hsts),
        evidence_records=evidences,
        computed_statistics=stats,
        tool_executions=tools,
        knowledge_references=(),
        data_limitations=limitations,
    )
    return access, DeepImmutableSnapshot.create(inp)


class TestAnalysisAndReportingQualityRefinement(unittest.TestCase):
    def test_01_tech_stack_extracts_real_technologies_never_metadata_keys(self) -> None:
        httpx_dict = {
            "title": "Welcome Page",
            "webserver": "cloudflare",
            "tech": ["Nginx", "React", "Cloudflare"],
            "status_code": 200,
            "content_length": 4521,
            "scope_tag": "in_scope_full",
            "is_third_party": False,
            "provider": "Cloudflare",
            "hosting_type": "cdn",
            "cdn": True,
            "cdn_name": "Cloudflare",
            "has_redirect": False,
        }
        techs, ws, is_sw = _extract_tech_and_webserver(httpx_dict)
        self.assertEqual(ws, "cloudflare")
        self.assertFalse(is_sw)
        self.assertIn("Nginx", techs)
        self.assertIn("React", techs)
        self.assertIn("Cloudflare", techs)
        for bad_key in ("title", "webserver", "tech", "status_code", "content_length", "scope_tag", "cdn", "hosting_type"):
            self.assertNotIn(bad_key, techs)

        kr_dict = {"path": "/swagger.json", "status_code": 200, "content_type": "application/json", "is_swagger_or_doc": True}
        kr_techs, kr_ws, kr_sw = _extract_tech_and_webserver(kr_dict)
        self.assertEqual(kr_techs, ())
        self.assertIsNone(kr_ws)
        self.assertTrue(kr_sw)

    def test_02_tool_normalization_and_dict_reference_urls(self) -> None:
        self.assertEqual(_normalize_tool_name("Wapiti"), "wapiti")
        self.assertEqual(_normalize_tool_name("wapiti_web_scanner"), "wapiti")
        self.assertEqual(_normalize_tool_name("Nuclei v3.11.1"), "nuclei")
        self.assertEqual(_normalize_tool_name("HTTPX"), "httpx")
        self.assertEqual(_normalize_tool_name("kr"), "kiterunner")

        urls = _safe_http_urls([
            {"url": "https://cwe.mitre.org/data/definitions/693.html"},
            "https://owasp.org/Top10/",
            "javascript:alert(1)",
            {"href": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"},
        ])
        self.assertEqual(
            urls,
            (
                "https://cwe.mitre.org/data/definitions/693.html",
                "https://owasp.org/Top10/",
                "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
            ),
        )

    def test_03_token_accounting_never_coerces_unreported_thinking_to_zero(self) -> None:
        pkb = ProjectKnowledgeRegistry.load_default()
        skb = SecurityKnowledgeRegistry.load_default()
        prompts = PromptRegistry.load_default()
        attest = PrivacyAttestationService(signing_key=b"test-signing-key-token-acct-32bytes!")
        pol = PrivacyPolicyConfig(allow_external_ai=True, allowed_providers=("gemini",), allowed_models=("gemini-3.5-flash-lite",))
        gate = FinalPrivacyPolicyGate(policy_engine=PrivacyPolicyEngine(policy=pol), attestation_service=attest)
        approval = DataProcessingApproval(
            provider_name="gemini",
            account_tier="paid_zero_retention",
            dpa_or_terms_reviewed=True,
            terms_source_url="https://ai.google.dev/gemini-api/terms",
            terms_reviewed_date="2026-12-15",
            zero_data_retention_confirmed=True,
            allows_real_scan_data=True,
            allows_synthetic_data=True,
        )
        # Response omits thoughtsTokenCount completely
        valid_payload = AIAnalysisPayload(
            claims=(
                DraftSecurityClaim(
                    draft_claim_key="D1",
                    claim_type=ClaimType.FINDING_ANALYSIS,
                    subject_refs=("F_0001",),
                    statement="Scanner-reported observation on F_0001.",
                    evidence_refs=("EV_0001",),
                    enrichment_refs=(),
                    knowledge_refs=(),
                    uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                    verification_requirement="analyst_review_recommended",
                    limitations=("External scan only.",),
                ),
            ),
            uncertainties_summary=("Test.",),
            missing_information=(),
            analysis_limitations=(),
        )
        envelope = {
            "modelVersion": "gemini-3.5-flash-lite",
            "candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": [{"text": valid_payload.model_dump_json()}]}}],
            "usageMetadata": {"promptTokenCount": 500, "candidatesTokenCount": 200, "totalTokenCount": 700},
        }
        adapter = GeminiProviderAdapter(
            settings=ProviderRuntimeSettings(
                provider_name="gemini",
                model_id="gemini-3.5-flash-lite",
                ai_enabled=True,
                live_test_enabled=True,
                execution_mode="external_synthetic_test",
                account_tier="paid_zero_retention",
                model_config_params=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
                quota_budget=QuotaBudgetConfig(max_requests=10, max_output_tokens=100_000, max_total_tokens=200_000),
            ),
            privacy_gate=gate,
            attestation_service=attest,
            transport=_MockSingleRespTransport(envelope),
            environ={"GEMINI_API_KEY": "dummy-never-sent"},
        )
        from core.ai_analysis.context.context_builder import ContextBuilder
        from core.ai_analysis.context.contracts import RetrievalPolicyConfig
        from core.ai_analysis.context.payload_validator import FinalPayloadValidator
        from core.ai_analysis.context.request_builder import ProviderRequestBuilder
        from core.ai_analysis.privacy.pseudonymization import StrictPseudonymizer

        access, snap = build_custom_synthetic_snapshot(num_findings=1, num_assets=1, analysis_id="ANL-TOK-001")
        cb = ContextBuilder(pkb_registry=pkb, skb_registry=skb, prompt_registry=prompts, retrieval_policy=RetrievalPolicyConfig(fail_on_missing_mandatory=False))
        rb = ProviderRequestBuilder(payload_validator=FinalPayloadValidator(pkb_registry=pkb, skb_registry=skb, prompt_registry=prompts), privacy_gate=gate)
        pseudo = StrictPseudonymizer(access=access, analysis_id=snap.analysis_input.analysis_id)
        pkg = cb.build_context(snapshot=snap, access=access, task_type=AnalysisTaskType.FINDING_ANALYSIS, pseudonymizer=pseudo, usage_policy=KnowledgeUsagePolicy.production_default(), privacy_policy_config=pol, model_id_for_control_plane="gemini-3.5-flash-lite")
        _, prep = rb.build_attested_request(pkg, request_id="REQ-TOK-1", access=access, usage_policy=KnowledgeUsagePolicy.production_default(), request_purpose="synthetic_model_verification", provider_name="gemini", model_config_override=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384), account_tier="paid_zero_retention", data_origin="synthetic_test", data_origin_source="system_trusted", approval=approval, pseudonymization_map=pseudo.mapping, require_production_eligible=False)
        adapter.generate_structured(prep, access=access, approval=approval, pseudonymization_map=pseudo.mapping, execution_mode="external_synthetic_test", data_origin="synthetic_test", enforce_token_limit_precheck=False)

        self.assertIsNone(adapter.thinking_tokens_used, "Unreported thinking tokens must stay None, NEVER coerced to 0!")
        self.assertEqual(adapter.input_tokens_used, 500)
        self.assertEqual(adapter.output_tokens_used, 200)
        self.assertEqual(adapter.total_tokens_used, 700)
        self.assertEqual(adapter.unknown_usage_calls, 0)

    def test_04_targeted_repair_recovers_vg10_without_rerunning_succeeded_batches(self) -> None:
        access, snap = _build_rich_wapiti_snapshot()
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)
        base_delegate = _CleanFakeProvider(model_id="gemini-3.5-flash-lite")

        # Exact finding -> (evidence, enrichment) map so batch 1 and batch 3 are 100% clean
        f_ev = {"F_0001": ("EV_0001",), "F_0002": ("EV_0002",), "F_0003": ("EV_0003",)}
        f_enr = {"F_0001": ("EREF_0001",), "F_0002": ("EREF_0001",), "F_0003": ("EREF_0002",)}

        # Batch 1 emits clean claims; Batch 2 emits 1 VG-10 over-confident claim
        finding_batches: list[str] = []

        def _behavior(idx: int, prep):
            cm = prep.context_manifest
            claims = []
            if cm.task_type == "finding_analysis":
                finding_batches.append(cm.batch_id)
                is_bad_batch = len(finding_batches) == 2
                for j, falias in enumerate(cm.finding_aliases):
                    ev_ref = f_ev[falias]
                    eref = f_enr[falias]
                    stmt = (
                        f"Confirmed exploitation of {falias} was proven."
                        if (is_bad_batch and j == 0)
                        else f"Scanner-reported observation for {falias}; requires manual verification."
                    )
                    claims.append(
                        DraftSecurityClaim(
                            draft_claim_key=f"C-{idx}-{j}-FA",
                            claim_type=ClaimType.FINDING_ANALYSIS,
                            subject_refs=(falias,),
                            statement=stmt,
                            evidence_refs=ev_ref,
                            enrichment_refs=eref,
                            knowledge_refs=cm.selected_pkb_ids[:1],
                            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                            verification_requirement="analyst_review_recommended",
                            limitations=("External scan observation only.",),
                        )
                    )
                    claims.append(
                        DraftSecurityClaim(
                            draft_claim_key=f"C-{idx}-{j}-REM",
                            claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
                            subject_refs=(falias,),
                            statement=f"Configure missing HTTP security headers on {falias}.",
                            evidence_refs=ev_ref,
                            enrichment_refs=eref,
                            knowledge_refs=cm.selected_pkb_ids[:1],
                            uncertainty_level=UncertaintyLevel.GROUNDED_IN_EVIDENCE,
                            verification_requirement="none",
                            remediation_steps=("Configure missing security header.",),
                            limitations=("Verify compatibility before enforcing.",),
                        )
                    )
            elif cm.asset_aliases:
                for j, aalias in enumerate(cm.asset_aliases):
                    claims.append(
                        DraftSecurityClaim(
                            draft_claim_key=f"C-{idx}-{j}-AS",
                            claim_type=ClaimType.ASSET_ANALYSIS,
                            subject_refs=(aalias,),
                            statement=f"Asset {aalias} was observed responding over HTTPS on port 443.",
                            evidence_refs=(),
                            enrichment_refs=(),
                            knowledge_refs=cm.selected_pkb_ids[:1],
                            uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                            verification_requirement="manual_verification_required",
                            limitations=("External observation only.",),
                        )
                    )
            else:
                claims.append(
                    DraftSecurityClaim(
                        draft_claim_key=f"C-{idx}-COV",
                        claim_type=ClaimType.COVERAGE_OBSERVATION,
                        subject_refs=("scan_scope",),
                        statement="Scan executed httpx and wapiti across 2 assets.",
                        evidence_refs=(),
                        enrichment_refs=(),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                        verification_requirement="analyst_review_recommended",
                        limitations=("External scan boundary.",),
                    )
                )
            base_res = base_delegate.generate_structured(prep, access=access)
            return base_res.model_copy(
                update={
                    "parsed_payload": AIAnalysisPayload(
                        claims=tuple(claims),
                        uncertainties_summary=("External scan limitations apply.",),
                        missing_information=("Internal source code not collected.",),
                    )
                }
            )

        prov = _CleanFakeProvider(model_id="gemini-3.5-flash-lite", behavior=_behavior)
        pol = PrivacyPolicyConfig(allow_external_ai=True, allowed_providers=("fake_test_provider",), allowed_models=("gemini-3.5-flash-lite",))
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=2, policy_config=pol)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            usage_policy=dev_policy,
            approval=dpa,
            privacy_policy_config=pol,
        )
        self.assertGreaterEqual(len(finding_batches), 2)
        target_bad_batch_id = finding_batches[1]

        # Without repair callback -> VG-10 rejects ONLY the affected batch
        pkb = ProjectKnowledgeRegistry.load_default()
        skb = SecurityKnowledgeRegistry.load_default()
        gw = ValidationGateway()
        no_rep = gw.validate_handoff_detailed(
            bundle, snapshot=snap, access=access, usage_policy=dev_policy, pkb_registry=pkb, skb_registry=skb
        )
        self.assertEqual(no_rep.validation_report.overall_decision, ValidationDecision.REJECTED)
        self.assertTrue(any(i.gate_id == "VG-10" for i in no_rep.validation_report.issues))

        # With targeted repair callback -> ONLY target_bad_batch_id is repaired; batch 1 is NEVER touched!
        repaired_batches = []
        b2_orig_drafts = [dc.claim for dc in bundle.draft_claims if dc.batch_id == target_bad_batch_id]

        def _targeted_repair(req):
            repaired_batches.append(req.batch_id)
            fixed = []
            for cl in b2_orig_drafts:
                if cl.claim_type == ClaimType.FINDING_ANALYSIS:
                    fixed.append(
                        cl.model_copy(
                            update={
                                "statement": f"Scanner-reported observation: Content-Security-Policy response header is missing on {cl.subject_refs[0]}; requires manual verification."
                            }
                        )
                    )
                else:
                    fixed.append(cl)
            return tuple(fixed)

        with_rep = gw.validate_handoff_detailed(
            bundle,
            snapshot=snap,
            access=access,
            usage_policy=dev_policy,
            pkb_registry=pkb,
            skb_registry=skb,
            repair_callback=_targeted_repair,
            allow_logical_publishable_in_isolated_test=True,
        )
        self.assertEqual(repaired_batches, [target_bad_batch_id], "ONLY affected batch must be repaired!")
        self.assertIn(
            with_rep.validation_report.overall_decision,
            (ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS),
        )
        self.assertEqual(with_rep.validation_report.repair_attempts_used, 1)

    def test_05_unified_reports_deduplication_obligations_and_arabic_english_pdf_parity(self) -> None:
        access, snap = _build_rich_wapiti_snapshot()
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)

        # Emit realistic claims including duplicate CSP recommendations across F_0001 and F_0002,
        # plus potential_impact & risk_interpretation (preconditions) on F_0001/F_0002, leaving F_0003 impact not_analyzed
        def _custom_behavior(idx: int, prep):
            cm = prep.context_manifest
            claims = []
            if "F_0001" in cm.finding_aliases:
                claims.extend([
                    DraftSecurityClaim(
                        draft_claim_key="C1",
                        claim_type=ClaimType.FINDING_ANALYSIS,
                        subject_refs=("F_0001",),
                        statement="Scanner-reported observation: Content-Security-Policy response header is missing on A_0001.",
                        evidence_refs=("EV_0001",),
                        enrichment_refs=("EREF_0001",),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                        verification_requirement="analyst_review_recommended",
                        limitations=("Passive scan observation only.",),
                    ),
                    DraftSecurityClaim(
                        draft_claim_key="C2",
                        claim_type=ClaimType.POTENTIAL_IMPACT,
                        subject_refs=("F_0001",),
                        statement="Without Content-Security-Policy, browser-side script restrictions are weakened if an injection vector exists.",
                        evidence_refs=("EV_0001",),
                        enrichment_refs=("EREF_0001",),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                        verification_requirement="analyst_review_recommended",
                        limitations=("Impact depends on application context not observed externally.",),
                    ),
                    DraftSecurityClaim(
                        draft_claim_key="C3",
                        claim_type=ClaimType.RISK_INTERPRETATION,
                        subject_refs=("F_0001",),
                        statement="Preconditions: applies to browser-rendered HTML responses; internal business criticality was not collected.",
                        evidence_refs=("EV_0001",),
                        enrichment_refs=("EREF_0001",),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                        verification_requirement="analyst_review_recommended",
                        limitations=("Business criticality not collected.",),
                    ),
                    DraftSecurityClaim(
                        draft_claim_key="C4",
                        claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
                        subject_refs=("F_0001",),
                        statement="Configure a restrictive Content-Security-Policy response header on affected HTTP responses.",
                        evidence_refs=("EV_0001",),
                        enrichment_refs=("EREF_0001",),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.GROUNDED_IN_EVIDENCE,
                        verification_requirement="none",
                        remediation_steps=("Define default-src 'self' policy in web server or edge configuration.", "Test in Content-Security-Policy-Report-Only mode first."),
                        limitations=("Validate compatibility with front-end assets before enforcement.",),
                    ),
                ])
            if "F_0002" in cm.finding_aliases:
                claims.extend([
                    DraftSecurityClaim(
                        draft_claim_key="C5",
                        claim_type=ClaimType.FINDING_ANALYSIS,
                        subject_refs=("F_0002",),
                        statement="Scanner-reported observation: Content-Security-Policy response header is missing on A_0002.",
                        evidence_refs=("EV_0002",),
                        enrichment_refs=("EREF_0001",),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                        verification_requirement="analyst_review_recommended",
                        limitations=("Passive scan observation only.",),
                    ),
                    # Intentionally identical recommendation text -> must deduplicate while preserving BOTH claim IDs & F_0001 + F_0002!
                    DraftSecurityClaim(
                        draft_claim_key="C6",
                        claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
                        subject_refs=("F_0002",),
                        statement="Configure a restrictive Content-Security-Policy response header on affected HTTP responses.",
                        evidence_refs=("EV_0002",),
                        enrichment_refs=("EREF_0001",),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.GROUNDED_IN_EVIDENCE,
                        verification_requirement="none",
                        remediation_steps=("Define default-src 'self' policy in web server or edge configuration.", "Test in Content-Security-Policy-Report-Only mode first."),
                        limitations=("Validate compatibility with front-end assets before enforcement.",),
                    ),
                ])
            if "F_0003" in cm.finding_aliases:
                claims.append(
                    DraftSecurityClaim(
                        draft_claim_key="C7",
                        claim_type=ClaimType.FINDING_ANALYSIS,
                        subject_refs=("F_0003",),
                        statement="Scanner-reported observation: Strict-Transport-Security response header is missing on A_0001.",
                        evidence_refs=("EV_0003",),
                        enrichment_refs=("EREF_0002",),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                        verification_requirement="analyst_review_recommended",
                        limitations=("Passive scan observation only.",),
                    )
                )
            for a_alias in cm.asset_aliases:
                claims.append(
                    DraftSecurityClaim(
                        draft_claim_key=f"CA-{a_alias}",
                        claim_type=ClaimType.ASSET_ANALYSIS,
                        subject_refs=(a_alias,),
                        statement=f"Asset {a_alias} was observed responding over HTTPS on port 443.",
                        evidence_refs=(),
                        enrichment_refs=(),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                        verification_requirement="manual_verification_required",
                        limitations=("External passive inventory only.",),
                    )
                )
            if not claims:
                claims.append(
                    DraftSecurityClaim(
                        draft_claim_key="CC1",
                        claim_type=ClaimType.COVERAGE_OBSERVATION,
                        subject_refs=("scan_scope",),
                        statement="Scan executed with httpx and wapiti producing 3 scanner-reported observations.",
                        evidence_refs=(),
                        enrichment_refs=(),
                        knowledge_refs=cm.selected_pkb_ids[:1],
                        uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                        verification_requirement="analyst_review_recommended",
                        limitations=("External scan scope only.",),
                    )
                )
            base_res = _CleanFakeProvider(model_id="gemini-3.5-flash-lite").generate_structured(prep, access=access)
            return base_res.model_copy(
                update={
                    "parsed_payload": AIAnalysisPayload(
                        claims=tuple(claims),
                        uncertainties_summary=("External black-box observations require manual confirmation.",),
                        missing_information=("Server-side configuration and business criticality were not collected.",),
                        analysis_limitations=("Isolated synthetic validation run.",),
                    )
                }
            )

        prov = _CleanFakeProvider(model_id="gemini-3.5-flash-lite", behavior=_custom_behavior)
        pol = PrivacyPolicyConfig(allow_external_ai=True, allowed_providers=("fake_test_provider",), allowed_models=("gemini-3.5-flash-lite",))
        orch, dpa = _make_orchestrator_for_provider(prov, max_findings_per_batch=10, policy_config=pol)
        bundle = orch.run_analysis(
            snapshot=snap,
            access=access,
            model_config=ModelConfig(model_id="gemini-3.5-flash-lite", max_output_tokens=16_384),
            usage_policy=dev_policy,
            approval=dpa,
            privacy_policy_config=pol,
        )
        pkb = ProjectKnowledgeRegistry.load_default()
        skb = SecurityKnowledgeRegistry.load_default()
        gw = ValidationGateway()
        batch_out = gw.validate_handoff_detailed(
            bundle,
            snapshot=snap,
            access=access,
            usage_policy=dev_policy,
            pkb_registry=pkb,
            skb_registry=skb,
            allow_logical_publishable_in_isolated_test=True,
        )
        synth_claim = DraftSecurityClaim(
            draft_claim_key="S1",
            claim_type=ClaimType.SECURITY_POSTURE_ASSESSMENT,
            subject_refs=("scan_scope",),
            statement="Scan recorded 3 scanner-reported observations across 2 distinct issue types using httpx and wapiti.",
            evidence_refs=(),
            enrichment_refs=(),
            knowledge_refs=(pkb.all_ids()[0],),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement="analyst_review_recommended",
            limitations=("External scan scope only.",),
        )
        _, final_out = gw.validate_final_synthesis(
            batch_outcome=batch_out,
            bundle=bundle,
            snapshot=snap,
            access=access,
            synthesis_draft_claims=(synth_claim,),
            usage_policy=dev_policy,
            pkb_registry=pkb,
            skb_registry=skb,
            allow_logical_publishable_in_isolated_test=True,
        )
        self.assertTrue(final_out.analysis_output.execution_metadata.publishable)

        builder = ReportDataBuilder()
        for lang in ("ar", "en"):
            for aud in ("executive", "technical"):
                doc = builder.build_ai_validated_report(
                    access=access,
                    snapshot=snap,
                    analysis_output=final_out.analysis_output,
                    binding_proof=final_out.binding_proof,
                    audience=aud,
                    language=lang,
                    allow_isolated_synthetic_test=True,
                    de_pseudonymize_for_owner=True,
                    pkb_registry=pkb,
                    skb_registry=skb,
                )
                # Distinct issue types (2: CSP + HSTS) vs Unique findings (3)!
                self.assertEqual(doc.unique_finding_count, 3)
                self.assertEqual(doc.distinct_issue_type_count, 2)
                # Deduplicated recommendations: 2 identical CSP recommendations merged into 1 preserving BOTH claim IDs & F_0001 + F_0002!
                self.assertEqual(len(doc.key_recommendations), 1)
                self.assertEqual(len(doc.key_recommendations[0].merged_claim_ids), 2)
                self.assertIn("F_0001", doc.key_recommendations[0].subject_refs)
                self.assertIn("F_0002", doc.key_recommendations[0].subject_refs)
                # Obligation status distinction: F_0001 covered, F_0003 not_analyzed!
                f1 = next(x for x in doc.findings if x.finding_alias == "F_0001")
                f3 = next(x for x in doc.findings if x.finding_alias == "F_0003")
                self.assertEqual(f1.impact_status, "covered")
                self.assertEqual(f1.preconditions_status, "covered")
                self.assertEqual(f3.impact_status, "not_analyzed")
                # Enrichment provenance preserved
                self.assertEqual(f1.enrichment_references[0].cwe_name, "Protection Mechanism Failure")
                self.assertIn("MITRE CWE", f1.enrichment_references[0].enrichment_source or "")
                # Tool accuracy: wapiti + httpx (NOT falsely nuclei!)
                self.assertEqual([t.tool_name for t in doc.tool_executions], ["httpx", "wapiti"])

                from core.ai_analysis.exceptions import ContractViolationError

                art_html = render_report(doc, "html")
                html_str = art_html.content_bytes.decode("utf-8")
                self.assertIn("Nginx", html_str)
                self.assertIn("wapiti", html_str)
                if aud == "technical":
                    self.assertIn("CWE-693", html_str)
                    self.assertIn("MITRE CWE", html_str)
                if lang == "ar":
                    self.assertIn('dir="rtl"', html_str)
                    self.assertIn("التقرير الأمني", html_str)
                    self.assertIn("أنواع المشكلات المميزة", html_str)
                    self.assertNotIn("not مرصود", html_str)
                    for non_html_fmt in ("markdown", "json", "pdf"):
                        with self.assertRaises(ContractViolationError):
                            render_report(doc, non_html_fmt)  # type: ignore[arg-type]
                else:
                    self.assertIn('dir="ltr"', html_str)
                    self.assertIn("Distinct Issue Types", html_str)
                    art_md = render_report(doc, "markdown")
                    art_json = render_report(doc, "json")
                    art_pdf = render_report(doc, "pdf")
                    md_str = art_md.content_bytes.decode("utf-8")
                    if aud == "technical":
                        self.assertIn("CWE-693", md_str)
                    self.assertTrue(art_pdf.content_bytes.startswith(b"%PDF-1.4\n"))
                    self.assertIn(b"%%EOF", art_pdf.content_bytes)
                    self.assertIn(b"/CIDFontType2", art_pdf.content_bytes)
                    self.assertIn(b"/ToUnicode", art_pdf.content_bytes)
                    self.assertGreater(len(art_pdf.content_bytes), 20_000)
                    parsed = json.loads(art_json.content_bytes.decode("utf-8"))
                    self.assertEqual(parsed["distinct_issue_type_count"], 2)
                    self.assertEqual(parsed["unique_finding_count"], 3)

    def test_06_arabic_shaper_and_bidi_preserve_ltr_tokens(self) -> None:
        shaped = shape_arabic_word("السلام")
        self.assertIn("\uFEFC", shaped)  # Lam-Alef final ligature
        vis = to_visual_bidi_line("ثغرة CVE-2024-1234 على Nginx", base_rtl=True)
        self.assertIn("CVE-2024-1234", vis)
        self.assertIn("Nginx", vis)
        vis_phrase = to_visual_bidi_line("التقرير الأمني التنفيذي — YemScan ISAE (Finding Categories)", base_rtl=True)
        self.assertIn("YemScan ISAE", vis_phrase)
        self.assertIn("Finding Categories", vis_phrase)


if __name__ == "__main__":
    unittest.main()
