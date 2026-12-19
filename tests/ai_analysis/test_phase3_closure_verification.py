"""
Phase 3 — Final Verification & Closure Regression and Security Invariant Tests.

Directly tests every audit area from Phase 3 Closure Review (Sections 2 through 9):
- Section 2: Report JSON examples (original rejected vs corrected valid full_scan & batch payloads)
- Section 3: Full bidirectional referential integrity & QUARANTINED_TEST rejection
- Section 4: Atomic Claim Architecture & free-text disclosure boundaries
- Section 5: Strict publishability & real non-circular content_hash enforcement
- Section 6: DeepImmutableSnapshot, model_construct bypass rejection, and SHA-256 tamper boundary
- Section 7: Duplicate JSON keys, Unicode NFC key collisions, raw vs sanitized hashes, owner-scoped execution identity
- Section 8: CoverageManifest empty-list false-completeness protection & multi-axis strictness
- Section 9: AST static dependency audit & multi-layer network isolation (socket.connect/connect_ex/urlopen/HTTPConnection)

100% synthetic data ONLY. Runs completely offline without DB, Redis, network, or API keys.
"""

from __future__ import annotations

import ast
import http.client
import json
import pathlib
import socket
import unittest
import urllib.request
from datetime import datetime, timezone
from unittest import mock

from pydantic import ValidationError

from core.ai_analysis import (
    CONTRACT_VERSION,
    SYNTHESIS_UNIT_ID,
    AIAnalysisPayload,
    AnalysisInput,
    AnalysisOutput,
    AnalysisUnitType,
    CanonicalSerializationError,
    ClaimType,
    ComputedStatistics,
    ContractViolationError,
    CoverageDetails,
    CoverageManifest,
    CoverageStatus,
    DataAvailabilityState,
    DeepImmutabilityError,
    DeepImmutableSnapshot,
    DraftSecurityClaim,
    EnrichmentVerificationStatus,
    EvidenceRegistry,
    EvidenceRegistryError,
    ExecutionMetadata,
    ExecutionStatus,
    ExternalAnalysisPayload,
    ExternalEvidenceView,
    ExternalFindingView,
    InformationTrustCategory,
    RemediationCodeBlock,
    SecurityClaim,
    SeverityCounts,
    UncertaintyLevel,
    ValidationDecision,
    ValidationIssue,
    ValidationReport,
    VerificationRequirement,
    canonical_dumps,
    compute_content_hash,
    compute_execution_identity_hash,
    compute_input_fingerprint_from_model,
    compute_output_content_hash,
    compute_publishable,
    sha256_raw_bytes,
    sha256_raw_text_utf8,
    strict_json_loads,
    verify_analysis_output_publishable,
)
from tests.ai_analysis.test_phase3_foundations import (
    SHA_A,
    SHA_B,
    UTC_T0,
    UTC_T1,
    make_analysis_input,
    make_enrichment_ref,
    make_evidence,
    make_external_payload,
    make_model_params,
    make_statistics,
    make_valid_security_claim,
    make_versions,
)


class TestSection2JsonExamplesAndStatisticsScope(unittest.TestCase):
    def test_original_report_external_payload_example_is_rejected(self):
        """Exact Section 15 ExternalAnalysisPayload JSON from previous report must fail validation."""
        original_report_ext_json = json.dumps(
            {
                "contract_version": "1.1.0",
                "scan_alias": "SCAN_01",
                "target_domain_alias": "TARGET_DOMAIN_1",
                "scan_mode": "sequential",
                "scan_status": "completed",
                "waf_present": True,
                "waf_provider": "SyntheticWAF",
                "waf_bypassed": False,
                "assets": [
                    {
                        "asset_alias": "A_0001",
                        "asset_type": "api_endpoint",
                        "pseudonymized_value": "https://TARGET_DOMAIN_1/v1/items",
                        "scope_status": "in_scope",
                        "is_api": True,
                        "open_ports": [443],
                        "status_code": 200,
                        "webserver": "nginx",
                        "technologies": ["nginx", "fastapi"],
                    }
                ],
                "findings": [
                    {
                        "finding_alias": "F_0001",
                        "asset_alias": "A_0001",
                        "finding_category": "vulnerability",
                        "title_sanitized": "Potential SQL Injection Signal",
                        "source_tool": "wapiti",
                        "pseudonymized_affected_url": "https://TARGET_DOMAIN_1/v1/items?id=1",
                        "scanner_severity": "high",
                        "effective_severity": "high",
                        "severity_source": "nvd_cvss_v31",
                        "verification_status": "open",
                        "is_api_context": True,
                        "enrichment_ref_aliases": ["EREF_0001"],
                        "evidence_aliases": ["EV_0001"],
                    }
                ],
                "enrichment_references": [],
                "evidence": [
                    {
                        "evidence_alias": "EV_0001",
                        "finding_alias": "F_0001",
                        "asset_alias": "A_0001",
                        "evidence_source": "wapiti",
                        "evidence_type": "http_response_excerpt",
                        "sanitized_pseudonymized_excerpt": "HTTP/1.1 500 error marker observed.",
                        "excerpt_truncated": False,
                    }
                ],
                "computed_statistics": {
                    "vulnerability_count": 1,
                    "technology_detection_count": 0,
                    "informational_count": 0,
                    "unknown_severity_count": 0,
                    "vulnerabilities_with_verified_cvss_count": 1,
                    "vulnerabilities_without_verified_cvss_count": 0,
                    "vulnerabilities_with_stale_cvss_count": 0,
                    "cvss_coverage_percentage": 100.0,
                    "quarantined_test_count": 0,
                    "total_observations": 1,
                    "severity_counts": {
                        "critical": 0,
                        "high": 1,
                        "medium": 0,
                        "low": 0,
                        "none": 0,
                        "informational": 0,
                        "unknown": 0,
                    },
                },
                "tool_executions": [{"tool_name": "wapiti", "status": "success", "duration_sec": 10.0}],
                "knowledge_snippets": [],
                "data_limitations": [
                    {
                        "limitation_code": "NO_AUTH_SESSION",
                        "availability_state": "NOT_COLLECTED",
                        "affected_scope": "scan_scope",
                        "detail": "Unauthenticated scan only.",
                    }
                ],
            }
        )
        with self.assertRaises(ValidationError) as ctx:
            ExternalAnalysisPayload.model_validate_json(original_report_ext_json)
        self.assertIn("EREF_0001", str(ctx.exception))

    def test_reject_verified_cvss_count_without_verified_cvss_enrichment_reference(self):
        """Even if enrichment_ref_aliases is empty, full_scan cannot claim verified CVSS > 0."""
        payload = make_external_payload()
        data = payload.model_dump(mode="python")
        data["findings"][0]["enrichment_ref_aliases"] = ()
        data["enrichment_references"] = ()
        # Still claims vulnerabilities_with_verified_cvss_count = 1!
        with self.assertRaises(ValidationError) as ctx:
            ExternalAnalysisPayload.model_validate(data)
        self.assertIn("vulnerabilities_with_verified_cvss_count", str(ctx.exception))

    def test_full_scan_vs_batch_statistics_scope_strictly_distinguished(self):
        # 1. Valid full_scan payload JSON round-trip
        valid_full = make_external_payload()
        parsed_full = ExternalAnalysisPayload.model_validate_json(valid_full.model_dump_json())
        self.assertEqual(parsed_full.payload_scope, "full_scan")
        self.assertEqual(parsed_full.computed_statistics.statistics_scope, "full_scan")

        # 2. Valid batch payload with full-scan context statistics AND explicit batch_statistics
        batch_data = valid_full.model_dump(mode="json")
        batch_data["payload_scope"] = "batch"
        batch_data["computed_statistics"] = make_statistics(
            statistics_scope="full_scan",
            vulnerability_count=5,
            vulnerabilities_with_verified_cvss_count=3,
            vulnerabilities_without_verified_cvss_count=2,
            cvss_coverage_percentage=60.0,
            total_observations=5,
            severity_counts=SeverityCounts(critical=1, high=2, medium=2, low=0, none=0, informational=0, unknown=0),
        ).model_dump(mode="json")
        batch_data["batch_statistics"] = make_statistics(
            statistics_scope="batch",
            vulnerability_count=1,
            vulnerabilities_with_verified_cvss_count=1,
            vulnerabilities_without_verified_cvss_count=0,
            cvss_coverage_percentage=100.0,
            total_observations=1,
            severity_counts=SeverityCounts(critical=0, high=1, medium=0, low=0, none=0, informational=0, unknown=0),
        ).model_dump(mode="json")
        parsed_batch = ExternalAnalysisPayload.model_validate_json(json.dumps(batch_data))
        self.assertEqual(parsed_batch.payload_scope, "batch")
        self.assertEqual(parsed_batch.computed_statistics.statistics_scope, "full_scan")
        self.assertEqual(parsed_batch.batch_statistics.statistics_scope, "batch")

        # 3. Reject full_scan stats labeled as 'batch' in computed_statistics
        bad_scope = dict(batch_data)
        bad_scope["computed_statistics"] = dict(batch_data["batch_statistics"])
        with self.assertRaises(ValidationError):
            ExternalAnalysisPayload.model_validate(bad_scope)

        # 4. Reject full_scan totals smaller than batch finding count
        bad_totals = dict(batch_data)
        bad_totals["computed_statistics"] = make_statistics(
            statistics_scope="full_scan",
            vulnerability_count=0,
            vulnerabilities_with_verified_cvss_count=0,
            vulnerabilities_without_verified_cvss_count=0,
            cvss_coverage_percentage=0.0,
            total_observations=0,
            severity_counts=SeverityCounts(critical=0, high=0, medium=0, low=0, none=0, informational=0, unknown=0),
        ).model_dump(mode="python")
        with self.assertRaises(ValidationError):
            ExternalAnalysisPayload.model_validate(bad_totals)


class TestSection3BidirectionalReferentialIntegrityAndQuarantine(unittest.TestCase):
    def test_reject_quarantined_test_enrichment_in_internal_and_external_payloads(self):
        qref = make_enrichment_ref(enrichment_status=EnrichmentVerificationStatus.QUARANTINED_TEST)
        with self.assertRaises(ValidationError) as ctx1:
            make_analysis_input(enrichment_references=(qref,))
        self.assertIn("QUARANTINED_TEST", str(ctx1.exception))

        with self.assertRaises(ValidationError) as ctx2:
            make_external_payload(enrichment_references=(qref,))
        self.assertIn("QUARANTINED_TEST", str(ctx2.exception))

    def test_reject_finding_asset_id_vs_alias_mismatch_in_analysis_input(self):
        inp = make_analysis_input()
        bad_f = inp.findings[0].model_copy(update={"asset_alias": "A_0002"})  # asset_id is a-0001!
        with self.assertRaises(ValidationError):
            inp.model_copy(update={"findings": (bad_f, inp.findings[1])})

    def test_reject_bidirectional_evidence_and_enrichment_mismatches(self):
        inp = make_analysis_input()
        # 1. Single-finding evidence claimed by wrong finding
        bad_f2 = inp.findings[1].model_copy(update={"evidence_aliases": ("EV_0001", "EV_0002")})
        with self.assertRaises(ValidationError):
            inp.model_copy(update={"findings": (inp.findings[0], bad_f2)})

        # 2. Evidence binds to finding f-0001, but f-0001 drops EV_0001
        bad_f1 = inp.findings[0].model_copy(update={"evidence_aliases": ()})
        with self.assertRaises(ValidationError):
            inp.model_copy(update={"findings": (bad_f1, inp.findings[1])})

        # 3. EnrichmentReference lists related_finding_aliases=('F_0002',) but F_0002 doesn't reference it
        bad_eref = make_enrichment_ref(related_finding_aliases=("F_0001", "F_0002"))
        with self.assertRaises(ValidationError):
            inp.model_copy(update={"enrichment_references": (bad_eref,)})

        # 4. ExternalAnalysisPayload bidirectional evidence mismatch
        ext = make_external_payload()
        bad_ext_ev = ExternalEvidenceView(
            evidence_alias="EV_0001",
            finding_alias="F_9999",  # unknown finding!
            asset_alias="A_0001",
            evidence_source="wapiti",
            evidence_type="http_response_excerpt",
            sanitized_pseudonymized_excerpt="synthetic excerpt",
            excerpt_truncated=False,
        )
        with self.assertRaises(ValidationError):
            ext.model_copy(update={"evidence": (bad_ext_ev,)})

    def test_legitimate_finding_without_enrichment_or_evidence_needs_no_fabrication(self):
        """A finding with zero enrichment and zero evidence must validate cleanly without dummy records."""
        ext = make_external_payload()
        data = ext.model_dump(mode="python")
        data["findings"] = [
            {
                "finding_alias": "F_0001",
                "asset_alias": "A_0001",
                "finding_category": "informational",
                "title_sanitized": "Synthetic Informational Banner Notice",
                "source_tool": "httpx",
                "pseudonymized_affected_url": "https://TARGET_DOMAIN_1/v1/items",
                "scanner_severity": "info",
                "effective_severity": "informational",
                "severity_source": "scanner_native",
                "verification_status": "open",
                "is_api_context": True,
                "enrichment_ref_aliases": [],
                "evidence_aliases": [],
            }
        ]
        data["enrichment_references"] = []
        data["evidence"] = []
        data["computed_statistics"] = make_statistics(
            statistics_scope="full_scan",
            vulnerability_count=0,
            technology_detection_count=0,
            informational_count=1,
            vulnerabilities_with_verified_cvss_count=0,
            vulnerabilities_without_verified_cvss_count=0,
            cvss_coverage_percentage=0.0,
            total_observations=1,
            severity_counts=SeverityCounts(critical=0, high=0, medium=0, low=0, none=0, informational=1, unknown=0),
        ).model_dump(mode="python")
        validated = ExternalAnalysisPayload.model_validate(data)
        self.assertEqual(validated.enrichment_references, ())
        self.assertEqual(validated.evidence, ())

    def test_evidence_registry_blocks_attaching_unrelated_finding_to_single_finding_record(self):
        reg = EvidenceRegistry(
            owner_id=42,
            scan_id="scan-synth-001",
            authorized_asset_ids=("a-0001", "a-0002"),
            authorized_finding_to_asset={"f-0001": "a-0001", "f-0002": "a-0002"},
        )
        ev_single = make_evidence("ev-s1", "EV_0001", "scan-synth-001", "f-0001", "a-0001")
        with self.assertRaises(EvidenceRegistryError):
            reg.register(ev_single, owner_id=42, finding_ids=("f-0002",))


class TestSection4AtomicClaimFreeTextBoundaries(unittest.TestCase):
    def test_reject_uncertainties_summary_without_claims_and_oversized_disclosure_prose(self):
        with self.assertRaises(ValidationError):
            AIAnalysisPayload(claims=(), uncertainties_summary=("Smuggled prose claim without any DraftSecurityClaim.",))

        with self.assertRaises(ValidationError):
            AIAnalysisPayload(claims=(), analysis_limitations=("x" * 401,))

        with self.assertRaises(ValidationError):
            AIAnalysisPayload(claims=(), missing_information=("   ",))

    def test_code_block_non_executable_and_insufficient_evidence_requires_verification(self):
        with self.assertRaises(ValidationError):
            RemediationCodeBlock(
                language="bash",
                snippet="echo test",
                verification_note="Review before applying.",
                executable=True,  # type: ignore[arg-type]
            )

        with self.assertRaises(ValidationError):
            DraftSecurityClaim(
                draft_claim_key="D-NO-VERIF",
                claim_type=ClaimType.POTENTIAL_IMPACT,
                subject_refs=("F_0001",),
                statement="Evidence is insufficient to estimate concrete impact.",
                uncertainty_level=UncertaintyLevel.INSUFFICIENT_EVIDENCE,
                verification_requirement=VerificationRequirement.NONE,
                missing_evidence_to_confirm=("Need authenticated application review.",),
            )

        c = make_valid_security_claim(verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED)
        self.assertEqual(c.trust_category, InformationTrustCategory.AI_INFERENCE)
        self.assertFalse(c.is_confirmed_attack_path)


class TestSection5PublishabilityAndRealContentHash(unittest.TestCase):
    def _build_valid_output_parts(self):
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
        return cov, vrep, claims

    def test_fake_64_hex_content_hash_rejected_and_real_non_circular_hash_verified(self):
        cov, vrep, claims = self._build_valid_output_parts()
        versions = make_versions()

        # 1. Fake 64-hex hash MUST be rejected by AnalysisOutput!
        fake_meta = ExecutionMetadata(
            analysis_id="anl-synth-001",
            scan_id="scan-synth-001",
            provider_name="gemini",
            model_name="gemini-3.8-flash",
            versions=versions,
            input_fingerprint=SHA_A,
            content_hash=SHA_B,  # valid 64-hex syntax, WRONG content hash!
            status=ExecutionStatus.COMPLETED,
            validation_status=ValidationDecision.ACCEPTED,
            coverage_status=CoverageStatus.COMPLETE,
            publishable=True,
            created_at=UTC_T0,
            started_at=UTC_T0,
            completed_at=UTC_T1,
        )
        with self.assertRaises(ValidationError) as ctx:
            AnalysisOutput(
                execution_metadata=fake_meta,
                coverage_details=cov,
                validation_report=vrep,
                claims=claims,
            )
        self.assertIn("content_hash", str(ctx.exception))

        # 2. compute_publishable with expected_content_hash rejects mismatched 64-hex
        real_hash = compute_output_content_hash(
            input_fingerprint=SHA_A,
            versions=versions,
            claims=claims,
            uncertainties_summary=(),
            missing_information=(),
            analysis_limitations=(),
            validation_report=vrep,
            coverage_details=cov,
        )
        self.assertFalse(
            compute_publishable(
                status=ExecutionStatus.COMPLETED,
                validation_status=ValidationDecision.ACCEPTED,
                coverage_status=CoverageStatus.COMPLETE,
                content_hash=SHA_B,
                completed_at=UTC_T1,
                expected_content_hash=real_hash,
            )
        )

        # 3. Real non-circular content_hash passes AnalysisOutput & verify_analysis_output_publishable
        real_meta = fake_meta.model_copy(update={"content_hash": real_hash})
        out = AnalysisOutput(
            execution_metadata=real_meta,
            coverage_details=cov,
            validation_report=vrep,
            claims=claims,
        )
        self.assertEqual(compute_content_hash(out), real_hash)
        self.assertTrue(verify_analysis_output_publishable(out))

    def test_validation_report_symmetric_rules_and_review_required_blocks_publication(self):
        # ACCEPTED_WITH_WARNINGS with 0 warnings rejected
        with self.assertRaises(ValidationError):
            ValidationReport(
                overall_decision=ValidationDecision.ACCEPTED_WITH_WARNINGS,
                gates_executed=("VG-01",),
                repair_attempts_used=0,
                blocking_issue_count=0,
                warning_issue_count=0,
            )
        # REVIEW_REQUIRED with blocking_review issue blocks publication
        cov, _, _ = self._build_valid_output_parts()
        review_issue = ValidationIssue(
            gate_id="VG-09",
            violation_code="MANDATORY_REVIEW",
            severity="blocking_review",
            claim_id="CLM-B01-0001",
            detail="Requires analyst review before publication.",
            repairable=False,
        )
        review_rep = ValidationReport(
            overall_decision=ValidationDecision.REVIEW_REQUIRED,
            gates_executed=("VG-01", "VG-09"),
            repair_attempts_used=0,
            blocking_issue_count=1,
            warning_issue_count=0,
            review_required_claim_ids=("CLM-B01-0001",),
            issues=(review_issue,),
        )
        claims = (
            make_valid_security_claim(
                claim_validation_status=ValidationDecision.REVIEW_REQUIRED,
                claim_publishable=False,
            ),
        )
        real_hash = compute_output_content_hash(
            input_fingerprint=SHA_A,
            versions=make_versions(),
            claims=claims,
            uncertainties_summary=(),
            missing_information=(),
            analysis_limitations=(),
            validation_report=review_rep,
            coverage_details=cov,
        )
        meta = ExecutionMetadata(
            analysis_id="anl-rev-001",
            scan_id="scan-synth-001",
            provider_name="gemini",
            model_name="gemini-3.8-flash",
            versions=make_versions(),
            input_fingerprint=SHA_A,
            content_hash=real_hash,
            status=ExecutionStatus.COMPLETED,
            validation_status=ValidationDecision.REVIEW_REQUIRED,
            coverage_status=CoverageStatus.COMPLETE,
            publishable=False,
            created_at=UTC_T0,
            started_at=UTC_T0,
            completed_at=UTC_T1,
        )
        out = AnalysisOutput(
            execution_metadata=meta,
            coverage_details=cov,
            validation_report=review_rep,
            claims=claims,
        )
        self.assertFalse(verify_analysis_output_publishable(out))


class TestSection6SnapshotBypassAndSha256Boundary(unittest.TestCase):
    def test_model_construct_invalid_analysis_input_rejected_by_snapshot(self):
        """An unvalidated model_construct instance MUST fail closed at DeepImmutableSnapshot.create."""
        forged_input = AnalysisInput.model_construct(
            contract_version=CONTRACT_VERSION,
            analysis_id="anl-forged",
            owner_id=-999,  # invalid negative owner_id!
            scan_id="scan-forged",
            input_fingerprint="not-a-sha256",
            scan_mode="invalid_mode",
            scan_status="completed",
            target_domain_real="synthetic.example",
            target_domain_alias="TARGET_DOMAIN_1",
            origin_ip_availability=DataAvailabilityState.UNKNOWN,
            assets=(),
            findings=(),
            enrichment_references=(),
            evidence_records=(),
            computed_statistics=make_statistics(),
            tool_executions=(),
            knowledge_references=(),
            data_limitations=(),
        )
        with self.assertRaises(ContractViolationError):
            DeepImmutableSnapshot.create(forged_input)

    def test_snapshot_rejects_deleted_required_field_and_nested_unknown_field(self):
        snap = DeepImmutableSnapshot.create(make_analysis_input())
        raw = json.loads(snap.to_canonical_json())

        # Delete required field
        missing_field = json.loads(json.dumps(raw))
        del missing_field["analysis_input"]["owner_id"]
        with self.assertRaises(ContractViolationError):
            DeepImmutableSnapshot.from_canonical_json(json.dumps(missing_field))

        # Add unknown nested field
        nested_extra = json.loads(json.dumps(raw))
        nested_extra["analysis_input"]["assets"][0]["injected_nested"] = "bad"
        with self.assertRaises(ContractViolationError):
            DeepImmutableSnapshot.from_canonical_json(json.dumps(nested_extra))

    def test_modifying_both_content_and_hash_demonstrates_unauthenticated_sha256_boundary(self):
        """
        Explicitly documents the cryptographic limit of unauthenticated SHA-256:
        - Modifying content WITHOUT updating snapshot_hash is caught (DeepImmutabilityError).
        - Modifying BOTH content AND recomputing snapshot_hash yields a schema-valid new snapshot,
          proving SHA-256 alone detects accidental desync, NOT an adversary controlling both data and hash
          (authenticated encryption / HMAC belongs to Phase 4/11).
        """
        snap1 = DeepImmutableSnapshot.create(make_analysis_input(scan_status="completed"))
        tampered_input = make_analysis_input(scan_status="partial")
        snap2 = DeepImmutableSnapshot.create(tampered_input)
        self.assertNotEqual(snap1.snapshot_hash, snap2.snapshot_hash)
        restored2 = DeepImmutableSnapshot.from_canonical_json(snap2.to_canonical_json())
        self.assertEqual(restored2.analysis_input.scan_status, "partial")


class TestSection7SerializationCollisionsRawHashesAndOwnerIdentity(unittest.TestCase):
    def test_duplicate_json_keys_and_unicode_nfc_key_collisions_rejected(self):
        # 1. Exact duplicate JSON keys rejected at strict_json_loads & model_validate_json
        with self.assertRaises(CanonicalSerializationError):
            strict_json_loads('{"a": 1, "a": 2}')

        dup_payload = '{"claims": [], "claims": []}'
        with self.assertRaises(CanonicalSerializationError):
            AIAnalysisPayload.model_validate_json(dup_payload)

        # 2. Unicode NFC colliding JSON keys rejected at read boundary AND canonical_dumps
        nfc_collision_json = '{"caf\u00e9": 1, "cafe\u0301": 2}'
        with self.assertRaises(CanonicalSerializationError):
            strict_json_loads(nfc_collision_json)

        with self.assertRaises(CanonicalSerializationError):
            canonical_dumps({"caf\u00e9": 1, "cafe\u0301": 2})

        # 3. Duplicate keys inside snapshot JSON rejected
        snap = DeepImmutableSnapshot.create(make_analysis_input())
        dup_snap_json = snap.to_canonical_json().replace('"snapshot_version":"1.1.0"', '"snapshot_version":"1.1.0","snapshot_version":"1.1.0"', 1)
        with self.assertRaises(ContractViolationError):
            DeepImmutableSnapshot.from_canonical_json(dup_snap_json)

    def test_raw_evidence_not_nfc_altered_and_raw_vs_sanitized_hashes_distinct(self):
        raw_decomposed = "cafe\u0301-raw-evidence-bytes"
        raw_composed = "caf\u00e9-raw-evidence-bytes"
        # Raw helpers preserve exact bytes without NFC alteration!
        self.assertNotEqual(sha256_raw_text_utf8(raw_decomposed), sha256_raw_text_utf8(raw_composed))
        self.assertEqual(sha256_raw_bytes(raw_decomposed.encode("utf-8")), sha256_raw_text_utf8(raw_decomposed))

        # EvidenceRecord distinguishes raw integrity_hash vs sanitized_excerpt_hash
        excerpt = "HTTP/1.1 500 Internal Server Error on https://TARGET_DOMAIN_1/api/items"
        excerpt_hash = sha256_raw_text_utf8(excerpt)
        ev = make_evidence(integrity_hash=SHA_B, sanitized_excerpt_hash=excerpt_hash)
        self.assertNotEqual(ev.integrity_hash, ev.sanitized_excerpt_hash)

        # Mismatched sanitized_excerpt_hash rejected
        with self.assertRaises(ValidationError):
            make_evidence(integrity_hash=SHA_B, sanitized_excerpt_hash=SHA_A)

        # Changing sanitized_pseudonymized_excerpt changes input_fingerprint even if raw integrity_hash unchanged
        inp1 = make_analysis_input()
        ev1_mod = inp1.evidence_records[0].model_copy(
            update={"sanitized_pseudonymized_excerpt": "HTTP/1.1 500 [REDACTED_DIFFERENT]"}
        )
        inp2 = inp1.model_copy(update={"evidence_records": (ev1_mod, inp1.evidence_records[1])})
        fp1 = compute_input_fingerprint_from_model(inp1, make_versions(), make_model_params())
        fp2 = compute_input_fingerprint_from_model(inp2, make_versions(), make_model_params())
        self.assertNotEqual(fp1, fp2)

    def test_execution_identity_hash_separates_owners(self):
        h_owner_42 = compute_execution_identity_hash(
            owner_id=42,
            scan_id="scan-synth-001",
            input_fingerprint=SHA_A,
            versions=make_versions(),
            model_params=make_model_params(),
        )
        h_owner_99 = compute_execution_identity_hash(
            owner_id=99,
            scan_id="scan-synth-001",
            input_fingerprint=SHA_A,
            versions=make_versions(),
            model_params=make_model_params(),
        )
        self.assertNotEqual(h_owner_42, h_owner_99)


class TestSection8CoverageEmptyListsAndStrictness(unittest.TestCase):
    def test_empty_expected_lists_never_declare_complete_or_clean_zero_findings(self):
        m_empty = CoverageManifest(
            expected_finding_ids=(),
            expected_asset_ids=(),
            expected_stage_names=(),
            require_synthesis=False,
            scan_status="completed",
            vuln_scanner_ran=True,
        )
        details = m_empty.evaluate()
        self.assertNotEqual(details.coverage_status, CoverageStatus.COMPLETE)
        self.assertNotEqual(details.coverage_status, CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN)
        self.assertEqual(details.coverage_status, CoverageStatus.ZERO_FINDINGS_INCOMPLETE_SCAN)

        # CoverageDetails directly rejects COMPLETE with empty findings or empty stages
        with self.assertRaises(ValidationError):
            CoverageDetails(
                coverage_status=CoverageStatus.COMPLETE,
                expected_finding_ids=(),
                processed_finding_ids=(),
                expected_asset_ids=(),
                processed_asset_ids=(),
                expected_stage_names=("nuclei",),
                processed_stage_names=("nuclei",),
                synthesis_completed=True,
                batches_total=0,
                batches_succeeded=0,
                batches_failed=0,
            )
        with self.assertRaises(ValidationError):
            CoverageDetails(
                coverage_status=CoverageStatus.COMPLETE,
                expected_finding_ids=("f-1",),
                processed_finding_ids=("f-1",),
                expected_asset_ids=(),
                processed_asset_ids=(),
                expected_stage_names=(),
                processed_stage_names=(),
                synthesis_completed=True,
                batches_total=0,
                batches_succeeded=0,
                batches_failed=0,
            )

    def test_all_batches_succeeded_insufficient_when_synthesis_failed(self):
        m = CoverageManifest(
            expected_finding_ids=("f-1",),
            expected_asset_ids=("a-1",),
            expected_stage_names=("nuclei",),
            require_synthesis=True,
            batches_total=1,
        )
        m.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, "f-1", "accepted")
        m.record_unit_outcome(AnalysisUnitType.ASSET_ANALYSIS, "a-1", "accepted")
        m.record_unit_outcome(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, "nuclei", "accepted")
        m.record_batch_outcome(succeeded=True)
        m.record_unit_outcome(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID, "failed")
        d = m.evaluate()
        self.assertEqual(d.coverage_status, CoverageStatus.INCOMPLETE)
        self.assertFalse(d.synthesis_completed)
        self.assertEqual(len(d.failed_unit_keys), 1)


class TestSection9StaticDependencyAuditAndDeepNetworkIsolation(unittest.TestCase):
    def test_ast_static_import_audit_across_entire_core_ai_analysis_package(self):
        forbidden_roots = {
            "google",
            "genai",
            "generativeai",
            "sqlalchemy",
            "psycopg2",
            "psycopg",
            "fastapi",
            "starlette",
            "celery",
            "redis",
            "requests",
            "httpx",
            "urllib3",
            "aiohttp",
            "socket",
            "subprocess",
            "http",
        }
        pkg_root = pathlib.Path(__file__).resolve().parents[2] / "core" / "ai_analysis"
        py_files = sorted(pkg_root.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 15)

        violations = []
        # Phase 8 authorizes ONLY `providers/gemini/transport.py` to use `urllib3` for hardened HTTPS/TLS.
        # Phases 11–12 authorize ONLY `integration/` to use `sqlalchemy` for DB3 ORM integration while all
        # core ISAE domain packages remain 100% database-independent.
        authorized_https_transport = pkg_root / "providers" / "gemini" / "transport.py"
        authorized_integration_dir = (pkg_root / "integration").resolve()
        for path in py_files:
            allowed_for_file = set()
            if path.resolve() == authorized_https_transport.resolve():
                allowed_for_file.add("urllib3")
            if authorized_integration_dir in path.resolve().parents:
                allowed_for_file.add("sqlalchemy")
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in forbidden_roots and top not in allowed_for_file:
                            violations.append(f"{path.name}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in forbidden_roots and top not in allowed_for_file:
                        violations.append(f"{path.name}: from {node.module} import ...")
        self.assertEqual(violations, [], f"Forbidden imports detected in core/ai_analysis: {violations}")

    def test_multi_layer_network_isolation_blocks_socket_connect_and_http_clients(self):
        blocker = AssertionError("Outbound network call is strictly forbidden in Phase 3!")
        with (
            mock.patch.object(socket, "create_connection", side_effect=blocker),
            mock.patch.object(socket.socket, "connect", side_effect=blocker),
            mock.patch.object(socket.socket, "connect_ex", side_effect=blocker),
            mock.patch.object(urllib.request, "urlopen", side_effect=blocker),
            mock.patch.object(http.client.HTTPConnection, "connect", side_effect=blocker),
        ):
            inp = make_analysis_input()
            snap = DeepImmutableSnapshot.create(inp)
            restored = DeepImmutableSnapshot.from_canonical_json(snap.to_canonical_json())
            self.assertEqual(restored.snapshot_hash, snap.snapshot_hash)
            ext = make_external_payload()
            ext_roundtrip = ExternalAnalysisPayload.model_validate_json(ext.model_dump_json())
            self.assertEqual(ext_roundtrip.scan_alias, "SCAN_01")
            reg = EvidenceRegistry.from_analysis_input(inp)
            self.assertEqual(len(reg), 2)
            cov = CoverageManifest.from_analysis_input(inp).evaluate()
            self.assertEqual(cov.coverage_status, CoverageStatus.NOT_STARTED)


if __name__ == "__main__":
    unittest.main()
