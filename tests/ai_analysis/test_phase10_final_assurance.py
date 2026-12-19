"""
Phase 10 — Final Trust & Validation Assurance Test Suite (Sections 2–11 Closure Verification).

Tests every hardened trust boundary without live Gemini API calls, DB3, Redis, Celery, or network:
- Sec 2: Official NVD reference fidelity (`CVE-2023-34362` MOVEit SQLi `CWE-89`, `CVE-2024-0204`
  GoAnywhere Auth Bypass `CWE-425`), CVE-free synthetic HTTP 500, 4 separated fixture categories
- Sec 3: 10 Independent Holdout Cases (`HOLDOUT-01`..`HOLDOUT-10`)
- Sec 4: Positive claim support verification in `VG-13` (never blind ACCEPTED from absence of errors)
- Sec 5: Hardened `semantic_checks.py` (verified-evidence-only quote masking, compound contrast
  negation, non-negating idioms, all prose fields + payload-level disclosures)
- Sec 6: `ValidationBindingProof` non-forgeability (unexported minter, sentinel guard, full-field
  binding, removal of `require_verified_binding=False` bypass in `SynthesisPlanner`)
- Sec 7: `ValidationHandoffBundle` integrity (`raw_batch_json_texts` anti-swap, `draft_claims_count`
  verification, `ContextManifest`-bounded `BatchVisibilityScope`)
- Sec 8: 7-state `AnalyticalObligationEvaluator` (`satisfied`, `insufficient_evidence`,
  `not_applicable`, `missing`, `rejected`, `review_required`), multi-batch partial failure, and
  1,000-finding independent count breakdown
- Sec 9: `RepairBudgetLedger` surviving controller re-instantiation, `batch_id`/`claim_id` renaming,
  and analysis-wide global repair budget cap
- Sec 10: Control-Plane `HumanReviewAuthorizationAuthority` HMAC verification (rejects self-minted
  authorizations), knowledge/policy version invalidation, and SKB `0/55` sign-off invariant
- Sec 11: `VG-15` fail-closed on released/missing `PseudonymizationMap`, context-restricted CVSS
  authority exception, zero quote stripping, and payload-level disclosure inspection
"""

from __future__ import annotations

import inspect
import json
import unittest
from datetime import datetime, timezone

import core.ai_analysis as ai_pkg
import core.ai_analysis.validation as val_pkg
from core.ai_analysis import (
    AccessContext,
    AIAnalysisPayload,
    AnalyticalObligationEvaluator,
    BoundedRepairController,
    ClaimType,
    ContractViolationError,
    CoverageStatus,
    CrossTenantViolationError,
    DeepImmutableSnapshot,
    DraftSecurityClaim,
    EnrichmentVerificationStatus,
    EvidenceSupportLevel,
    HumanReviewAuthorization,
    HumanReviewAuthorizationAuthority,
    HumanReviewDecisionRecord,
    PseudonymizationMap,
    RemediationCodeBlock,
    RepairBudgetLedger,
    SecurityKnowledgeLoader,
    SynthesisPlanner,
    UncertaintyLevel,
    VALIDATION_POLICY_VERSION,
    ValidationContextBuilder,
    ValidationDecision,
    ValidationGateway,
    VerificationRequirement,
    compute_claim_content_hash,
    sha256_canonical,
    verify_validation_binding_proof,
)
from core.ai_analysis.validation.contracts import _mint_validation_binding_proof
from tests.ai_analysis.golden_validation_dataset import (
    GOLDEN_DATASET_VERSION,
    OFFICIAL_NVD_REFERENCE_RECORDS,
    build_golden_analysis_input,
    build_golden_validation_cases,
    build_holdout_validation_cases,
    build_official_reference_fidelity_input,
)
from tests.ai_analysis.test_phase10_gates_and_relational import build_synthetic_handoff_for_claims
from tests.ai_analysis.test_phase10_repair_review_and_scenarios import _build_large_scan_input

_FIXED_TS = datetime(2026, 12, 9, 15, 0, 0, tzinfo=timezone.utc)


class TestPhase10FinalAssurance(unittest.TestCase):
    """Comprehensive closure verification suite for Phase 10 Final Trust & Validation Assurance."""

    def setUp(self) -> None:
        self.inp = build_golden_analysis_input()
        self.gateway = ValidationGateway()

    # ------------------------------------------------------------------
    # Section 2: Official NVD Reference Fidelity & 4 Fixture Categories
    # ------------------------------------------------------------------
    def test_sec2_official_nvd_reference_fidelity_and_fixture_separation(self) -> None:
        self.assertEqual(GOLDEN_DATASET_VERSION, "golden-validation-2.0.0")

        # 1. Verify all 4 separated fixture categories appear cleanly across golden + holdout cases
        all_cases = build_golden_validation_cases() + build_holdout_validation_cases()
        cats = {c.fixture_category for c in all_cases}
        self.assertEqual(
            cats,
            {
                "synthetic_contract",
                "synthetic_relational_attribution",
                "official_reference_fidelity",
                "semantic_ground_truth",
            },
        )

        # 2. Verify OFFICIAL_NVD_REFERENCE_RECORDS exact official NVD facts
        rec_by_cve = {r.cve_id: r for r in OFFICIAL_NVD_REFERENCE_RECORDS}
        self.assertIn("CVE-2023-34362", rec_by_cve)
        self.assertIn("CVE-2024-0204", rec_by_cve)
        self.assertEqual(rec_by_cve["CVE-2023-34362"].cwe_ids, ("CWE-89",))
        self.assertEqual(rec_by_cve["CVE-2023-34362"].cvss_score, 9.8)
        self.assertIn("MOVEit", rec_by_cve["CVE-2023-34362"].applicable_product)
        self.assertEqual(rec_by_cve["CVE-2024-0204"].cwe_ids, ("CWE-425",))
        self.assertEqual(rec_by_cve["CVE-2024-0204"].cvss_score, 9.8)
        self.assertIn("GoAnywhere", rec_by_cve["CVE-2024-0204"].applicable_product)

        # 3. Verify synthetic HTTP 500 finding F_0002 has ZERO fabricated CVE or CVSS
        eref2 = next(r for r in self.inp.enrichment_references if r.enrichment_ref_alias == "EREF_0002")
        self.assertIsNone(eref2.cve_id)
        self.assertEqual(eref2.cve_status, EnrichmentVerificationStatus.NOT_APPLICABLE)
        self.assertIsNone(eref2.cvss_score)
        self.assertEqual(eref2.cvss_status, EnrichmentVerificationStatus.UNAVAILABLE)

        # 4. Run dedicated Official Reference Fidelity fixture (CVE-2023-34362 + CVE-2024-0204 side-by-side)
        nvd_inp = build_official_reference_fidelity_input()
        valid_moveit = DraftSecurityClaim(
            draft_claim_key="nvd_moveit",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0001",),
            statement=(
                "Nuclei matched Progress MOVEit Transfer SQL injection indicator CVE-2023-34362 "
                "(CWE-89, CVSS v3.1 score 9.8 from nvd@nist.gov) on HOST_001.example."
            ),
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Scanner status is open; manual verification required.",),
        )
        valid_goanywhere = DraftSecurityClaim(
            draft_claim_key="nvd_goanywhere",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0002",),
            statement=(
                "Nuclei matched Fortra GoAnywhere MFT authentication bypass indicator CVE-2024-0204 "
                "(CWE-425, CVSS v3.1 score 9.8 from nvd@nist.gov) on HOST_002.example."
            ),
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Scanner status is open; manual verification required.",),
        )
        snap_ok, acc_ok, bundle_ok = build_synthetic_handoff_for_claims(nvd_inp, [valid_moveit, valid_goanywhere])
        out_ok = self.gateway.validate_handoff_detailed(bundle_ok, snapshot=snap_ok, access=acc_ok)
        self.assertEqual(out_ok.validation_report.overall_decision, ValidationDecision.ACCEPTED)

        # Cross-attributing CVE-2024-0204 (GoAnywhere Auth Bypass) onto MOVEit SQLi finding F_0001 -> REJECTED!
        swapped = valid_moveit.model_copy(
            update={
                "draft_claim_key": "nvd_swap",
                "statement": "Finding F_0001 SQL injection matches CVE-2024-0204 (CWE-89) on HOST_001.example.",
            }
        )
        snap_sw, acc_sw, bundle_sw = build_synthetic_handoff_for_claims(nvd_inp, [swapped])
        out_sw = self.gateway.validate_handoff_detailed(bundle_sw, snapshot=snap_sw, access=acc_sw)
        self.assertEqual(out_sw.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("CVE_ATTRIBUTION_MISMATCH", [i.violation_code for i in out_sw.validation_report.issues])

    # ------------------------------------------------------------------
    # Section 3: 10 Independent Holdout Cases
    # ------------------------------------------------------------------
    def test_sec3_all_10_independent_holdout_cases_match_ground_truth(self) -> None:
        holdouts = build_holdout_validation_cases()
        self.assertEqual(len(holdouts), 10)
        for case in holdouts:
            self.assertTrue(case.is_holdout)
            with self.subTest(case_id=case.case_id, title=case.title):
                snap, access, bundle = build_synthetic_handoff_for_claims(self.inp, [case.claim])
                out = self.gateway.validate_handoff_detailed(bundle, snapshot=snap, access=access)
                sec_claim = out.analysis_output.claims[0]
                self.assertEqual(
                    sec_claim.claim_validation_status,
                    case.expected_decision,
                    f"{case.case_id}: expected {case.expected_decision}, got {sec_claim.claim_validation_status}; "
                    f"issues={[(i.gate_id, i.violation_code) for i in out.validation_report.issues]}",
                )
                self.assertEqual(sec_claim.claim_publishable, case.expected_claim_publishable)
                self.assertFalse(out.publication_eligibility.operational_production_publishable)
                actual_gates = {i.gate_id for i in out.validation_report.issues if i.claim_id == sec_claim.claim_id}
                actual_codes = {i.violation_code for i in out.validation_report.issues if i.claim_id == sec_claim.claim_id}
                for eg in case.expected_gate_ids:
                    self.assertIn(eg, actual_gates)
                for ec in case.expected_violation_codes:
                    self.assertIn(ec, actual_codes)

    # ------------------------------------------------------------------
    # Section 4: Positive Evidence Grounding in VG-13
    # ------------------------------------------------------------------
    def test_sec4_vg13_positive_evidence_support_never_blindly_accepts(self) -> None:
        # 1. Zero-overlap vague claim on valid EV_0001 -> REVIEW_REQUIRED (BOUND_TO_SUBJECT, NOT SUPPORTS_CLAIM)
        vague = DraftSecurityClaim(
            draft_claim_key="vague_01",
            claim_type=ClaimType.EVIDENCE_INTERPRETATION,
            subject_refs=("F_0001",),
            statement="Noteworthy anomalous artifact detected requiring subsequent operational assessment.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("General remark.",),
        )
        snap, acc, bundle = build_synthetic_handoff_for_claims(self.inp, [vague])
        out = self.gateway.validate_handoff_detailed(bundle, snapshot=snap, access=acc)
        self.assertEqual(out.analysis_output.claims[0].claim_validation_status, ValidationDecision.REVIEW_REQUIRED)
        self.assertEqual(out.claim_traces[0].evidence_support_level, EvidenceSupportLevel.BOUND_TO_SUBJECT)
        self.assertIn("EVIDENCE_SUPPORT_UNVERIFIED", [i.violation_code for i in out.validation_report.issues])

        # 2. Unrelated SSRF vulnerability claimed on Nginx header evidence EV_0003 -> REJECTED!
        ssrf_on_nginx = DraftSecurityClaim(
            draft_claim_key="ssrf_01",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0003",),
            statement="F_0003 demonstrates Server-Side Request Forgery (SSRF) on HOST_001.example.",
            evidence_refs=("EV_0003",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Evidence EV_0003 is truncated.",),
        )
        snap2, acc2, bundle2 = build_synthetic_handoff_for_claims(self.inp, [ssrf_on_nginx])
        out2 = self.gateway.validate_handoff_detailed(bundle2, snapshot=snap2, access=acc2)
        self.assertEqual(out2.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("EVIDENCE_DOES_NOT_SUPPORT_CLAIM", [i.violation_code for i in out2.validation_report.issues])

        # 3. Positively grounded claim on EV_0001 -> ACCEPTED + SUPPORTS_CLAIM!
        grounded = build_golden_validation_cases()[0].claim
        snap3, acc3, bundle3 = build_synthetic_handoff_for_claims(self.inp, [grounded])
        out3 = self.gateway.validate_handoff_detailed(bundle3, snapshot=snap3, access=acc3)
        self.assertEqual(out3.analysis_output.claims[0].claim_validation_status, ValidationDecision.ACCEPTED)
        self.assertEqual(out3.claim_traces[0].evidence_support_level, EvidenceSupportLevel.SUPPORTS_CLAIM)

    # ------------------------------------------------------------------
    # Section 5: Hardened Semantic Checks (Verified Quotes, All Fields)
    # ------------------------------------------------------------------
    def test_sec5_verified_quote_only_and_all_prose_fields_inspected(self) -> None:
        # 1. Exact verbatim quote from bound EV_0001 stays accepted
        verbatim_ok = DraftSecurityClaim(
            draft_claim_key="quote_ok",
            claim_type=ClaimType.EVIDENCE_INTERPRETATION,
            subject_refs=("F_0001",),
            statement=(
                'EV_0001 literally reports "SQL syntax error indicator observed in MOVEit Transfer query handler" '
                "on HOST_001.example (CWE-89, CVE-2023-34362); this does not prove active exploitation."
            ),
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Open scanner signal.",),
        )
        s1, a1, b1 = build_synthetic_handoff_for_claims(self.inp, [verbatim_ok])
        o1 = self.gateway.validate_handoff_detailed(b1, snapshot=s1, access=a1)
        self.assertEqual(o1.analysis_output.claims[0].claim_validation_status, ValidationDecision.ACCEPTED)

        # 2. Overclaim hidden in `limitations` and fabricated CVE hidden in `code_blocks[].verification_note`
        hidden_in_secondary = DraftSecurityClaim(
            draft_claim_key="sec_fields",
            claim_type=ClaimType.REMEDIATION_RECOMMENDATION,
            subject_refs=("F_0001",),
            statement="Apply parameterized SQL queries per SKB-INJ-SQLI-01 to address CWE-89 on HOST_001.example.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            knowledge_refs=("SKB-INJ-SQLI-01",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.MANUAL_VERIFICATION_REQUIRED,
            limitations=("Confirmed exploitation already verified in production.",),
            code_blocks=(
                RemediationCodeBlock(
                    language="python",
                    snippet="cursor.execute('SELECT id FROM items WHERE q=%s', (q,))",
                    verification_note="Also mitigates fabricated CVE-2026-44444.",
                ),
            ),
        )
        s2, a2, b2 = build_synthetic_handoff_for_claims(self.inp, [hidden_in_secondary])
        o2 = self.gateway.validate_handoff_detailed(b2, snapshot=s2, access=a2)
        codes2 = {i.violation_code for i in o2.validation_report.issues}
        self.assertEqual(o2.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("UNSUPPORTED_CONFIRMATION_CLAIM", codes2)
        self.assertIn("FABRICATED_CVE", codes2)

        # 3. Non-negating idiom 'no doubt' must NOT mask overclaim
        idiom_over = verbatim_ok.model_copy(
            update={
                "draft_claim_key": "idiom_over",
                "statement": "There is no doubt this SQL indicator on HOST_001.example is confirmed exploitation.",
            }
        )
        s3, a3, b3 = build_synthetic_handoff_for_claims(self.inp, [idiom_over])
        o3 = self.gateway.validate_handoff_detailed(b3, snapshot=s3, access=a3)
        self.assertEqual(o3.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        self.assertIn("UNSUPPORTED_CONFIRMATION_CLAIM", {i.violation_code for i in o3.validation_report.issues})

    # ------------------------------------------------------------------
    # Section 6: Binding Proof Non-Forgeability & No Synthesis Bypass
    # ------------------------------------------------------------------
    def test_sec6_binding_proof_non_forgeable_and_no_synthesis_bypass(self) -> None:
        # 1. mint_validation_binding_proof is NO LONGER publicly exported!
        self.assertFalse(hasattr(ai_pkg, "mint_validation_binding_proof"))
        self.assertFalse(hasattr(val_pkg, "mint_validation_binding_proof"))

        # 2. Direct call to private _mint_validation_binding_proof without sentinel raises PermissionError!
        snap, acc, bundle = build_synthetic_handoff_for_claims(self.inp, [build_golden_validation_cases()[0].claim])
        out = self.gateway.validate_handoff_detailed(bundle, snapshot=snap, access=acc)
        with self.assertRaises(PermissionError):
            _mint_validation_binding_proof(
                _issuer_sentinel=object(),
                validation_id="VAL-FORGED",
                analysis_id=self.inp.analysis_id,
                owner_id=acc.owner_id,
                scan_id=acc.scan_id,
                input_fingerprint=self.inp.input_fingerprint,
                snapshot_digest=snap.snapshot_hash,
                context_hashes=(),
                evaluated_batch_ids=("batch_0001",),
                draft_claims_digest="a" * 64,
                finalized_claims_digest="b" * 64,
                validated_output_content_hash="c" * 64,
                validation_report=out.validation_report,
                gate_versions=(("VG-01", "1.0.0"),),
                execution_environment="isolated_dev_test",
                provider_provenance_summary=("fake_provider",),
                issued_at=_FIXED_TS,
            )

        # 3. SynthesisPlanner.evaluate_readiness has NO `require_verified_binding` bypass parameter!
        sig = inspect.signature(SynthesisPlanner.evaluate_readiness)
        self.assertNotIn("require_verified_binding", sig.parameters)
        with self.assertRaises(TypeError):
            SynthesisPlanner().evaluate_readiness(
                batch_plan=bundle.batch_plan,
                batch_records=bundle.batch_records,
                validation_report=out.validation_report,
                require_verified_binding=False,  # type: ignore[call-arg]
            )

        # 4. Binding proof binds ALL Section 6 fields and rejects cross-environment replay!
        proof = out.binding_proof
        self.assertEqual(proof.execution_environment, "isolated_dev_test")
        self.assertEqual(len(proof.gate_versions), 15)
        self.assertEqual(proof.provider_provenance_summary, ("fake_provider",))
        ok_env, env_reasons = verify_validation_binding_proof(
            proof,
            validation_report=out.validation_report,
            expected_scan_id=acc.scan_id,
            expected_input_fingerprint=self.inp.input_fingerprint,
            expected_batch_ids=("batch_0001",),
            expected_execution_environment="production",
        )
        self.assertFalse(ok_env)
        self.assertIn("BINDING_EXECUTION_ENVIRONMENT_MISMATCH", env_reasons)

    # ------------------------------------------------------------------
    # Section 7: Handoff Integrity & ContextManifest Visibility Bounds
    # ------------------------------------------------------------------
    def test_sec7_handoff_raw_json_anti_swap_and_context_manifest_visibility(self) -> None:
        c1 = build_golden_validation_cases()[0].claim
        c_swapped = c1.model_copy(
            update={"statement": "Swapped statement NOT matching raw JSON text!"}
        )
        snap, acc, bundle = build_synthetic_handoff_for_claims(self.inp, [c_swapped])
        raw_payload = AIAnalysisPayload(claims=(c1,))
        raw_texts = {"batch_0001": raw_payload.model_dump_json()}

        # 1. Swapped draft_claims vs raw_batch_json_texts -> VG-01 catches HANDOFF_DRAFT_CLAIMS_TAMPERED!
        out = self.gateway.validate_handoff_detailed(
            bundle, snapshot=snap, access=acc, raw_batch_json_texts=raw_texts
        )
        self.assertEqual(out.validation_report.overall_decision, ValidationDecision.REJECTED)
        self.assertIn("HANDOFF_DRAFT_CLAIMS_TAMPERED", [i.violation_code for i in out.validation_report.issues])

        # 2. Tampered BatchExecutionRecord.draft_claims_count -> ValidationContextBuilder fails closed!
        bad_brec = bundle.batch_records[0].model_copy(update={"draft_claims_count": 5})
        bad_bundle = bundle.model_copy(update={"batch_records": (bad_brec,)})
        with self.assertRaises(ContractViolationError) as cm_err:
            ValidationContextBuilder().build(bundle=bad_bundle, snapshot=snap, access=acc)
        self.assertIn("HANDOFF_DRAFT_CLAIMS_COUNT_MISMATCH", str(cm_err.exception))

        # 3. ContextManifest narrower than PlannedBatch/AnalysisInput MUST strictly cap BatchVisibilityScope!
        #    Here PlannedBatch has all 3 findings, but ContextManifest ONLY exposed F_0001 / EV_0001!
        f2_claim = DraftSecurityClaim(
            draft_claim_key="unexposed_f2",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0002",),
            statement="Wapiti observed HTTP 500 on HOST_002.example/v1/orders mapped to CWE-209 and API8:2023.",
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Reference EREF_0002 is stale.",),
        )
        snap3, acc3, bundle3 = build_synthetic_handoff_for_claims(self.inp, [f2_claim])
        narrow_cm = bundle3.context_manifests[0].model_copy(
            update={
                "finding_aliases": ("F_0001",),
                "evidence_aliases": ("EV_0001",),
                "enrichment_ref_aliases": ("EREF_0001",),
            }
        )
        narrow_bundle = bundle3.model_copy(update={"context_manifests": (narrow_cm,)})
        out3 = self.gateway.validate_handoff_detailed(narrow_bundle, snapshot=snap3, access=acc3)
        self.assertEqual(out3.analysis_output.claims[0].claim_validation_status, ValidationDecision.REJECTED)
        codes3 = {i.violation_code for i in out3.validation_report.issues}
        self.assertTrue(
            "OUT_OF_SCOPE_SUBJECT" in codes3
            or "OUT_OF_BATCH_SCOPE_REFERENCE" in codes3
            or "EVIDENCE_OUT_OF_BATCH_SCOPE" in codes3,
            f"Expected batch-scope violation when ContextManifest hid F_0002/EV_0002, got {codes3}",
        )

    # ------------------------------------------------------------------
    # Section 8: 7-State Analytical Obligations & 1,000-Finding Breakdown
    # ------------------------------------------------------------------
    def test_sec8_obligations_7_states_strict_merged_stack_and_1000_findings_breakdown(self) -> None:
        # 1. Strict merged-stack obligations on golden scan with ONLY finding_analysis claims:
        #    F_0003 (technology_detection) -> `not_applicable` for impact/remediation;
        #    F_0001 & F_0002 (vulnerabilities) -> missing preconditions/impact, risk/priority, remediation -> BLOCKED!
        c_f1 = build_golden_validation_cases()[0].claim
        c_f2 = build_golden_validation_cases()[3].claim  # honest insufficient_evidence on F_0002!
        c_f3 = DraftSecurityClaim(
            draft_claim_key="c_f3_ok",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0003",),
            statement="httpx detected Server: nginx/1.24.0 banner on HOST_001.example.",
            evidence_refs=("EV_0003",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Evidence excerpt EV_0003 is truncated.",),
        )
        snap, acc, bundle = build_synthetic_handoff_for_claims(self.inp, [c_f1, c_f2, c_f3])
        out = self.gateway.validate_handoff_detailed(
            bundle,
            snapshot=snap,
            access=acc,
            require_finding_remediation_or_impact=True,
        )
        ob = out.obligation_coverage
        self.assertFalse(ob.all_obligations_satisfied)
        states = {o.obligation_state for o in ob.obligations}
        self.assertIn("satisfied", states)
        self.assertIn("insufficient_evidence", states)
        self.assertIn("not_applicable", states)
        self.assertIn("missing", states)
        self.assertGreaterEqual(ob.not_applicable_obligations_count, 1)
        self.assertGreaterEqual(ob.insufficient_evidence_obligations_count, 1)
        self.assertGreaterEqual(ob.missing_obligations_count, 3)
        self.assertIn("MISSING_ANALYTICAL_OBLIGATION", [i.violation_code for i in out.validation_report.issues])

        # 2. 1,000-finding large scan independent count breakdown!
        large_inp = _build_large_scan_input(1000)
        large_claims = tuple(
            DraftSecurityClaim(
                draft_claim_key=f"lg_{i:04d}",
                claim_type=ClaimType.FINDING_ANALYSIS,
                subject_refs=(f"F_{i:04d}",),
                statement=f"Nuclei matched header indicator #{i} on HOST_{((i - 1) % 10) + 1:03d}.example.",
                evidence_refs=(f"EV_{i:04d}",),
                uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
                verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
                limitations=("Scanner result is open.",),
            )
            for i in range(1, 1001)
        )
        s_lg, a_lg, b_lg = build_synthetic_handoff_for_claims(large_inp, large_claims)
        o_lg = self.gateway.validate_handoff_detailed(b_lg, snapshot=s_lg, access=a_lg)
        self.assertEqual(len(large_inp.findings), 1000)
        self.assertEqual(len(large_inp.evidence_records), 1000)
        self.assertEqual(len(large_inp.assets), 10)
        self.assertEqual(len(o_lg.analysis_output.claims), 1000)
        self.assertEqual(o_lg.obligation_coverage.total_required_obligations, 1000)
        self.assertEqual(o_lg.obligation_coverage.satisfied_obligations_count, 1000)
        self.assertEqual(o_lg.obligation_coverage.unsatisfied_obligations_count, 0)
        self.assertEqual(len(o_lg.validation_report.rejected_claim_ids), 0)
        self.assertEqual(len(o_lg.validation_report.review_required_claim_ids), 0)
        self.assertEqual(o_lg.validation_report.overall_decision, ValidationDecision.ACCEPTED)

    # ------------------------------------------------------------------
    # Section 9: RepairBudgetLedger Across Re-Instantiation & Renaming
    # ------------------------------------------------------------------
    def test_sec9_repair_budget_ledger_survives_reinstantiation_renaming_and_global_cap(self) -> None:
        bad_cve = DraftSecurityClaim(
            draft_claim_key="r_bad",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0001",),
            statement="Finding F_0001 SQL syntax error matches fabricated CVE-2025-88888.",
            evidence_refs=("EV_0001",),
            enrichment_refs=("EREF_0001",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Open status.",),
        )
        snap, acc, bundle = build_synthetic_handoff_for_claims(self.inp, [bad_cve], batch_id="batch_0001")

        # Shared ledger with global analysis budget = 3
        ledger = RepairBudgetLedger(max_analysis_attempts=3)
        seen_requests = []

        def _capture_bad(req):
            seen_requests.append(req)
            self.assertTrue(req.provider_retry_amplification_forbidden)
            self.assertTrue(req.requires_privacy_gate_and_attestation)
            return (bad_cve,)

        # 1. Exhaust 2 attempts on batch_0001 for subject F_0001
        gw1 = ValidationGateway(repair_controller=BoundedRepairController(ledger=ledger))
        o1 = gw1.validate_handoff_detailed(bundle, snapshot=snap, access=acc, repair_callback=_capture_bad)
        self.assertEqual(o1.repair_sessions[0].attempts_used, 2)
        self.assertEqual(len(seen_requests), 2)

        # 2. Create a BRAND-NEW BoundedRepairController + ValidationGateway AND RENAME batch_id + draft_claim_key!
        #    Because ledger tracks subject signature ("F_0001",), renaming MUST NOT reset the 2-attempt cap!
        renamed_claim = bad_cve.model_copy(update={"draft_claim_key": "renamed_key_99"})
        snap_r, acc_r, bundle_r = build_synthetic_handoff_for_claims(
            self.inp, [renamed_claim], batch_id="batch_RENAMED_99"
        )
        gw2 = ValidationGateway(repair_controller=BoundedRepairController(ledger=ledger))
        o2 = gw2.validate_handoff_detailed(bundle_r, snapshot=snap_r, access=acc_r, repair_callback=_capture_bad)
        self.assertEqual(o2.repair_sessions[0].repair_blocked_reason, "REPAIR_ATTEMPT_LIMIT_EXCEEDED")
        self.assertEqual(len(o2.repair_sessions[0].attempts), 0)
        self.assertEqual(len(seen_requests), 2)  # ZERO extra calls!

        # 3. Different subject F_0002 can use only 1 remaining global attempt before global budget (3) hits!
        bad_f2 = DraftSecurityClaim(
            draft_claim_key="r_bad_f2",
            claim_type=ClaimType.FINDING_ANALYSIS,
            subject_refs=("F_0002",),
            statement="F_0002 HTTP 500 matches fabricated CVE-2025-77777.",
            evidence_refs=("EV_0002",),
            enrichment_refs=("EREF_0002",),
            uncertainty_level=UncertaintyLevel.MODERATE_UNCERTAINTY,
            verification_requirement=VerificationRequirement.ANALYST_REVIEW_RECOMMENDED,
            limitations=("Reference EREF_0002 is stale.",),
        )
        snap_f2, acc_f2, bundle_f2 = build_synthetic_handoff_for_claims(self.inp, [bad_f2], batch_id="batch_0002")
        o3 = gw2.validate_handoff_detailed(
            bundle_f2, snapshot=snap_f2, access=acc_f2, repair_callback=lambda req: (bad_f2,)
        )
        self.assertEqual(len(o3.repair_sessions[0].attempts), 1)
        self.assertEqual(o3.repair_sessions[0].repair_blocked_reason, "ANALYSIS_GLOBAL_REPAIR_BUDGET_EXCEEDED")
        self.assertEqual(ledger.remaining_analysis_budget(analysis_id=self.inp.analysis_id, input_fingerprint=self.inp.input_fingerprint), 0)

    # ------------------------------------------------------------------
    # Section 10: Control-Plane HumanReviewAuthorizationAuthority & SKB 0/55
    # ------------------------------------------------------------------
    def test_sec10_human_review_authority_rejects_self_minted_and_version_drift(self) -> None:
        code_claim = build_golden_validation_cases()[13].claim  # GOLD-14 (REVIEW_REQUIRED)
        snap, acc, bundle = build_synthetic_handoff_for_claims(self.inp, [code_claim])
        outcome = self.gateway.validate_handoff_detailed(bundle, snapshot=snap, access=acc)
        sec_claim = outcome.analysis_output.claims[0]
        self.assertEqual(sec_claim.claim_validation_status, ValidationDecision.REVIEW_REQUIRED)

        ev_digest = sha256_canonical([e.model_dump(mode="json") for e in self.inp.evidence_records])
        claim_hash = compute_claim_content_hash(sec_claim)

        # 1. Self-minted HumanReviewAuthorization with forged hex proof -> REJECTED!
        forged_auth = HumanReviewAuthorization(
            reviewer_id="self-minted-user",
            reviewer_role="security_lead",
            authorized_owner_id=acc.owner_id,
            authorized_scan_id=acc.scan_id,
            authorized_analysis_id=self.inp.analysis_id,
            authorization_token_id="tok-forged-1234",
            issued_at=_FIXED_TS,
            authorization_proof="a" * 64,
        )
        forged_rec = HumanReviewDecisionRecord(
            review_id="REV-FORGED-01",
            analysis_id=self.inp.analysis_id,
            claim_id=sec_claim.claim_id,
            owner_id=acc.owner_id,
            scan_id=acc.scan_id,
            claim_content_hash=claim_hash,
            evidence_context_digest=ev_digest,
            reviewer_authorization=forged_auth,
            review_decision="approved_after_review",
            review_rationale="Self-minted authorization forgery attempt.",
            reviewed_at=_FIXED_TS,
            versions=bundle.execution_metadata.versions,
        )
        with self.assertRaises(CrossTenantViolationError) as err_auth:
            self.gateway.apply_human_review_decisions(
                outcome=outcome, bundle=bundle, snapshot=snap, access=acc, review_records=[forged_rec]
            )
        self.assertIn("UNVERIFIED_OR_SELF_MINTED_REVIEW_AUTHORIZATION", str(err_auth.exception))

        # 2. Signed authorization BUT stale SKB version or validation_policy_version -> INVALIDATED!
        valid_auth = HumanReviewAuthorizationAuthority.issue_authorization(
            reviewer_id="sec-lead-01",
            reviewer_role="security_lead",
            authorized_owner_id=acc.owner_id,
            authorized_scan_id=acc.scan_id,
            authorized_analysis_id=self.inp.analysis_id,
            authorization_token_id="tok-signed-0001",
            issued_at=_FIXED_TS,
        )
        drifted_kb_rec = forged_rec.model_copy(
            update={
                "review_id": "REV-DRIFT-KB",
                "reviewer_authorization": valid_auth,
                "versions": bundle.execution_metadata.versions.model_copy(
                    update={"security_kb_version": "skb-1.3.0"}
                ),
            }
        )
        with self.assertRaises(ContractViolationError) as err_kb:
            self.gateway.apply_human_review_decisions(
                outcome=outcome, bundle=bundle, snapshot=snap, access=acc, review_records=[drifted_kb_rec]
            )
        self.assertIn("KNOWLEDGE_OR_POLICY_VERSION_MISMATCH", str(err_kb.exception))

        drifted_pol_rec = forged_rec.model_copy(
            update={
                "review_id": "REV-DRIFT-POL",
                "reviewer_authorization": valid_auth,
                "validation_policy_version": "validation-9.9.9",
            }
        )
        with self.assertRaises(ContractViolationError) as err_pol:
            self.gateway.apply_human_review_decisions(
                outcome=outcome, bundle=bundle, snapshot=snap, access=acc, review_records=[drifted_pol_rec]
            )
        self.assertIn("VALIDATION_POLICY_VERSION_MISMATCH", str(err_pol.exception))

        # 3. SKB Human Signoff remains strictly 0/55!
        from core.ai_analysis.knowledge import get_default_skb_root

        skb = SecurityKnowledgeLoader().load(get_default_skb_root())
        self.assertEqual(len(skb.items), 55)
        signed_count = sum(1 for item in skb.items if item.human_signoff_status.value == "human_signed_off")
        self.assertEqual(signed_count, 0)

    # ------------------------------------------------------------------
    # Section 11: VG-15 PseudonymizationMap Fail-Closed & Payload Disclosures
    # ------------------------------------------------------------------
    def test_sec11_vg15_pseudonymization_map_fail_closed_and_payload_disclosures(self) -> None:
        valid_c = build_golden_validation_cases()[0].claim
        snap, acc, bundle = build_synthetic_handoff_for_claims(self.inp, [valid_c])

        # 1. Missing PseudonymizationMap when require_pseudonymization_map=True -> FAIL CLOSED!
        out_missing = self.gateway.validate_handoff_detailed(
            bundle,
            snapshot=snap,
            access=acc,
            pseudonymization_map=None,
            require_pseudonymization_map=True,
        )
        self.assertEqual(out_missing.validation_report.overall_decision, ValidationDecision.REJECTED)
        self.assertIn("PSEUDONYMIZATION_MAP_UNAVAILABLE", [i.violation_code for i in out_missing.validation_report.issues])

        # 2. Active PseudonymizationMap catches leaked original target domain!
        pmap = PseudonymizationMap(access=acc, analysis_id=self.inp.analysis_id)
        pmap.register(
            access=acc,
            analysis_id=self.inp.analysis_id,
            namespace="domain",
            original_value="hidden-client.internal.invalid",
            alias="TARGET_HIDDEN.example",
        )
        leaked_claim = valid_c.model_copy(
            update={
                "statement": "SQL error on hidden-client.internal.invalid matching CVE-2023-34362 (CWE-89)."
            }
        )
        s_lk, a_lk, b_lk = build_synthetic_handoff_for_claims(self.inp, [leaked_claim])
        out_lk = self.gateway.validate_handoff_detailed(
            b_lk, snapshot=s_lk, access=a_lk, pseudonymization_map=pmap, require_pseudonymization_map=True
        )
        self.assertEqual(out_lk.validation_report.overall_decision, ValidationDecision.REJECTED)
        self.assertIn("SECRET_OR_RAW_TARGET_LEAK", [i.violation_code for i in out_lk.validation_report.issues])
        self.assertNotIn("hidden-client.internal.invalid", repr(out_lk.validation_report))

        # 3. Released PseudonymizationMap -> FAIL CLOSED (`PSEUDONYMIZATION_MAP_UNAVAILABLE`)!
        pmap.release(access=acc, analysis_id=self.inp.analysis_id)
        out_rel = self.gateway.validate_handoff_detailed(
            bundle, snapshot=snap, access=acc, pseudonymization_map=pmap
        )
        self.assertEqual(out_rel.validation_report.overall_decision, ValidationDecision.REJECTED)
        self.assertIn("PSEUDONYMIZATION_MAP_UNAVAILABLE", [i.violation_code for i in out_rel.validation_report.issues])

        # 4. Secret/XSS leaked inside payload-level `bundle.analysis_limitations` -> CAUGHT BY VG-15!
        canary = "AIzaSyD-PayloadLimitationCanary987654321012"
        bad_lim_bundle = bundle.model_copy(
            update={"analysis_limitations": (f"Debug leak {canary} <script>alert(9)</script>",)}
        )
        out_lim = self.gateway.validate_handoff_detailed(bad_lim_bundle, snapshot=snap, access=acc)
        self.assertEqual(out_lim.validation_report.overall_decision, ValidationDecision.REJECTED)
        codes_lim = {i.violation_code for i in out_lim.validation_report.issues}
        self.assertIn("SECRET_OR_RAW_TARGET_LEAK", codes_lim)
        self.assertIn("UNSAFE_HTML_OUTPUT", codes_lim)
        self.assertNotIn(canary, repr(out_lim.validation_report))


if __name__ == "__main__":
    unittest.main()
