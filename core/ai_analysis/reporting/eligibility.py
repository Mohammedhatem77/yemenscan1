"""
Report Eligibility Verifier for YemScan ISAE (Phase 12 — Section 3).

Strict Fail-Closed Verification BEFORE any `ai_assisted_validated` report may be built:
1. Owner & Scan ownership match (`AccessContext` vs `DeepImmutableSnapshot` vs `AnalysisOutput` vs `ValidationBindingProof`).
2. `DeepImmutableSnapshot.verify_integrity()` + `input_fingerprint` & `snapshot_digest` parity.
3. Cryptographic HMAC verification of `ValidationBindingProof` + recomputed `compute_content_hash(analysis_output)`
   (NEVER trusts `publishable=True` flag alone — detects ANY post-validation modification!).
4. Execution status == `COMPLETED` and coverage status in `{COMPLETE, ZERO_FINDINGS_COMPLETED_SCAN}`.
5. Substantive claims are accepted post-validation `SecurityClaim`s (zero raw AI responses / draft claims).
6. Zero pending human reviews (`review_required_claim_ids == ()`, `overall_decision != REVIEW_REQUIRED`).
7. Zero blocking validation issues (`blocking_issue_count == 0`, `rejected_claim_ids == ()`).
8. Publication eligibility evaluated via `PublicationEligibilityEvaluator` (distinguishing isolated
   synthetic test fixtures from production operational eligibility, which remains BLOCKED).
9. Truthful provenance check (blocks attributing Fake Provider outputs to Gemini; blocks Fake Provider in production).
"""

from __future__ import annotations

import hmac
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from core.ai_analysis.contracts.lifecycle import (
    PUBLISHABLE_COVERAGE_STATUSES,
    PUBLISHABLE_VALIDATION_DECISIONS,
    AnalysisOutput,
)
from core.ai_analysis.serialization import compute_content_hash
from core.ai_analysis.enums import CoverageStatus, ExecutionStatus, ValidationDecision
from core.ai_analysis.exceptions import ISAEError
from core.ai_analysis.reporting.contracts import ReportEligibilityResult, ReportExecutionEnv
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from core.ai_analysis.validation.contracts import (
    PHASE_10_PRODUCTION_MODE_BLOCKED,
    ValidationBindingProof,
    verify_validation_binding_proof,
)
from core.ai_analysis.validation.publication import BASE_PHASE_10_OPERATIONAL_BLOCKERS

PHASE_12_PRODUCTION_REPORTING_BLOCKED: bool = True
EXPECTED_VALIDATION_GATE_IDS: Tuple[str, ...] = tuple(f"VG-{i:02d}" for i in range(1, 16))


class ReportEligibilityError(ISAEError):
    """Raised fail-closed when an analysis fails one or more Report Eligibility checks."""

    def __init__(self, message: str, *, blocking_reasons: Tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.blocking_reasons = blocking_reasons


class ReportEligibilityVerifier:
    """
    Independent fail-closed gate verifying every required precondition before generating
    an `ai_assisted_validated` Executive or Technical report (Phase 12 — Section 3).
    """

    def verify(
        self,
        *,
        access: AccessContext,
        snapshot: DeepImmutableSnapshot,
        analysis_output: AnalysisOutput,
        binding_proof: ValidationBindingProof,
        execution_environment: ReportExecutionEnv = "isolated_dev_test",
        allow_isolated_synthetic_test: bool = False,
        expected_reference_snapshot_digest: Optional[str] = None,
        allow_live_runtime_reporting: bool = False,
        now: Optional[datetime] = None,
    ) -> ReportEligibilityResult:
        ts = now if now is not None else datetime.now(timezone.utc)
        reasons: List[str] = []
        warnings: List[str] = []

        # 1. Verify Snapshot Integrity BEFORE reading its payloads
        if not snapshot.verify_integrity():
            reasons.append("SNAPSHOT_INTEGRITY_FAILED")

        inp = snapshot.analysis_input
        meta = analysis_output.execution_metadata
        vrep = analysis_output.validation_report
        cov = analysis_output.coverage_details

        # 2. Strict Owner & Scan Ownership Verification
        if inp.owner_id != access.owner_id or inp.scan_id != access.scan_id:
            reasons.append("SNAPSHOT_OWNER_OR_SCAN_MISMATCH")
        if meta.scan_id != access.scan_id or meta.analysis_id != inp.analysis_id:
            reasons.append("ANALYSIS_OUTPUT_SCOPE_MISMATCH")
        if binding_proof.owner_id != access.owner_id or binding_proof.scan_id != access.scan_id:
            reasons.append("BINDING_PROOF_OWNER_OR_SCAN_MISMATCH")
        if binding_proof.analysis_id != meta.analysis_id:
            reasons.append("BINDING_PROOF_ANALYSIS_ID_MISMATCH")

        # 3. Reference Snapshot & Input Fingerprint Parity
        if not hmac.compare_digest(meta.input_fingerprint, inp.input_fingerprint):
            reasons.append("INPUT_FINGERPRINT_MISMATCH")
        if expected_reference_snapshot_digest is not None:
            if not hmac.compare_digest(expected_reference_snapshot_digest, snapshot.snapshot_hash):
                reasons.append("REFERENCE_SNAPSHOT_DIGEST_MISMATCH")

        # 4. Recompute AnalysisOutput SHA-256 content_hash (NEVER trust stored publishable=True alone!)
        recomputed_hash = compute_content_hash(analysis_output)
        if meta.content_hash is None:
            reasons.append("MISSING_ANALYSIS_CONTENT_HASH")
        elif not hmac.compare_digest(meta.content_hash, recomputed_hash):
            reasons.append("ANALYSIS_CONTENT_HASH_TAMPERED")

        # 5. Cryptographic HMAC ValidationBindingProof Verification
        ok_proof, proof_reasons = verify_validation_binding_proof(
            binding_proof,
            validation_report=vrep,
            expected_scan_id=access.scan_id,
            expected_input_fingerprint=inp.input_fingerprint,
            expected_batch_ids=binding_proof.evaluated_batch_ids,
            expected_analysis_id=meta.analysis_id,
            expected_owner_id=access.owner_id,
            expected_snapshot_digest=snapshot.snapshot_hash,
            expected_output_content_hash=recomputed_hash,
        )
        if not ok_proof:
            reasons.extend(f"BINDING_PROOF:{r}" for r in proof_reasons)

        # 6. Lifecycle Completion, Coverage, Validation Decision & Zero Pending Reviews
        if meta.status != ExecutionStatus.COMPLETED:
            reasons.append(f"EXECUTION_NOT_COMPLETED:{meta.status.value}")
        if meta.completed_at is None:
            reasons.append("MISSING_COMPLETED_TIMESTAMP")
        if meta.validation_status not in PUBLISHABLE_VALIDATION_DECISIONS:
            reasons.append(f"VALIDATION_NOT_ACCEPTED:{meta.validation_status.value}")
        if vrep.overall_decision not in PUBLISHABLE_VALIDATION_DECISIONS:
            reasons.append(f"VALIDATION_REPORT_DECISION_NOT_ACCEPTED:{vrep.overall_decision.value}")
        if vrep.overall_decision == ValidationDecision.REVIEW_REQUIRED or len(vrep.review_required_claim_ids) > 0:
            reasons.append("PENDING_HUMAN_REVIEWS_EXIST")
        if vrep.blocking_issue_count > 0 or len(vrep.rejected_claim_ids) > 0:
            reasons.append("BLOCKING_VALIDATION_ISSUES_PRESENT")
        if meta.coverage_status not in PUBLISHABLE_COVERAGE_STATUSES:
            reasons.append(f"COVERAGE_NOT_PUBLISHABLE:{meta.coverage_status.value}")
        if cov.coverage_status != meta.coverage_status:
            reasons.append("COVERAGE_STATUS_AXIS_DRIFT")
        if not cov.synthesis_completed and meta.coverage_status != CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN:
            reasons.append("FINAL_SYNTHESIS_NOT_COMPLETED")

        # 7. Substantive Accepted Claims Verification (zero unvalidated/rejected claims in final report!)
        if len(inp.findings) > 0 and len(analysis_output.claims) == 0:
            reasons.append("NO_ACCEPTED_CLAIMS_FOR_FINDINGS")
        for claim in analysis_output.claims:
            if claim.claim_validation_status not in PUBLISHABLE_VALIDATION_DECISIONS:
                reasons.append(f"UNACCEPTED_CLAIM_IN_OUTPUT:{claim.claim_id}")

        # 8. Provider Provenance Truthfulness
        contains_fake = bool(binding_proof.contains_fake_provider_output) or (
            "fake_provider" in binding_proof.provider_provenance_summary
        )
        if contains_fake and "gemini" in meta.provider_name.lower():
            reasons.append("FAKE_PROVIDER_MISATTRIBUTED_TO_GEMINI")
        if execution_environment == "production" and contains_fake:
            reasons.append("FAKE_PROVIDER_FORBIDDEN_IN_PRODUCTION")
        if binding_proof.execution_environment != execution_environment:
            reasons.append("EXECUTION_ENVIRONMENT_DRIFT")

        # 9. Verify all 15 Validation Gates (VG-01..VG-15) executed & evaluate operational production blockers
        missing_gates = sorted(set(EXPECTED_VALIDATION_GATE_IDS) - set(vrep.gates_executed))
        if missing_gates:
            reasons.append(f"MISSING_VALIDATION_GATES:{','.join(missing_gates)}")

        if allow_live_runtime_reporting and execution_environment == "production" and not contains_fake:
            operational_blockers = []
            op_publishable = True
        else:
            operational_blockers = list(BASE_PHASE_10_OPERATIONAL_BLOCKERS)
            if PHASE_12_PRODUCTION_REPORTING_BLOCKED:
                operational_blockers.append("PHASE_12_PRODUCTION_REPORTING_BLOCKED")
            if contains_fake:
                operational_blockers.append("FAKE_PROVIDER_OUTPUT_NON_PRODUCTION")
            op_publishable = (
                not PHASE_10_PRODUCTION_MODE_BLOCKED
                and not PHASE_12_PRODUCTION_REPORTING_BLOCKED
                and len(operational_blockers) == 0
                and execution_environment == "production"
            )

        if execution_environment == "production":
            if not op_publishable:
                reasons.extend(f"PUB_OPERATIONAL:{b}" for b in operational_blockers)
            if not meta.publishable:
                reasons.append("ANALYSIS_NOT_MARKED_PUBLISHABLE")
        else:
            if not allow_isolated_synthetic_test:
                reasons.append("ISOLATED_SYNTHETIC_REPORT_OPT_IN_REQUIRED")
            elif not meta.publishable:
                reasons.append("ANALYSIS_NOT_MARKED_PUBLISHABLE")
            if contains_fake:
                warnings.append("ISOLATED_SYNTHETIC_FAKE_PROVIDER_NON_PRODUCTION")
            if not op_publishable:
                warnings.append("OPERATIONAL_PRODUCTION_ELIGIBILITY_BLOCKED")

        # Deduplicate while preserving order
        dedup_reasons = tuple(dict.fromkeys(reasons))
        dedup_warnings = tuple(dict.fromkeys(warnings))
        eligible = len(dedup_reasons) == 0
        op_eligible = eligible and op_publishable and (execution_environment == "production")

        return ReportEligibilityResult(
            eligible=eligible,
            operational_production_eligible=op_eligible,
            analysis_id=meta.analysis_id,
            scan_id=access.scan_id,
            owner_id=access.owner_id,
            execution_environment=execution_environment,
            provider_provenance_summary=tuple(binding_proof.provider_provenance_summary),
            contains_fake_provider_output=contains_fake,
            verified_content_hash=recomputed_hash if "ANALYSIS_CONTENT_HASH_TAMPERED" not in dedup_reasons else None,
            verified_snapshot_digest=snapshot.snapshot_hash if "SNAPSHOT_INTEGRITY_FAILED" not in dedup_reasons else None,
            verified_input_fingerprint=inp.input_fingerprint if "INPUT_FINGERPRINT_MISMATCH" not in dedup_reasons else None,
            blocking_reasons=dedup_reasons,
            warnings=dedup_warnings,
            checked_at=ts,
        )

    def assert_eligible(
        self,
        *,
        access: AccessContext,
        snapshot: DeepImmutableSnapshot,
        analysis_output: AnalysisOutput,
        binding_proof: ValidationBindingProof,
        execution_environment: ReportExecutionEnv = "isolated_dev_test",
        allow_isolated_synthetic_test: bool = False,
        expected_reference_snapshot_digest: Optional[str] = None,
        allow_live_runtime_reporting: bool = False,
        now: Optional[datetime] = None,
    ) -> ReportEligibilityResult:
        res = self.verify(
            access=access,
            snapshot=snapshot,
            analysis_output=analysis_output,
            binding_proof=binding_proof,
            execution_environment=execution_environment,
            allow_isolated_synthetic_test=allow_isolated_synthetic_test,
            expected_reference_snapshot_digest=expected_reference_snapshot_digest,
            allow_live_runtime_reporting=allow_live_runtime_reporting,
            now=now,
        )
        if not res.eligible:
            raise ReportEligibilityError(
                f"REPORT_ELIGIBILITY_DENIED: Analysis {analysis_output.execution_metadata.analysis_id!r} "
                f"failed report eligibility verification ({', '.join(res.blocking_reasons)}).",
                blocking_reasons=res.blocking_reasons,
            )
        return res
