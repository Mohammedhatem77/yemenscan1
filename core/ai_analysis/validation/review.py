"""
Human Review Foundations Controller (Phase 10 — Section 27).

Design guarantees:
- Pure in-memory contracts & enforcement logic (NO DB3 persistence or UI in Phase 10).
- Strictly separates AI Claim Human Review from Security Knowledge Base (SKB) Human Sign-off
  (SKB remains 0/55!).
- Binds every `HumanReviewDecisionRecord` cryptographically to:
    `(analysis_id, claim_id, owner_id, scan_id, claim_content_hash, evidence_context_digest, versions)`.
- Rejects:
    - Unauthorized / cross-tenant / cross-scan / cross-analysis reviewer authorizations
    - Automated agents or SKB sign-off tokens attempting to approve AI claims
    - Review decisions targeting a different `claim_id`
    - Stale review decisions when `claim_content_hash` has changed after review
    - Any attempt to override `REJECTED` claims or critical isolation/secret/contradiction violations!
"""

from __future__ import annotations

import hmac
from typing import Dict, List, Optional, Sequence, Tuple

from core.ai_analysis.contracts.claims import SecurityClaim
from core.ai_analysis.contracts.inputs import VersionManifest
from core.ai_analysis.contracts.validation import ValidationIssue
from core.ai_analysis.enums import ValidationDecision
from core.ai_analysis.exceptions import ContractViolationError, CrossTenantViolationError
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.validation.contracts import (
    ClaimValidationTrace,
    HumanReviewAuthorizationAuthority,
    HumanReviewDecisionRecord,
    NON_REPAIRABLE_VIOLATION_CODES,
    VALIDATION_POLICY_VERSION,
    compute_claim_content_hash,
)

# Violation categories that NO human review decision may ever override!
NON_OVERRIDABLE_REVIEW_GATES = frozenset({"VG-03", "VG-15"})


class HumanReviewController:
    """Validates and applies scoped human review decisions to `REVIEW_REQUIRED` AI claims."""

    @staticmethod
    def verify_review_decision(
        *,
        record: HumanReviewDecisionRecord,
        claim: SecurityClaim,
        trace: ClaimValidationTrace,
        access: AccessContext,
        expected_analysis_id: str,
        expected_evidence_context_digest: str,
        expected_versions: Optional[VersionManifest] = None,
        expected_knowledge_versions_digest: Optional[str] = None,
        expected_validation_policy_version: str = VALIDATION_POLICY_VERSION,
    ) -> None:
        """
        Verifies strictly that `record` carries a Control-Plane HMAC-verified `HumanReviewAuthorization`,
        is scoped, un-tampered, bound to `claim`, evidence context, knowledge versions, and validation
        policy version, and NOT attempting to override a non-overridable violation. Raises on any violation.
        """
        auth = record.reviewer_authorization

        # 0. Control-Plane HMAC verification (prevents callers from self-minting HumanReviewAuthorization!)
        if not HumanReviewAuthorizationAuthority.verify_authorization(auth):
            raise CrossTenantViolationError(
                "UNVERIFIED_OR_SELF_MINTED_REVIEW_AUTHORIZATION: "
                "HumanReviewAuthorization failed Control-Plane cryptographic signature verification."
            )

        # 1. Strict owner / scan / analysis authorization isolation
        if (
            auth.authorized_owner_id != access.owner_id
            or auth.authorized_scan_id != access.scan_id
            or auth.authorized_analysis_id != expected_analysis_id
        ):
            raise CrossTenantViolationError(
                "UNAUTHORIZED_REVIEW_SCOPE: Reviewer authorization does not match AccessContext/analysis_id."
            )
        if (
            record.owner_id != access.owner_id
            or record.scan_id != access.scan_id
            or record.analysis_id != expected_analysis_id
        ):
            raise CrossTenantViolationError(
                "REVIEW_RECORD_SCOPE_MISMATCH: HumanReviewDecisionRecord scope does not match analysis."
            )

        # 2. Exact claim_id binding
        if record.claim_id != claim.claim_id or record.claim_id != trace.claim_id:
            raise ContractViolationError(
                f"REVIEW_CLAIM_ID_MISMATCH: Decision for {record.claim_id!r} cannot apply to {claim.claim_id!r}."
            )

        # 3. Exact cryptographic claim_content_hash binding (invalidates if claim content changed!)
        actual_hash = compute_claim_content_hash(claim)
        if not hmac.compare_digest(record.claim_content_hash, actual_hash):
            raise ContractViolationError(
                "CLAIM_CONTENT_HASH_MISMATCH: Claim content was modified after human review; review decision invalidated."
            )

        # 4. Exact evidence context digest binding
        if not hmac.compare_digest(record.evidence_context_digest, expected_evidence_context_digest):
            raise ContractViolationError(
                "EVIDENCE_CONTEXT_MISMATCH: Evidence context changed; prior human review decision cannot be reused."
            )

        # 4b. Knowledge versions & validation policy version binding (Phase 10 Closure Section 10)
        if record.validation_policy_version != expected_validation_policy_version:
            raise ContractViolationError(
                "VALIDATION_POLICY_VERSION_MISMATCH: Validation policy changed after human review; decision invalidated."
            )
        if expected_versions is not None:
            if (
                record.versions.project_kb_version != expected_versions.project_kb_version
                or record.versions.security_kb_version != expected_versions.security_kb_version
                or record.versions.policy_version != expected_versions.policy_version
            ):
                raise ContractViolationError(
                    "KNOWLEDGE_OR_POLICY_VERSION_MISMATCH: PKB/SKB/Policy version changed after human review; decision invalidated."
                )
        if expected_knowledge_versions_digest is not None:
            if record.knowledge_versions_digest is None or not hmac.compare_digest(
                record.knowledge_versions_digest, expected_knowledge_versions_digest
            ):
                raise ContractViolationError(
                    "KNOWLEDGE_VERSIONS_DIGEST_MISMATCH: Knowledge version digest changed or missing; review invalidated."
                )

        # 5. Forbid overriding REJECTED claims or non-overridable isolation/secret/fact-contradiction violations!
        if claim.claim_validation_status == ValidationDecision.REJECTED:
            raise ContractViolationError(
                "REVIEW_CANNOT_OVERRIDE_REJECTED_CLAIM: Human review cannot override a REJECTED claim "
                "(only REVIEW_REQUIRED claims are eligible for human resolution)."
            )
        for issue in trace.issues:
            if (
                issue.gate_id in NON_OVERRIDABLE_REVIEW_GATES
                or issue.violation_code in NON_REPAIRABLE_VIOLATION_CODES
                or issue.severity == "blocking_reject"
            ):
                raise ContractViolationError(
                    f"REVIEW_CANNOT_OVERRIDE_CRITICAL_VIOLATION: Violation {issue.violation_code!r} "
                    f"from {issue.gate_id} cannot be overridden by human review."
                )

    @classmethod
    def apply_review_decision(
        cls,
        *,
        record: HumanReviewDecisionRecord,
        claim: SecurityClaim,
        trace: ClaimValidationTrace,
        access: AccessContext,
        expected_analysis_id: str,
        expected_evidence_context_digest: str,
        expected_versions: Optional[VersionManifest] = None,
        expected_knowledge_versions_digest: Optional[str] = None,
        expected_validation_policy_version: str = VALIDATION_POLICY_VERSION,
    ) -> Tuple[SecurityClaim, ClaimValidationTrace]:
        """Applies a verified `HumanReviewDecisionRecord` to a `REVIEW_REQUIRED` claim."""
        cls.verify_review_decision(
            record=record,
            claim=claim,
            trace=trace,
            access=access,
            expected_analysis_id=expected_analysis_id,
            expected_evidence_context_digest=expected_evidence_context_digest,
            expected_versions=expected_versions,
            expected_knowledge_versions_digest=expected_knowledge_versions_digest,
            expected_validation_policy_version=expected_validation_policy_version,
        )

        if record.review_decision == "approved_after_review":
            has_warnings = any(i.severity == "non_blocking_warning" for i in trace.issues)
            new_decision = (
                ValidationDecision.ACCEPTED_WITH_WARNINGS if has_warnings else ValidationDecision.ACCEPTED
            )
            new_publishable = True
            new_review_state = "approved"
        elif record.review_decision == "rejected_after_review":
            new_decision = ValidationDecision.REJECTED
            new_publishable = False
            new_review_state = "rejected"
        else:
            new_decision = ValidationDecision.REVIEW_REQUIRED
            new_publishable = False
            new_review_state = "pending"

        updated_claim = claim.model_copy(
            update={
                "claim_validation_status": new_decision,
                "claim_publishable": new_publishable,
            }
        )
        updated_trace = trace.model_copy(
            update={
                "decision": new_decision,
                "claim_publishable": new_publishable,
                "human_review_state": new_review_state,
            }
        )
        return updated_claim, updated_trace
