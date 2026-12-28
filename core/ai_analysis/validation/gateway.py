"""
Central Anti-Hallucination & Validation Gateway (Phase 10 — Sections 23, 28, 30, 31, 32, 33).

Implements Phase 9's `ValidationGatewayProtocol` and orchestrates the full independent
multi-level validation pipeline:
    ValidationHandoffBundle
      -> ValidationContextBuilder (integrity, tenant/scan isolation, manifest & policy verification)
      -> RelationalAttributionIndex (13-domain deterministic attribution index)
      -> VG-01 .. VG-15 (independent gates; immediate halt on critical security/tenant/secret breach)
      -> ClaimAcceptancePolicy (Section 11.1 decisions + canonical CLM-* ID minting)
      -> BoundedRepairController (optional, max 2 attempts, 0 attempts for critical security breaches)
      -> AnalyticalObligationEvaluator + CoverageManifest (Strict Fail-Closed coverage)
      -> Synthesis Readiness & Final Synthesis Validation (re-validating synthesis through VG-01..VG-15!)
      -> ExecutionMetadata + AnalysisOutput + compute_content_hash + HMAC ValidationBindingProof
      -> PublicationEligibilityEvaluator (separating logical eligibility from operational production block)

ZERO PostgreSQL, Redis, Celery, FastAPI, Gemini HTTP/SDK, or local LLM dependencies!
"""

from __future__ import annotations

import hmac
from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional, Sequence, Set, Tuple

from core.ai_analysis.contracts.claims import AIAnalysisPayload, DraftSecurityClaim, SecurityClaim
from core.ai_analysis.contracts.lifecycle import (
    AnalysisOutput,
    CoverageDetails,
    ExecutionMetadata,
    PUBLISHABLE_COVERAGE_STATUSES,
    PUBLISHABLE_VALIDATION_DECISIONS,
)
from core.ai_analysis.contracts.validation import ValidationIssue, ValidationReport
from core.ai_analysis.coverage import CoverageManifest, SYNTHESIS_UNIT_ID
from core.ai_analysis.engine.contracts import (
    BatchExecutionState,
    CollectedDraftClaimRecord,
    SynthesisReadinessAssessment,
    ValidationHandoffBundle,
)
from core.ai_analysis.engine.planner import SynthesisPlanner
from core.ai_analysis.enums import (
    AnalysisUnitType,
    CoverageStatus,
    ExecutionStatus,
    UncertaintyLevel,
    ValidationDecision,
)
from core.ai_analysis.exceptions import ContractViolationError, CrossTenantViolationError
from core.ai_analysis.knowledge import (
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.privacy.pseudonymization import PseudonymizationMap
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.providers.base import ResponseProvenance
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import compute_content_hash, sha256_canonical
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from core.ai_analysis.validation.claim_policy import (
    AnalyticalObligationEvaluator,
    ClaimAcceptancePolicy,
    ClaimIdGenerator,
)
from core.ai_analysis.validation.contracts import (
    ClaimValidationTrace,
    EvidenceSupportLevel,
    GateEvaluationStatus,
    GateExecutionRecord,
    HumanReviewDecisionRecord,
    MAX_REPAIR_ATTEMPTS,
    ObligationCoverageResult,
    RepairSessionRecord,
    TrustedValidationOutcome,
    VALIDATION_POLICY_VERSION,
    _GATEWAY_ISSUANCE_SENTINEL,
    _mint_validation_binding_proof,
    verify_validation_binding_proof,
    compute_claim_content_hash,
)
from core.ai_analysis.validation.gates import (
    DraftClaimEvaluationItem,
    ValidationGateInput,
    ValidationGate,
    build_default_validation_gates,
)
from core.ai_analysis.validation.publication import PublicationEligibilityEvaluator
from core.ai_analysis.validation.relational_index import RelationalAttributionIndex
from core.ai_analysis.validation.repair import (
    BoundedRepairController,
    RepairExecutorCallback,
    find_unanalyzed_finding_subjects,
)
from core.ai_analysis.validation.review import HumanReviewController
from core.ai_analysis.validation.validation_context import ValidationContext, ValidationContextBuilder


class ValidationGateway:
    """
    Central Phase 10 Anti-Hallucination & Validation Gateway.
    Conforms directly to Phase 9 `ValidationGatewayProtocol`.
    """

    def __init__(
        self,
        *,
        gates: Optional[Tuple[ValidationGate, ...]] = None,
        context_builder: Optional[ValidationContextBuilder] = None,
        obligation_evaluator: Optional[AnalyticalObligationEvaluator] = None,
        repair_controller: Optional[BoundedRepairController] = None,
        publication_evaluator: Optional[PublicationEligibilityEvaluator] = None,
        synthesis_planner: Optional[SynthesisPlanner] = None,
    ) -> None:
        self._gates: Tuple[ValidationGate, ...] = gates if gates is not None else build_default_validation_gates()
        self._ctx_builder = context_builder if context_builder is not None else ValidationContextBuilder()
        self._obligation_eval = obligation_evaluator if obligation_evaluator is not None else AnalyticalObligationEvaluator()
        self._repair_ctrl = repair_controller if repair_controller is not None else BoundedRepairController()
        self._pub_eval = publication_evaluator if publication_evaluator is not None else PublicationEligibilityEvaluator()
        self._synth_planner = synthesis_planner if synthesis_planner is not None else SynthesisPlanner()

    # ------------------------------------------------------------------
    # ValidationGatewayProtocol Entrypoint (Phase 9 compatible!)
    # ------------------------------------------------------------------

    def validate_handoff(
        self,
        bundle: ValidationHandoffBundle,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
    ) -> AnalysisOutput:
        """Conforms strictly to Phase 9 `ValidationGatewayProtocol.validate_handoff(...)`."""
        outcome = self.validate_handoff_detailed(
            bundle,
            snapshot=snapshot,
            access=access,
        )
        return outcome.analysis_output

    # ------------------------------------------------------------------
    # Full Phase 10 Detailed Validation Pipeline
    # ------------------------------------------------------------------

    def validate_handoff_detailed(
        self,
        bundle: ValidationHandoffBundle,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
        usage_policy: Optional[KnowledgeUsagePolicy] = None,
        pkb_registry: Optional[ProjectKnowledgeRegistry] = None,
        skb_registry: Optional[SecurityKnowledgeRegistry] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        require_pseudonymization_map: bool = False,
        extra_forbidden_raw_values: Tuple[str, ...] = (),
        raw_batch_json_texts: Optional[Dict[str, str]] = None,
        repair_callback: Optional[RepairExecutorCallback] = None,
        require_finding_remediation_or_impact: bool = False,
        allow_logical_publishable_in_isolated_test: bool = False,
        allow_live_runtime_publication: bool = False,
        validated_at: Optional[datetime] = None,
    ) -> TrustedValidationOutcome:
        ts = validated_at if validated_at is not None else datetime.now(timezone.utc)

        # 1. Build & verify trusted ValidationContext (raises on snapshot tampering / cross-tenant / policy violation)
        ctx = self._ctx_builder.build(
            bundle=bundle,
            snapshot=snapshot,
            access=access,
            execution_environment=execution_environment,
            usage_policy=usage_policy,
            pkb_registry=pkb_registry,
            skb_registry=skb_registry,
            pseudonymization_map=pseudonymization_map,
            require_pseudonymization_map=require_pseudonymization_map,
            extra_forbidden_raw_values=extra_forbidden_raw_values,
        )

        # 2. Build 13-domain deterministic RelationalAttributionIndex
        index = RelationalAttributionIndex(ctx)

        # 3. Assign deterministic canonical claim_ids (`CLM-B001-0001`, ...) — NEVER trust draft_claim_key!
        id_gen = ClaimIdGenerator()
        initial_items: List[DraftClaimEvaluationItem] = []
        for dc in bundle.draft_claims:
            cid = id_gen.next_id(batch_index=dc.batch_index, scope_prefix="B")
            initial_items.append(DraftClaimEvaluationItem(claim_id=cid, record=dc))

        # 4. Run all 15 Validation Gates (VG-01..VG-15)
        gate_records, all_issues, support_levels = self._run_gates(
            ctx=ctx,
            index=index,
            claim_items=tuple(initial_items),
            raw_batch_json_texts=raw_batch_json_texts or {},
            is_synthesis_pass=False,
        )

        # 5. Optional Bounded Repair Loop (strict max 2 attempts per failing batch; 0 attempts on critical security violations!)
        active_items: List[DraftClaimEvaluationItem] = list(initial_items)
        repair_sessions: List[RepairSessionRecord] = []
        if repair_callback is not None:
            items_by_batch: Dict[str, List[DraftClaimEvaluationItem]] = {}
            for it in initial_items:
                items_by_batch.setdefault(it.record.batch_id, []).append(it)

            issues_by_claim: Dict[str, List[ValidationIssue]] = {}
            for iss in all_issues:
                if iss.claim_id:
                    issues_by_claim.setdefault(iss.claim_id, []).append(iss)

            rebuilt_items: List[DraftClaimEvaluationItem] = []
            any_repair_ran = False
            for bid, b_items in items_by_batch.items():
                b_claim_ids = {it.claim_id for it in b_items}
                b_issues = [iss for iss in all_issues if iss.claim_id in b_claim_ids or (iss.field_path and bid in iss.field_path)]
                omitted_subjects = find_unanalyzed_finding_subjects(ctx=ctx, batch_id=bid, items=b_items)
                if omitted_subjects:
                    b_issues.append(
                        ValidationIssue(
                            gate_id="VG-09",
                            violation_code="MISSING_ANALYTICAL_OBLIGATION",
                            severity="blocking_reject",
                            claim_id=None,
                            field_path=f"batches.{bid}.claims",
                            detail=f"Batch {bid} returned no analysis for {len(omitted_subjects)} required finding subject(s).",
                            repairable=True,
                        )
                    )
                has_reject = any(iss.severity == "blocking_reject" for iss in b_issues)
                if not has_reject:
                    rebuilt_items.extend(b_items)
                    continue

                def _revalidate_batch(candidate_items: Sequence[DraftClaimEvaluationItem]) -> Tuple[ValidationDecision, Tuple[ValidationIssue, ...]]:
                    _, cand_issues, _ = self._run_gates(
                        ctx=ctx,
                        index=index,
                        claim_items=tuple(candidate_items),
                        raw_batch_json_texts={},
                        is_synthesis_pass=False,
                    )
                    if any(i.severity == "blocking_reject" for i in cand_issues):
                        return ValidationDecision.REJECTED, cand_issues
                    if any(i.severity == "blocking_review" for i in cand_issues):
                        return ValidationDecision.REVIEW_REQUIRED, cand_issues
                    if any(i.severity == "non_blocking_warning" for i in cand_issues):
                        return ValidationDecision.ACCEPTED_WITH_WARNINGS, cand_issues
                    return ValidationDecision.ACCEPTED, cand_issues

                repaired_b_items, session = self._repair_ctrl.run_bounded_repair(
                    ctx=ctx,
                    batch_id=bid,
                    initial_items=b_items,
                    initial_issues=b_issues,
                    repair_callback=repair_callback,
                    revalidate_fn=_revalidate_batch,
                )
                repair_sessions.append(session)
                rebuilt_items.extend(repaired_b_items)
                any_repair_ran = True

            if any_repair_ran:
                active_items = rebuilt_items
                gate_records, all_issues, support_levels = self._run_gates(
                    ctx=ctx,
                    index=index,
                    claim_items=tuple(active_items),
                    raw_batch_json_texts={},
                    is_synthesis_pass=False,
                )

        max_repair_used = max((s.attempts_used for s in repair_sessions), default=0)

        # 6. Finalize SecurityClaims, Traces, Obligations, Coverage, ValidationReport, Output, Binding, & Publication
        return self._assemble_outcome(
            ctx=ctx,
            bundle=bundle,
            claim_items=tuple(active_items),
            gate_records=gate_records,
            all_issues=all_issues,
            support_levels=support_levels,
            repair_sessions=tuple(repair_sessions),
            repair_attempts_used=min(max_repair_used, MAX_REPAIR_ATTEMPTS),
            human_review_records=(),
            synthesis_validated=False,
            require_finding_remediation_or_impact=require_finding_remediation_or_impact,
            allow_logical_publishable_in_isolated_test=allow_logical_publishable_in_isolated_test,
            allow_live_runtime_publication=allow_live_runtime_publication,
            validated_at=ts,
        )

    # ------------------------------------------------------------------
    # Final Synthesis Validation (Section 31)
    # ------------------------------------------------------------------

    def validate_final_synthesis(
        self,
        *,
        batch_outcome: TrustedValidationOutcome,
        bundle: ValidationHandoffBundle,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        synthesis_draft_claims: Sequence[DraftSecurityClaim],
        synthesis_provenance: ResponseProvenance = "fake_provider",
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
        usage_policy: Optional[KnowledgeUsagePolicy] = None,
        pkb_registry: Optional[ProjectKnowledgeRegistry] = None,
        skb_registry: Optional[SecurityKnowledgeRegistry] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        allow_logical_publishable_in_isolated_test: bool = False,
        allow_live_runtime_publication: bool = False,
        validated_at: Optional[datetime] = None,
    ) -> Tuple[SynthesisReadinessAssessment, TrustedValidationOutcome]:
        """
        1) Verifies `SynthesisPlanner.evaluate_readiness(...)` using the HMAC-verified `ValidationBindingProof`
           from `batch_outcome` (rejecting forged/unlinked/incomplete/rejected batch outcomes!).
        2) Re-validates every synthesis draft claim through ALL 15 gates (`VG-01..VG-15`) against
           full `ComputedStatistics` & snapshot truth so a hallucinated synthesis is REJECTED even
           when all underlying batches passed!
        """
        ts = validated_at if validated_at is not None else datetime.now(timezone.utc)

        readiness = self._synth_planner.evaluate_readiness(
            batch_plan=bundle.batch_plan,
            batch_records=bundle.batch_records,
            validation_report=batch_outcome.validation_report,
            validation_binding=batch_outcome.binding_proof,
            expected_analysis_id=bundle.analysis_id,
            expected_owner_id=access.owner_id,
            expected_snapshot_digest=snapshot.snapshot_hash,
            expected_output_content_hash=batch_outcome.analysis_output.execution_metadata.content_hash,
            expected_execution_environment=execution_environment,
        )
        if not readiness.is_synthesis_allowed:
            return readiness, batch_outcome

        ctx = self._ctx_builder.build(
            bundle=bundle,
            snapshot=snapshot,
            access=access,
            execution_environment=execution_environment,
            usage_policy=usage_policy,
            pkb_registry=pkb_registry,
            skb_registry=skb_registry,
            pseudonymization_map=pseudonymization_map,
        )
        index = RelationalAttributionIndex(ctx)

        # Build existing accepted batch claim items + new synthesis claim items with unique CLM-SYNTH-* IDs
        id_gen = ClaimIdGenerator()
        synth_items: List[DraftClaimEvaluationItem] = []
        first_ctx_hash = ctx.context_hashes[0] if ctx.context_hashes else snapshot.snapshot_hash
        for s_draft in synthesis_draft_claims:
            cid = id_gen.next_id(batch_index=0, scope_prefix="SYNTH")
            wrapped = CollectedDraftClaimRecord(
                batch_id="batch_synthesis_0001",
                batch_index=len(bundle.batch_records),
                task_id="TASK-SYNTHESIS-001",
                task_type=AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS,
                request_id=f"SYNTH-{ctx.analysis_id}",
                context_content_hash=first_ctx_hash,
                provider_name=bundle.execution_metadata.provider_name,
                requested_model_id=bundle.execution_metadata.model_name,
                actual_model_id=bundle.execution_metadata.model_name,
                response_provenance=synthesis_provenance,
                claim=s_draft,
                validation_state="pending_semantic_validation",
                publishable=False,
            )
            synth_items.append(DraftClaimEvaluationItem(claim_id=cid, record=wrapped))

        # Validate synthesis claims through ALL 15 independent gates!
        synth_gate_records, synth_issues, synth_support = self._run_gates(
            ctx=ctx,
            index=index,
            claim_items=tuple(synth_items),
            raw_batch_json_texts={},
            is_synthesis_pass=True,
        )

        # Combine batch items (re-hydrated from existing outcome) + synthesis items
        combined_claims: List[SecurityClaim] = list(batch_outcome.analysis_output.claims)
        combined_traces: List[ClaimValidationTrace] = list(batch_outcome.claim_traces)
        combined_issues: List[ValidationIssue] = list(batch_outcome.validation_report.issues) + list(synth_issues)

        synth_uneval = any(g.evaluation_status == GateEvaluationStatus.NOT_EVALUATED for g in synth_gate_records)
        issues_by_claim: Dict[str, List[ValidationIssue]] = {}
        for iss in synth_issues:
            if iss.claim_id:
                issues_by_claim.setdefault(iss.claim_id, []).append(iss)

        synth_all_accepted = bool(synth_items) and not synth_uneval
        for s_item in synth_items:
            c_issues = issues_by_claim.get(s_item.claim_id, [])
            dec, c_pub = ClaimAcceptancePolicy.decide_for_claim(c_issues, mandatory_gate_unevaluated=synth_uneval)
            sec_claim = ClaimAcceptancePolicy.promote_draft_to_security_claim(
                claim_id=s_item.claim_id,
                draft=s_item.record.claim,
                decision=dec,
                claim_publishable=c_pub,
            )
            combined_claims.append(sec_claim)
            if dec not in PUBLISHABLE_VALIDATION_DECISIONS:
                synth_all_accepted = False
            combined_traces.append(
                ClaimValidationTrace(
                    claim_id=sec_claim.claim_id,
                    draft_claim_key=s_item.record.claim.draft_claim_key,
                    batch_id=s_item.record.batch_id,
                    batch_index=s_item.record.batch_index,
                    task_id=s_item.record.task_id,
                    task_type=s_item.record.task_type,
                    response_provenance=s_item.record.response_provenance,
                    claim_type=sec_claim.claim_type,
                    claim_content_hash=compute_claim_content_hash(sec_claim),
                    evidence_support_level=synth_support.get(sec_claim.claim_id, EvidenceSupportLevel.EXISTS_ONLY),
                    gate_statuses=tuple((g.gate_id, g.evaluation_status) for g in synth_gate_records),
                    issues=tuple(c_issues),
                    decision=dec,
                    claim_publishable=c_pub,
                    repair_attempts_used=0,
                    human_review_state="pending" if dec == ValidationDecision.REVIEW_REQUIRED else "not_required",
                    knowledge_versions=(ctx.versions.project_kb_version, ctx.versions.security_kb_version),
                )
            )

        if not synth_items:
            synth_all_accepted = False
            combined_issues.append(
                ValidationIssue(
                    gate_id="VG-09",
                    violation_code="EMPTY_SYNTHESIS_OUTPUT",
                    severity="blocking_reject",
                    claim_id=None,
                    field_path="synthesis.claims",
                    detail="Final synthesis produced zero claims; synthesis cannot be accepted.",
                    repairable=True,
                )
            )

        merged_outcome = self._rebuild_outcome_from_finalized_claims(
            ctx=ctx,
            bundle=bundle,
            finalized_claims=tuple(combined_claims),
            claim_traces=tuple(combined_traces),
            gate_records=synth_gate_records,
            all_issues=tuple(combined_issues),
            repair_sessions=batch_outcome.repair_sessions,
            repair_attempts_used=batch_outcome.validation_report.repair_attempts_used,
            human_review_records=batch_outcome.human_review_records,
            synthesis_validated=synth_all_accepted,
            require_finding_remediation_or_impact=False,
            allow_logical_publishable_in_isolated_test=allow_logical_publishable_in_isolated_test,
            allow_live_runtime_publication=allow_live_runtime_publication,
            validated_at=ts,
        )
        return readiness, merged_outcome

    # ------------------------------------------------------------------
    # Scoped Human Review Application (Section 27)
    # ------------------------------------------------------------------

    def apply_human_review_decisions(
        self,
        *,
        outcome: TrustedValidationOutcome,
        bundle: ValidationHandoffBundle,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        review_records: Sequence[HumanReviewDecisionRecord],
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
        allow_logical_publishable_in_isolated_test: bool = False,
        allow_live_runtime_publication: bool = False,
        validated_at: Optional[datetime] = None,
    ) -> TrustedValidationOutcome:
        """Applies verified, scoped `HumanReviewDecisionRecord`s to `REVIEW_REQUIRED` claims."""
        ts = validated_at if validated_at is not None else datetime.now(timezone.utc)
        ctx = self._ctx_builder.build(
            bundle=bundle,
            snapshot=snapshot,
            access=access,
            execution_environment=execution_environment,
        )
        evidence_ctx_digest = sha256_canonical(
            [e.model_dump(mode="json") for e in ctx.analysis_input.evidence_records]
        )
        kb_versions_digest = sha256_canonical(
            {
                "project_kb_version": ctx.versions.project_kb_version,
                "security_kb_version": ctx.versions.security_kb_version,
                "policy_version": ctx.versions.policy_version,
                "validation_policy_version": VALIDATION_POLICY_VERSION,
            }
        )

        claims_by_id = {c.claim_id: c for c in outcome.analysis_output.claims}
        traces_by_id = {t.claim_id: t for t in outcome.claim_traces}
        resolved_claim_ids: Set[str] = set()

        for rec in review_records:
            if rec.claim_id not in claims_by_id or rec.claim_id not in traces_by_id:
                raise ContractViolationError(
                    f"REVIEW_CLAIM_NOT_FOUND: Claim {rec.claim_id!r} does not exist in outcome."
                )
            updated_c, updated_t = HumanReviewController.apply_review_decision(
                record=rec,
                claim=claims_by_id[rec.claim_id],
                trace=traces_by_id[rec.claim_id],
                access=access,
                expected_analysis_id=ctx.analysis_id,
                expected_evidence_context_digest=evidence_ctx_digest,
                expected_versions=ctx.versions,
                expected_knowledge_versions_digest=(
                    kb_versions_digest if rec.knowledge_versions_digest is not None else None
                ),
                expected_validation_policy_version=VALIDATION_POLICY_VERSION,
            )
            claims_by_id[rec.claim_id] = updated_c
            traces_by_id[rec.claim_id] = updated_t
            if rec.review_decision == "approved_after_review":
                resolved_claim_ids.add(rec.claim_id)

        # Remove resolved `blocking_review` issues ONLY for claims explicitly approved by authorized human review
        remaining_issues: List[ValidationIssue] = []
        for iss in outcome.validation_report.issues:
            if iss.severity == "blocking_review" and iss.claim_id in resolved_claim_ids:
                continue
            remaining_issues.append(iss)
        # Add rejection issue if reviewer explicitly rejected a claim
        for rec in review_records:
            if rec.review_decision == "rejected_after_review":
                remaining_issues.append(
                    ValidationIssue(
                        gate_id="VG-13",
                        violation_code="HUMAN_REVIEW_REJECTED",
                        severity="blocking_reject",
                        claim_id=rec.claim_id,
                        field_path=f"{rec.claim_id}",
                        detail="Authorized human reviewer rejected claim during mandatory review.",
                        repairable=False,
                    )
                )

        ordered_claims = tuple(claims_by_id[c.claim_id] for c in outcome.analysis_output.claims)
        ordered_traces = tuple(traces_by_id[t.claim_id] for t in outcome.claim_traces)
        synth_was_done = outcome.analysis_output.coverage_details.synthesis_completed

        return self._rebuild_outcome_from_finalized_claims(
            ctx=ctx,
            bundle=bundle,
            finalized_claims=ordered_claims,
            claim_traces=ordered_traces,
            gate_records=outcome.gate_records,
            all_issues=tuple(remaining_issues),
            repair_sessions=outcome.repair_sessions,
            repair_attempts_used=outcome.validation_report.repair_attempts_used,
            human_review_records=outcome.human_review_records + tuple(review_records),
            synthesis_validated=synth_was_done,
            require_finding_remediation_or_impact=False,
            allow_logical_publishable_in_isolated_test=allow_logical_publishable_in_isolated_test,
            validated_at=ts,
        )

    # ------------------------------------------------------------------
    # Post-Validation Tamper / Replay Verification (Scenario 10 & 11)
    # ------------------------------------------------------------------

    @staticmethod
    def verify_validated_output_integrity(
        *,
        outcome: TrustedValidationOutcome,
        candidate_output: AnalysisOutput,
        expected_access: AccessContext,
        expected_snapshot: DeepImmutableSnapshot,
    ) -> Tuple[bool, Tuple[str, ...]]:
        """
        Verifies that `candidate_output` has NOT been modified after validation and matches
        the gateway's HMAC-authenticated `ValidationBindingProof` and `DeepImmutableSnapshot`.
        """
        reasons: List[str] = []
        actual_hash = compute_content_hash(candidate_output)
        if candidate_output.execution_metadata.content_hash is None:
            reasons.append("MISSING_CONTENT_HASH")
        elif not hmac.compare_digest(candidate_output.execution_metadata.content_hash, actual_hash):
            reasons.append("OUTPUT_CONTENT_HASH_TAMPERED")

        ok_proof, proof_reasons = verify_validation_binding_proof(
            outcome.binding_proof,
            validation_report=candidate_output.validation_report,
            expected_scan_id=expected_access.scan_id,
            expected_input_fingerprint=expected_snapshot.analysis_input.input_fingerprint,
            expected_batch_ids=outcome.binding_proof.evaluated_batch_ids,
            expected_analysis_id=expected_snapshot.analysis_input.analysis_id,
            expected_owner_id=expected_access.owner_id,
            expected_snapshot_digest=expected_snapshot.snapshot_hash,
            expected_output_content_hash=actual_hash,
        )
        if not ok_proof:
            reasons.extend(proof_reasons)
        return (len(reasons) == 0), tuple(reasons)

    # ------------------------------------------------------------------
    # Internal Gate Runner & Outcome Assembler
    # ------------------------------------------------------------------

    def _run_gates(
        self,
        *,
        ctx: ValidationContext,
        index: RelationalAttributionIndex,
        claim_items: Tuple[DraftClaimEvaluationItem, ...],
        raw_batch_json_texts: Dict[str, str],
        is_synthesis_pass: bool,
    ) -> Tuple[Tuple[GateExecutionRecord, ...], Tuple[ValidationIssue, ...], Dict[str, EvidenceSupportLevel]]:
        gate_input = ValidationGateInput(
            context=ctx,
            index=index,
            claim_items=claim_items,
            raw_batch_json_texts=raw_batch_json_texts,
            is_synthesis_pass=is_synthesis_pass,
        )
        records: List[GateExecutionRecord] = []
        issues: List[ValidationIssue] = []
        support_levels: Dict[str, EvidenceSupportLevel] = {}

        halted = False
        halt_reason = ""
        for gate in self._gates:
            if halted:
                not_eval_rec, _ = gate.build_record(
                    issues=(),
                    not_evaluated_reason=halt_reason,
                )
                records.append(not_eval_rec)
                continue

            out = gate.evaluate(gate_input)
            records.append(out.record)
            issues.extend(out.record.issues)
            support_levels.update(out.claim_support_levels)
            if out.halt_pipeline_immediately:
                halted = True
                halt_reason = f"HALTED_EARLY_BY_CRITICAL_SECURITY_VIOLATION_AT_{gate.gate_id}"

        return tuple(records), tuple(issues), support_levels

    def _assemble_outcome(
        self,
        *,
        ctx: ValidationContext,
        bundle: ValidationHandoffBundle,
        claim_items: Tuple[DraftClaimEvaluationItem, ...],
        gate_records: Tuple[GateExecutionRecord, ...],
        all_issues: Tuple[ValidationIssue, ...],
        support_levels: Dict[str, EvidenceSupportLevel],
        repair_sessions: Tuple[RepairSessionRecord, ...],
        repair_attempts_used: int,
        human_review_records: Tuple[HumanReviewDecisionRecord, ...],
        synthesis_validated: bool,
        require_finding_remediation_or_impact: bool,
        allow_logical_publishable_in_isolated_test: bool,
        validated_at: datetime,
        allow_live_runtime_publication: bool = False,
    ) -> TrustedValidationOutcome:
        mandatory_gate_unevaluated = any(
            g.evaluation_status == GateEvaluationStatus.NOT_EVALUATED for g in gate_records
        )
        issues_by_claim: Dict[str, List[ValidationIssue]] = {}
        for iss in all_issues:
            if iss.claim_id:
                issues_by_claim.setdefault(iss.claim_id, []).append(iss)

        finalized_claims: List[SecurityClaim] = []
        claim_traces: List[ClaimValidationTrace] = []
        for item in claim_items:
            c_issues = issues_by_claim.get(item.claim_id, [])
            dec, c_pub = ClaimAcceptancePolicy.decide_for_claim(
                c_issues,
                mandatory_gate_unevaluated=mandatory_gate_unevaluated,
            )
            sec_claim = ClaimAcceptancePolicy.promote_draft_to_security_claim(
                claim_id=item.claim_id,
                draft=item.record.claim,
                decision=dec,
                claim_publishable=c_pub,
            )
            finalized_claims.append(sec_claim)
            claim_traces.append(
                ClaimValidationTrace(
                    claim_id=sec_claim.claim_id,
                    draft_claim_key=item.record.claim.draft_claim_key,
                    batch_id=item.record.batch_id,
                    batch_index=item.record.batch_index,
                    task_id=item.record.task_id,
                    task_type=item.record.task_type,
                    response_provenance=item.record.response_provenance,
                    claim_type=sec_claim.claim_type,
                    claim_content_hash=compute_claim_content_hash(sec_claim),
                    evidence_support_level=support_levels.get(sec_claim.claim_id, EvidenceSupportLevel.EXISTS_ONLY),
                    gate_statuses=tuple((g.gate_id, g.evaluation_status) for g in gate_records),
                    issues=tuple(c_issues),
                    decision=dec,
                    claim_publishable=c_pub,
                    repair_attempts_used=repair_attempts_used,
                    human_review_state="pending" if dec == ValidationDecision.REVIEW_REQUIRED else "not_required",
                    knowledge_versions=(ctx.versions.project_kb_version, ctx.versions.security_kb_version),
                )
            )

        return self._rebuild_outcome_from_finalized_claims(
            ctx=ctx,
            bundle=bundle,
            finalized_claims=tuple(finalized_claims),
            claim_traces=tuple(claim_traces),
            gate_records=gate_records,
            all_issues=all_issues,
            repair_sessions=repair_sessions,
            repair_attempts_used=repair_attempts_used,
            human_review_records=human_review_records,
            synthesis_validated=synthesis_validated,
            require_finding_remediation_or_impact=require_finding_remediation_or_impact,
            allow_logical_publishable_in_isolated_test=allow_logical_publishable_in_isolated_test,
            allow_live_runtime_publication=allow_live_runtime_publication,
            validated_at=validated_at,
        )

    def _rebuild_outcome_from_finalized_claims(
        self,
        *,
        ctx: ValidationContext,
        bundle: ValidationHandoffBundle,
        finalized_claims: Tuple[SecurityClaim, ...],
        claim_traces: Tuple[ClaimValidationTrace, ...],
        gate_records: Tuple[GateExecutionRecord, ...],
        all_issues: Tuple[ValidationIssue, ...],
        repair_sessions: Tuple[RepairSessionRecord, ...],
        repair_attempts_used: int,
        human_review_records: Tuple[HumanReviewDecisionRecord, ...],
        synthesis_validated: bool,
        require_finding_remediation_or_impact: bool,
        allow_logical_publishable_in_isolated_test: bool,
        validated_at: datetime,
        allow_live_runtime_publication: bool = False,
    ) -> TrustedValidationOutcome:
        # 1. Evaluate analytical obligations
        obligations = self._obligation_eval.evaluate(
            ctx=ctx,
            finalized_claims=finalized_claims,
            require_finding_remediation_or_impact=require_finding_remediation_or_impact,
            synthesis_validated=synthesis_validated,
        )

        # 2. Compute authoritative CoverageDetails via Phase 3 CoverageManifest!
        cov = CoverageManifest.from_analysis_input(
            ctx.analysis_input,
            require_synthesis=True,
            batches_total=len(bundle.batch_plan.batches),
        )
        # Record batch outcomes
        for pb in bundle.batch_plan.batches:
            rec = ctx.batch_records_by_id.get(pb.batch_id)
            if rec is None:
                cov.record_batch_outcome(succeeded=False)
            elif rec.state in (
                BatchExecutionState.STRUCTURALLY_VALID,
                BatchExecutionState.PENDING_SEMANTIC_VALIDATION,
            ):
                cov.record_batch_outcome(succeeded=True)
            else:
                cov.record_batch_outcome(succeeded=False)

        accepted_claims = [
            c
            for c in finalized_claims
            if c.claim_validation_status in PUBLISHABLE_VALIDATION_DECISIONS
        ]
        rejected_claims = [
            c for c in finalized_claims if c.claim_validation_status == ValidationDecision.REJECTED
        ]
        review_claims = [
            c for c in finalized_claims if c.claim_validation_status == ValidationDecision.REVIEW_REQUIRED
        ]

        # Mark finding units
        for f in ctx.analysis_input.findings:
            f_acc = [c for c in accepted_claims if f.finding_alias in c.subject_refs]
            f_rej = [c for c in rejected_claims if f.finding_alias in c.subject_refs]
            f_ob = [o for o in obligations.obligations if o.subject_ref == f.finding_alias]
            ob_ok = all(o.satisfied for o in f_ob) if f_ob else bool(f_acc)
            if f_acc and ob_ok and not f_rej:
                is_insuff = all(c.uncertainty_level == UncertaintyLevel.INSUFFICIENT_EVIDENCE for c in f_acc)
                cov.record_unit_outcome(
                    AnalysisUnitType.FINDING_ANALYSIS,
                    f.finding_id,
                    "accepted",
                    insufficient_evidence=is_insuff,
                )
            elif f_rej:
                cov.record_unit_outcome(AnalysisUnitType.FINDING_ANALYSIS, f.finding_id, "rejected")

        # Mark asset units
        for a in ctx.analysis_input.assets:
            a_acc = [
                c
                for c in accepted_claims
                if (
                    a.asset_alias in c.subject_refs
                    or any(
                        f.asset_id == a.asset_id and f.finding_alias in c.subject_refs
                        for f in ctx.analysis_input.findings
                    )
                    or (not ctx.analysis_input.findings and "scan_scope" in c.subject_refs)
                )
            ]
            a_rej = [c for c in rejected_claims if a.asset_alias in c.subject_refs]
            if a_acc and not a_rej:
                cov.record_unit_outcome(AnalysisUnitType.ASSET_ANALYSIS, a.asset_id, "accepted")
            elif a_rej:
                cov.record_unit_outcome(AnalysisUnitType.ASSET_ANALYSIS, a.asset_id, "rejected")

        # Mark scan stage units (only when batches succeeded and scan coverage is valid)
        if ctx.handoff_status == "pending_semantic_validation" and accepted_claims:
            for t in ctx.analysis_input.tool_executions:
                cov.record_unit_outcome(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, t.tool_name, "accepted")

        # Mark synthesis unit ONLY when synthesis was genuinely validated!
        if synthesis_validated:
            cov.record_unit_outcome(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID, "accepted")

        coverage_details: CoverageDetails = cov.evaluate()

        # 3. Compute overall ValidationDecision & ValidationReport (system-computed, never model-computed!)
        issues_list = list(all_issues)
        if not obligations.all_obligations_satisfied:
            issues_list.append(
                ValidationIssue(
                    gate_id="VG-09",
                    violation_code="MISSING_ANALYTICAL_OBLIGATION",
                    severity="blocking_reject",
                    claim_id=None,
                    field_path="coverage.obligations",
                    detail=(
                        f"{obligations.unsatisfied_obligations_count} required analytical obligation(s) "
                        f"unsatisfied: {obligations.missing_obligation_ids[:5]}"
                    ),
                    repairable=True,
                )
            )
        if ctx.handoff_status != "pending_semantic_validation":
            issues_list.append(
                ValidationIssue(
                    gate_id="VG-01",
                    violation_code=f"HANDOFF_STATUS_{ctx.handoff_status.upper()}",
                    severity="blocking_reject",
                    claim_id=None,
                    field_path="handoff.status",
                    detail=f"Validation handoff arrived in non-ready state {ctx.handoff_status!r}.",
                    repairable=False,
                )
            )

        rejected_ids = tuple(c.claim_id for c in rejected_claims)
        review_ids = tuple(c.claim_id for c in review_claims)
        blocking_count = sum(1 for i in issues_list if i.severity in ("blocking_reject", "blocking_review"))
        warning_count = sum(1 for i in issues_list if i.severity == "non_blocking_warning")
        has_reject_issue = any(i.severity == "blocking_reject" for i in issues_list) or bool(rejected_ids)
        has_review_issue = any(i.severity == "blocking_review" for i in issues_list) or bool(review_ids)

        if has_reject_issue:
            overall_decision = ValidationDecision.REJECTED
        elif has_review_issue:
            overall_decision = ValidationDecision.REVIEW_REQUIRED
        elif warning_count > 0:
            overall_decision = ValidationDecision.ACCEPTED_WITH_WARNINGS
        else:
            overall_decision = ValidationDecision.ACCEPTED

        executed_gate_ids = tuple(
            g.gate_id for g in gate_records if g.evaluation_status != GateEvaluationStatus.NOT_EVALUATED
        )
        validation_report = ValidationReport(
            overall_decision=overall_decision,
            gates_executed=executed_gate_ids,
            repair_attempts_used=min(repair_attempts_used, MAX_REPAIR_ATTEMPTS),
            blocking_issue_count=blocking_count,
            warning_issue_count=warning_count,
            review_required_claim_ids=review_ids,
            rejected_claim_ids=rejected_ids,
            issues=tuple(issues_list),
        )

        # 4. Determine ExecutionStatus respecting 4-axis lifecycle invariants (`review_required` stays in validation axis!)
        if ctx.handoff_status == "execution_cancelled":
            exec_status = ExecutionStatus.CANCELLED
        elif ctx.handoff_status in ("execution_failed", "blocked_by_policy"):
            exec_status = ExecutionStatus.FAILED
        elif overall_decision == ValidationDecision.REJECTED:
            exec_status = ExecutionStatus.REJECTED
        elif overall_decision == ValidationDecision.REVIEW_REQUIRED:
            # Remains VALIDATING (never COMPLETED!) while mandatory human review is pending
            exec_status = ExecutionStatus.VALIDATING
        elif coverage_details.coverage_status in PUBLISHABLE_COVERAGE_STATUSES and obligations.all_obligations_satisfied:
            exec_status = ExecutionStatus.COMPLETED
        else:
            # Validated batch claims accepted, awaiting synthesis / remaining coverage
            exec_status = ExecutionStatus.VALIDATING

        # 5. Evaluate Publication Eligibility (separating logical vs operational production block!)
        pub_assessment = self._pub_eval.evaluate(
            ctx=ctx,
            validation_report=validation_report,
            gate_records=gate_records,
            coverage_details=coverage_details,
            obligation_coverage=obligations,
            execution_status=exec_status,
            synthesis_validated=synthesis_validated,
            allow_logical_publishable_in_isolated_test=allow_logical_publishable_in_isolated_test,
            allow_live_runtime_publication=allow_live_runtime_publication,
            assessed_at=validated_at,
        )

        # 6. Build canonical ExecutionMetadata + AnalysisOutput with exact computed SHA-256 `content_hash`
        base_meta = bundle.execution_metadata
        completed_ts = validated_at if exec_status == ExecutionStatus.COMPLETED else None
        prelim_meta = ExecutionMetadata(
            analysis_id=base_meta.analysis_id,
            scan_id=base_meta.scan_id,
            provider_name=base_meta.provider_name,
            model_name=base_meta.model_name,
            versions=base_meta.versions,
            input_fingerprint=base_meta.input_fingerprint,
            content_hash=None,
            status=exec_status,
            validation_status=overall_decision,
            coverage_status=coverage_details.coverage_status,
            publishable=False,
            created_at=base_meta.created_at,
            started_at=base_meta.started_at,
            completed_at=completed_ts,
        )
        prelim_output = AnalysisOutput(
            execution_metadata=prelim_meta,
            coverage_details=coverage_details,
            validation_report=validation_report,
            claims=finalized_claims,
            uncertainties_summary=bundle.uncertainties_summary[:25],
            missing_information=bundle.missing_information[:25],
            analysis_limitations=bundle.analysis_limitations[:25],
        )
        actual_content_hash = compute_content_hash(prelim_output)
        final_meta = ExecutionMetadata(
            analysis_id=base_meta.analysis_id,
            scan_id=base_meta.scan_id,
            provider_name=base_meta.provider_name,
            model_name=base_meta.model_name,
            versions=base_meta.versions,
            input_fingerprint=base_meta.input_fingerprint,
            content_hash=actual_content_hash,
            status=exec_status,
            validation_status=overall_decision,
            coverage_status=coverage_details.coverage_status,
            publishable=pub_assessment.effective_publishable_flag,
            created_at=base_meta.created_at,
            started_at=base_meta.started_at,
            completed_at=completed_ts,
        )
        final_output = AnalysisOutput(
            execution_metadata=final_meta,
            coverage_details=coverage_details,
            validation_report=validation_report,
            claims=finalized_claims,
            uncertainties_summary=bundle.uncertainties_summary[:25],
            missing_information=bundle.missing_information[:25],
            analysis_limitations=bundle.analysis_limitations[:25],
        )

        # 7. Mint gateway-authenticated HMAC ValidationBindingProof (strictly internal via _GATEWAY_ISSUANCE_SENTINEL!)
        evaluated_batch_ids = tuple(b.batch_id for b in bundle.batch_records)
        draft_claims_digest = sha256_canonical(
            [dc.claim.model_dump(mode="json") for dc in bundle.draft_claims]
        )
        finalized_claims_digest = sha256_canonical(
            [c.model_dump(mode="json") for c in finalized_claims]
        )
        gate_versions = tuple((g.gate_id, g.gate_version) for g in gate_records)
        validation_id = f"VAL-{ctx.analysis_id}-{actual_content_hash[:12]}"
        binding_proof = _mint_validation_binding_proof(
            _issuer_sentinel=_GATEWAY_ISSUANCE_SENTINEL,
            validation_id=validation_id,
            analysis_id=ctx.analysis_id,
            owner_id=ctx.owner_id,
            scan_id=ctx.scan_id,
            input_fingerprint=ctx.input_fingerprint,
            snapshot_digest=ctx.snapshot_digest,
            context_hashes=ctx.context_hashes,
            evaluated_batch_ids=evaluated_batch_ids,
            draft_claims_digest=draft_claims_digest,
            finalized_claims_digest=finalized_claims_digest,
            validated_output_content_hash=actual_content_hash,
            validation_report=validation_report,
            gate_versions=gate_versions,
            execution_environment=ctx.execution_environment,
            provider_provenance_summary=ctx.provider_provenance_summary,
            validation_policy_version=VALIDATION_POLICY_VERSION,
            contains_fake_provider_output=ctx.contains_fake_provider_output,
            issued_at=validated_at,
        )

        return TrustedValidationOutcome(
            validation_id=validation_id,
            analysis_id=ctx.analysis_id,
            owner_id=ctx.owner_id,
            scan_id=ctx.scan_id,
            input_fingerprint=ctx.input_fingerprint,
            snapshot_digest=ctx.snapshot_digest,
            context_hashes=ctx.context_hashes,
            analysis_output=final_output,
            validation_report=validation_report,
            gate_records=gate_records,
            claim_traces=claim_traces,
            obligation_coverage=obligations,
            repair_sessions=repair_sessions,
            human_review_records=human_review_records,
            binding_proof=binding_proof,
            publication_eligibility=pub_assessment,
            contains_fake_provider_output=ctx.contains_fake_provider_output,
            validated_at=validated_at,
        )
