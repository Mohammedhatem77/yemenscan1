"""
Bounded Repair Planner & Controller (Phase 10 — Section 26).

Design guarantees:
- Strict maximum of `MAX_REPAIR_ATTEMPTS = 2` attempts per scope; counter is NON-RESETTABLE.
- Immediately blocks AI repair (`0` attempts) for ANY critical security/privacy/isolation violation
  (`CROSS_TENANT_LEAK`, `SECRET_OR_RAW_TARGET_LEAK`, `PSEUDONYMIZATION_MAP_LEAK`, `UNSAFE_HTML_OUTPUT`,
  `UNSAFE_EXECUTABLE_COMMAND`, `UNAUTHORIZED_SCOPE_ACCESS`, etc.) — NEVER sends secrets or foreign
  tenant data to an AI model for repair!
- Builds safe, secret-free `RepairRequestContract`s listing only safe violation codes, authorized
  references, and explicit prohibitions against fabricating facts or dropping required units.
- Treats EVERY repaired output as untrusted, re-running ALL 15 gates (`VG-01..VG-15`) and detecting
  both newly introduced violations AND dropped required subjects/claims!
- Uses Fake Provider / mock callback ONLY in Phase 10 (ZERO live Gemini API calls).
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

from core.ai_analysis.contracts.claims import DraftSecurityClaim
from core.ai_analysis.contracts.validation import ValidationIssue
from core.ai_analysis.engine.contracts import CollectedDraftClaimRecord
from core.ai_analysis.enums import ValidationDecision
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.validation.contracts import (
    DEFAULT_MAX_ANALYSIS_REPAIR_ATTEMPTS,
    MAX_REPAIR_ATTEMPTS,
    NON_REPAIRABLE_VIOLATION_CODES,
    RepairAttemptRecord,
    RepairRequestContract,
    RepairSessionRecord,
    RepairViolationItem,
)
from core.ai_analysis.validation.gates.base import DraftClaimEvaluationItem
from core.ai_analysis.validation.validation_context import ValidationContext

# Callable taking a safe `RepairRequestContract` and returning candidate repaired `DraftSecurityClaim`s
RepairExecutorCallback = Callable[[RepairRequestContract], Tuple[DraftSecurityClaim, ...]]


class RepairPlanner:
    """Determines repair eligibility and builds secret-free `RepairRequestContract` objects."""

    @staticmethod
    def check_repair_eligibility(issues: Sequence[ValidationIssue]) -> Tuple[bool, Optional[str]]:
        """
        Returns `(True, None)` ONLY if repairable blocking_reject issues exist AND ZERO non-repairable
        critical security/isolation/privacy violations exist.
        """
        blocking_rejects = [i for i in issues if i.severity == "blocking_reject"]
        if not blocking_rejects:
            return False, "NO_REPAIRABLE_BLOCKING_REJECT_ISSUES"

        for issue in blocking_rejects:
            if (not issue.repairable) or (issue.violation_code in NON_REPAIRABLE_VIOLATION_CODES):
                return False, f"NON_REPAIRABLE_SECURITY_VIOLATION:{issue.violation_code}"
        return True, None

    @staticmethod
    def build_repair_request(
        *,
        ctx: ValidationContext,
        batch_id: str,
        attempt_number: int,
        affected_items: Sequence[DraftClaimEvaluationItem],
        issues: Sequence[ValidationIssue],
        global_repair_budget_remaining: int = DEFAULT_MAX_ANALYSIS_REPAIR_ATTEMPTS,
    ) -> RepairRequestContract:
        if attempt_number < 1 or attempt_number > MAX_REPAIRABLE_ATTEMPTS_GUARD():
            raise ValueError(f"Repair attempt_number={attempt_number} exceeds strict maximum {MAX_REPAIR_ATTEMPTS}.")

        vis = ctx.batch_visibility.get(batch_id)
        item_by_id = {it.claim_id: it for it in affected_items}
        repair_violations: List[RepairViolationItem] = []
        affected_ids: List[str] = []

        missing_subjects = find_unanalyzed_finding_subjects(ctx=ctx, batch_id=batch_id, items=affected_items)
        for issue in issues:
            if issue.severity != "blocking_reject":
                continue
            if issue.claim_id and issue.claim_id not in affected_ids:
                affected_ids.append(issue.claim_id)
            subj_refs = item_by_id[issue.claim_id].record.claim.subject_refs if issue.claim_id in item_by_id else ()
            if issue.claim_id is None and issue.violation_code == "MISSING_ANALYTICAL_OBLIGATION":
                subj_refs = missing_subjects
            safe_detail = (issue.detail or "").strip()
            detail_suffix = f" ({safe_detail[:180]})" if safe_detail else ""
            repair_violations.append(
                RepairViolationItem(
                    gate_id=issue.gate_id,
                    violation_code=issue.violation_code,
                    claim_id=issue.claim_id,
                    subject_refs=subj_refs,
                    correction_instruction=(
                        f"Resolve {issue.violation_code} from {issue.gate_id}{detail_suffix} strictly using only authorized "
                        "references and observed facts; do not fabricate data or drop required subjects."
                    ),
                )
            )

        if not affected_ids:
            if missing_subjects:
                # Scope repair strictly to omitted subjects; never re-send already-analyzed claims.
                affected_ids = [f"CLM-MISSING-{batch_id}"[:64]]
            else:
                affected_ids = [it.claim_id for it in affected_items] or ["CLM-BATCH-0001"]

        auth_subjects = tuple(sorted((vis.finding_aliases | vis.asset_aliases) if vis else ()))
        auth_evidence = tuple(sorted(vis.evidence_aliases if vis else ()))
        auth_erefs = tuple(sorted(vis.enrichment_ref_aliases if vis else ()))
        auth_kbs = tuple(sorted(vis.knowledge_ids if vis else ()))
        pb = next((b for b in ctx.batch_plan.batches if b.batch_id == batch_id), None)
        req_units = pb.owned_unit_keys if pb is not None else ()

        return RepairRequestContract(
            repair_request_id=f"RPR-{ctx.analysis_id}-{batch_id}-A{attempt_number}",
            analysis_id=ctx.analysis_id,
            batch_id=batch_id,
            attempt_number=attempt_number,
            affected_claim_ids=tuple(affected_ids),
            violations=tuple(repair_violations),
            authorized_subject_refs=auth_subjects,
            authorized_evidence_refs=auth_evidence,
            authorized_enrichment_refs=auth_erefs,
            authorized_knowledge_refs=auth_kbs,
            required_preserved_unit_keys=req_units,
            active_limitations=tuple(lim.limitation_code for lim in ctx.data_limitations),
            global_repair_budget_remaining=max(0, global_repair_budget_remaining),
        )


def MAX_REPAIRABLE_ATTEMPTS_GUARD() -> int:
    return MAX_REPAIR_ATTEMPTS


def find_unanalyzed_finding_subjects(
    *,
    ctx: ValidationContext,
    batch_id: str,
    items: Sequence[DraftClaimEvaluationItem],
) -> Tuple[str, ...]:
    """
    Returns finding aliases planned for `batch_id` that received NO claim at all from the model
    (silent omission). These are repairable analytical-obligation gaps: the targeted repair is
    scoped to exactly these subjects.
    """
    planned = next((b for b in ctx.batch_plan.batches if b.batch_id == batch_id), None)
    if (
        planned is None
        or planned.task_type != AnalysisTaskType.FINDING_ANALYSIS
        or not planned.finding_ids
    ):
        return ()
    owned_finding_ids = {
        k.split(":", 1)[1]
        for k in planned.owned_unit_keys
        if k.startswith("finding_analysis:")
    }
    if not owned_finding_ids or owned_finding_ids != set(planned.finding_ids):
        return ()
    alias_by_id = {f.finding_id: f.finding_alias for f in ctx.analysis_input.findings}
    covered = {s for it in items for s in it.record.claim.subject_refs}
    return tuple(
        sorted(
            alias
            for fid in planned.finding_ids
            if (alias := alias_by_id.get(fid)) is not None and alias not in covered
        )
    )


class RepairBudgetLedger:
    """
    Non-resettable analysis-scoped repair budget ledger (Phase 10 Closure Section 9).

    Guarantees:
    - Enforces BOTH per-scope cap (`MAX_REPAIR_ATTEMPTS = 2`) AND analysis-wide global cap
      (`max_analysis_attempts`, default 6).
    - Tracks attempts by `(analysis_id, input_fingerprint, batch_id)` AND by canonical
      `(analysis_id, input_fingerprint, subject_signature)` so renaming `batch_id` or `claim_id`
      for the same subject set CANNOT reset or bypass the 2-attempt cap!
    - Survives creating a new `BoundedRepairController(ledger=ledger)` instance.
    - Pure in-memory ledger in Phase 10; persisted to DB3 in Phase 11 (`repair_attempts_used`).
    """

    def __init__(self, *, max_analysis_attempts: int = DEFAULT_MAX_ANALYSIS_REPAIR_ATTEMPTS) -> None:
        if isinstance(max_analysis_attempts, bool) or max_analysis_attempts < 1 or max_analysis_attempts > 50:
            raise ValueError("max_analysis_attempts must be an integer between 1 and 50.")
        self._max_analysis_attempts: int = max_analysis_attempts
        self._attempts_by_batch: Dict[Tuple[str, str, str], int] = {}
        self._attempts_by_subjects: Dict[Tuple[str, str, Tuple[str, ...]], int] = {}
        self._attempts_by_analysis: Dict[Tuple[str, str], int] = {}

    @property
    def max_analysis_attempts(self) -> int:
        return self._max_analysis_attempts

    def get_batch_attempts(self, *, analysis_id: str, input_fingerprint: str, batch_id: str) -> int:
        return self._attempts_by_batch.get((analysis_id, input_fingerprint, batch_id), 0)

    def get_subject_attempts(
        self,
        *,
        analysis_id: str,
        input_fingerprint: str,
        subject_signature: Tuple[str, ...],
    ) -> int:
        return self._attempts_by_subjects.get((analysis_id, input_fingerprint, subject_signature), 0)

    def get_effective_attempts(
        self,
        *,
        analysis_id: str,
        input_fingerprint: str,
        batch_id: str,
        subject_signature: Tuple[str, ...],
    ) -> int:
        return max(
            self.get_batch_attempts(analysis_id=analysis_id, input_fingerprint=input_fingerprint, batch_id=batch_id),
            self.get_subject_attempts(
                analysis_id=analysis_id,
                input_fingerprint=input_fingerprint,
                subject_signature=subject_signature,
            ),
        )

    def get_analysis_total_attempts(self, *, analysis_id: str, input_fingerprint: str) -> int:
        return self._attempts_by_analysis.get((analysis_id, input_fingerprint), 0)

    def remaining_analysis_budget(self, *, analysis_id: str, input_fingerprint: str) -> int:
        used = self.get_analysis_total_attempts(analysis_id=analysis_id, input_fingerprint=input_fingerprint)
        return max(0, self._max_analysis_attempts - used)

    def try_consume_attempt(
        self,
        *,
        analysis_id: str,
        input_fingerprint: str,
        batch_id: str,
        subject_signature: Tuple[str, ...],
    ) -> Tuple[Optional[int], Optional[str]]:
        """
        Atomically checks per-batch, per-subject-signature, and analysis-wide caps.
        Returns `(attempt_number, None)` on success or `(None, block_reason)` if exhausted.
        """
        eff_used = self.get_effective_attempts(
            analysis_id=analysis_id,
            input_fingerprint=input_fingerprint,
            batch_id=batch_id,
            subject_signature=subject_signature,
        )
        if eff_used >= MAX_REPAIR_ATTEMPTS:
            return None, "REPAIR_ATTEMPT_LIMIT_EXCEEDED"

        total_used = self.get_analysis_total_attempts(analysis_id=analysis_id, input_fingerprint=input_fingerprint)
        if total_used >= self._max_analysis_attempts:
            return None, "ANALYSIS_GLOBAL_REPAIR_BUDGET_EXCEEDED"

        next_attempt = eff_used + 1
        self._attempts_by_batch[(analysis_id, input_fingerprint, batch_id)] = next_attempt
        if subject_signature:
            self._attempts_by_subjects[(analysis_id, input_fingerprint, subject_signature)] = next_attempt
        self._attempts_by_analysis[(analysis_id, input_fingerprint)] = total_used + 1
        return next_attempt, None


class BoundedRepairController:
    """
    Executes up to 2 strictly bounded, non-resettable repair attempts for a failing batch/subject-set,
    enforcing an analysis-wide global repair budget via `RepairBudgetLedger`, re-running the full
    15-gate evaluator after EVERY attempt, and blocking silent unit drops or provider retry amplification!
    """

    def __init__(self, *, ledger: Optional[RepairBudgetLedger] = None) -> None:
        self._ledger: RepairBudgetLedger = ledger if ledger is not None else RepairBudgetLedger()

    @property
    def ledger(self) -> RepairBudgetLedger:
        return self._ledger

    def get_attempts_used(
        self,
        *,
        analysis_id: str,
        batch_id: str,
        input_fingerprint: Optional[str] = None,
    ) -> int:
        if input_fingerprint is not None:
            return self._ledger.get_batch_attempts(
                analysis_id=analysis_id,
                input_fingerprint=input_fingerprint,
                batch_id=batch_id,
            )
        # Fallback sum across fingerprints for backward-compatible callers
        return max(
            (v for (aid, _fp, bid), v in self._ledger._attempts_by_batch.items() if aid == analysis_id and bid == batch_id),
            default=0,
        )

    def run_bounded_repair(
        self,
        *,
        ctx: ValidationContext,
        batch_id: str,
        initial_items: Sequence[DraftClaimEvaluationItem],
        initial_issues: Sequence[ValidationIssue],
        repair_callback: RepairExecutorCallback,
        revalidate_fn: Callable[
            [Sequence[DraftClaimEvaluationItem]],
            Tuple[ValidationDecision, Tuple[ValidationIssue, ...]],
        ],
    ) -> Tuple[Tuple[DraftClaimEvaluationItem, ...], RepairSessionRecord]:
        """
        Attempts up to `MAX_REPAIR_ATTEMPTS` (2) bounded repairs for `batch_id` / subject signature,
        strictly bounded by `RepairBudgetLedger` (never resettable across calls, controller
        re-instantiation with shared ledger, or batch_id/claim_id renaming).
        """
        required_subjects: Set[str] = {
            s for it in initial_items for s in it.record.claim.subject_refs
        }
        required_subjects |= set(find_unanalyzed_finding_subjects(ctx=ctx, batch_id=batch_id, items=initial_items))
        subject_sig = tuple(sorted(required_subjects))
        already_used = self._ledger.get_effective_attempts(
            analysis_id=ctx.analysis_id,
            input_fingerprint=ctx.input_fingerprint,
            batch_id=batch_id,
            subject_signature=subject_sig,
        )

        # 1. Check critical non-repairable security violations FIRST (0 AI repair attempts!)
        eligible, block_reason = RepairPlanner.check_repair_eligibility(initial_issues)
        if not eligible:
            return tuple(initial_items), RepairSessionRecord(
                batch_id=batch_id,
                attempts_used=already_used,
                repair_blocked_reason=block_reason,
                attempts=(),
                final_decision_after_repair=ValidationDecision.REJECTED,
            )

        if already_used >= MAX_REPAIR_ATTEMPTS:
            return tuple(initial_items), RepairSessionRecord(
                batch_id=batch_id,
                attempts_used=already_used,
                repair_blocked_reason="REPAIR_ATTEMPT_LIMIT_EXCEEDED",
                attempts=(),
                final_decision_after_repair=ValidationDecision.REJECTED,
            )

        if self._ledger.remaining_analysis_budget(
            analysis_id=ctx.analysis_id,
            input_fingerprint=ctx.input_fingerprint,
        ) <= 0:
            return tuple(initial_items), RepairSessionRecord(
                batch_id=batch_id,
                attempts_used=already_used,
                repair_blocked_reason="ANALYSIS_GLOBAL_REPAIR_BUDGET_EXCEEDED",
                attempts=(),
                final_decision_after_repair=ValidationDecision.REJECTED,
            )

        initial_template_rec = initial_items[0].record
        current_items: Tuple[DraftClaimEvaluationItem, ...] = tuple(initial_items)
        current_issues: Tuple[ValidationIssue, ...] = tuple(initial_issues)
        prior_codes: Set[str] = {i.violation_code for i in current_issues if i.severity == "blocking_reject"}
        attempts_log: List[RepairAttemptRecord] = []
        final_decision = ValidationDecision.REJECTED
        last_block_reason: Optional[str] = None

        while True:
            # Re-verify repair eligibility before every attempt (blocks if a previous repair introduced a secret/tenant leak!)
            still_eligible, mid_block = RepairPlanner.check_repair_eligibility(current_issues)
            if not still_eligible:
                return current_items, RepairSessionRecord(
                    batch_id=batch_id,
                    attempts_used=self._ledger.get_effective_attempts(
                        analysis_id=ctx.analysis_id,
                        input_fingerprint=ctx.input_fingerprint,
                        batch_id=batch_id,
                        subject_signature=subject_sig,
                    ),
                    repair_blocked_reason=mid_block,
                    attempts=tuple(attempts_log),
                    final_decision_after_repair=ValidationDecision.REJECTED,
                )

            next_attempt, budget_block = self._ledger.try_consume_attempt(
                analysis_id=ctx.analysis_id,
                input_fingerprint=ctx.input_fingerprint,
                batch_id=batch_id,
                subject_signature=subject_sig,
            )
            if next_attempt is None:
                if budget_block == "REPAIR_ATTEMPT_LIMIT_EXCEEDED" and attempts_log:
                    last_block_reason = "REPAIR_ATTEMPTS_EXHAUSTED"
                else:
                    last_block_reason = budget_block
                break

            rem_global = self._ledger.remaining_analysis_budget(
                analysis_id=ctx.analysis_id,
                input_fingerprint=ctx.input_fingerprint,
            )
            req = RepairPlanner.build_repair_request(
                ctx=ctx,
                batch_id=batch_id,
                attempt_number=next_attempt,
                affected_items=current_items if current_items else initial_items,
                issues=current_issues,
                global_repair_budget_remaining=rem_global,
            )
            repaired_drafts = repair_callback(req)

            # Rebuild CollectedDraftClaimRecord & DraftClaimEvaluationItem preserving batch provenance
            template_rec = current_items[0].record if current_items else initial_template_rec
            new_items: List[DraftClaimEvaluationItem] = []
            for idx_pos, draft in enumerate(repaired_drafts):
                cid = (
                    current_items[idx_pos].claim_id
                    if idx_pos < len(current_items)
                    else f"CLM-R{next_attempt}B{template_rec.batch_index:02d}-{idx_pos + 1:04d}"
                )
                wrapped = CollectedDraftClaimRecord(
                    batch_id=template_rec.batch_id,
                    batch_index=template_rec.batch_index,
                    task_id=template_rec.task_id,
                    task_type=template_rec.task_type,
                    request_id=req.repair_request_id,
                    context_content_hash=template_rec.context_content_hash,
                    provider_name=template_rec.provider_name,
                    requested_model_id=template_rec.requested_model_id,
                    actual_model_id=template_rec.actual_model_id,
                    response_provenance=template_rec.response_provenance,
                    claim=draft,
                    validation_state="pending_semantic_validation",
                    publishable=False,
                )
                new_items.append(DraftClaimEvaluationItem(claim_id=cid, record=wrapped))

            # Detect silent dropping of required subjects/claims!
            new_subjects = {s for it in new_items for s in it.record.claim.subject_refs}
            dropped_subjects = tuple(sorted(required_subjects - new_subjects))

            reval_decision, reval_issues = revalidate_fn(new_items)
            all_reval_issues = list(reval_issues)
            if dropped_subjects:
                all_reval_issues.append(
                    ValidationIssue(
                        gate_id="VG-09",
                        violation_code="DROPPED_REQUIRED_SUBJECT_IN_REPAIR",
                        severity="blocking_reject",
                        claim_id=None,
                        field_path=f"batches.{batch_id}.claims",
                        detail=f"Repair attempt {next_attempt} dropped required subject(s): {dropped_subjects}.",
                        repairable=True,
                    )
                )
                reval_decision = ValidationDecision.REJECTED

            rem_codes = tuple(sorted({i.violation_code for i in all_reval_issues if i.severity == "blocking_reject"}))
            new_codes = tuple(sorted(set(rem_codes) - prior_codes))
            succeeded = reval_decision in (
                ValidationDecision.ACCEPTED,
                ValidationDecision.ACCEPTED_WITH_WARNINGS,
            ) and not dropped_subjects

            attempts_log.append(
                RepairAttemptRecord(
                    attempt_number=next_attempt,
                    repair_request_id=req.repair_request_id,
                    revalidated_decision=reval_decision,
                    remaining_violation_codes=rem_codes,
                    new_violation_codes_introduced=new_codes,
                    dropped_required_subjects=dropped_subjects,
                    succeeded=succeeded,
                )
            )
            current_items = tuple(new_items)
            current_issues = tuple(all_reval_issues)
            prior_codes = set(rem_codes)
            final_decision = reval_decision

            if succeeded:
                break
            # Stop immediately if repair only left REVIEW_REQUIRED (needs human review, not AI retry)
            if reval_decision == ValidationDecision.REVIEW_REQUIRED:
                break

        used_final = self._ledger.get_effective_attempts(
            analysis_id=ctx.analysis_id,
            input_fingerprint=ctx.input_fingerprint,
            batch_id=batch_id,
            subject_signature=subject_sig,
        )
        exhausted_reason = last_block_reason
        if final_decision == ValidationDecision.REJECTED and exhausted_reason is None:
            if used_final >= MAX_REPAIR_ATTEMPTS:
                exhausted_reason = "REPAIR_ATTEMPTS_EXHAUSTED"

        return current_items, RepairSessionRecord(
            batch_id=batch_id,
            attempts_used=used_final,
            repair_blocked_reason=exhausted_reason,
            attempts=tuple(attempts_log),
            final_decision_after_repair=final_decision,
        )
