"""
Claim ID Minting, Claim Acceptance Policy, and Analytical Obligation Evaluator (Phase 10 — Sections 24, 25, 29, 30).

Design guarantees:
- Deterministically mints canonical system `claim_id`s (`CLM-<batch_tag>-<seq4>`) unique across all
  batches, repair attempts, and final synthesis (NEVER trusts model-generated `draft_claim_key`).
- Preserves draft claim text verbatim when constructing `SecurityClaim` (NEVER silently rewrites prose).
- Applies Section 11.1 Claim Acceptance & Publication Policy strictly without weighted numeric scores:
    - Any `blocking_reject` -> `REJECTED`, `claim_publishable=False`
    - Else any `blocking_review` -> `REVIEW_REQUIRED`, `claim_publishable=False`
    - Else any `non_blocking_warning` -> `ACCEPTED_WITH_WARNINGS`, `claim_publishable=True`
    - Else -> `ACCEPTED`, `claim_publishable=True`
- Verifies required analytical obligations across merged `FINDING_ANALYSIS`, `ASSET_EXPOSURE_ANALYSIS`,
  and `SCAN_COVERAGE_ASSESSMENT` tasks so returning 1 valid claim while omitting required findings,
  assets, or core obligations is caught and blocks `CoverageStatus.COMPLETE`.
"""

from __future__ import annotations

import re
from typing import Dict, List, Sequence, Set, Tuple

from core.ai_analysis.contracts.claims import DraftSecurityClaim, SecurityClaim
from core.ai_analysis.contracts.validation import ValidationIssue
from core.ai_analysis.coverage import make_unit_key
from core.ai_analysis.enums import (
    AnalysisUnitType,
    ClaimType,
    UncertaintyLevel,
    ValidationDecision,
)
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.validation.contracts import (
    AnalyticalObligation,
    ObligationCoverageResult,
    ObligationState,
)
from core.ai_analysis.validation.validation_context import ValidationContext

_CLEAN_TAG_RE = re.compile(r"[^A-Z0-9]+")


class ClaimIdGenerator:
    """Deterministic, collision-free canonical `claim_id` minter (`CLM-<tag>-<seq4>`)."""

    def __init__(self) -> None:
        self._counters: Dict[str, int] = {}
        self._issued: Set[str] = set()

    def next_id(self, *, batch_index: int, scope_prefix: str = "B") -> str:
        prefix = _CLEAN_TAG_RE.sub("", scope_prefix.upper()) or "B"
        tag = f"{prefix}{batch_index:03d}" if prefix == "B" else prefix
        seq = self._counters.get(tag, 0) + 1
        while True:
            candidate = f"CLM-{tag}-{seq:04d}"
            if candidate not in self._issued:
                self._counters[tag] = seq
                self._issued.add(candidate)
                return candidate
            seq += 1


class ClaimAcceptancePolicy:
    """
    Deterministic Section 11.1 Claim Acceptance & Publication Policy.
    Never uses numeric scores to override a blocking security, relational, or semantic violation.
    """

    @staticmethod
    def decide_for_claim(
        claim_issues: Sequence[ValidationIssue],
        *,
        mandatory_gate_unevaluated: bool = False,
    ) -> Tuple[ValidationDecision, bool]:
        if mandatory_gate_unevaluated:
            return ValidationDecision.REJECTED, False

        has_reject = any(i.severity == "blocking_reject" for i in claim_issues)
        if has_reject:
            return ValidationDecision.REJECTED, False

        has_review = any(i.severity == "blocking_review" for i in claim_issues)
        if has_review:
            return ValidationDecision.REVIEW_REQUIRED, False

        has_warning = any(i.severity == "non_blocking_warning" for i in claim_issues)
        if has_warning:
            return ValidationDecision.ACCEPTED_WITH_WARNINGS, True

        return ValidationDecision.ACCEPTED, True

    @staticmethod
    def promote_draft_to_security_claim(
        *,
        claim_id: str,
        draft: DraftSecurityClaim,
        decision: ValidationDecision,
        claim_publishable: bool,
    ) -> SecurityClaim:
        """
        Converts an untrusted `DraftSecurityClaim` into a canonical `SecurityClaim`
        preserving every model-supplied field verbatim (zero silent text rewriting).
        """
        # Enforce Section 11.1 invariant defensively
        safe_publishable = bool(
            claim_publishable
            and decision in (ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS)
        )
        return SecurityClaim(
            claim_id=claim_id,
            claim_type=draft.claim_type,
            subject_refs=draft.subject_refs,
            statement=draft.statement,
            evidence_refs=draft.evidence_refs,
            enrichment_refs=draft.enrichment_refs,
            knowledge_refs=draft.knowledge_refs,
            uncertainty_level=draft.uncertainty_level,
            verification_requirement=draft.verification_requirement,
            limitations=draft.limitations,
            remediation_priority=draft.remediation_priority,
            priority_rationale=draft.priority_rationale,
            remediation_steps=draft.remediation_steps,
            code_blocks=draft.code_blocks,
            is_confirmed_attack_path=draft.is_confirmed_attack_path,
            missing_evidence_to_confirm=draft.missing_evidence_to_confirm,
            claim_validation_status=decision,
            claim_publishable=safe_publishable,
        )


class AnalyticalObligationEvaluator:
    """
    Evaluates whether required analytical obligations across planned tasks are actually satisfied
    by accepted (or accepted_with_warnings) claims — solving Section 2.3 & Section 30.

    Prevents a partial response (e.g., 1 claim for 1 finding while dropping other findings or
    omitting required remediation/coverage/asset analysis) from being treated as COMPLETE coverage.
    """

    def evaluate(
        self,
        *,
        ctx: ValidationContext,
        finalized_claims: Sequence[SecurityClaim],
        require_finding_remediation_or_impact: bool = False,
        synthesis_validated: bool = False,
        require_synthesis_obligation: bool = False,
    ) -> ObligationCoverageResult:
        inp = ctx.analysis_input
        accepted_claims = [
            c
            for c in finalized_claims
            if c.claim_validation_status in (ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS)
        ]
        review_claims = [
            c for c in finalized_claims if c.claim_validation_status == ValidationDecision.REVIEW_REQUIRED
        ]
        rejected_claims = [
            c for c in finalized_claims if c.claim_validation_status == ValidationDecision.REJECTED
        ]

        def _classify_obligation(
            *,
            subject_ref: str,
            allowed_types: Tuple[ClaimType, ...],
            allow_scan_scope: bool = False,
        ) -> Tuple[ObligationState, bool, Tuple[str, ...], Optional[str]]:
            def _matches_subject(c: SecurityClaim) -> bool:
                return subject_ref in c.subject_refs or (allow_scan_scope and "scan_scope" in c.subject_refs)

            acc_direct = [
                c for c in accepted_claims if _matches_subject(c) and c.claim_type in allowed_types
            ]
            if acc_direct:
                if all(c.uncertainty_level == UncertaintyLevel.INSUFFICIENT_EVIDENCE for c in acc_direct):
                    return "insufficient_evidence", True, tuple(c.claim_id for c in acc_direct), None
                return "satisfied", True, tuple(c.claim_id for c in acc_direct), None

            # Honest accepted insufficient_evidence claim targeting this subject satisfies obligation cleanly
            acc_insuff = [
                c
                for c in accepted_claims
                if _matches_subject(c) and c.uncertainty_level == UncertaintyLevel.INSUFFICIENT_EVIDENCE
            ]
            if acc_insuff:
                return "insufficient_evidence", True, tuple(c.claim_id for c in acc_insuff), None

            # Distinguish review_required vs rejected vs missing!
            rev = [c for c in review_claims if _matches_subject(c) and c.claim_type in allowed_types]
            if rev:
                return "review_required", False, (), f"OBLIGATION_PENDING_HUMAN_REVIEW:{subject_ref}"
            rej = [c for c in rejected_claims if _matches_subject(c) and c.claim_type in allowed_types]
            if rej:
                return "rejected", False, (), f"OBLIGATION_REJECTED_BY_VALIDATION:{subject_ref}"
            return "missing", False, (), f"MISSING_ACCEPTED_OBLIGATION:{subject_ref}"

        obligations: List[AnalyticalObligation] = []
        ob_counter = 0

        # 1. Finding-level obligations (Finding Analysis + Evidence Interpretation + optional merged-stack obligations)
        for f in inp.findings:
            ob_counter += 1
            unit_key = make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, f.finding_id)
            allowed_types = (
                ClaimType.FINDING_ANALYSIS,
                ClaimType.EVIDENCE_INTERPRETATION,
            )
            state, sat_flag, sat_ids, reason = _classify_obligation(
                subject_ref=f.finding_alias,
                allowed_types=allowed_types,
            )
            obligations.append(
                AnalyticalObligation(
                    obligation_id=f"OBL-FIND-{ob_counter:04d}",
                    subject_ref=f.finding_alias,
                    unit_key=unit_key,
                    task_type=AnalysisTaskType.FINDING_ANALYSIS,
                    required_function="finding_analysis_and_evidence_interpretation",
                    accepted_claim_types=allowed_types,
                    obligation_state=state,
                    satisfied=sat_flag,
                    satisfied_by_claim_ids=sat_ids,
                    unsatisfied_reason=(
                        None if sat_flag else (reason or f"MISSING_ACCEPTED_FINDING_ANALYSIS:{f.finding_alias}")
                    ),
                )
            )

            # Merged-stack analytical obligations (Phase 10 Closure Section 8):
            # Explicitly tracks Preconditions/Impact, Risk/Priority, and Remediation Guidance;
            # marks non-vulnerability observations (`technology_detection`, `informational`) as `not_applicable`.
            if require_finding_remediation_or_impact:
                if f.finding_category != "vulnerability":
                    ob_counter += 1
                    obligations.append(
                        AnalyticalObligation(
                            obligation_id=f"OBL-FSEC-{ob_counter:04d}",
                            subject_ref=f.finding_alias,
                            unit_key=unit_key,
                            task_type=AnalysisTaskType.FINDING_ANALYSIS,
                            required_function="vulnerability_impact_risk_and_remediation",
                            accepted_claim_types=(
                                ClaimType.POTENTIAL_IMPACT,
                                ClaimType.RISK_INTERPRETATION,
                                ClaimType.REMEDIATION_RECOMMENDATION,
                                ClaimType.REMEDIATION_PRIORITY,
                            ),
                            obligation_state="not_applicable",
                            satisfied=True,
                            satisfied_by_claim_ids=(),
                            unsatisfied_reason=None,
                        )
                    )
                else:
                    merged_specs = (
                        (
                            "OBL-FIMP",
                            "preconditions_and_potential_impact",
                            (ClaimType.POTENTIAL_IMPACT, ClaimType.RISK_INTERPRETATION),
                        ),
                        (
                            "OBL-FRSK",
                            "risk_and_priority_interpretation",
                            (ClaimType.RISK_INTERPRETATION, ClaimType.REMEDIATION_PRIORITY),
                        ),
                        (
                            "OBL-FREM",
                            "remediation_guidance",
                            (ClaimType.REMEDIATION_RECOMMENDATION, ClaimType.REMEDIATION_PRIORITY),
                        ),
                    )
                    for prefix, fn_name, req_types in merged_specs:
                        ob_counter += 1
                        s_state, s_ok, s_ids, s_reason = _classify_obligation(
                            subject_ref=f.finding_alias,
                            allowed_types=req_types,
                        )
                        obligations.append(
                            AnalyticalObligation(
                                obligation_id=f"{prefix}-{ob_counter:04d}",
                                subject_ref=f.finding_alias,
                                unit_key=unit_key,
                                task_type=AnalysisTaskType.FINDING_ANALYSIS,
                                required_function=fn_name,
                                accepted_claim_types=req_types,
                                obligation_state=s_state,
                                satisfied=s_ok,
                                satisfied_by_claim_ids=s_ids,
                                unsatisfied_reason=(
                                    None if s_ok else (s_reason or f"MISSING_MERGED_FINDING_OBLIGATION:{f.finding_alias}:{fn_name}")
                                ),
                            )
                        )

        # 2. Asset Exposure Analysis & Scan Coverage Assessment obligations
        #    Always required on zero-findings/asset-only scans, and also enforced in strict merged-stack mode.
        if (not inp.findings) or require_finding_remediation_or_impact:
            if inp.assets and not inp.findings:
                for a in inp.assets:
                    ob_counter += 1
                    unit_key = make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, a.asset_id)
                    allowed_types = (
                        ClaimType.ASSET_ANALYSIS,
                        ClaimType.SECURITY_OBSERVATION,
                        ClaimType.COVERAGE_OBSERVATION,
                    )
                    a_state, a_ok, a_ids, a_reason = _classify_obligation(
                        subject_ref=a.asset_alias,
                        allowed_types=allowed_types,
                        allow_scan_scope=True,
                    )
                    obligations.append(
                        AnalyticalObligation(
                            obligation_id=f"OBL-ASSET-{ob_counter:04d}",
                            subject_ref=a.asset_alias,
                            unit_key=unit_key,
                            task_type=AnalysisTaskType.ASSET_EXPOSURE_ANALYSIS,
                            required_function="asset_exposure_analysis",
                            accepted_claim_types=allowed_types,
                            obligation_state=a_state,
                            satisfied=a_ok,
                            satisfied_by_claim_ids=a_ids,
                            unsatisfied_reason=(
                                None if a_ok else (a_reason or f"MISSING_ACCEPTED_ASSET_ANALYSIS:{a.asset_alias}")
                            ),
                        )
                    )
            if inp.tool_executions:
                ob_counter += 1
                first_stage = inp.tool_executions[0].tool_name
                unit_key = make_unit_key(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, first_stage)
                cov_types = (ClaimType.COVERAGE_OBSERVATION, ClaimType.SECURITY_POSTURE_ASSESSMENT)
                c_state, c_ok, c_ids, c_reason = _classify_obligation(
                    subject_ref="scan_scope",
                    allowed_types=cov_types,
                    allow_scan_scope=True,
                )
                # For coverage claims that reference a specific asset/finding while still being COVERAGE_OBSERVATION:
                if not c_ok:
                    any_cov = [c.claim_id for c in accepted_claims if c.claim_type in cov_types]
                    if any_cov:
                        c_state, c_ok, c_ids, c_reason = "satisfied", True, tuple(any_cov), None
                obligations.append(
                    AnalyticalObligation(
                        obligation_id=f"OBL-COV-{ob_counter:04d}",
                        subject_ref="scan_scope",
                        unit_key=unit_key,
                        task_type=AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT,
                        required_function="scan_coverage_assessment",
                        accepted_claim_types=cov_types,
                        obligation_state=c_state,
                        satisfied=c_ok,
                        satisfied_by_claim_ids=c_ids,
                        unsatisfied_reason=(
                            None if c_ok else (c_reason or "MISSING_ACCEPTED_SCAN_COVERAGE_OBSERVATION")
                        ),
                    )
                )

        # 3. Final Synthesis obligation (explicitly tracked when synthesis is required or validated)
        if require_synthesis_obligation or synthesis_validated:
            ob_counter += 1
            synth_unit_key = make_unit_key(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, "scan_synthesis")
            synth_types = (ClaimType.SECURITY_POSTURE_ASSESSMENT, ClaimType.COVERAGE_OBSERVATION)
            synth_state: ObligationState = "satisfied" if synthesis_validated else "missing"
            synth_ok = bool(synthesis_validated)
            synth_ids = tuple(
                c.claim_id for c in accepted_claims if c.claim_id.startswith("CLM-SYNTH-")
            )
            obligations.append(
                AnalyticalObligation(
                    obligation_id=f"OBL-SYNTH-{ob_counter:04d}",
                    subject_ref="scan_scope",
                    unit_key=synth_unit_key,
                    task_type=AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS,
                    required_function="final_analysis_synthesis",
                    accepted_claim_types=synth_types,
                    obligation_state=synth_state,
                    satisfied=synth_ok,
                    satisfied_by_claim_ids=synth_ids,
                    unsatisfied_reason=None if synth_ok else "MISSING_VALIDATED_FINAL_SYNTHESIS",
                )
            )

        sat = sum(1 for o in obligations if o.satisfied)
        insuff = sum(1 for o in obligations if o.obligation_state == "insufficient_evidence")
        not_app = sum(1 for o in obligations if o.obligation_state == "not_applicable")
        unsat = len(obligations) - sat
        missing_cnt = sum(1 for o in obligations if o.obligation_state in ("missing", "required"))
        rejected_cnt = sum(1 for o in obligations if o.obligation_state == "rejected")
        review_cnt = sum(1 for o in obligations if o.obligation_state == "review_required")
        missing_ids = tuple(o.obligation_id for o in obligations if not o.satisfied)
        return ObligationCoverageResult(
            total_required_obligations=len(obligations),
            satisfied_obligations_count=sat,
            insufficient_evidence_obligations_count=insuff,
            not_applicable_obligations_count=not_app,
            unsatisfied_obligations_count=unsat,
            missing_obligations_count=missing_cnt,
            rejected_obligations_count=rejected_cnt,
            review_required_obligations_count=review_cnt,
            obligations=tuple(obligations),
            missing_obligation_ids=missing_ids,
            all_obligations_satisfied=(unsat == 0),
        )
