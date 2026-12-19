"""
Deterministic Analysis Task Planner & Synthesis Planner (Phase 9 — Sections 6–12 & 17).

Design guarantees:
- Determines the exact analytical tasks required for a scan based on `AnalysisInput`
  (Sequential, Independent Nuclei/Wapiti, Asset-Only, Zero Findings, Incomplete/Failed Scan,
  Missing Evidence, Missing Enrichment).
- Documents explicit Merge & Split rules so compatible finding-level analytical functions
  (Finding Analysis, Evidence Interpretation, Vulnerability Preconditions, Potential Impact,
  Risk/Priority Interpretation, Remediation Guidance) run cleanly inside the planned batched
  workflow without issuing 6–11 redundant AI calls per finding, while preserving 100% coverage.
- Preserves factual relationships ONLY (`VERIFIED_RELATIONSHIP`, `OBSERVED_ASSOCIATION`);
  NEVER fabricates confirmed attack paths or unverified links.
- Enforces Strict Fail-Closed synthesis gating in `SynthesisPlanner`: synthesis is NEVER allowed
  when any prerequisite batch is missing/failed/cancelled OR when Phase 10 accepted validation is absent.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Tuple

from core.ai_analysis.context.contracts import BatchPlan, SynthesisPlanContract
from core.ai_analysis.contracts.inputs import AnalysisInput, InternalFindingRecord
from core.ai_analysis.contracts.validation import ValidationReport
from core.ai_analysis.coverage import SYNTHESIS_UNIT_ID, make_unit_key
from core.ai_analysis.engine.contracts import (
    AnalysisTaskPlan,
    AnalysisTaskSpec,
    BatchExecutionRecord,
    BatchExecutionState,
    ObservedRelationshipSeed,
    PreconditionAssessmentSeed,
    PreconditionState,
    SynthesisReadinessAssessment,
)
from core.ai_analysis.enums import AnalysisUnitType, EnrichmentVerificationStatus, ValidationDecision
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.serialization import sha256_canonical

MERGE_AND_SPLIT_RULES: Tuple[str, ...] = (
    "RULE_MERGE_FINDING_STACK: Compatible finding-level functions (finding_analysis, evidence_interpretation, "
    "vulnerability_preconditions, potential_impact_analysis, risk_and_priority_interpretation, remediation_guidance) "
    "are merged into FINDING_ANALYSIS batches to preserve unified atomic claim provenance without redundant AI calls.",
    "RULE_SPLIT_ASSET_EXPOSURE: Asset-only scans or multi-asset exposures emit dedicated ASSET_EXPOSURE_ANALYSIS "
    "task framing while never equating an open port or detected technology with a confirmed vulnerability.",
    "RULE_SPLIT_CORRELATION_HYPOTHESIS: Cross-finding correlation is planned ONLY when >=2 findings share an observed "
    "asset or category; all correlation outputs remain CORRELATION_HYPOTHESIS (never confirmed attack paths).",
    "RULE_MANDATORY_SCAN_COVERAGE: SCAN_COVERAGE_ASSESSMENT is always planned from observed tool_executions to "
    "distinguish completed, incomplete, failed, and scanner-less scans explicitly.",
    "RULE_DEFER_SYNTHESIS_UNTIL_VALIDATION: FINAL_ANALYSIS_SYNTHESIS is strictly planned as non-executable in Phase 9 "
    "until all prerequisite batches succeed AND Phase 10 Validation Gateway accepts the underlying claims.",
)


class AnalysisTaskPlanner:
    """Deterministic task planner translating `AnalysisInput` into an auditable `AnalysisTaskPlan`."""

    def build_plan(self, analysis_input: AnalysisInput) -> AnalysisTaskPlan:
        tasks: List[AnalysisTaskSpec] = []
        limitations: List[str] = [lim.detail for lim in analysis_input.data_limitations]
        precondition_seeds: List[PreconditionAssessmentSeed] = []
        observed_relationships: List[ObservedRelationshipSeed] = []

        ev_by_alias = {e.evidence_alias: e for e in analysis_input.evidence_records}
        eref_by_alias = {r.enrichment_ref_alias: r for r in analysis_input.enrichment_references}

        all_asset_ids = tuple(a.asset_id for a in analysis_input.assets)
        all_finding_ids = tuple(f.finding_id for f in analysis_input.findings)
        all_evidence_ids = tuple(e.evidence_id for e in analysis_input.evidence_records)
        all_stage_names = tuple(t.tool_name for t in analysis_input.tool_executions)

        missing_evidence_findings: List[str] = []
        missing_enrichment_vulns: List[str] = []
        findings_by_asset: Dict[str, List[InternalFindingRecord]] = defaultdict(list)

        rel_counter = 0
        for f in analysis_input.findings:
            findings_by_asset[f.asset_id].append(f)
            rel_counter += 1
            observed_relationships.append(
                ObservedRelationshipSeed(
                    relationship_id=f"REL-{rel_counter:04d}",
                    classification="verified_relationship",
                    source_ref=f.finding_alias,
                    target_ref=f.asset_alias,
                    basis=f"Finding {f.finding_alias} was directly observed on asset {f.asset_alias} by {f.source_tool}.",
                )
            )
            has_ev = bool(f.evidence_aliases)
            if not has_ev:
                missing_evidence_findings.append(f.finding_alias)
            has_verified_enrichment = any(
                eref_by_alias[er].enrichment_status == EnrichmentVerificationStatus.VERIFIED
                or eref_by_alias[er].cvss_status == EnrichmentVerificationStatus.VERIFIED
                or eref_by_alias[er].cve_status == EnrichmentVerificationStatus.VERIFIED
                or eref_by_alias[er].cwe_status == EnrichmentVerificationStatus.VERIFIED
                for er in f.enrichment_ref_aliases
                if er in eref_by_alias
            )
            if f.finding_category == "vulnerability" and not has_verified_enrichment:
                missing_enrichment_vulns.append(f.finding_alias)

            precondition_seeds.append(
                PreconditionAssessmentSeed(
                    finding_id=f.finding_id,
                    finding_category=f.finding_category,
                    network_reachability_state=(
                        PreconditionState.SATISFIED
                        if f.real_affected_url.startswith(("http://", "https://"))
                        else PreconditionState.UNKNOWN
                    ),
                    authentication_state=PreconditionState.UNKNOWN,
                    evidence_sufficiency_state=(
                        PreconditionState.SATISFIED if has_ev else PreconditionState.UNKNOWN
                    ),
                    enrichment_grounding_state=(
                        PreconditionState.NOT_APPLICABLE
                        if f.finding_category != "vulnerability"
                        else (
                            PreconditionState.SATISFIED
                            if has_verified_enrichment
                            else PreconditionState.UNKNOWN
                        )
                    ),
                    applicable_note=(
                        "Non-vulnerability observation; vulnerability exploitability preconditions are NOT_APPLICABLE."
                        if f.finding_category != "vulnerability"
                        else (
                            "Preconditions require evidence-grounded evaluation; missing authentication or "
                            "environment context remains UNKNOWN (never assumed NOT_SATISFIED)."
                        )
                    ),
                )
            )

        # Observed shared-asset associations (NEVER confirmed attack chains!)
        for asset_id, grp in sorted(findings_by_asset.items()):
            if len(grp) >= 2:
                rel_counter += 1
                observed_relationships.append(
                    ObservedRelationshipSeed(
                        relationship_id=f"REL-{rel_counter:04d}",
                        classification="observed_association",
                        source_ref=grp[0].finding_alias,
                        target_ref=grp[1].finding_alias,
                        basis=(
                            f"Findings {', '.join(x.finding_alias for x in grp[:5])} share observed asset "
                            f"{grp[0].asset_alias}; association only, NOT a confirmed attack path."
                        ),
                    )
                )

        if missing_evidence_findings:
            limitations.append(
                f"{len(missing_evidence_findings)} finding(s) lack raw evidence records; impact and confirmation "
                "claims must preserve explicit uncertainty."
            )
        if missing_enrichment_vulns:
            limitations.append(
                f"{len(missing_enrichment_vulns)} vulnerability finding(s) lack verified CVE/CWE/CVSS enrichment; "
                "missing reference scores must never be fabricated or treated as 0.0."
            )
        if analysis_input.scan_status.strip().lower() not in {"completed", "finished", "success", "done"}:
            limitations.append(
                f"Scan status is {analysis_input.scan_status!r} (non-completed); analysis coverage cannot claim complete scan assurance."
            )

        # Task 1: Merged Finding Analysis Stack (when findings exist)
        prerequisite_task_ids: List[str] = []
        if analysis_input.findings:
            finding_unit_keys = tuple(
                make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, fid) for fid in all_finding_ids
            ) + tuple(
                make_unit_key(AnalysisUnitType.EVIDENCE_INTERPRETATION, eid) for eid in all_evidence_ids
            )
            task_lims: List[str] = []
            if missing_evidence_findings:
                task_lims.append("Some findings have no attached evidence records.")
            if missing_enrichment_vulns:
                task_lims.append("Some vulnerability findings lack verified enrichment references.")
            tasks.append(
                AnalysisTaskSpec(
                    task_id="TASK-FINDING-001",
                    task_type=AnalysisTaskType.FINDING_ANALYSIS,
                    merged_analytical_functions=(
                        "finding_analysis",
                        "evidence_interpretation",
                        "vulnerability_preconditions",
                        "potential_impact_analysis",
                        "risk_and_priority_interpretation",
                        "remediation_guidance",
                    ),
                    required_inputs=(
                        "findings",
                        "assets",
                        "evidence_records",
                        "enrichment_references",
                        "computed_statistics",
                    ),
                    related_asset_ids=tuple(sorted({f.asset_id for f in analysis_input.findings})),
                    related_finding_ids=all_finding_ids,
                    required_evidence_ids=all_evidence_ids,
                    required_knowledge_hints=(
                        "pkb:findings_enrichment_semantics",
                        "skb:evidence_interpretation",
                        "skb:preconditions_and_exploitability",
                        "skb:remediation_and_prioritization",
                    ),
                    dependencies=(),
                    coverage_unit_keys=finding_unit_keys,
                    limitations=tuple(task_lims),
                    is_executable=True,
                )
            )
            prerequisite_task_ids.append("TASK-FINDING-001")

        # Task 2: Asset Exposure Analysis (whenever assets exist)
        if analysis_input.assets:
            asset_unit_keys = tuple(
                make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, aid) for aid in all_asset_ids
            )
            tasks.append(
                AnalysisTaskSpec(
                    task_id="TASK-ASSET-001",
                    task_type=AnalysisTaskType.ASSET_EXPOSURE_ANALYSIS,
                    merged_analytical_functions=(
                        "asset_exposure_analysis",
                        "surface_enumeration_review",
                    ),
                    required_inputs=("assets", "tool_executions", "data_limitations"),
                    related_asset_ids=all_asset_ids,
                    related_finding_ids=(),
                    required_evidence_ids=(),
                    required_knowledge_hints=(
                        "pkb:assets_and_scope",
                        "skb:attack_surface_and_exposure",
                    ),
                    dependencies=(),
                    coverage_unit_keys=asset_unit_keys,
                    limitations=(
                        "Open ports, subdomains, API routes, and technology banners are observed exposure facts ONLY "
                        "(not confirmed vulnerabilities or proven organizational ownership).",
                    ),
                    is_executable=True,
                )
            )
            prerequisite_task_ids.append("TASK-ASSET-001")

        # Task 3: Cross-Finding Correlation (planned only when >=2 findings exist)
        if len(analysis_input.findings) >= 2:
            tasks.append(
                AnalysisTaskSpec(
                    task_id="TASK-CORR-001",
                    task_type=AnalysisTaskType.CROSS_FINDING_CORRELATION,
                    merged_analytical_functions=("cross_finding_correlation",),
                    required_inputs=("findings", "assets", "observed_relationships"),
                    related_asset_ids=tuple(sorted({f.asset_id for f in analysis_input.findings})),
                    related_finding_ids=all_finding_ids,
                    required_evidence_ids=all_evidence_ids,
                    required_knowledge_hints=(
                        "skb:correlation_hypotheses",
                        "skb:prohibited_attack_chain_claims",
                    ),
                    dependencies=("TASK-FINDING-001",),
                    coverage_unit_keys=(),
                    limitations=(
                        "Correlation outputs are strictly CORRELATION_HYPOTHESIS (`is_confirmed_attack_path=False`); "
                        "no active exploitation or lateral movement proof exists.",
                    ),
                    is_executable=True,
                )
            )
            prerequisite_task_ids.append("TASK-CORR-001")

        # Task 4: Scan Coverage Assessment (always planned when tool_executions exist, or explicit limitation)
        stage_unit_keys = tuple(
            make_unit_key(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, stg) for stg in all_stage_names
        )
        cov_lims: List[str] = []
        if not all_finding_ids:
            cov_lims.append("Zero findings observed; coverage assessment must classify 4-state zero-findings status explicitly.")
        if not all_stage_names:
            cov_lims.append("No tool_executions recorded; scan coverage is incomplete.")
        tasks.append(
            AnalysisTaskSpec(
                task_id="TASK-COVERAGE-001",
                task_type=AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT,
                merged_analytical_functions=("scan_coverage_assessment",),
                required_inputs=("tool_executions", "scan_status", "computed_statistics", "data_limitations"),
                related_asset_ids=all_asset_ids,
                related_finding_ids=(),
                required_evidence_ids=(),
                required_knowledge_hints=(
                    "pkb:scan_modes_and_pipeline",
                    "skb:coverage_and_limitations",
                ),
                dependencies=(),
                coverage_unit_keys=stage_unit_keys,
                limitations=tuple(cov_lims),
                is_executable=bool(all_stage_names),
                skip_reason=None if all_stage_names else "NO_TOOL_EXECUTIONS_RECORDED",
            )
        )
        if all_stage_names:
            prerequisite_task_ids.append("TASK-COVERAGE-001")

        # Task 5: Scan-Level Synthesis (ALWAYS deferred until Phase 10 validated claims exist!)
        synthesis_key = make_unit_key(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID)
        tasks.append(
            AnalysisTaskSpec(
                task_id="TASK-SYNTHESIS-001",
                task_type=AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS,
                merged_analytical_functions=("synthesis_planning",),
                required_inputs=(
                    "validated_security_claims_from_phase_10",
                    "coverage_details",
                    "computed_statistics",
                ),
                related_asset_ids=all_asset_ids,
                related_finding_ids=all_finding_ids,
                required_evidence_ids=(),
                required_knowledge_hints=("pkb:reporting_and_trust_model",),
                dependencies=tuple(prerequisite_task_ids),
                coverage_unit_keys=(synthesis_key,),
                limitations=(
                    "Final synthesis cannot execute in Phase 9; requires Phase 10 Validation Gateway acceptance "
                    "and 100% prerequisite batch completion (Strict Fail-Closed).",
                ),
                is_executable=False,
                skip_reason="DEFERRED_REQUIRES_PHASE_10_VALIDATED_CLAIMS",
            )
        )

        # Deduplicate limitations preserving order
        unique_lims = tuple(dict.fromkeys(limitations))
        plan_body = {
            "analysis_id": analysis_input.analysis_id,
            "scan_id": analysis_input.scan_id,
            "input_fingerprint": analysis_input.input_fingerprint,
            "task_ids": [t.task_id for t in tasks],
            "coverage_keys": [list(t.coverage_unit_keys) for t in tasks],
        }
        return AnalysisTaskPlan(
            analysis_id=analysis_input.analysis_id,
            scan_id=analysis_input.scan_id,
            scan_mode=analysis_input.scan_mode,
            scan_status=analysis_input.scan_status,
            input_fingerprint=analysis_input.input_fingerprint,
            tasks=tuple(tasks),
            merge_and_split_rules_applied=MERGE_AND_SPLIT_RULES,
            precondition_seeds=tuple(precondition_seeds),
            observed_relationships=tuple(observed_relationships),
            limitations=unique_lims,
            plan_fingerprint=sha256_canonical(plan_body),
        )


class SynthesisPlanner:
    """
    Strict Fail-Closed Synthesis Planner (Phase 9 — Section 17; hardened in Phase 10 — Sections 2.5 & 31).
    Determines whether scan-level synthesis prerequisites are satisfied.
    NEVER permits synthesis from unvalidated draft outputs, incomplete/failed batches,
    or bare/forged `ValidationReport` instances lacking an HMAC-verified `ValidationBindingProof`
    bound to the exact `(scan_id, input_fingerprint, evaluated_batch_ids, validation_report)`.
    """

    def evaluate_readiness(
        self,
        *,
        batch_plan: BatchPlan,
        batch_records: Sequence[BatchExecutionRecord],
        validation_report: Optional[ValidationReport] = None,
        validation_binding: Optional[object] = None,
        expected_analysis_id: Optional[str] = None,
        expected_owner_id: Optional[int] = None,
        expected_snapshot_digest: Optional[str] = None,
        expected_output_content_hash: Optional[str] = None,
        expected_execution_environment: Optional[str] = None,
    ) -> SynthesisReadinessAssessment:
        synth_plan: Optional[SynthesisPlanContract] = batch_plan.synthesis_plan
        required_ids: Tuple[str, ...] = (
            synth_plan.required_prerequisite_batch_ids
            if synth_plan is not None
            else tuple(b.batch_id for b in batch_plan.batches)
        )
        record_by_id = {r.batch_id: r for r in batch_records}
        blocking: List[str] = []
        completed_ids: List[str] = []
        missing_or_failed: List[str] = []

        if synth_plan is None:
            blocking.append("MISSING_SYNTHESIS_PLAN_CONTRACT")

        if batch_plan.unplanned_unit_keys:
            blocking.append(f"UNPLANNED_COVERAGE_UNITS_PRESENT:{len(batch_plan.unplanned_unit_keys)}")

        for bid in required_ids:
            rec = record_by_id.get(bid)
            if rec is None:
                missing_or_failed.append(bid)
            elif rec.state in (
                BatchExecutionState.STRUCTURALLY_VALID,
                BatchExecutionState.PENDING_SEMANTIC_VALIDATION,
            ):
                completed_ids.append(bid)
            else:
                missing_or_failed.append(bid)

        if missing_or_failed:
            blocking.append(f"INCOMPLETE_OR_FAILED_PREREQUISITE_BATCHES:{len(missing_or_failed)}")

        # Phase 10 semantic validation gate check (NEVER satisfied by bare forged ValidationReport!)
        accepted_validation = False
        if validation_report is None:
            blocking.append("PENDING_PHASE_10_SEMANTIC_VALIDATION")
        else:
            if validation_report.overall_decision not in (
                ValidationDecision.ACCEPTED,
                ValidationDecision.ACCEPTED_WITH_WARNINGS,
            ):
                blocking.append(f"VALIDATION_NOT_ACCEPTED:{validation_report.overall_decision.value}")
            elif (
                validation_report.blocking_issue_count > 0
                or validation_report.rejected_claim_ids
                or validation_report.review_required_claim_ids
            ):
                blocking.append("VALIDATION_CONTAINS_BLOCKING_OR_REJECTED_ITEMS")
            else:
                if validation_binding is None:
                    blocking.append("UNBOUND_OR_FORGED_VALIDATION_REPORT")
                else:
                    from core.ai_analysis.validation.contracts import (
                        ValidationBindingProof,
                        verify_validation_binding_proof,
                    )

                    if not isinstance(validation_binding, ValidationBindingProof):
                        blocking.append("INVALID_VALIDATION_BINDING_TYPE")
                    else:
                        ok_bind, bind_reasons = verify_validation_binding_proof(
                            validation_binding,
                            validation_report=validation_report,
                            expected_scan_id=batch_plan.scan_id,
                            expected_input_fingerprint=batch_plan.input_fingerprint,
                            expected_batch_ids=required_ids,
                            expected_analysis_id=expected_analysis_id,
                            expected_owner_id=expected_owner_id,
                            expected_snapshot_digest=expected_snapshot_digest,
                            expected_output_content_hash=expected_output_content_hash,
                            expected_execution_environment=expected_execution_environment,
                        )
                        if not ok_bind:
                            blocking.extend(bind_reasons)
                        else:
                            accepted_validation = True

        allowed = len(blocking) == 0 and accepted_validation and len(missing_or_failed) == 0
        return SynthesisReadinessAssessment(
            synthesis_plan=synth_plan,
            required_prerequisite_batch_ids=required_ids,
            structurally_completed_batch_ids=tuple(completed_ids),
            missing_or_failed_batch_ids=tuple(missing_or_failed),
            accepted_validation_available=accepted_validation,
            is_synthesis_allowed=allowed,
            synthesis_executed=False,
            blocking_reasons=tuple(blocking),
        )
