"""
Validation Gateway Handoff Protocol & Bundle Assembler (Phase 9 — Section 16).

Design guarantees:
- Defines the abstract `ValidationGatewayProtocol` interface consumed in Phase 10 (`VG-01..VG-15`)
  WITHOUT implementing any semantic validation gate or verdict in Phase 9.
- Assembles an immutable `ValidationHandoffBundle` carrying every artifact required by Phase 10:
  immutable snapshot digest, original evidence records, authoritative enrichment references,
  selected knowledge references, context & retrieval manifests, batch execution records,
  collected draft claims, execution metadata, coverage details, and synthesis readiness.
- Guarantees `publishable = False` and `validation_status = ValidationDecision.NOT_VALIDATED`
  throughout Phase 9.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal, Protocol, Sequence, Tuple, runtime_checkable

from core.ai_analysis.context.contracts import BatchPlan, ContextManifest, RetrievalManifest
from core.ai_analysis.contracts.lifecycle import AnalysisOutput, CoverageDetails, ExecutionMetadata
from core.ai_analysis.engine.batch_executor import BatchExecutionResult
from core.ai_analysis.engine.contracts import (
    AnalysisTaskPlan,
    EngineCoverageTrackerState,
    SynthesisReadinessAssessment,
    ValidationHandoffBundle,
)
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.snapshot import DeepImmutableSnapshot


@runtime_checkable
class ValidationGatewayProtocol(Protocol):
    """
    Phase 10 Validation Gateway Protocol (`VG-01..VG-15`).
    Implemented strictly in Phase 10 — NOT in Phase 9!
    """

    def validate_handoff(
        self,
        bundle: ValidationHandoffBundle,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
    ) -> AnalysisOutput:
        """Validates draft claims against immutable snapshot, evidence, enrichment, and knowledge."""
        ...


class ValidationHandoffAssembler:
    """Builds an immutable, unvalidated `ValidationHandoffBundle` ready for Phase 10."""

    def assemble(
        self,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        task_plan: AnalysisTaskPlan,
        batch_plan: BatchPlan,
        batch_result: BatchExecutionResult,
        execution_metadata: ExecutionMetadata,
        coverage_details: CoverageDetails,
        engine_coverage: EngineCoverageTrackerState,
        synthesis_readiness: SynthesisReadinessAssessment,
        created_at: datetime | None = None,
    ) -> ValidationHandoffBundle:
        inp = snapshot.analysis_input
        ts = created_at if created_at is not None else datetime.now(timezone.utc)

        if batch_result.cancelled:
            handoff_status: Literal[
                "pending_semantic_validation",
                "execution_failed",
                "execution_cancelled",
                "blocked_by_policy",
            ] = "execution_cancelled"
        elif batch_result.blocked_by_policy:
            handoff_status = "blocked_by_policy"
        elif batch_result.any_failed or not engine_coverage.all_batches_structurally_received:
            handoff_status = "execution_failed"
        else:
            handoff_status = "pending_semantic_validation"

        return ValidationHandoffBundle(
            handoff_id=f"HANDOFF-{inp.analysis_id}",
            analysis_id=inp.analysis_id,
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            input_fingerprint=inp.input_fingerprint,
            snapshot_digest=snapshot.snapshot_hash,
            task_plan=task_plan,
            batch_plan=batch_plan,
            original_evidence_records=inp.evidence_records,
            enrichment_references=inp.enrichment_references,
            selected_knowledge_references=inp.knowledge_references,
            context_manifests=batch_result.context_manifests,
            retrieval_manifests=batch_result.retrieval_manifests,
            batch_records=batch_result.batch_records,
            draft_claims=batch_result.draft_claims,
            uncertainties_summary=batch_result.uncertainties_summary,
            missing_information=batch_result.missing_information,
            analysis_limitations=batch_result.analysis_limitations,
            execution_metadata=execution_metadata,
            coverage_details=coverage_details,
            engine_coverage=engine_coverage,
            synthesis_readiness=synthesis_readiness,
            handoff_status=handoff_status,
            provider_provenance_summary=batch_result.provider_provenance_summary,
            contains_fake_provider_output=batch_result.contains_fake_provider_output,
            publishable=False,
            created_at=ts,
        )
