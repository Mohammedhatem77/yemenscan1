"""
Central Security Analysis Orchestrator & High-Level Analysis Service (Phase 9 — Sections 4, 5, 22).

Design guarantees:
- Coordinates the full Phase 9 pipeline strictly through model-independent abstractions:
    AccessContext & Snapshot Verification
    -> AnalysisTaskPlanner (Tasks, Precondition Seeds, Observed Relationships)
    -> Phase 7 BatchPlanner (Zero Silent Omission across 0..1000+ findings)
    -> EngineCoverageTracker & AnalysisLifecycleManager (Four-Axis State Machine)
    -> BatchExecutionManager (ContextBuilder -> FinalPayloadValidator -> FinalPrivacyPolicyGate -> AIProviderInterface)
    -> SynthesisPlanner (Strict Fail-Closed; blocked until Phase 10 accepted validation)
    -> ValidationHandoffAssembler (`publishable = False`, `NOT_VALIDATED`)
- ZERO direct Gemini REST, HTTP, SQLAlchemy, FastAPI, Celery, or Redis dependencies.
- Enforces `PHASE_9_PRODUCTION_MODE_BLOCKED = True` and `KnowledgeUsagePolicy` governance.
- Strictly separates `AnalysisService.run_ai_analysis(...)` from `AnalysisService.generate_deterministic_summary(...)`
  so Non-AI summaries are NEVER triggered silently on AI failure.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import List, Mapping, Optional, Tuple

from core.ai_analysis.context.batch_planner import BatchPlanner
from core.ai_analysis.context.context_builder import ContextBuilder
from core.ai_analysis.context.payload_validator import FinalPayloadValidator
from core.ai_analysis.context.request_builder import ProviderRequestBuilder
from core.ai_analysis.contracts.inputs import AnalysisInput, VersionManifest
from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.engine.batch_executor import BatchExecutionManager, SucceededBatchCheckpoint
from core.ai_analysis.engine.checkpoints import (
    InMemoryAnalysisRecordStore,
    InMemoryBatchCheckpointStore,
)
from core.ai_analysis.engine.contracts import (
    DeterministicSummaryResult,
    ValidationHandoffBundle,
)
from core.ai_analysis.engine.deterministic_summary import DeterministicSummaryService
from core.ai_analysis.engine.lifecycle_manager import (
    AnalysisLifecycleManager,
    EngineCoverageTracker,
)
from core.ai_analysis.engine.planner import AnalysisTaskPlanner, SynthesisPlanner
from core.ai_analysis.engine.validation_handoff import ValidationHandoffAssembler
from core.ai_analysis.enums import ExecutionStatus, ProviderErrorCode
from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    KnowledgeGovernanceError,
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
    PrivacyPolicyConfig,
    StrictPseudonymizer,
)
from core.ai_analysis.privacy.policy import AccountTier
from core.ai_analysis.prompts.registry import AnalysisTaskType, PromptRegistry
from core.ai_analysis.providers.base import AIProviderInterface
from core.ai_analysis.providers.config import ExecutionMode
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.security.safe_logging import SafeAuditEvent, build_safe_audit_event
from core.ai_analysis.snapshot import DeepImmutableSnapshot

PHASE_9_PRODUCTION_MODE_BLOCKED: bool = True


class AnalysisOrchestrator:
    """
    Model-independent central orchestrator for Phase 9 Security Analysis Engine.
    Produces an unvalidated, non-publishable `ValidationHandoffBundle` for Phase 10.
    """

    def __init__(
        self,
        *,
        pkb_registry: ProjectKnowledgeRegistry,
        skb_registry: SecurityKnowledgeRegistry,
        prompt_registry: PromptRegistry,
        privacy_gate: FinalPrivacyPolicyGate,
        provider: AIProviderInterface,
        context_builder: Optional[ContextBuilder] = None,
        batch_planner: Optional[BatchPlanner] = None,
        payload_validator: Optional[FinalPayloadValidator] = None,
        task_planner: Optional[AnalysisTaskPlanner] = None,
        synthesis_planner: Optional[SynthesisPlanner] = None,
        checkpoint_store: Optional[InMemoryBatchCheckpointStore] = None,
        record_store: Optional[InMemoryAnalysisRecordStore] = None,
    ) -> None:
        self._pkb = pkb_registry
        self._skb = skb_registry
        self._prompts = prompt_registry
        self._privacy_gate = privacy_gate
        self._provider = provider
        self._context_builder = (
            context_builder
            if context_builder is not None
            else ContextBuilder(
                pkb_registry=pkb_registry,
                skb_registry=skb_registry,
                prompt_registry=prompt_registry,
            )
        )
        self._batch_planner = batch_planner if batch_planner is not None else BatchPlanner()
        self._payload_validator = (
            payload_validator
            if payload_validator is not None
            else FinalPayloadValidator(
                pkb_registry=pkb_registry,
                skb_registry=skb_registry,
                prompt_registry=prompt_registry,
            )
        )
        self._request_builder = ProviderRequestBuilder(
            payload_validator=self._payload_validator,
            privacy_gate=privacy_gate,
        )
        self._task_planner = task_planner if task_planner is not None else AnalysisTaskPlanner()
        self._synthesis_planner = synthesis_planner if synthesis_planner is not None else SynthesisPlanner()
        self._checkpoints = checkpoint_store
        self._records = record_store
        self._batch_executor = BatchExecutionManager(
            context_builder=self._context_builder,
            request_builder=self._request_builder,
            provider=provider,
            checkpoint_store=checkpoint_store,
        )
        self._handoff_assembler = ValidationHandoffAssembler()
        self._audit_events: List[SafeAuditEvent] = []

    @property
    def audit_events(self) -> Tuple[SafeAuditEvent, ...]:
        return tuple(self._audit_events)

    def run_analysis(
        self,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        model_config: ModelConfig,
        execution_mode: ExecutionMode = "isolated_dev_test",
        usage_policy: Optional[KnowledgeUsagePolicy] = None,
        account_tier: AccountTier = "paid_zero_retention",
        data_origin: str = "synthetic_test",
        data_origin_source: str = "system_trusted",
        approval: Optional[DataProcessingApproval] = None,
        privacy_policy_config: Optional[PrivacyPolicyConfig] = None,
        stop_on_first_failure: bool = False,
        cancel_event: Optional[threading.Event] = None,
        extra_origin_ips: Tuple[str, ...] = (),
        now: Optional[datetime] = None,
        allow_live_runtime: bool = False,
        prior_succeeded_batches: Optional[Mapping[str, SucceededBatchCheckpoint]] = None,
    ) -> ValidationHandoffBundle:
        """
        Executes the full Phase 9 orchestration flow and returns an unvalidated
        `ValidationHandoffBundle` (`publishable = False`).
        """
        # 1. Production mode hard block during Phase 9 (until Phases 10–12 & human SKB sign-off)
        if execution_mode == "production" and PHASE_9_PRODUCTION_MODE_BLOCKED and not allow_live_runtime:
            raise ProviderError(
                ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                "Production AI analysis remains strictly blocked during Phase 9 (requires Phase 10 Validation Gateway and SKB human sign-off).",
                provider_name=self._provider.get_provider_info().provider_id,
                retryable=False,
                reason_codes=("PRODUCTION_BLOCKED_IN_PHASE_9",),
            )

        # 2. Verify Snapshot Integrity & AccessContext Tenant/Scan Isolation
        if not snapshot.verify_integrity():
            raise ContractViolationError("DeepImmutableSnapshot failed integrity check in AnalysisOrchestrator.")
        inp: AnalysisInput = snapshot.analysis_input
        if inp.owner_id != access.owner_id or inp.scan_id != access.scan_id:
            raise CrossTenantViolationError(
                "AccessContext(owner_id, scan_id) does not match DeepImmutableSnapshot ownership."
            )

        active_usage_policy = usage_policy if usage_policy is not None else KnowledgeUsagePolicy.production_default()

        # Prevent isolated_dev_test SKB policy from ever being used in production mode
        if execution_mode == "production" and active_usage_policy.mode != "production_trusted":
            raise KnowledgeGovernanceError(
                "isolated_dev_test KnowledgeUsagePolicy is strictly forbidden in production execution mode.",
                reason_codes=("DEV_KNOWLEDGE_POLICY_FORBIDDEN_IN_PRODUCTION",),
            )

        provider_info = self._provider.get_provider_info()
        versions = VersionManifest(
            project_kb_version=self._pkb.manifest.kb_version,
            security_kb_version=self._skb.manifest.kb_version,
            policy_version=PRIVACY_POLICY_VERSION,
            system_prompt_version=self._prompts.prompt_bundle_version,
            privacy_policy_version=PRIVACY_POLICY_VERSION,
            redaction_policy_version=REDACTION_POLICY_VERSION,
        )

        # 3. Initialize Lifecycle Manager (PENDING -> PREPARING)
        lifecycle = AnalysisLifecycleManager(
            analysis_id=inp.analysis_id,
            scan_id=inp.scan_id,
            provider_name=provider_info.provider_id,
            model_name=model_config.model_id,
            versions=versions,
            input_fingerprint=inp.input_fingerprint,
            created_at=now,
        )
        if self._records is not None:
            self._records.create_execution(access, lifecycle.current_metadata)

        lifecycle.transition(ExecutionStatus.PREPARING, now=now)
        if self._records is not None:
            self._records.transition_execution(access, inp.analysis_id, lifecycle.current_metadata)

        # 4. Build Deterministic Task Plan & Batch Plan (covering 0..1000+ findings without silent drop)
        task_plan = self._task_planner.build_plan(inp)
        primary_task_type = (
            AnalysisTaskType.FINDING_ANALYSIS
            if inp.findings
            else (
                AnalysisTaskType.ASSET_EXPOSURE_ANALYSIS
                if inp.assets
                else AnalysisTaskType.SCAN_COVERAGE_ASSESSMENT
            )
        )
        batch_plan = self._batch_planner.plan(inp, task_type=primary_task_type)
        coverage_tracker = EngineCoverageTracker(analysis_input=inp, batch_plan=batch_plan)

        # 5. Transition PREPARING -> ANALYZING & execute batches with ONE shared StrictPseudonymizer
        lifecycle.transition(ExecutionStatus.ANALYZING, now=now)
        if self._records is not None:
            self._records.transition_execution(access, inp.analysis_id, lifecycle.current_metadata)

        pseudonymizer = StrictPseudonymizer(access=access, analysis_id=inp.analysis_id)
        batch_result = self._batch_executor.execute_plan(
            snapshot=snapshot,
            access=access,
            task_plan=task_plan,
            batch_plan=batch_plan,
            coverage_tracker=coverage_tracker,
            pseudonymizer=pseudonymizer,
            usage_policy=active_usage_policy,
            versions=versions,
            model_config=model_config,
            execution_mode=execution_mode,
            account_tier=account_tier,
            data_origin=data_origin,
            data_origin_source=data_origin_source,
            approval=approval,
            privacy_policy_config=privacy_policy_config,
            stop_on_first_failure=stop_on_first_failure,
            cancel_event=cancel_event,
            extra_origin_ips=extra_origin_ips,
            now=now,
            prior_succeeded_batches=prior_succeeded_batches,
        )
        self._audit_events.extend(batch_result.audit_events)

        # 6. Evaluate Coverage & Strict Fail-Closed Synthesis Readiness (NEVER allowed without Phase 10!)
        effective_batch_plan = (
            batch_result.effective_batch_plan
            if batch_result.effective_batch_plan is not None
            else batch_plan
        )
        engine_cov = coverage_tracker.build_tracker_state()
        cov_details = engine_cov.validation_coverage_details
        synth_readiness = self._synthesis_planner.evaluate_readiness(
            batch_plan=effective_batch_plan,
            batch_records=batch_result.batch_records,
            validation_report=None,
        )

        # 7. Final Phase 9 Lifecycle Transition (NEVER COMPLETED, NEVER publishable=True!)
        if batch_result.cancelled:
            final_status = ExecutionStatus.CANCELLED
        elif batch_result.any_failed or batch_result.blocked_by_policy or not engine_cov.all_batches_structurally_received:
            final_status = ExecutionStatus.FAILED
        else:
            final_status = ExecutionStatus.VALIDATING

        final_meta = lifecycle.transition(final_status, coverage_status=cov_details.coverage_status, now=now)
        if self._records is not None:
            self._records.transition_execution(access, inp.analysis_id, final_meta)

        self._audit_events.append(
            build_safe_audit_event(
                event_type="engine_orchestration_finished",
                outcome="pending_validation" if final_status == ExecutionStatus.VALIDATING else final_status.value,
                detail=(
                    f"batches={len(batch_result.batch_records)} "
                    f"draft_claims={len(batch_result.draft_claims)} "
                    f"status={final_status.value} publishable=False"
                ),
                provider_name=provider_info.provider_id,
                model_id=model_config.model_id,
            )
        )

        # 8. Assemble immutable ValidationHandoffBundle for Phase 10
        return self._handoff_assembler.assemble(
            snapshot=snapshot,
            access=access,
            task_plan=task_plan,
            batch_plan=effective_batch_plan,
            batch_result=batch_result,
            execution_metadata=final_meta,
            coverage_details=cov_details,
            engine_coverage=engine_cov,
            synthesis_readiness=synth_readiness,
            created_at=now,
        )


class AnalysisService:
    """
    High-level Phase 9 entry point strictly separating:
    1. `run_ai_analysis(...)`: Orchestrated AI analysis path (`ValidationHandoffBundle`, `publishable=False`).
    2. `generate_deterministic_summary(...)`: Explicitly requested Non-AI operational summary
       (NEVER auto-invoked when AI fails!).
    """

    def __init__(
        self,
        *,
        orchestrator: AnalysisOrchestrator,
        deterministic_summary_service: Optional[DeterministicSummaryService] = None,
    ) -> None:
        self._orchestrator = orchestrator
        self._summary_service = (
            deterministic_summary_service
            if deterministic_summary_service is not None
            else DeterministicSummaryService()
        )

    @property
    def orchestrator(self) -> AnalysisOrchestrator:
        return self._orchestrator

    def run_ai_analysis(
        self,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        model_config: ModelConfig,
        execution_mode: ExecutionMode = "isolated_dev_test",
        usage_policy: Optional[KnowledgeUsagePolicy] = None,
        account_tier: AccountTier = "paid_zero_retention",
        data_origin: str = "synthetic_test",
        data_origin_source: str = "system_trusted",
        approval: Optional[DataProcessingApproval] = None,
        privacy_policy_config: Optional[PrivacyPolicyConfig] = None,
        stop_on_first_failure: bool = False,
        cancel_event: Optional[threading.Event] = None,
        extra_origin_ips: Tuple[str, ...] = (),
        now: Optional[datetime] = None,
        allow_live_runtime: bool = False,
        prior_succeeded_batches: Optional[Mapping[str, SucceededBatchCheckpoint]] = None,
    ) -> ValidationHandoffBundle:
        return self._orchestrator.run_analysis(
            snapshot=snapshot,
            access=access,
            model_config=model_config,
            execution_mode=execution_mode,
            usage_policy=usage_policy,
            account_tier=account_tier,
            data_origin=data_origin,
            data_origin_source=data_origin_source,
            approval=approval,
            privacy_policy_config=privacy_policy_config,
            stop_on_first_failure=stop_on_first_failure,
            cancel_event=cancel_event,
            extra_origin_ips=extra_origin_ips,
            now=now,
            prior_succeeded_batches=prior_succeeded_batches,
        )

    def generate_deterministic_summary(
        self,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        explicit_non_ai_request: bool = False,
        raw_observation_count_override: Optional[int] = None,
        now: Optional[datetime] = None,
    ) -> DeterministicSummaryResult:
        return self._summary_service.generate_summary(
            snapshot=snapshot,
            access=access,
            explicit_non_ai_request=explicit_non_ai_request,
            raw_observation_count_override=raw_observation_count_override,
            now=now,
        )
