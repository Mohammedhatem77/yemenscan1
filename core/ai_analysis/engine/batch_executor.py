"""
Batch Execution Manager & Atomic Claim Collector (Phase 9 — Sections 13, 15, 20).

Design guarantees:
- Reuses Phase 7 `ContextBuilder`, `FinalPayloadValidator`, `ProviderRequestBuilder`
  (which enforces Phase 4 `FinalPrivacyPolicyGate` + `PrivacyAttestationService`)
  and Phase 8 `AIProviderInterface` exclusively (ZERO Gemini REST or HTTP imports!).
- Executes ALL planned batches deterministically (0..1000+ findings; zero top-N cutoffs).
- Never adds unauthorized extra retries beyond the provider's own `RetryPolicyConfig`.
- Never silently drops findings, hides failures, falls back to another model, or invokes
  Non-AI deterministic summary as a silent fallback.
- Strictly verifies Fake Provider provenance so Fake Provider outputs can NEVER masquerade
  as `actual_gemini` outputs.
- Preserves raw `DraftSecurityClaim` items verbatim with full provenance; NEVER upgrades
  draft claims into accepted or publishable `SecurityClaim`s.
"""

from __future__ import annotations

import inspect
import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Tuple

from core.ai_analysis.context.batch_planner import BatchPlanner
from core.ai_analysis.context.context_builder import BuiltContextPackage, ContextBuilder
from core.ai_analysis.context.contracts import (
    BatchPlan,
    ContextManifest,
    PlannedBatch,
    RetrievalManifest,
)
from core.ai_analysis.context.payload_validator import FinalPayloadValidator
from core.ai_analysis.context.request_builder import ProviderRequestBuilder
from core.ai_analysis.context.token_budget import (
    DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS,
    compute_dynamic_output_token_budget,
)
from core.ai_analysis.contracts.inputs import VersionManifest
from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.engine.checkpoints import (
    InMemoryBatchCheckpointStore,
    compute_batch_checkpoint_hash,
    compute_context_version_fingerprint,
)
from core.ai_analysis.engine.contracts import (
    AnalysisTaskPlan,
    BatchExecutionRecord,
    BatchExecutionState,
    CollectedDraftClaimRecord,
)
from core.ai_analysis.engine.lifecycle_manager import EngineCoverageTracker
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.exceptions import (
    ISAEError,
    KnowledgeGovernanceError,
    PrivacyPolicyDeniedError,
    PrivacyViolationError,
    RequestBuildError,
    RetrievalError,
)
from core.ai_analysis.knowledge import KnowledgeUsagePolicy
from core.ai_analysis.privacy import (
    PRIVACY_POLICY_VERSION,
    REDACTION_POLICY_VERSION,
    DataProcessingApproval,
    PrivacyPolicyConfig,
    StrictPseudonymizer,
)
from core.ai_analysis.privacy.policy import AccountTier
from core.ai_analysis.providers.base import AIProviderInterface, ProviderGenerationResult, ResponseProvenance
from core.ai_analysis.providers.config import ExecutionMode
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.repositories import AccessContext, BatchCheckpointRecord
from core.ai_analysis.security.safe_logging import SafeAuditEvent, build_safe_audit_event
from core.ai_analysis.snapshot import DeepImmutableSnapshot


@dataclass(frozen=True)
class SucceededBatchCheckpoint:
    """
    Verified in-memory/ephemeral checkpoint for a batch that already succeeded structurally
    under the exact same `(owner_id, scan_id, input_fingerprint, snapshot_hash, effective_config_hash)`.
    Replayed during recovery so succeeded batches are NEVER re-sent to Gemini.
    """

    batch_record: BatchExecutionRecord
    draft_claims: Tuple[CollectedDraftClaimRecord, ...]
    context_manifest: ContextManifest
    retrieval_manifest: RetrievalManifest
    uncertainties_summary: Tuple[str, ...] = ()
    missing_information: Tuple[str, ...] = ()
    analysis_limitations: Tuple[str, ...] = ()


def resolve_model_capability_offline(provider: AIProviderInterface, model_id: str) -> Tuple[Optional[int], bool]:
    """
    Resolves `(output_token_limit, supports_thinking)` strictly from offline capability registries
    WITHOUT EVER invoking live network discovery (`GET /v1beta/models/...`).
    """
    try:
        comp = provider.check_compatibility(model_id, require_live_verification=False)
        cap = getattr(comp, "capability_record", None)
        if cap is not None:
            return getattr(cap, "output_token_limit", None), bool(getattr(cap, "supports_thinking", False))
    except Exception:
        pass
    try:
        from core.ai_analysis.providers.capabilities import ModelCapabilitiesRegistry

        cap = ModelCapabilitiesRegistry.with_documented_defaults().get("gemini", model_id)
        if cap is not None:
            return getattr(cap, "output_token_limit", None), bool(getattr(cap, "supports_thinking", False))
    except Exception:
        pass
    return None, False


class ClaimCollector:
    """
    Collects unmodified `DraftSecurityClaim` items and disclosure summaries across batches
    while keeping `validation_state='pending_semantic_validation'` and `publishable=False`.
    """

    def __init__(self) -> None:
        self._claims: List[CollectedDraftClaimRecord] = []
        self._uncertainties: List[str] = []
        self._missing_info: List[str] = []
        self._limitations: List[str] = []

    def collect_from_generation(
        self,
        *,
        batch: PlannedBatch,
        task_id: str,
        request_id: str,
        context_manifest: ContextManifest,
        generation_result: ProviderGenerationResult,
    ) -> int:
        """Records every `DraftSecurityClaim` from `generation_result.parsed_payload` verbatim."""
        pr = generation_result.provider_response
        payload = generation_result.parsed_payload
        count = 0
        for draft in payload.claims:
            self._claims.append(
                CollectedDraftClaimRecord(
                    batch_id=batch.batch_id,
                    batch_index=batch.batch_index,
                    task_id=task_id,
                    task_type=batch.task_type,
                    request_id=request_id,
                    context_content_hash=context_manifest.context_content_hash,
                    provider_name=pr.provider_name,
                    requested_model_id=pr.requested_model_id,
                    actual_model_id=pr.actual_model_id,
                    response_provenance=generation_result.response_provenance,
                    claim=draft,
                    validation_state="pending_semantic_validation",
                    publishable=False,
                )
            )
            count += 1
        for item in payload.uncertainties_summary:
            if item not in self._uncertainties:
                self._uncertainties.append(item)
        for item in payload.missing_information:
            if item not in self._missing_info:
                self._missing_info.append(item)
        for item in payload.analysis_limitations:
            if item not in self._limitations:
                self._limitations.append(item)
        return count

    def collect_replayed_claims(
        self,
        *,
        batch: PlannedBatch,
        task_id: str,
        claims: Tuple[CollectedDraftClaimRecord, ...],
        uncertainties_summary: Tuple[str, ...] = (),
        missing_information: Tuple[str, ...] = (),
        analysis_limitations: Tuple[str, ...] = (),
    ) -> int:
        """Replays previously collected draft claims from a verified batch checkpoint without re-calling provider."""
        count = 0
        for rec in claims:
            self._claims.append(
                rec.model_copy(
                    update={
                        "batch_id": batch.batch_id,
                        "batch_index": batch.batch_index,
                        "task_id": task_id,
                        "task_type": batch.task_type,
                        "validation_state": "pending_semantic_validation",
                        "publishable": False,
                    }
                )
            )
            count += 1
        for item in uncertainties_summary:
            if item not in self._uncertainties:
                self._uncertainties.append(item)
        for item in missing_information:
            if item not in self._missing_info:
                self._missing_info.append(item)
        for item in analysis_limitations:
            if item not in self._limitations:
                self._limitations.append(item)
        return count

    @property
    def collected_claims(self) -> Tuple[CollectedDraftClaimRecord, ...]:
        return tuple(self._claims)

    @property
    def uncertainties_summary(self) -> Tuple[str, ...]:
        return tuple(self._uncertainties)

    @property
    def missing_information(self) -> Tuple[str, ...]:
        return tuple(self._missing_info)

    @property
    def analysis_limitations(self) -> Tuple[str, ...]:
        return tuple(self._limitations)


class BatchExecutionResult:
    """In-memory aggregate outcome of `BatchExecutionManager.execute_plan(...)`."""

    def __init__(
        self,
        *,
        batch_records: Tuple[BatchExecutionRecord, ...],
        context_manifests: Tuple[ContextManifest, ...],
        retrieval_manifests: Tuple[RetrievalManifest, ...],
        draft_claims: Tuple[CollectedDraftClaimRecord, ...],
        uncertainties_summary: Tuple[str, ...],
        missing_information: Tuple[str, ...],
        analysis_limitations: Tuple[str, ...],
        provider_provenance_summary: Tuple[ResponseProvenance, ...],
        contains_fake_provider_output: bool,
        cancelled: bool,
        blocked_by_policy: bool,
        any_failed: bool,
        audit_events: Tuple[SafeAuditEvent, ...],
        effective_batch_plan: Optional[BatchPlan] = None,
        pre_split_prompt_tokens: int = 0,
        pre_split_output_tokens: int = 0,
        pre_split_thinking_tokens: int = 0,
        pre_split_total_tokens: int = 0,
        pre_split_attempts: int = 0,
        truncation_recovery_count: int = 0,
        dynamic_split_count: int = 0,
    ) -> None:
        self.batch_records = batch_records
        self.context_manifests = context_manifests
        self.retrieval_manifests = retrieval_manifests
        self.draft_claims = draft_claims
        self.uncertainties_summary = uncertainties_summary
        self.missing_information = missing_information
        self.analysis_limitations = analysis_limitations
        self.provider_provenance_summary = provider_provenance_summary
        self.contains_fake_provider_output = contains_fake_provider_output
        self.cancelled = cancelled
        self.blocked_by_policy = blocked_by_policy
        self.any_failed = any_failed
        self.audit_events = audit_events
        self.effective_batch_plan = effective_batch_plan
        self.pre_split_prompt_tokens = pre_split_prompt_tokens
        self.pre_split_output_tokens = pre_split_output_tokens
        self.pre_split_thinking_tokens = pre_split_thinking_tokens
        self.pre_split_total_tokens = pre_split_total_tokens
        self.pre_split_attempts = pre_split_attempts
        self.truncation_recovery_count = truncation_recovery_count
        self.dynamic_split_count = dynamic_split_count


class BatchExecutionManager:
    """
    Executes a Phase 7 `BatchPlan` deterministically through Phase 7 Context/Privacy pipeline
    and Phase 8 `AIProviderInterface` with strict Fail-Closed error & coverage accounting.
    """

    def __init__(
        self,
        *,
        context_builder: ContextBuilder,
        request_builder: ProviderRequestBuilder,
        provider: AIProviderInterface,
        checkpoint_store: Optional[InMemoryBatchCheckpointStore] = None,
        max_batches_limit: int = 250,
        max_truncation_escalations_per_batch: int = 2,
        max_split_depth: int = 2,
        max_total_truncation_recoveries: int = 12,
    ) -> None:
        self._context_builder = context_builder
        self._request_builder = request_builder
        self._provider = provider
        self._checkpoints = checkpoint_store
        self._max_batches_limit = max(1, int(max_batches_limit))
        self._max_truncation_escalations = max(0, int(max_truncation_escalations_per_batch))
        self._max_split_depth = max(0, int(max_split_depth))
        self._max_total_truncation_recoveries = max(0, int(max_total_truncation_recoveries))

    def execute_plan(
        self,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        task_plan: AnalysisTaskPlan,
        batch_plan: BatchPlan,
        coverage_tracker: EngineCoverageTracker,
        pseudonymizer: StrictPseudonymizer,
        usage_policy: KnowledgeUsagePolicy,
        versions: VersionManifest,
        model_config: ModelConfig,
        execution_mode: ExecutionMode,
        account_tier: AccountTier,
        data_origin: str,
        data_origin_source: str = "system_trusted",
        approval: Optional[DataProcessingApproval] = None,
        privacy_policy_config: Optional[PrivacyPolicyConfig] = None,
        stop_on_first_failure: bool = False,
        cancel_event: Optional[threading.Event] = None,
        extra_origin_ips: Tuple[str, ...] = (),
        now: Optional[datetime] = None,
        prior_succeeded_batches: Optional[Mapping[str, SucceededBatchCheckpoint]] = None,
    ) -> BatchExecutionResult:
        if len(batch_plan.batches) > self._max_batches_limit:
            raise RequestBuildError(
                f"BatchPlan contains {len(batch_plan.batches)} batches, exceeding operational limit {self._max_batches_limit}.",
                reason_codes=("BATCH_COUNT_EXCEEDS_OPERATIONAL_LIMIT",),
            )

        provider_info = self._provider.get_provider_info()
        primary_task_id = task_plan.tasks[0].task_id
        context_ver_fp = compute_context_version_fingerprint(versions)

        collector = ClaimCollector()
        batch_records: List[BatchExecutionRecord] = []
        context_manifests: List[ContextManifest] = []
        retrieval_manifests: List[RetrievalManifest] = []
        provenances_seen: List[ResponseProvenance] = []
        audit_events: List[SafeAuditEvent] = []

        cancelled = False
        blocked_by_policy = False
        any_failed = False
        contains_fake = provider_info.is_fake_test_provider

        # Resolve model output capability limits strictly offline (ZERO network calls!)
        model_output_limit, supports_thinking = resolve_model_capability_offline(
            self._provider, model_config.model_id
        )
        operational_output_ceiling = (
            model_output_limit
            if model_output_limit is not None
            else max(model_config.max_output_tokens, DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS)
        )

        active_batch_plan: BatchPlan = batch_plan
        work_queue: Deque[Tuple[PlannedBatch, int]] = deque((b, 0) for b in batch_plan.batches)
        next_batch_index: int = max((b.batch_index for b in batch_plan.batches), default=-1) + 1
        pre_split_prompt_tokens = 0
        pre_split_output_tokens = 0
        pre_split_thinking_tokens = 0
        pre_split_total_tokens = 0
        pre_split_attempts = 0
        truncation_recovery_count = 0
        dynamic_split_count = 0

        sig_params = inspect.signature(self._provider.generate_structured).parameters

        while work_queue:
            batch, split_depth = work_queue.popleft()
            ts_start = now if now is not None else datetime.now(timezone.utc)
            req_id = f"{snapshot.analysis_input.analysis_id}-{batch.batch_id}"

            # 1. Cooperative Cancellation Check BEFORE building or sending batch
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                coverage_tracker.mark_batch_failed(
                    batch.batch_id,
                    batch.owned_unit_keys,
                    terminal_state=BatchExecutionState.CANCELLED,
                )
                batch_records.append(
                    BatchExecutionRecord(
                        batch_id=batch.batch_id,
                        batch_index=batch.batch_index,
                        task_id=primary_task_id,
                        task_type=batch.task_type,
                        state=BatchExecutionState.CANCELLED,
                        owned_unit_keys=batch.owned_unit_keys,
                        finding_ids=batch.finding_ids,
                        asset_ids=batch.asset_ids,
                        evidence_ids=batch.evidence_ids,
                        request_id=req_id,
                        provider_name=provider_info.provider_id,
                        requested_model_id=model_config.model_id,
                        error_code=ProviderErrorCode.TIMEOUT,
                        error_detail="Batch execution cancelled prior to dispatch.",
                        reason_codes=("EXECUTION_CANCELLED",),
                        started_at=ts_start,
                        finished_at=datetime.now(timezone.utc),
                    )
                )
                audit_events.append(
                    build_safe_audit_event(
                        event_type="engine_batch_cancelled",
                        outcome="cancelled",
                        detail=f"batch={batch.batch_id}",
                        reason_codes=("EXECUTION_CANCELLED",),
                        provider_name=provider_info.provider_id,
                        model_id=model_config.model_id,
                    )
                )
                continue

            # 1b. Reuse verified prior succeeded batch checkpoint if present & unit-compatible (ZERO provider re-calls!)
            reusable_ckpt = (
                prior_succeeded_batches.get(batch.batch_id)
                if prior_succeeded_batches is not None
                else None
            )
            if (
                reusable_ckpt is not None
                and reusable_ckpt.batch_record.state == BatchExecutionState.PENDING_SEMANTIC_VALIDATION
                and reusable_ckpt.batch_record.owned_unit_keys == batch.owned_unit_keys
                and reusable_ckpt.batch_record.finding_ids == batch.finding_ids
                and reusable_ckpt.batch_record.asset_ids == batch.asset_ids
                and reusable_ckpt.batch_record.requested_model_id == model_config.model_id
                and reusable_ckpt.batch_record.provider_name == provider_info.provider_id
            ):
                cur_aid = snapshot.analysis_input.analysis_id
                replayed_cm = (
                    reusable_ckpt.context_manifest.model_copy(update={"analysis_id": cur_aid})
                    if getattr(reusable_ckpt.context_manifest, "analysis_id", cur_aid) != cur_aid
                    else reusable_ckpt.context_manifest
                )
                replayed_rm = (
                    reusable_ckpt.retrieval_manifest.model_copy(update={"analysis_id": cur_aid})
                    if getattr(reusable_ckpt.retrieval_manifest, "analysis_id", cur_aid) != cur_aid
                    else reusable_ckpt.retrieval_manifest
                )
                context_manifests.append(replayed_cm)
                retrieval_manifests.append(replayed_rm)
                coverage_tracker.mark_batch_prepared(batch.batch_id, batch.owned_unit_keys)
                coverage_tracker.mark_batch_attempted(batch.batch_id, batch.owned_unit_keys)
                claims_replayed = collector.collect_replayed_claims(
                    batch=batch,
                    task_id=primary_task_id,
                    claims=reusable_ckpt.draft_claims,
                    uncertainties_summary=reusable_ckpt.uncertainties_summary,
                    missing_information=reusable_ckpt.missing_information,
                    analysis_limitations=reusable_ckpt.analysis_limitations,
                )
                coverage_tracker.mark_batch_structurally_valid_pending_validation(
                    batch.batch_id,
                    batch.owned_unit_keys,
                )
                replayed_prov = reusable_ckpt.batch_record.response_provenance
                if replayed_prov == "fake_provider":
                    contains_fake = True
                if replayed_prov is not None and replayed_prov not in provenances_seen:
                    provenances_seen.append(replayed_prov)
                batch_records.append(
                    reusable_ckpt.batch_record.model_copy(
                        update={
                            "batch_id": batch.batch_id,
                            "batch_index": batch.batch_index,
                            "task_id": primary_task_id,
                            "task_type": batch.task_type,
                            "draft_claims_count": claims_replayed,
                        }
                    )
                )
                audit_events.append(
                    build_safe_audit_event(
                        event_type="engine_batch_reused_from_checkpoint",
                        outcome="reused",
                        detail=f"batch={batch.batch_id} draft_claims={claims_replayed} tokens_reused={reusable_ckpt.batch_record.total_tokens}",
                        provider_name=provider_info.provider_id,
                        model_id=model_config.model_id,
                    )
                )
                continue

            # 2. Build governed context via Phase 7 ContextBuilder
            try:
                pkg: BuiltContextPackage = self._context_builder.build_context(
                    snapshot=snapshot,
                    access=access,
                    pseudonymizer=pseudonymizer,
                    task_type=batch.task_type,
                    usage_policy=usage_policy,
                    planned_batch=batch,
                    privacy_policy_config=privacy_policy_config,
                    model_id_for_control_plane=model_config.model_id,
                    extra_origin_ips=extra_origin_ips,
                )
                context_manifests.append(pkg.context_manifest)
                retrieval_manifests.append(pkg.retrieval_manifest)
                coverage_tracker.mark_batch_prepared(batch.batch_id, batch.owned_unit_keys)
            except (KnowledgeGovernanceError, RetrievalError, PrivacyPolicyDeniedError, PrivacyViolationError) as gov_err:
                blocked_by_policy = True
                any_failed = True
                coverage_tracker.mark_batch_failed(
                    batch.batch_id,
                    batch.owned_unit_keys,
                    terminal_state=BatchExecutionState.BLOCKED,
                )
                rc = tuple(getattr(gov_err, "reason_codes", ())) or (type(gov_err).__name__.upper(),)
                batch_records.append(
                    BatchExecutionRecord(
                        batch_id=batch.batch_id,
                        batch_index=batch.batch_index,
                        task_id=primary_task_id,
                        task_type=batch.task_type,
                        state=BatchExecutionState.BLOCKED,
                        owned_unit_keys=batch.owned_unit_keys,
                        finding_ids=batch.finding_ids,
                        asset_ids=batch.asset_ids,
                        evidence_ids=batch.evidence_ids,
                        request_id=req_id,
                        provider_name=provider_info.provider_id,
                        requested_model_id=model_config.model_id,
                        error_code=ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                        error_detail=f"Blocked by governance/privacy policy ({type(gov_err).__name__}).",
                        reason_codes=rc,
                        started_at=ts_start,
                        finished_at=datetime.now(timezone.utc),
                    )
                )
                audit_events.append(
                    build_safe_audit_event(
                        event_type="engine_batch_policy_blocked",
                        outcome="blocked",
                        detail=f"batch={batch.batch_id} err={type(gov_err).__name__}",
                        reason_codes=rc,
                        provider_name=provider_info.provider_id,
                        model_id=model_config.model_id,
                    )
                )
                if stop_on_first_failure:
                    break
                continue
            except ISAEError as prep_err:
                any_failed = True
                coverage_tracker.mark_batch_failed(
                    batch.batch_id,
                    batch.owned_unit_keys,
                    terminal_state=BatchExecutionState.FAILED,
                )
                rc = tuple(getattr(prep_err, "reason_codes", ())) or (type(prep_err).__name__.upper(),)
                batch_records.append(
                    BatchExecutionRecord(
                        batch_id=batch.batch_id,
                        batch_index=batch.batch_index,
                        task_id=primary_task_id,
                        task_type=batch.task_type,
                        state=BatchExecutionState.FAILED,
                        owned_unit_keys=batch.owned_unit_keys,
                        finding_ids=batch.finding_ids,
                        asset_ids=batch.asset_ids,
                        evidence_ids=batch.evidence_ids,
                        request_id=req_id,
                        provider_name=provider_info.provider_id,
                        requested_model_id=model_config.model_id,
                        error_code=ProviderErrorCode.CONFIGURATION_ERROR,
                        error_detail=f"Context build failed ({type(prep_err).__name__}).",
                        reason_codes=rc,
                        started_at=ts_start,
                        finished_at=datetime.now(timezone.utc),
                    )
                )
                if stop_on_first_failure:
                    break
                continue

            # 3 & 4. Dynamic output token budgeting + Privacy-Gated dispatch + bounded MAX_TOKENS recovery
            acc_prompt_tokens = 0
            acc_output_tokens = 0
            acc_total_tokens = 0
            acc_thinking_tokens: Optional[int] = None
            batch_attempts = 0
            last_max_output_tokens: Optional[int] = None
            escalation_step = 0
            gen_res: Optional[ProviderGenerationResult] = None
            active_req_id = req_id
            batch_resolved_via_split = False
            terminal_failure_recorded = False

            while True:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    coverage_tracker.mark_batch_failed(
                        batch.batch_id,
                        batch.owned_unit_keys,
                        terminal_state=BatchExecutionState.CANCELLED,
                    )
                    batch_records.append(
                        BatchExecutionRecord(
                            batch_id=batch.batch_id,
                            batch_index=batch.batch_index,
                            task_id=primary_task_id,
                            task_type=batch.task_type,
                            state=BatchExecutionState.CANCELLED,
                            owned_unit_keys=batch.owned_unit_keys,
                            finding_ids=batch.finding_ids,
                            asset_ids=batch.asset_ids,
                            evidence_ids=batch.evidence_ids,
                            request_id=active_req_id,
                            context_content_hash=pkg.context_manifest.context_content_hash,
                            retrieval_fingerprint=pkg.retrieval_manifest.retrieval_fingerprint,
                            provider_name=provider_info.provider_id,
                            requested_model_id=model_config.model_id,
                            prompt_tokens=acc_prompt_tokens,
                            output_tokens=acc_output_tokens,
                            total_tokens=acc_total_tokens,
                            thinking_tokens=acc_thinking_tokens,
                            attempt_count=batch_attempts,
                            error_code=ProviderErrorCode.TIMEOUT,
                            error_detail="Batch execution cancelled during recovery.",
                            reason_codes=("EXECUTION_CANCELLED",),
                            started_at=ts_start,
                            finished_at=datetime.now(timezone.utc),
                        )
                    )
                    terminal_failure_recorded = True
                    break

                budget_decision = compute_dynamic_output_token_budget(
                    task_type=batch.task_type,
                    findings_count=len(batch.finding_ids),
                    assets_count=len(batch.asset_ids),
                    evidence_count=len(batch.evidence_ids),
                    obligations_count=len(batch.owned_unit_keys),
                    stage_count=len(batch.stage_names),
                    base_output_tokens=model_config.max_output_tokens,
                    model_output_token_limit=model_output_limit,
                    operational_max_output_tokens=operational_output_ceiling,
                    supports_thinking=supports_thinking,
                    escalation_step=escalation_step,
                )
                effective_max_out = budget_decision.requested_output_tokens
                last_max_output_tokens = effective_max_out
                effective_model_cfg = model_config.model_copy(
                    update={"max_output_tokens": effective_max_out}
                )
                active_req_id = req_id if escalation_step == 0 else f"{req_id}-esc{escalation_step}"

                # Pass through FinalPayloadValidator + FinalPrivacyPolicyGate (FRESH attestation per attempt!)
                try:
                    gate_dec, prepared = self._request_builder.build_attested_request(
                        pkg,
                        request_id=active_req_id,
                        access=access,
                        usage_policy=usage_policy,
                        request_purpose="batch_analysis",
                        provider_name=provider_info.provider_id,
                        model_config_override=effective_model_cfg,
                        account_tier=account_tier,
                        data_origin=data_origin,  # type: ignore[arg-type]
                        data_origin_source=data_origin_source,  # type: ignore[arg-type]
                        approval=approval,
                        pseudonymization_map=pseudonymizer.mapping,
                        privacy_policy_version=versions.privacy_policy_version,
                        redaction_policy_version=versions.redaction_policy_version,
                        require_production_eligible=(execution_mode == "production"),
                        raise_on_privacy_block=False,
                        now=now,
                    )
                except ISAEError as req_err:
                    blocked_by_policy = True
                    any_failed = True
                    coverage_tracker.mark_batch_failed(
                        batch.batch_id,
                        batch.owned_unit_keys,
                        terminal_state=BatchExecutionState.BLOCKED,
                    )
                    rc = tuple(getattr(req_err, "reason_codes", ())) or (type(req_err).__name__.upper(),)
                    batch_records.append(
                        BatchExecutionRecord(
                            batch_id=batch.batch_id,
                            batch_index=batch.batch_index,
                            task_id=primary_task_id,
                            task_type=batch.task_type,
                            state=BatchExecutionState.BLOCKED,
                            owned_unit_keys=batch.owned_unit_keys,
                            finding_ids=batch.finding_ids,
                            asset_ids=batch.asset_ids,
                            evidence_ids=batch.evidence_ids,
                            request_id=active_req_id,
                            context_content_hash=pkg.context_manifest.context_content_hash,
                            retrieval_fingerprint=pkg.retrieval_manifest.retrieval_fingerprint,
                            provider_name=provider_info.provider_id,
                            requested_model_id=model_config.model_id,
                            prompt_tokens=acc_prompt_tokens,
                            output_tokens=acc_output_tokens,
                            total_tokens=acc_total_tokens,
                            thinking_tokens=acc_thinking_tokens,
                            attempt_count=batch_attempts,
                            error_code=ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                            error_detail=f"Request preparation blocked ({type(req_err).__name__}).",
                            reason_codes=rc,
                            started_at=ts_start,
                            finished_at=datetime.now(timezone.utc),
                        )
                    )
                    terminal_failure_recorded = True
                    break

                if gate_dec.decision != "APPROVED" or prepared is None:
                    blocked_by_policy = True
                    any_failed = True
                    coverage_tracker.mark_batch_failed(
                        batch.batch_id,
                        batch.owned_unit_keys,
                        terminal_state=BatchExecutionState.BLOCKED,
                    )
                    batch_records.append(
                        BatchExecutionRecord(
                            batch_id=batch.batch_id,
                            batch_index=batch.batch_index,
                            task_id=primary_task_id,
                            task_type=batch.task_type,
                            state=BatchExecutionState.BLOCKED,
                            owned_unit_keys=batch.owned_unit_keys,
                            finding_ids=batch.finding_ids,
                            asset_ids=batch.asset_ids,
                            evidence_ids=batch.evidence_ids,
                            request_id=active_req_id,
                            context_content_hash=pkg.context_manifest.context_content_hash,
                            retrieval_fingerprint=pkg.retrieval_manifest.retrieval_fingerprint,
                            provider_name=provider_info.provider_id,
                            requested_model_id=model_config.model_id,
                            prompt_tokens=acc_prompt_tokens,
                            output_tokens=acc_output_tokens,
                            total_tokens=acc_total_tokens,
                            thinking_tokens=acc_thinking_tokens,
                            attempt_count=batch_attempts,
                            error_code=ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                            error_detail="FinalPrivacyPolicyGate blocked outbound batch request.",
                            reason_codes=gate_dec.reason_codes,
                            started_at=ts_start,
                            finished_at=datetime.now(timezone.utc),
                        )
                    )
                    audit_events.append(
                        build_safe_audit_event(
                            event_type="engine_batch_privacy_blocked",
                            outcome="blocked",
                            detail=f"batch={batch.batch_id}",
                            reason_codes=gate_dec.reason_codes,
                            provider_name=provider_info.provider_id,
                            model_id=model_config.model_id,
                        )
                    )
                    terminal_failure_recorded = True
                    break

                # Dispatch strictly via AIProviderInterface (NEVER direct Gemini REST or HTTP!)
                coverage_tracker.mark_batch_attempted(batch.batch_id, batch.owned_unit_keys)
                try:
                    gen_kwargs: Dict[str, Any] = {
                        "access": access,
                        "approval": approval,
                        "pseudonymization_map": pseudonymizer.mapping,
                        "execution_mode": execution_mode,
                    }
                    if "data_origin" in sig_params:
                        gen_kwargs["data_origin"] = data_origin
                    if "data_origin_source" in sig_params:
                        gen_kwargs["data_origin_source"] = data_origin_source
                    if "cancel_event" in sig_params:
                        gen_kwargs["cancel_event"] = cancel_event
                    gen_res = self._provider.generate_structured(prepared, **gen_kwargs)
                    break
                except ProviderError as prov_err:
                    err_attempts = getattr(prov_err, "attempt_count", None)
                    batch_attempts += (
                        max(1, int(err_attempts))
                        if isinstance(err_attempts, int) and not isinstance(err_attempts, bool) and err_attempts > 0
                        else 1
                    )
                    err_tu = getattr(prov_err, "token_usage", None)
                    if err_tu is not None:
                        acc_prompt_tokens += max(0, int(getattr(err_tu, "prompt_tokens", 0) or 0))
                        acc_output_tokens += max(0, int(getattr(err_tu, "output_tokens", 0) or 0))
                        acc_total_tokens += max(0, int(getattr(err_tu, "total_tokens", 0) or 0))
                    err_thought = getattr(prov_err, "thinking_tokens", None)
                    if isinstance(err_thought, int) and not isinstance(err_thought, bool):
                        acc_thinking_tokens = (acc_thinking_tokens or 0) + max(0, err_thought)

                    if prov_err.provider_error_code == ProviderErrorCode.TRUNCATED_RESPONSE:
                        audit_events.append(
                            build_safe_audit_event(
                                event_type="engine_batch_max_tokens_truncated",
                                outcome="truncated",
                                detail=(
                                    f"batch={batch.batch_id} max_output_tokens={effective_max_out} "
                                    f"step={escalation_step} split_depth={split_depth} "
                                    f"prompt={getattr(err_tu, 'prompt_tokens', 0) if err_tu else 'unknown'} "
                                    f"output={getattr(err_tu, 'output_tokens', 0) if err_tu else 'unknown'} "
                                    f"thinking={err_thought} total={getattr(err_tu, 'total_tokens', 0) if err_tu else 'unknown'}"
                                ),
                                error_code=prov_err.provider_error_code.value,
                                reason_codes=prov_err.reason_codes,
                                provider_name=provider_info.provider_id,
                                model_id=model_config.model_id,
                            )
                        )
                        can_recover_more = (
                            (cancel_event is None or not cancel_event.is_set())
                            and truncation_recovery_count < self._max_total_truncation_recoveries
                        )
                        # Phase A: Escalate output token budget strictly upward (NEVER retry with same budget!)
                        if can_recover_more and escalation_step < self._max_truncation_escalations:
                            next_dec = compute_dynamic_output_token_budget(
                                task_type=batch.task_type,
                                findings_count=len(batch.finding_ids),
                                assets_count=len(batch.asset_ids),
                                evidence_count=len(batch.evidence_ids),
                                obligations_count=len(batch.owned_unit_keys),
                                stage_count=len(batch.stage_names),
                                base_output_tokens=model_config.max_output_tokens,
                                model_output_token_limit=model_output_limit,
                                operational_max_output_tokens=operational_output_ceiling,
                                supports_thinking=supports_thinking,
                                escalation_step=escalation_step + 1,
                            )
                            if next_dec.requested_output_tokens > last_max_output_tokens:
                                escalation_step += 1
                                truncation_recovery_count += 1
                                audit_events.append(
                                    build_safe_audit_event(
                                        event_type="engine_batch_max_tokens_escalating",
                                        outcome="retrying_larger_budget",
                                        detail=(
                                            f"batch={batch.batch_id} prev_budget={last_max_output_tokens} "
                                            f"next_budget={next_dec.requested_output_tokens} step={escalation_step}"
                                        ),
                                        provider_name=provider_info.provider_id,
                                        model_id=model_config.model_id,
                                    )
                                )
                                continue

                        # Phase B: Dynamically split ONLY this affected batch into disjoint smaller sub-batches
                        if (
                            can_recover_more
                            and split_depth < self._max_split_depth
                            and len(active_batch_plan.batches) + 1 <= self._max_batches_limit
                        ):
                            split_pair = BatchPlanner.split_planned_batch(
                                batch,
                                snapshot.analysis_input,
                                split_generation=split_depth + 1,
                                next_batch_index=next_batch_index,
                            )
                            if split_pair is not None:
                                child_a, child_b = split_pair
                                next_batch_index = max(next_batch_index, child_b.batch_index + 1)
                                active_batch_plan = BatchPlanner.rebuild_batch_plan_with_split(
                                    active_batch_plan,
                                    original_batch_id=batch.batch_id,
                                    replacement_batches=(child_a, child_b),
                                )
                                coverage_tracker.register_batch_split(
                                    original_batch_id=batch.batch_id,
                                    replacement_batches=(child_a, child_b),
                                    updated_batch_plan=active_batch_plan,
                                )
                                # Record pre-split truncated attempt tokens ONCE (never duplicated onto children)
                                pre_split_prompt_tokens += acc_prompt_tokens
                                pre_split_output_tokens += acc_output_tokens
                                pre_split_thinking_tokens += acc_thinking_tokens or 0
                                pre_split_total_tokens += acc_total_tokens
                                pre_split_attempts += batch_attempts
                                truncation_recovery_count += 1
                                dynamic_split_count += 1
                                work_queue.appendleft((child_b, split_depth + 1))
                                work_queue.appendleft((child_a, split_depth + 1))
                                audit_events.append(
                                    build_safe_audit_event(
                                        event_type="engine_batch_split_for_max_tokens",
                                        outcome="split_scheduled",
                                        detail=(
                                            f"parent={batch.batch_id} children=({child_a.batch_id},{child_b.batch_id}) "
                                            f"split_depth={split_depth + 1} units=({len(child_a.owned_unit_keys)},{len(child_b.owned_unit_keys)})"
                                        ),
                                        provider_name=provider_info.provider_id,
                                        model_id=model_config.model_id,
                                    )
                                )
                                batch_resolved_via_split = True
                                break

                    # Exhausted recovery budget, unsplittable, or non-truncation ProviderError -> fail closed!
                    any_failed = True
                    is_policy_block = prov_err.provider_error_code in (
                        ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                        ProviderErrorCode.ATTESTATION_INVALID,
                    )
                    if is_policy_block:
                        blocked_by_policy = True
                    term_state = BatchExecutionState.BLOCKED if is_policy_block else BatchExecutionState.FAILED
                    coverage_tracker.mark_batch_failed(
                        batch.batch_id,
                        batch.owned_unit_keys,
                        terminal_state=term_state,
                    )
                    batch_records.append(
                        BatchExecutionRecord(
                            batch_id=batch.batch_id,
                            batch_index=batch.batch_index,
                            task_id=primary_task_id,
                            task_type=batch.task_type,
                            state=term_state,
                            owned_unit_keys=batch.owned_unit_keys,
                            finding_ids=batch.finding_ids,
                            asset_ids=batch.asset_ids,
                            evidence_ids=batch.evidence_ids,
                            request_id=active_req_id,
                            context_content_hash=pkg.context_manifest.context_content_hash,
                            retrieval_fingerprint=pkg.retrieval_manifest.retrieval_fingerprint,
                            provider_name=provider_info.provider_id,
                            requested_model_id=model_config.model_id,
                            reported_model_version=getattr(prov_err, "reported_model_version", None),
                            finish_reason=getattr(prov_err, "finish_reason", None),
                            prompt_tokens=acc_prompt_tokens,
                            output_tokens=acc_output_tokens,
                            total_tokens=acc_total_tokens,
                            thinking_tokens=acc_thinking_tokens,
                            attempt_count=max(1, batch_attempts),
                            error_code=prov_err.provider_error_code,
                            error_detail=prov_err.safe_message[:500],
                            reason_codes=prov_err.reason_codes,
                            started_at=ts_start,
                            finished_at=datetime.now(timezone.utc),
                        )
                    )
                    audit_events.append(
                        build_safe_audit_event(
                            event_type="engine_batch_provider_failed",
                            outcome="failed",
                            detail=f"batch={batch.batch_id} code={prov_err.provider_error_code.value}",
                            error_code=prov_err.provider_error_code.value,
                            reason_codes=prov_err.reason_codes,
                            provider_name=provider_info.provider_id,
                            model_id=model_config.model_id,
                        )
                    )
                    terminal_failure_recorded = True
                    break

            if batch_resolved_via_split:
                continue
            if terminal_failure_recorded or gen_res is None:
                if stop_on_first_failure:
                    break
                continue

            # 5. Strictly prevent Fake Provider outputs from claiming `actual_gemini` provenance!
            if provider_info.is_fake_test_provider and gen_res.response_provenance == "actual_gemini":
                any_failed = True
                coverage_tracker.mark_batch_failed(
                    batch.batch_id,
                    batch.owned_unit_keys,
                    terminal_state=BatchExecutionState.FAILED,
                )
                batch_records.append(
                    BatchExecutionRecord(
                        batch_id=batch.batch_id,
                        batch_index=batch.batch_index,
                        task_id=primary_task_id,
                        task_type=batch.task_type,
                        state=BatchExecutionState.FAILED,
                        owned_unit_keys=batch.owned_unit_keys,
                        finding_ids=batch.finding_ids,
                        asset_ids=batch.asset_ids,
                        evidence_ids=batch.evidence_ids,
                        request_id=req_id,
                        context_content_hash=pkg.context_manifest.context_content_hash,
                        retrieval_fingerprint=pkg.retrieval_manifest.retrieval_fingerprint,
                        provider_name=provider_info.provider_id,
                        requested_model_id=model_config.model_id,
                        error_code=ProviderErrorCode.CONFIGURATION_ERROR,
                        error_detail="Fake provider illegally claimed actual_gemini provenance; rejected fail-closed.",
                        reason_codes=("FAKE_PROVIDER_IMPERSONATION_REJECTED",),
                        started_at=ts_start,
                        finished_at=datetime.now(timezone.utc),
                    )
                )
                continue

            if gen_res.response_provenance == "fake_provider":
                contains_fake = True
            if gen_res.response_provenance not in provenances_seen:
                provenances_seen.append(gen_res.response_provenance)

            # 6. Collect unmodified DraftSecurityClaims & mark batch PENDING_SEMANTIC_VALIDATION (NOT accepted!)
            claims_added = collector.collect_from_generation(
                batch=batch,
                task_id=primary_task_id,
                request_id=active_req_id,
                context_manifest=pkg.context_manifest,
                generation_result=gen_res,
            )
            coverage_tracker.mark_batch_structurally_valid_pending_validation(
                batch.batch_id,
                batch.owned_unit_keys,
            )
            pr = gen_res.provider_response
            tu = pr.token_usage
            total_batch_prompt = acc_prompt_tokens + tu.prompt_tokens
            total_batch_output = acc_output_tokens + tu.output_tokens
            total_batch_total = acc_total_tokens + tu.total_tokens
            total_batch_thinking = (
                (acc_thinking_tokens or 0) + gen_res.thinking_tokens
                if gen_res.thinking_tokens is not None
                else acc_thinking_tokens
            )
            total_batch_attempts = batch_attempts + gen_res.attempt_count
            batch_records.append(
                BatchExecutionRecord(
                    batch_id=batch.batch_id,
                    batch_index=batch.batch_index,
                    task_id=primary_task_id,
                    task_type=batch.task_type,
                    state=BatchExecutionState.PENDING_SEMANTIC_VALIDATION,
                    owned_unit_keys=batch.owned_unit_keys,
                    finding_ids=batch.finding_ids,
                    asset_ids=batch.asset_ids,
                    evidence_ids=batch.evidence_ids,
                    request_id=active_req_id,
                    context_content_hash=pkg.context_manifest.context_content_hash,
                    retrieval_fingerprint=pkg.retrieval_manifest.retrieval_fingerprint,
                    provider_name=pr.provider_name,
                    requested_model_id=pr.requested_model_id,
                    actual_model_id=pr.actual_model_id,
                    reported_model_version=gen_res.reported_model_version,
                    response_provenance=gen_res.response_provenance,
                    provider_trace_id=pr.provider_trace_id,
                    finish_reason=pr.finish_reason,
                    prompt_tokens=total_batch_prompt,
                    output_tokens=total_batch_output,
                    total_tokens=total_batch_total,
                    thinking_tokens=total_batch_thinking,
                    attempt_count=total_batch_attempts,
                    draft_claims_count=claims_added,
                    started_at=ts_start,
                    finished_at=datetime.now(timezone.utc),
                )
            )

            # 7. Persist scoped in-memory checkpoint if attached (bound to owner/scan/analysis/fingerprint/versions)
            if self._checkpoints is not None:
                ckpt_hash = compute_batch_checkpoint_hash(
                    owner_id=access.owner_id,
                    scan_id=access.scan_id,
                    analysis_id=snapshot.analysis_input.analysis_id,
                    batch_index=batch.batch_index,
                    unit_keys=batch.owned_unit_keys,
                    input_fingerprint=snapshot.analysis_input.input_fingerprint,
                    context_version_fingerprint=context_ver_fp,
                )
                ckpt = BatchCheckpointRecord(
                    checkpoint_id=f"CKPT-{snapshot.analysis_input.analysis_id}-{batch.batch_index:04d}",
                    analysis_id=snapshot.analysis_input.analysis_id,
                    scan_id=access.scan_id,
                    owner_id=access.owner_id,
                    batch_index=batch.batch_index,
                    unit_keys=batch.owned_unit_keys,
                    input_fingerprint=snapshot.analysis_input.input_fingerprint,
                    checkpoint_hash=ckpt_hash,
                    status="saved",
                    created_at=datetime.now(timezone.utc),
                )
                self._checkpoints.save_checkpoint(
                    access,
                    ckpt,
                    context_version_fingerprint=context_ver_fp,
                )

            audit_events.append(
                build_safe_audit_event(
                    event_type="engine_batch_pending_validation",
                    outcome="success",
                    detail=(
                        f"batch={batch.batch_id} draft_claims={claims_added} "
                        f"max_output_tokens={last_max_output_tokens} "
                        f"tokens={total_batch_total} thinking={total_batch_thinking} "
                        f"attempts={total_batch_attempts}"
                    ),
                    provider_name=pr.provider_name,
                    model_id=pr.requested_model_id,
                )
            )

        return BatchExecutionResult(
            batch_records=tuple(batch_records),
            context_manifests=tuple(context_manifests),
            retrieval_manifests=tuple(retrieval_manifests),
            draft_claims=collector.collected_claims,
            uncertainties_summary=collector.uncertainties_summary,
            missing_information=collector.missing_information,
            analysis_limitations=collector.analysis_limitations,
            provider_provenance_summary=tuple(provenances_seen),
            contains_fake_provider_output=contains_fake,
            cancelled=cancelled,
            blocked_by_policy=blocked_by_policy,
            any_failed=any_failed,
            audit_events=tuple(audit_events),
            effective_batch_plan=active_batch_plan,
            pre_split_prompt_tokens=pre_split_prompt_tokens,
            pre_split_output_tokens=pre_split_output_tokens,
            pre_split_thinking_tokens=pre_split_thinking_tokens,
            pre_split_total_tokens=pre_split_total_tokens,
            pre_split_attempts=pre_split_attempts,
            truncation_recovery_count=truncation_recovery_count,
            dynamic_split_count=dynamic_split_count,
        )
