"""
Central Integrated Security Analysis Service (Phase 11 — Sections 7, 8, 9, 10, 11, 13).

Wires together all ISAE layers inside a single fail-closed orchestration boundary:
- DB3 Revision 2 Repositories (`DB3AnalysisRecordRepository`, `DB3BatchCheckpointRepository`,
  `DB3RepairBudgetRepository`, `DB3HumanReviewRepository`, `DB3AttestationNonceStore`)
- `DB3AnalysisInputBuilder` (`DeepImmutableSnapshot` + alias-aligned `StrictPseudonymizer`)
- Phase 7 Context Engineering + Phase 4 `FinalPrivacyPolicyGate` + `PrivacyAttestationService`
- Phase 8 Model-Independent `AIProviderInterface` (Fake Provider ONLY in Phase 11!)
- Phase 9 `AnalysisOrchestrator` & independent `DeterministicSummaryService` (NEVER auto-fallback!)
- Phase 10 `ValidationGateway` + `ValidationBindingProof` cross-process HMAC verification
- `ADR-007` `DataProtectionStorageGuard` (blocks real-data storage without Centralized Protection)
- Transaction-Before-Dispatch Celery scheduling (minimal reference IDs only; zero secrets in broker!)

Production Mode Guard:
- `PHASE_11_PRODUCTION_MODE_BLOCKED = True` remains strictly enforced until Gemini Live
  Compatibility, SKB Human Signoff, DPA verification, Centralized Data Protection (ADR-007),
  and Phase 14 final evaluation are completed.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any, Callable, Dict, Literal, Optional, Protocol, Sequence, Tuple, runtime_checkable

from sqlalchemy.orm import Session

from core.ai_analysis.contracts.claims import DraftSecurityClaim
from core.ai_analysis.contracts.inputs import VersionManifest
from core.ai_analysis.contracts.lifecycle import AnalysisOutput, ExecutionMetadata
from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.engine.contracts import DeterministicSummaryResult
from core.ai_analysis.engine.deterministic_summary import DeterministicSummaryService
from core.ai_analysis.engine.orchestrator import AnalysisOrchestrator
from core.ai_analysis.enums import CoverageStatus, ExecutionStatus, ValidationDecision
from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    ISAEError,
    RepositoryAccessError,
)
from core.ai_analysis.integration.data_protection import DataProtectionStorageGuard
from core.ai_analysis.integration.db3_repositories import (
    ActiveAnalysisConflictError,
    DB3AnalysisRecordRepository,
    DB3AttestationNonceStore,
    DB3BatchCheckpointRepository,
    DB3HumanReviewRepository,
    DB3RepairBudgetRepository,
    DEFAULT_PENDING_DISPATCH_TIMEOUT_SECONDS,
    DEFAULT_WORKER_LEASE_TTL_SECONDS,
    WorkerLeaseLostError,
    compute_effective_config_hash,
)
from core.ai_analysis.integration.input_builder import DB3AnalysisInputBuilder
from core.ai_analysis.integration.trust_keys import OperationalTrustKeyBundle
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
    PrivacyAttestationService,
    PrivacyPolicyConfig,
    PrivacyPolicyEngine,
)
from core.ai_analysis.prompts.registry import PromptRegistry
from core.ai_analysis.providers.base import AIProviderInterface
from core.ai_analysis.providers.config import DEFAULT_CANDIDATE_MODEL_ID, ExecutionMode
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import sha256_canonical
from core.ai_analysis.validation import (
    TrustedValidationOutcome,
    VALIDATION_POLICY_VERSION,
    ValidationBindingProof,
    ValidationGateway,
    verify_validation_binding_proof,
)

PHASE_11_PRODUCTION_MODE_BLOCKED: bool = True

SAFE_CELERY_DISPATCH_KEYS = frozenset(
    {"analysis_id", "scan_id", "owner_id", "execution_environment"}
)
FORBIDDEN_BROKER_PAYLOAD_KEYS = frozenset(
    {
        "evidence",
        "evidence_records",
        "context",
        "prompt",
        "system_instruction",
        "claims",
        "draft_claims",
        "raw_response",
        "secret",
        "api_key",
        "gemini_api_key",
        "pseudonymization_map",
        "hmac_key",
        "dek",
        "kek",
    }
)


class ProductionModeBlockedError(ISAEError):
    """Raised when production execution or real-data analysis is attempted while production is blocked."""


class BrokerDispatchError(ISAEError):
    """Raised when Celery/Redis task dispatch fails after DB row creation."""


class ResultNotPublishableError(ISAEError):
    """Raised when a caller attempts to retrieve unapproved, rejected, review-pending, or tampered results."""


def assert_safe_celery_broker_message(message: Dict[str, Any]) -> Dict[str, Any]:
    """
    Guarantees Celery/Redis broker payloads contain ONLY minimal opaque reference IDs
    (`analysis_id`, `scan_id`, `owner_id`, `execution_environment`) — ZERO evidence, contexts,
    secrets, API keys, PseudonymizationMap, or AI outputs!
    """
    if not isinstance(message, dict):
        raise ContractViolationError("Celery broker payload must be a dict of minimal reference IDs.")
    keys = set(message.keys())
    bad_keys = {k for k in keys if k.lower() in FORBIDDEN_BROKER_PAYLOAD_KEYS}
    if bad_keys:
        raise ContractViolationError(
            f"FORBIDDEN_CELERY_BROKER_PAYLOAD: Sensitive fields {sorted(bad_keys)} are strictly prohibited in Redis/Celery."
        )
    extra = keys - SAFE_CELERY_DISPATCH_KEYS
    missing = SAFE_CELERY_DISPATCH_KEYS - keys
    if extra or missing:
        raise ContractViolationError(
            f"INVALID_CELERY_BROKER_SCHEMA: Expected exact keys {sorted(SAFE_CELERY_DISPATCH_KEYS)}, "
            f"got extra={sorted(extra)}, missing={sorted(missing)}."
        )
    if isinstance(message["owner_id"], bool) or not isinstance(message["owner_id"], int) or message["owner_id"] <= 0:
        raise ContractViolationError("Celery broker owner_id must be a positive integer.")
    return {
        "analysis_id": str(message["analysis_id"]),
        "scan_id": str(message["scan_id"]),
        "owner_id": int(message["owner_id"]),
        "execution_environment": str(message["execution_environment"]),
    }


@runtime_checkable
class AnalysisTaskDispatcher(Protocol):
    """Abstract task dispatcher implemented by Celery (`CeleryAnalysisTaskDispatcher`) or isolated test fakes."""

    def dispatch(
        self,
        *,
        analysis_id: str,
        scan_id: str,
        owner_id: int,
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"],
    ) -> str:
        """Schedules the background analysis task using minimal reference IDs only and returns `celery_task_id`."""
        ...


@dataclass(frozen=True)
class AnalysisRequestReceipt:
    """Safe receipt returned upon scheduling an analysis run."""

    analysis_id: str
    scan_id: str
    status: str
    validation_status: str
    coverage_status: str
    publishable: bool
    celery_task_id: Optional[str]
    input_fingerprint: str
    effective_config_hash: str


@dataclass(frozen=True)
class AnalysisExecutionSummary:
    """Outcome summary returned by worker execution (`execute_analysis_job`)."""

    analysis_id: str
    scan_id: str
    worker_action: Literal["executed", "noop_already_terminal", "noop_already_running", "cancelled", "failed"]
    status: str
    validation_status: str
    coverage_status: str
    publishable: bool
    logical_validation_eligible: bool
    operational_production_publishable: bool
    error_code: Optional[str] = None


class IntegratedAnalysisService:
    """
    Central Phase 11 Analysis Service bridging DB3 Revision 2, Celery/Redis, FastAPI,
    Phase 4 Privacy, Phase 7 Context Engineering, Phase 8 Provider Interface,
    Phase 9 Orchestrator, and Phase 10 Validation Gateway.
    """

    def __init__(
        self,
        *,
        session_factory: Callable[[], Session],
        pkb_registry: ProjectKnowledgeRegistry,
        skb_registry: SecurityKnowledgeRegistry,
        prompt_registry: PromptRegistry,
        trust_keys: OperationalTrustKeyBundle,
        protection_guard: DataProtectionStorageGuard,
        provider: AIProviderInterface,
        task_dispatcher: Optional[AnalysisTaskDispatcher] = None,
        validation_gateway: Optional[ValidationGateway] = None,
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
        data_origin: str = "synthetic_test",
    ) -> None:
        self._session_factory = session_factory
        self._pkb = pkb_registry
        self._skb = skb_registry
        self._prompts = prompt_registry
        self._trust_keys = trust_keys
        self._trust_keys.validate()
        self._guard = protection_guard
        self._provider = provider
        self._dispatcher = task_dispatcher
        self._gateway = validation_gateway if validation_gateway is not None else ValidationGateway()
        self._env = execution_environment
        self._data_origin = data_origin

    def _assert_not_production_blocked(self, env: str, data_origin: str) -> None:
        if PHASE_11_PRODUCTION_MODE_BLOCKED and env == "production":
            raise ProductionModeBlockedError(
                "ISAE_PRODUCTION_MODE_BLOCKED: Production AI analysis remains strictly disabled during Phase 11 "
                "(requires full Gemini live compatibility, SKB human sign-off, DPA verification, "
                "Centralized Data Protection per ADR-007, and Phase 14 evaluation)."
            )
        if PHASE_11_PRODUCTION_MODE_BLOCKED and data_origin != "synthetic_test":
            raise ProductionModeBlockedError(
                "REAL_DATA_ANALYSIS_BLOCKED: Real scan data analysis is blocked during Phase 11; "
                "only isolated synthetic_test fixtures are permitted."
            )

    def _current_versions(self) -> VersionManifest:
        return VersionManifest(
            project_kb_version=self._pkb.manifest.kb_version,
            security_kb_version=self._skb.manifest.kb_version,
            policy_version=VALIDATION_POLICY_VERSION,
            system_prompt_version=self._prompts.prompt_bundle_version,
            privacy_policy_version=PRIVACY_POLICY_VERSION,
            redaction_policy_version=REDACTION_POLICY_VERSION,
        )

    # ------------------------------------------------------------------
    # 1. Request & Schedule Analysis (Transaction-Before-Dispatch!)
    # ------------------------------------------------------------------

    def request_analysis(
        self,
        *,
        access: AccessContext,
        model_config: Optional[ModelConfig] = None,
        execution_environment: Optional[Literal["isolated_dev_test", "external_synthetic_test", "production"]] = None,
        data_origin: Optional[str] = None,
    ) -> AnalysisRequestReceipt:
        env = execution_environment or self._env
        origin = data_origin or self._data_origin
        self._assert_not_production_blocked(env, origin)

        analysis_id = str(uuid.uuid4())
        versions = self._current_versions()
        provider_info = self._provider.get_provider_info()
        resolved_model_config = (
            model_config
            if model_config is not None
            else ModelConfig(model_id=DEFAULT_CANDIDATE_MODEL_ID)
        )
        eff_cfg_hash = compute_effective_config_hash(
            versions=versions,
            model_config=resolved_model_config,
            validation_policy_version=VALIDATION_POLICY_VERSION,
            execution_environment=env,
        )
        now = datetime.now(timezone.utc)

        # Transaction 1: Verify ownership, compute deterministic input_fingerprint, and commit `pending` row
        # BEFORE dispatching any Celery task (eliminates race where worker runs before DB commit!).
        with self._session_factory() as db:
            with db.begin():
                inp_builder = DB3AnalysisInputBuilder(db)
                inp, _ = inp_builder.build_input_and_pseudonymizer(access=access, analysis_id=analysis_id)
                repo = DB3AnalysisRecordRepository(
                    db,
                    protection_guard=self._guard,
                    data_origin=origin,
                    execution_environment=env,
                )
                meta = ExecutionMetadata(
                    analysis_id=analysis_id,
                    scan_id=access.scan_id,
                    provider_name=provider_info.provider_id,
                    model_name=resolved_model_config.model_id,
                    versions=versions,
                    input_fingerprint=inp.input_fingerprint,
                    content_hash=None,
                    status=ExecutionStatus.PENDING,
                    validation_status=ValidationDecision.NOT_VALIDATED,
                    coverage_status=CoverageStatus.INCOMPLETE,
                    publishable=False,
                    created_at=now,
                )
                repo.create_execution(
                    access,
                    meta,
                    effective_config_hash=eff_cfg_hash,
                )
                input_fp = inp.input_fingerprint

        # Dispatch AFTER commit using ONLY minimal opaque reference IDs!
        celery_task_id: Optional[str] = None
        if self._dispatcher is not None:
            safe_msg = assert_safe_celery_broker_message(
                {
                    "analysis_id": analysis_id,
                    "scan_id": access.scan_id,
                    "owner_id": access.owner_id,
                    "execution_environment": env,
                }
            )
            try:
                celery_task_id = self._dispatcher.dispatch(
                    analysis_id=safe_msg["analysis_id"],
                    scan_id=safe_msg["scan_id"],
                    owner_id=safe_msg["owner_id"],
                    execution_environment=env,
                )
            except Exception as exc:
                # Transaction 2 (Compensating): Mark row `failed` cleanly so ZERO misleading stuck `pending` rows exist!
                with self._session_factory() as db:
                    with db.begin():
                        repo = DB3AnalysisRecordRepository(
                            db,
                            protection_guard=self._guard,
                            data_origin=origin,
                            execution_environment=env,
                        )
                        cur = repo.get_execution(access, analysis_id)
                        if cur is not None and cur.status == ExecutionStatus.PENDING:
                            failed_meta = cur.model_copy(
                                update={"status": ExecutionStatus.FAILED, "publishable": False}
                            )
                            repo.transition_execution(
                                access,
                                analysis_id,
                                failed_meta,
                                error_message="BROKER_DISPATCH_FAILED: Task scheduling failed cleanly.",
                            )
                raise BrokerDispatchError("BROKER_DISPATCH_FAILED: Failed to schedule background analysis task.") from exc

            # Persist `celery_task_id` on the committed row
            with self._session_factory() as db:
                with db.begin():
                    repo = DB3AnalysisRecordRepository(
                        db,
                        protection_guard=self._guard,
                        data_origin=origin,
                        execution_environment=env,
                    )
                    repo.set_celery_task_id(access, analysis_id, celery_task_id)

        return AnalysisRequestReceipt(
            analysis_id=analysis_id,
            scan_id=access.scan_id,
            status=ExecutionStatus.PENDING.value,
            validation_status=ValidationDecision.NOT_VALIDATED.value,
            coverage_status=CoverageStatus.INCOMPLETE.value,
            publishable=False,
            celery_task_id=celery_task_id,
            input_fingerprint=input_fp,
            effective_config_hash=eff_cfg_hash,
        )

    # ------------------------------------------------------------------
    # 2. Worker Execution Path (At-Least-Once Idempotent & Fail-Closed!)
    # ------------------------------------------------------------------

    def execute_analysis_job(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        model_config: ModelConfig,
        worker_task_id: Optional[str] = None,
        worker_claim_id: Optional[str] = None,
        lease_ttl_seconds: int = DEFAULT_WORKER_LEASE_TTL_SECONDS,
        allow_expired_lease_reclaim: bool = True,
        usage_policy: Optional[KnowledgeUsagePolicy] = None,
        approval: Optional[DataProcessingApproval] = None,
        execution_environment: Optional[Literal["isolated_dev_test", "external_synthetic_test", "production"]] = None,
        data_origin: Optional[str] = None,
        allow_logical_publishable_in_isolated_test: bool = False,
        validated_synthesis_claims_fn: Optional[Callable[[TrustedValidationOutcome], Sequence[DraftSecurityClaim]]] = None,
        now: Optional[datetime] = None,
    ) -> AnalysisExecutionSummary:
        env = execution_environment or self._env
        origin = data_origin or self._data_origin
        self._assert_not_production_blocked(env, origin)

        # Configure cross-process operational HMAC keys for validation & review authorities
        self._trust_keys.apply_to_validation_runtime()
        active_claim_id = worker_claim_id or f"claim-{uuid.uuid4().hex}"

        # Step A: Atomic claim (`pending -> preparing` or expired-lease reclaim); handles `at-least-once` redelivery & pre-cancel!
        with self._session_factory() as db:
            with db.begin():
                repo = DB3AnalysisRecordRepository(
                    db,
                    protection_guard=self._guard,
                    data_origin=origin,
                    execution_environment=env,
                )
                claim_state, claimed_meta = repo.claim_execution_for_worker(
                    access,
                    analysis_id,
                    worker_task_id=worker_task_id,
                    worker_claim_id=active_claim_id,
                    lease_ttl_seconds=lease_ttl_seconds,
                    allow_expired_lease_reclaim=allow_expired_lease_reclaim,
                    now=now,
                )
                if claim_state == "not_found":
                    raise CrossTenantViolationError(
                        "UNAUTHORIZED_OR_MISSING_ANALYSIS: Worker denied execution outside authorized owner/scan scope."
                    )
                if claim_state == "already_terminal" and claimed_meta is not None:
                    return AnalysisExecutionSummary(
                        analysis_id=analysis_id,
                        scan_id=access.scan_id,
                        worker_action="noop_already_terminal",
                        status=claimed_meta.status.value,
                        validation_status=claimed_meta.validation_status.value,
                        coverage_status=claimed_meta.coverage_status.value,
                        publishable=claimed_meta.publishable,
                        logical_validation_eligible=False,
                        operational_production_publishable=False,
                    )
                if claim_state == "already_running" and claimed_meta is not None:
                    return AnalysisExecutionSummary(
                        analysis_id=analysis_id,
                        scan_id=access.scan_id,
                        worker_action="noop_already_running",
                        status=claimed_meta.status.value,
                        validation_status=claimed_meta.validation_status.value,
                        coverage_status=claimed_meta.coverage_status.value,
                        publishable=False,
                        logical_validation_eligible=False,
                        operational_production_publishable=False,
                    )
                if claim_state == "cancelled" and claimed_meta is not None:
                    return AnalysisExecutionSummary(
                        analysis_id=analysis_id,
                        scan_id=access.scan_id,
                        worker_action="cancelled",
                        status=ExecutionStatus.CANCELLED.value,
                        validation_status=ValidationDecision.NOT_VALIDATED.value,
                        coverage_status=CoverageStatus.INCOMPLETE.value,
                        publishable=False,
                        logical_validation_eligible=False,
                        operational_production_publishable=False,
                    )

        # Step B: Build DeepImmutableSnapshot + alias-aligned StrictPseudonymizer from DB3
        try:
            with self._session_factory() as db:
                inp_builder = DB3AnalysisInputBuilder(db)
                snapshot, pseudonymizer = inp_builder.build_snapshot(
                    access=access,
                    analysis_id=analysis_id,
                )

            # Check cancellation before entering ANALYZING
            with self._session_factory() as db:
                with db.begin():
                    repo = DB3AnalysisRecordRepository(
                        db,
                        protection_guard=self._guard,
                        data_origin=origin,
                        execution_environment=env,
                    )
                    if repo.is_cancel_requested(access, analysis_id):
                        cur = repo.get_execution(access, analysis_id)
                        if cur is not None:
                            repo.transition_execution(
                                access,
                                analysis_id,
                                cur.model_copy(update={"status": ExecutionStatus.CANCELLED, "publishable": False}),
                                expected_worker_claim_id=active_claim_id,
                            )
                        pseudonymizer.mapping.release(access=access, analysis_id=analysis_id)
                        return AnalysisExecutionSummary(
                            analysis_id=analysis_id,
                            scan_id=access.scan_id,
                            worker_action="cancelled",
                            status=ExecutionStatus.CANCELLED.value,
                            validation_status=ValidationDecision.NOT_VALIDATED.value,
                            coverage_status=CoverageStatus.INCOMPLETE.value,
                            publishable=False,
                            logical_validation_eligible=False,
                            operational_production_publishable=False,
                        )
                    cur = repo.get_execution(access, analysis_id)
                    if cur is not None and cur.status == ExecutionStatus.PREPARING:
                        repo.transition_execution(
                            access,
                            analysis_id,
                            cur.model_copy(update={"status": ExecutionStatus.ANALYZING, "publishable": False}),
                            expected_worker_claim_id=active_claim_id,
                            renew_lease_ttl_seconds=lease_ttl_seconds,
                        )

            # Step C: Configure Privacy Gate with cross-worker PostgreSQL nonce store + operational HMAC key
            provider_id = self._provider.get_provider_info().provider_id
            eff_privacy_cfg = PrivacyPolicyConfig(
                allow_external_ai=True,
                allowed_providers=(provider_id,),
                allowed_models=(model_config.model_id,),
                allowed_synthetic_data_tiers=("paid_zero_retention", "enterprise_dpa"),
                require_dpa_review=True,
            )
            nonce_store = DB3AttestationNonceStore(self._session_factory)
            att_svc = PrivacyAttestationService(
                signing_key=self._trust_keys.privacy_attestation_key,
                nonce_store=nonce_store,
            )
            privacy_gate = FinalPrivacyPolicyGate(
                policy_engine=PrivacyPolicyEngine(policy=eff_privacy_cfg),
                attestation_service=att_svc,
            )

            orchestrator = AnalysisOrchestrator(
                pkb_registry=self._pkb,
                skb_registry=self._skb,
                prompt_registry=self._prompts,
                privacy_gate=privacy_gate,
                provider=self._provider,
            )

            eff_policy = (
                usage_policy
                if usage_policy is not None
                else KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)
            )
            eff_approval = (
                approval
                if approval is not None
                else DataProcessingApproval(
                    provider_name=provider_id,
                    account_tier="paid_zero_retention",
                    dpa_or_terms_reviewed=True,
                    terms_source_url="https://ai.google.dev/gemini-api/terms",
                    terms_reviewed_date=date(2026, 12, 9),
                    allows_real_scan_data=False,
                    allows_synthetic_data=True,
                    zero_data_retention_confirmed=True,
                )
            )
            cancel_ev = threading.Event()

            # Check cancellation right before orchestration
            with self._session_factory() as db:
                repo = DB3AnalysisRecordRepository(
                    db, protection_guard=self._guard, data_origin=origin, execution_environment=env
                )
                if repo.is_cancel_requested(access, analysis_id):
                    cancel_ev.set()

            handoff = orchestrator.run_analysis(
                snapshot=snapshot,
                access=access,
                model_config=model_config,
                execution_mode="isolated_dev_test",
                usage_policy=eff_policy,
                account_tier="paid_zero_retention",
                data_origin=origin,
                data_origin_source="system_trusted",
                approval=eff_approval,
                privacy_policy_config=eff_privacy_cfg,
                cancel_event=cancel_ev,
            )

            # Check cancellation right after orchestration (before entering VALIDATING)
            mid_cancelled = handoff.execution_metadata.status == ExecutionStatus.CANCELLED
            if not mid_cancelled:
                with self._session_factory() as db:
                    repo = DB3AnalysisRecordRepository(
                        db, protection_guard=self._guard, data_origin=origin, execution_environment=env
                    )
                    mid_cancelled = repo.is_cancel_requested(access, analysis_id)

            if mid_cancelled:
                pseudonymizer.mapping.release(access=access, analysis_id=analysis_id)
                with self._session_factory() as db:
                    with db.begin():
                        repo = DB3AnalysisRecordRepository(
                            db, protection_guard=self._guard, data_origin=origin, execution_environment=env
                        )
                        cur = repo.get_execution(access, analysis_id)
                        if cur is not None and cur.status != ExecutionStatus.CANCELLED:
                            repo.transition_execution(
                                access,
                                analysis_id,
                                cur.model_copy(update={"status": ExecutionStatus.CANCELLED, "publishable": False}),
                                expected_worker_claim_id=active_claim_id,
                            )
                return AnalysisExecutionSummary(
                    analysis_id=analysis_id,
                    scan_id=access.scan_id,
                    worker_action="cancelled",
                    status=ExecutionStatus.CANCELLED.value,
                    validation_status=ValidationDecision.NOT_VALIDATED.value,
                    coverage_status=CoverageStatus.INCOMPLETE.value,
                    publishable=False,
                    logical_validation_eligible=False,
                    operational_production_publishable=False,
                )

            with self._session_factory() as db:
                with db.begin():
                    repo = DB3AnalysisRecordRepository(
                        db, protection_guard=self._guard, data_origin=origin, execution_environment=env
                    )
                    cur = repo.get_execution(access, analysis_id)
                    if cur is not None and cur.status == ExecutionStatus.ANALYZING:
                        repo.transition_execution(
                            access,
                            analysis_id,
                            cur.model_copy(update={"status": ExecutionStatus.VALIDATING, "publishable": False}),
                            expected_worker_claim_id=active_claim_id,
                            renew_lease_ttl_seconds=lease_ttl_seconds,
                        )

            # Step D: Run Phase 10 Validation Gateway (with active PseudonymizationMap for VG-15 fail-closed check!)
            outcome = self._gateway.validate_handoff_detailed(
                handoff,
                snapshot=snapshot,
                access=access,
                execution_environment=env,
                usage_policy=eff_policy,
                pkb_registry=self._pkb,
                skb_registry=self._skb,
                pseudonymization_map=pseudonymizer.mapping,
                require_pseudonymization_map=True,
                allow_logical_publishable_in_isolated_test=allow_logical_publishable_in_isolated_test,
            )

            # Optional validated synthesis pass (ONLY when underlying batches were accepted and test supplies synthesis drafts)
            if validated_synthesis_claims_fn is not None and outcome.validation_report.overall_decision in (
                ValidationDecision.ACCEPTED,
                ValidationDecision.ACCEPTED_WITH_WARNINGS,
            ):
                synth_claims = validated_synthesis_claims_fn(outcome)
                _, outcome = self._gateway.validate_final_synthesis(
                    batch_outcome=outcome,
                    bundle=handoff,
                    snapshot=snapshot,
                    access=access,
                    synthesis_draft_claims=synth_claims,
                    execution_environment=env,
                    usage_policy=eff_policy,
                    pkb_registry=self._pkb,
                    skb_registry=self._skb,
                    pseudonymization_map=pseudonymizer.mapping,
                    allow_logical_publishable_in_isolated_test=allow_logical_publishable_in_isolated_test,
                )

            # Release in-memory PseudonymizationMap immediately after validation completes!
            pseudonymizer.mapping.release(access=access, analysis_id=analysis_id)

            # Step E: Persist finalized AnalysisOutput, ValidationReport, BindingProof & reference_snapshot
            #         strictly through ADR-007 DataProtectionStorageGuard with worker lease fencing
            #         and atomic mid-execution cancellation verification!
            ref_snapshot = {
                "input_fingerprint": snapshot.analysis_input.input_fingerprint,
                "snapshot_hash": snapshot.snapshot_hash,
                "computed_statistics": snapshot.analysis_input.computed_statistics.model_dump(mode="json"),
                "enrichment_references": [
                    r.model_dump(mode="json") for r in snapshot.analysis_input.enrichment_references
                ],
                "versions": handoff.execution_metadata.versions.model_dump(mode="json"),
            }
            with self._session_factory() as db:
                with db.begin():
                    repo = DB3AnalysisRecordRepository(
                        db, protection_guard=self._guard, data_origin=origin, execution_environment=env
                    )
                    save_state = repo.save_analysis_output(
                        access,
                        outcome.analysis_output,
                        reference_snapshot=ref_snapshot,
                        binding_proof_dict=outcome.binding_proof.model_dump(mode="json"),
                        expected_worker_claim_id=active_claim_id,
                    )

            if save_state == "cancelled":
                return AnalysisExecutionSummary(
                    analysis_id=analysis_id,
                    scan_id=access.scan_id,
                    worker_action="cancelled",
                    status=ExecutionStatus.CANCELLED.value,
                    validation_status=ValidationDecision.NOT_VALIDATED.value,
                    coverage_status=CoverageStatus.INCOMPLETE.value,
                    publishable=False,
                    logical_validation_eligible=False,
                    operational_production_publishable=False,
                )

            meta_final = outcome.analysis_output.execution_metadata
            return AnalysisExecutionSummary(
                analysis_id=analysis_id,
                scan_id=access.scan_id,
                worker_action="reclaimed_executed" if claim_state == "reclaimed" else "executed",
                status=meta_final.status.value,
                validation_status=meta_final.validation_status.value,
                coverage_status=meta_final.coverage_status.value,
                publishable=meta_final.publishable,
                logical_validation_eligible=outcome.publication_eligibility.logical_validation_eligible,
                operational_production_publishable=outcome.publication_eligibility.operational_production_publishable,
            )

        except WorkerLeaseLostError:
            # Another worker reclaimed the lease after timeout — abort cleanly WITHOUT overwriting DB!
            return AnalysisExecutionSummary(
                analysis_id=analysis_id,
                scan_id=access.scan_id,
                worker_action="lease_lost_aborted",
                status="lease_lost",
                validation_status=ValidationDecision.NOT_VALIDATED.value,
                coverage_status=CoverageStatus.INCOMPLETE.value,
                publishable=False,
                logical_validation_eligible=False,
                operational_production_publishable=False,
                error_code="WORKER_LEASE_LOST",
            )
        except Exception as exc:
            # Strict Fail-Closed: NEVER fall back silently to Deterministic Summary!
            with self._session_factory() as db:
                with db.begin():
                    repo = DB3AnalysisRecordRepository(
                        db, protection_guard=self._guard, data_origin=origin, execution_environment=env
                    )
                    cur = repo.get_execution(access, analysis_id)
                    if cur is not None and cur.status not in (
                        ExecutionStatus.COMPLETED,
                        ExecutionStatus.FAILED,
                        ExecutionStatus.REJECTED,
                        ExecutionStatus.CANCELLED,
                    ):
                        try:
                            repo.transition_execution(
                                access,
                                analysis_id,
                                cur.model_copy(update={"status": ExecutionStatus.FAILED, "publishable": False}),
                                error_message=f"ANALYSIS_EXECUTION_FAILED:{type(exc).__name__}",
                                expected_worker_claim_id=active_claim_id,
                            )
                        except WorkerLeaseLostError:
                            pass
            raise

    def recover_stale_active_runs(
        self,
        *,
        pending_dispatch_timeout_seconds: int = DEFAULT_PENDING_DISPATCH_TIMEOUT_SECONDS,
        now: Optional[datetime] = None,
    ) -> Dict[str, Tuple[str, ...]]:
        """Recovers stranded undispatched `pending` rows and expired-lease worker rows cleanly."""
        with self._session_factory() as db:
            with db.begin():
                repo = DB3AnalysisRecordRepository(
                    db,
                    protection_guard=self._guard,
                    data_origin=self._data_origin,
                    execution_environment=self._env,
                )
                return repo.recover_stale_active_runs(
                    pending_dispatch_timeout_seconds=pending_dispatch_timeout_seconds,
                    now=now,
                )

    # ------------------------------------------------------------------
    # 3. Query Status, List, Cancel, Retrieve Authorized Validated Result
    # ------------------------------------------------------------------

    def get_analysis_status(self, *, access: AccessContext, analysis_id: str) -> Dict[str, Any]:
        with self._session_factory() as db:
            repo = DB3AnalysisRecordRepository(
                db, protection_guard=self._guard, data_origin=self._data_origin, execution_environment=self._env
            )
            details = repo.get_row_details(access, analysis_id)
            if details is None:
                raise RepositoryAccessError("ANALYSIS_NOT_FOUND: Analysis not found in authorized owner/scan scope.")
            return details

    def list_scan_analyses(self, *, access: AccessContext) -> Tuple[Dict[str, Any], ...]:
        with self._session_factory() as db:
            repo = DB3AnalysisRecordRepository(
                db, protection_guard=self._guard, data_origin=self._data_origin, execution_environment=self._env
            )
            metas = repo.list_executions_for_scan(access)
            return tuple(
                {
                    "analysis_id": m.analysis_id,
                    "scan_id": m.scan_id,
                    "provider_name": m.provider_name,
                    "model_name": m.model_name,
                    "status": m.status.value,
                    "validation_status": m.validation_status.value,
                    "coverage_status": m.coverage_status.value,
                    "publishable": m.publishable,
                    "created_at": m.created_at.isoformat(),
                    "completed_at": m.completed_at.isoformat() if m.completed_at else None,
                }
                for m in metas
            )

    def request_cancellation(self, *, access: AccessContext, analysis_id: str) -> Dict[str, Any]:
        with self._session_factory() as db:
            with db.begin():
                repo = DB3AnalysisRecordRepository(
                    db, protection_guard=self._guard, data_origin=self._data_origin, execution_environment=self._env
                )
                outcome_label, meta = repo.request_cancellation(access, analysis_id)
                return {
                    "analysis_id": meta.analysis_id,
                    "scan_id": meta.scan_id,
                    "cancellation_outcome": outcome_label,
                    "status": meta.status.value,
                    "publishable": meta.publishable,
                }

    def get_authorized_result(self, *, access: AccessContext, analysis_id: str) -> Dict[str, Any]:
        """
        Retrieves ONLY authorized, validated, HMAC-binding-verified analysis results.
        NEVER returns raw AI responses, unvalidated draft claims, rejected claims, or unpublishable results!
        """
        self._trust_keys.apply_to_validation_runtime()
        with self._session_factory() as db:
            repo = DB3AnalysisRecordRepository(
                db, protection_guard=self._guard, data_origin=self._data_origin, execution_environment=self._env
            )
            output = repo.get_analysis_output(access, analysis_id)
            proof_dict = repo.get_binding_proof_dict(access, analysis_id)
            if output is None:
                raise RepositoryAccessError("ANALYSIS_RESULT_NOT_AVAILABLE: No validated output stored for this analysis.")

            meta = output.execution_metadata
            if (
                not meta.publishable
                or meta.status != ExecutionStatus.COMPLETED
                or meta.validation_status not in (ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS)
            ):
                raise ResultNotPublishableError(
                    "ANALYSIS_NOT_PUBLISHABLE: Unapproved, incomplete, review-required, or rejected analysis "
                    f"results cannot be returned (status={meta.status.value!r}, "
                    f"validation_status={meta.validation_status.value!r}, publishable={meta.publishable})."
                )

            if proof_dict is None:
                raise ResultNotPublishableError("MISSING_VALIDATION_BINDING_PROOF: Result lacks HMAC binding proof.")

            proof = ValidationBindingProof.model_validate(proof_dict)
            ok, reasons = verify_validation_binding_proof(
                proof,
                validation_report=output.validation_report,
                expected_scan_id=access.scan_id,
                expected_input_fingerprint=meta.input_fingerprint,
                expected_batch_ids=proof.evaluated_batch_ids,
                expected_analysis_id=meta.analysis_id,
                expected_owner_id=access.owner_id,
                expected_output_content_hash=meta.content_hash,
            )
            if not ok:
                raise ResultNotPublishableError(
                    f"INVALID_VALIDATION_BINDING_PROOF: Cross-process binding verification failed: {reasons}"
                )

            # Return ONLY explicitly publishable accepted claims (zero rejected/review/draft claims!)
            publishable_claims = [
                c.model_dump(mode="json")
                for c in output.claims
                if c.claim_publishable
                and c.claim_validation_status in (ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS)
            ]
            return {
                "analysis_id": meta.analysis_id,
                "scan_id": meta.scan_id,
                "provider_name": meta.provider_name,
                "model_name": meta.model_name,
                "status": meta.status.value,
                "validation_status": meta.validation_status.value,
                "coverage_status": meta.coverage_status.value,
                "publishable": meta.publishable,
                "operational_production_publishable": False,
                "content_hash": meta.content_hash,
                "claims": publishable_claims,
                "uncertainties_summary": list(output.uncertainties_summary),
                "missing_information": list(output.missing_information),
                "analysis_limitations": list(output.analysis_limitations),
            }

    # ------------------------------------------------------------------
    # 4. Explicit Independent Deterministic Summary (NEVER Auto-Fallback!)
    # ------------------------------------------------------------------

    def generate_explicit_deterministic_summary(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
    ) -> DeterministicSummaryResult:
        """Explicit Non-AI Deterministic Security Summary — completely independent of AI analysis."""
        with self._session_factory() as db:
            inp_builder = DB3AnalysisInputBuilder(db)
            snapshot, _ = inp_builder.build_snapshot(access=access, analysis_id=analysis_id)
        return DeterministicSummaryService().generate_summary(
            snapshot=snapshot,
            access=access,
            explicit_non_ai_request=True,
        )
