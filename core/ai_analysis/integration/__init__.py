"""
Phase 11 — Database & Task Integration Package (`core/ai_analysis/integration/`).

Intentionally isolated from core Phase 3–10 domain packages so existing AST zero-DB/Web/Celery
isolation invariants across Phases 3–10 remain 100% intact.
"""

from core.ai_analysis.integration.analysis_service import (
    AnalysisExecutionSummary,
    AnalysisRequestReceipt,
    AnalysisTaskDispatcher,
    BrokerDispatchError,
    FORBIDDEN_BROKER_PAYLOAD_KEYS,
    IntegratedAnalysisService,
    PHASE_11_PRODUCTION_MODE_BLOCKED,
    ProductionModeBlockedError,
    ResultNotPublishableError,
    SAFE_CELERY_DISPATCH_KEYS,
    assert_safe_celery_broker_message,
)
from core.ai_analysis.integration.celery_tasks import (
    CeleryAnalysisTaskDispatcher,
    ISAE_CELERY_PRODUCTION_ENABLED,
    ISAE_CELERY_TASK_NAME,
    TupleLikeServiceContext,
    celery_isae_run_security_analysis,
    register_isolated_worker_service_factory,
)
from core.ai_analysis.integration.data_protection import (
    CentralizedDataProtectionBoundary,
    DataProtectionStorageGuard,
    DataProtectionUnavailableError,
    ForbiddenPersistenceArtifactError,
    PROTECTED_ARTIFACT_KINDS,
    ProtectedArtifactKind,
    ProtectedStorageEnvelope,
)
from core.ai_analysis.integration.db3_repositories import (
    ACTIVE_DB_STATUSES,
    ActiveAnalysisConflictError,
    DB3AnalysisRecordRepository,
    DB3AttestationNonceStore,
    DB3AuthorizedScanDataRepository,
    DB3BatchCheckpointRepository,
    DB3EvidenceSnapshotRepository,
    DB3HumanReviewRepository,
    DB3RepairBudgetRepository,
    DEFAULT_PENDING_DISPATCH_TIMEOUT_SECONDS,
    DEFAULT_WORKER_LEASE_TTL_SECONDS,
    WorkerLeaseLostError,
    build_isolated_db3_session_factory,
    compute_effective_config_hash,
)
from core.ai_analysis.integration.input_builder import (
    DB3AnalysisInputBuilder,
    parse_scan_uuid,
)
from core.ai_analysis.integration.report_repository import (
    DB3ReportRepository,
    ReportIntegrityError,
)
from core.ai_analysis.integration.report_service import (
    IntegratedReportService,
    PHASE_12_PRODUCTION_MODE_BLOCKED,
)
from core.ai_analysis.integration.trust_keys import (
    ENV_VAR_BY_PURPOSE,
    EnvOperationalTrustKeyProvider,
    MIN_HMAC_KEY_BYTES,
    OperationalTrustKeyBundle,
    OperationalTrustKeyProvider,
    TrustKeyConfigurationError,
    TrustKeyPurpose,
    create_isolated_test_key_bundle,
)

__all__ = [
    "PHASE_11_PRODUCTION_MODE_BLOCKED",
    "ISAE_CELERY_PRODUCTION_ENABLED",
    "ISAE_CELERY_TASK_NAME",
    "SAFE_CELERY_DISPATCH_KEYS",
    "FORBIDDEN_BROKER_PAYLOAD_KEYS",
    "MIN_HMAC_KEY_BYTES",
    "ENV_VAR_BY_PURPOSE",
    "PROTECTED_ARTIFACT_KINDS",
    "ACTIVE_DB_STATUSES",
    "TrustKeyPurpose",
    "TrustKeyConfigurationError",
    "OperationalTrustKeyBundle",
    "OperationalTrustKeyProvider",
    "EnvOperationalTrustKeyProvider",
    "create_isolated_test_key_bundle",
    "ProtectedArtifactKind",
    "ProtectedStorageEnvelope",
    "CentralizedDataProtectionBoundary",
    "DataProtectionUnavailableError",
    "ForbiddenPersistenceArtifactError",
    "DataProtectionStorageGuard",
    "DB3AnalysisInputBuilder",
    "parse_scan_uuid",
    "ActiveAnalysisConflictError",
    "WorkerLeaseLostError",
    "DEFAULT_WORKER_LEASE_TTL_SECONDS",
    "DEFAULT_PENDING_DISPATCH_TIMEOUT_SECONDS",
    "build_isolated_db3_session_factory",
    "compute_effective_config_hash",
    "DB3AuthorizedScanDataRepository",
    "DB3EvidenceSnapshotRepository",
    "DB3AnalysisRecordRepository",
    "DB3BatchCheckpointRepository",
    "DB3RepairBudgetRepository",
    "DB3HumanReviewRepository",
    "DB3AttestationNonceStore",
    "DB3ReportRepository",
    "ReportIntegrityError",
    "IntegratedReportService",
    "PHASE_12_PRODUCTION_MODE_BLOCKED",
    "ProductionModeBlockedError",
    "BrokerDispatchError",
    "ResultNotPublishableError",
    "assert_safe_celery_broker_message",
    "AnalysisTaskDispatcher",
    "AnalysisRequestReceipt",
    "AnalysisExecutionSummary",
    "IntegratedAnalysisService",
    "TupleLikeServiceContext",
    "celery_isae_run_security_analysis",
    "register_isolated_worker_service_factory",
    "CeleryAnalysisTaskDispatcher",
]
