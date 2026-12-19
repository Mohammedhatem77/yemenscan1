"""
Public contract exports for YemScan ISAE (Phase 3 — Contracts & Core Foundations).

Exports all 12 approved contracts from Phase 2 v2.1 plus their typed sub-models.
"""

from core.ai_analysis.contracts.base import (
    CONTRACT_VERSION,
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    strict_json_loads,
)
from core.ai_analysis.contracts.claims import (
    AIAnalysisPayload,
    DraftSecurityClaim,
    RemediationCodeBlock,
    SecurityClaim,
)
from core.ai_analysis.contracts.evidence import EvidenceRecord, ExternalEvidenceView
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    ExternalAnalysisPayload,
    ExternalAssetView,
    ExternalFindingView,
    InternalAssetRecord,
    InternalFindingRecord,
    ModelFingerprintParams,
    SeverityCounts,
    ToolExecutionSummary,
    VersionManifest,
)
from core.ai_analysis.contracts.lifecycle import (
    PUBLISHABLE_COVERAGE_STATUSES,
    PUBLISHABLE_VALIDATION_DECISIONS,
    AnalysisOutput,
    CoverageDetails,
    CoverageUnitRecord,
    ExecutionMetadata,
)
from core.ai_analysis.contracts.provenance import (
    CVSSAssessmentRecord,
    DataLimitationRecord,
    EnrichmentReference,
    ExternalKnowledgeSnippet,
    KnowledgeReference,
    ReferenceQualityFlags,
)
from core.ai_analysis.contracts.provider import (
    ModelCapabilities,
    ModelConfig,
    ProviderConfig,
    ProviderRequest,
    ProviderResponse,
    TokenUsage,
)
from core.ai_analysis.contracts.validation import ValidationIssue, ValidationReport

__all__ = [
    "CONTRACT_VERSION",
    "SHA256_HEX_PATTERN",
    "StrictImmutableModel",
    "strict_json_loads",
    # 12 Core Approved Contracts
    "AnalysisInput",
    "ExternalAnalysisPayload",
    "AnalysisOutput",
    "AIAnalysisPayload",
    "SecurityClaim",
    "EvidenceRecord",
    "KnowledgeReference",
    "EnrichmentReference",
    "ValidationReport",
    "ValidationIssue",
    "ExecutionMetadata",
    "CoverageDetails",
    # Typed Supporting Sub-Models
    "ReferenceQualityFlags",
    "CVSSAssessmentRecord",
    "DataLimitationRecord",
    "ExternalKnowledgeSnippet",
    "ExternalEvidenceView",
    "SeverityCounts",
    "ComputedStatistics",
    "ToolExecutionSummary",
    "VersionManifest",
    "ModelFingerprintParams",
    "InternalAssetRecord",
    "InternalFindingRecord",
    "ExternalAssetView",
    "ExternalFindingView",
    "RemediationCodeBlock",
    "DraftSecurityClaim",
    "CoverageUnitRecord",
    "PUBLISHABLE_VALIDATION_DECISIONS",
    "PUBLISHABLE_COVERAGE_STATUSES",
    # Model-Independent Provider Contracts (Phase 3 contracts only; adapter is Phase 8)
    "ProviderConfig",
    "ModelConfig",
    "ModelCapabilities",
    "TokenUsage",
    "ProviderRequest",
    "ProviderResponse",
]
