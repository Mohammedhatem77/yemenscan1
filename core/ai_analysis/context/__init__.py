"""
Phase 7 — Context Engineering & Deterministic RAG Package (`core/ai_analysis/context/`).
"""

from core.ai_analysis.context.batch_planner import BatchPlanner
from core.ai_analysis.context.context_builder import (
    CORE_PROHIBITED_INFERENCES,
    MANDATORY_CONTEXT_SECTIONS,
    BuiltContextPackage,
    ContextBuilder,
)
from core.ai_analysis.context.contracts import (
    CONTEXT_CONTRACT_VERSION,
    RETRIEVAL_POLICY_VERSION,
    BatchPlan,
    ContextManifest,
    KnowledgeExclusionRecord,
    KnowledgeSelectionRecord,
    PayloadValidationIssue,
    PayloadValidationResult,
    PlannedBatch,
    PreparedProviderRequest,
    RelevanceTier,
    RetrievalConflictRecord,
    RetrievalManifest,
    RetrievalPolicyConfig,
    RetrievalQuery,
    StructuredContextEnvelope,
    SynthesisPlanContract,
    TokenBudgetConfig,
    TokenBudgetReport,
)
from core.ai_analysis.context.input_builder import (
    AnalysisInputBuilder,
    BuiltAnalysisBundle,
    InMemoryAuthorizedScanRepository,
    compute_authoritative_statistics,
)
from core.ai_analysis.context.payload_validator import FinalPayloadValidator
from core.ai_analysis.context.request_builder import (
    FakeProviderHarness,
    ProviderRequestBuilder,
)
from core.ai_analysis.context.retrieval import (
    DeterministicKnowledgeRetriever,
    RetrievalResult,
    build_retrieval_query,
)
from core.ai_analysis.context.token_budget import TokenBudgetManager

__all__ = [
    "CONTEXT_CONTRACT_VERSION",
    "CORE_PROHIBITED_INFERENCES",
    "MANDATORY_CONTEXT_SECTIONS",
    "RETRIEVAL_POLICY_VERSION",
    "AnalysisInputBuilder",
    "BatchPlan",
    "BatchPlanner",
    "BuiltAnalysisBundle",
    "BuiltContextPackage",
    "ContextBuilder",
    "ContextManifest",
    "DeterministicKnowledgeRetriever",
    "FakeProviderHarness",
    "FinalPayloadValidator",
    "InMemoryAuthorizedScanRepository",
    "KnowledgeExclusionRecord",
    "KnowledgeSelectionRecord",
    "PayloadValidationIssue",
    "PayloadValidationResult",
    "PlannedBatch",
    "PreparedProviderRequest",
    "ProviderRequestBuilder",
    "RelevanceTier",
    "RetrievalConflictRecord",
    "RetrievalManifest",
    "RetrievalPolicyConfig",
    "RetrievalQuery",
    "RetrievalResult",
    "StructuredContextEnvelope",
    "SynthesisPlanContract",
    "TokenBudgetConfig",
    "TokenBudgetManager",
    "TokenBudgetReport",
    "build_retrieval_query",
    "compute_authoritative_statistics",
]
