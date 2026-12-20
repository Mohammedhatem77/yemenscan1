"""
YemScan ISAE Knowledge Subsystem — PKB (Phase 5) & SKB (Phase 6) (Architecture v2.2).

Strictly local, structured, versioned, auditable, model-independent knowledge:
- Project Knowledge Base (PKB, Phase 5): YemScan architecture, tools, workflows, data semantics, and policies.
- Security Knowledge Base (SKB, Phase 6): Authoritative, official-source-backed security concepts,
  preconditions, evidence interpretation, impact/exploitability/risk models, standards, and defensive remediation.

Out of scope in Phases 5–6:
- Semantic Retrieval / RAG / Embeddings / Vector Databases (Phase 7)
- Gemini Provider Adapter & Live API Integration (Phase 8)
- Centralized Data Protection / Internal Encryption at Rest (ADR-007)
"""

from core.ai_analysis.knowledge.contracts import (
    DEV_TEST_ELIGIBLE_SKB_GOVERNANCE_STATES,
    PKB_ARCHITECTURE_DOC_VERSION,
    PKB_ID_PATTERN,
    PKB_PROJECT_BASELINE_VERSION,
    PKB_SCHEMA_VERSION,
    PKB_VERSION,
    SKB_ID_PATTERN,
    SKB_SCHEMA_VERSION,
    SKB_VERSION,
    TRUSTED_SKB_GOVERNANCE_STATES,
    AnalyticalGuidanceBlock,
    DataSemanticsEntry,
    GovernanceState,
    HumanSignoffStatus,
    ImplementationStatus,
    InternalSourceRef,
    KnowledgeManifest,
    KnowledgeManifestEntry,
    KnowledgeUsageMode,
    KnowledgeUsagePolicy,
    KnowledgeValidationIssue,
    KnowledgeValidationReport,
    ProjectKnowledgeDomain,
    ProjectKnowledgeItem,
    SecurityKnowledgeDomain,
    SecurityKnowledgeItem,
    SecurityKnowledgeManifest,
    SecurityKnowledgeManifestEntry,
    SourceProvenanceRecord,
    SourceStatus,
    TerminologyEntry,
)
from core.ai_analysis.knowledge.knowledge_loader import (
    DEFAULT_MAX_KB_JSON_DEPTH,
    DEFAULT_MAX_PKB_FILE_BYTES,
    DEFAULT_MAX_SKB_ITEMS,
    LoadedProjectKnowledgeBase,
    LoadedSecurityKnowledgeBase,
    ProjectKnowledgeLoader,
    SecurityKnowledgeLoader,
)
from core.ai_analysis.knowledge.knowledge_registry import (
    ProjectKnowledgeRegistry,
    ReviewStatusFilter,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.knowledge.knowledge_validator import (
    ProjectKnowledgeValidator,
    SecurityKnowledgeValidator,
)
from core.ai_analysis.knowledge.knowledge_version import (
    PKB_CHANGE_GOVERNANCE_RULES,
    SKB_CHANGE_GOVERNANCE_RULES,
    ChangeTrigger,
    PKBChangeRule,
    SKBChangeRule,
    SKBChangeTrigger,
    VersionBumpLevel,
    bind_pkb_and_skb_to_version_manifest,
    bind_pkb_to_version_manifest,
    compute_pkb_bundle_fingerprint,
    compute_pkb_item_integrity_hash,
    compute_skb_bundle_fingerprint,
    compute_skb_item_integrity_hash,
    get_change_governance_rule,
    get_skb_change_governance_rule,
    is_pkb_version_compatible_with_manifest,
    is_skb_version_compatible_with_manifest,
)
from core.ai_analysis.knowledge.project import get_default_pkb_root
from core.ai_analysis.knowledge.security import get_default_skb_root

__all__ = [
    # PKB (Phase 5)
    "PKB_VERSION",
    "PKB_SCHEMA_VERSION",
    "PKB_ARCHITECTURE_DOC_VERSION",
    "PKB_PROJECT_BASELINE_VERSION",
    "PKB_ID_PATTERN",
    "DEFAULT_MAX_PKB_FILE_BYTES",
    "ImplementationStatus",
    "ProjectKnowledgeDomain",
    "InternalSourceRef",
    "DataSemanticsEntry",
    "ProjectKnowledgeItem",
    "KnowledgeManifestEntry",
    "KnowledgeManifest",
    "KnowledgeValidationIssue",
    "KnowledgeValidationReport",
    "ChangeTrigger",
    "VersionBumpLevel",
    "PKBChangeRule",
    "PKB_CHANGE_GOVERNANCE_RULES",
    "get_change_governance_rule",
    "compute_pkb_item_integrity_hash",
    "compute_pkb_bundle_fingerprint",
    "bind_pkb_to_version_manifest",
    "is_pkb_version_compatible_with_manifest",
    "ProjectKnowledgeValidator",
    "LoadedProjectKnowledgeBase",
    "ProjectKnowledgeLoader",
    "ReviewStatusFilter",
    "ProjectKnowledgeRegistry",
    "get_default_pkb_root",
    # SKB (Phase 6)
    "SKB_VERSION",
    "SKB_SCHEMA_VERSION",
    "SKB_ID_PATTERN",
    "DEFAULT_MAX_KB_JSON_DEPTH",
    "DEFAULT_MAX_SKB_ITEMS",
    "TRUSTED_SKB_GOVERNANCE_STATES",
    "DEV_TEST_ELIGIBLE_SKB_GOVERNANCE_STATES",
    "SecurityKnowledgeDomain",
    "GovernanceState",
    "HumanSignoffStatus",
    "SourceStatus",
    "KnowledgeUsageMode",
    "KnowledgeUsagePolicy",
    "SourceProvenanceRecord",
    "AnalyticalGuidanceBlock",
    "TerminologyEntry",
    "SecurityKnowledgeItem",
    "SecurityKnowledgeManifestEntry",
    "SecurityKnowledgeManifest",
    "SKBChangeTrigger",
    "SKBChangeRule",
    "SKB_CHANGE_GOVERNANCE_RULES",
    "get_skb_change_governance_rule",
    "compute_skb_item_integrity_hash",
    "compute_skb_bundle_fingerprint",
    "bind_pkb_and_skb_to_version_manifest",
    "is_skb_version_compatible_with_manifest",
    "SecurityKnowledgeValidator",
    "LoadedSecurityKnowledgeBase",
    "SecurityKnowledgeLoader",
    "SecurityKnowledgeRegistry",
    "get_default_skb_root",
]
