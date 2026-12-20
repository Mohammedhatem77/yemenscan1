"""
Typed, Immutable Contracts for Phase 7 — Context Engineering & Deterministic RAG (ISAE v2.2).

Design invariants:
- Reuses Phase 3–6 canonical contracts (`AnalysisInput`, `ExternalAnalysisPayload`, `EvidenceRecord`,
  `EnrichmentReference`, `ExternalKnowledgeSnippet`, `VersionManifest`, `CoverageDetails`, `ProviderRequest`,
  `GateApprovedRequest`, `KnowledgeUsagePolicy`, `AnalysisTaskType`) without duplicating any of them.
- Strict `extra="forbid"` and immutability on every contract.
- Zero DB, Redis, Celery, Gemini SDK, local LLM, embedding, vector DB, or network dependencies.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal, Optional, Tuple

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    CONTRACT_VERSION,
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_bool_as_int,
    reject_bool_or_non_finite_float,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.contracts.inputs import ComputedStatistics, ExternalAnalysisPayload
from core.ai_analysis.contracts.provenance import DataLimitationRecord, ExternalKnowledgeSnippet
from core.ai_analysis.enums import AnalysisUnitType, CoverageStatus, DataAvailabilityState
from core.ai_analysis.knowledge.contracts import GovernanceState, HumanSignoffStatus, KnowledgeUsageMode
from core.ai_analysis.privacy.gate import GateApprovedRequest, TaskPurpose
from core.ai_analysis.prompts.registry import AnalysisTaskType

RETRIEVAL_POLICY_VERSION: str = "retrieval-1.0.0"
CONTEXT_CONTRACT_VERSION: str = "1.0.0"


class RelevanceTier(str, Enum):
    """Explicit deterministic knowledge relevance classification (Phase 7 — Section 9)."""

    MANDATORY = "mandatory"
    DIRECTLY_RELEVANT = "directly_relevant"
    SUPPORTING = "supporting"
    OPTIONAL = "optional"
    NOT_APPLICABLE = "not_applicable"


RELEVANCE_TIER_PRIORITY = {
    RelevanceTier.MANDATORY: 0,
    RelevanceTier.DIRECTLY_RELEVANT: 1,
    RelevanceTier.SUPPORTING: 2,
    RelevanceTier.OPTIONAL: 3,
    RelevanceTier.NOT_APPLICABLE: 4,
}


class RetrievalPolicyConfig(StrictImmutableModel):
    """Versioned Control-Plane configuration governing deterministic PKB + SKB retrieval."""

    retrieval_policy_version: str = Field(default=RETRIEVAL_POLICY_VERSION, min_length=3, max_length=64)
    max_pkb_items: int = Field(default=12, ge=1, le=45)
    max_skb_items: int = Field(default=16, ge=1, le=55)
    include_related_depth: int = Field(default=1, ge=0, le=2)
    fail_on_missing_mandatory: bool = True
    require_external_eligible_only: bool = True

    @field_validator("max_pkb_items", "max_skb_items", "include_related_depth", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @field_validator("fail_on_missing_mandatory", "require_external_eligible_only", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)


class RetrievalQuery(StrictImmutableModel):
    """
    Sanitized, purely structural knowledge retrieval query (Phase 7 — Section 8.1).
    Contains ZERO real target domains, ZERO real IPs, ZERO secrets, ZERO raw session tokens,
    and ZERO untrusted free-text scan evidence.
    """

    task_type: AnalysisTaskType
    scan_mode: Literal["sequential", "independent"]
    scan_status: str = Field(..., min_length=2, max_length=64)
    tools_present: Tuple[str, ...] = ()
    finding_categories: Tuple[str, ...] = ()
    vulnerability_families: Tuple[str, ...] = ()
    verified_cwe_ids: Tuple[str, ...] = ()
    has_verified_cve: bool = False
    has_verified_cvss: bool = False
    cvss_versions_present: Tuple[str, ...] = ()
    owasp_editions_present: Tuple[str, ...] = ()
    owasp_categories_present: Tuple[str, ...] = ()
    has_epss: bool = False
    has_kev: bool = False
    evidence_types_present: Tuple[str, ...] = ()
    asset_types_present: Tuple[str, ...] = ()
    has_open_ports: bool = False
    has_technologies: bool = False
    has_api_endpoints: bool = False
    has_missing_enrichment: bool = False
    has_missing_or_truncated_evidence: bool = False
    zero_findings: bool = False
    incomplete_or_failed_scan: bool = False
    waf_present: Optional[bool] = None

    @field_validator(
        "has_verified_cve",
        "has_verified_cvss",
        "has_epss",
        "has_kev",
        "has_open_ports",
        "has_technologies",
        "has_api_endpoints",
        "has_missing_enrichment",
        "has_missing_or_truncated_evidence",
        "zero_findings",
        "incomplete_or_failed_scan",
        mode="before",
    )
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)


class KnowledgeSelectionRecord(StrictImmutableModel):
    """Auditable record explaining why a PKB or SKB item was selected and its deterministic rank."""

    knowledge_id: str = Field(..., min_length=4, max_length=80)
    knowledge_type: Literal["project_kb", "security_kb"]
    domain: str = Field(..., min_length=2, max_length=64)
    relevance_tier: RelevanceTier
    deterministic_retrieval_score: int = Field(..., ge=0, le=1000)
    selection_reasons: Tuple[str, ...] = Field(..., min_length=1)
    matched_applicability: Tuple[str, ...] = ()
    review_status: Literal["approved", "draft", "deprecated"]
    governance_state: Optional[GovernanceState] = None
    human_signoff_status: Optional[HumanSignoffStatus] = None
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)


class KnowledgeExclusionRecord(StrictImmutableModel):
    """Auditable internal-only record explaining why a candidate item was excluded (never leaked externally)."""

    knowledge_id: str = Field(..., min_length=4, max_length=80)
    knowledge_type: Literal["project_kb", "security_kb"]
    exclusion_code: str = Field(..., min_length=3, max_length=80)
    reason: str = Field(..., min_length=5, max_length=300)


class RetrievalConflictRecord(StrictImmutableModel):
    """Explicit record of multi-version standard or baseline conflict detected during retrieval."""

    standard_family: Literal["CVSS", "OWASP", "CWE", "TLS", "OTHER"]
    conflict_code: str = Field(..., min_length=3, max_length=80)
    project_baseline_version: str = Field(..., min_length=1, max_length=120)
    upstream_or_alternate_version: str = Field(..., min_length=1, max_length=120)
    resolution_rule: str = Field(..., min_length=10, max_length=400)


class RetrievalManifest(StrictImmutableModel):
    """
    Deterministic local audit manifest for PKB + SKB retrieval (Phase 7 — Section 10).
    Internal audit artifact ONLY — never transmitted in full to external AI providers.
    """

    task_type: AnalysisTaskType
    usage_mode: KnowledgeUsageMode
    pkb_version: str = Field(..., min_length=3, max_length=64)
    skb_version: str = Field(..., min_length=3, max_length=64)
    retrieval_policy_version: str = Field(..., min_length=3, max_length=64)
    pkb_bundle_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    skb_bundle_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    candidate_ids: Tuple[str, ...] = ()
    selected_items: Tuple[KnowledgeSelectionRecord, ...] = ()
    excluded_items: Tuple[KnowledgeExclusionRecord, ...] = ()
    missing_mandatory_knowledge_ids: Tuple[str, ...] = ()
    conflicts: Tuple[RetrievalConflictRecord, ...] = ()
    limitations: Tuple[str, ...] = ()
    retrieval_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)


class TokenBudgetConfig(StrictImmutableModel):
    """
    Model-independent token budget configuration (Phase 7 — Section 14).
    Must be populated from trusted configuration or Phase 8 verified ModelCapabilities.
    """

    max_input_tokens: int = Field(default=36_000, ge=2_048, le=2_000_000)
    output_token_reserve: int = Field(default=4_096, ge=256, le=131_072)
    protocol_safety_margin_tokens: int = Field(default=1_024, ge=128, le=65_536)
    max_knowledge_tokens: int = Field(default=16_000, ge=512, le=500_000)
    max_evidence_tokens_per_batch: int = Field(default=10_000, ge=512, le=500_000)
    chars_per_token_conservative: float = Field(default=3.2, ge=1.5, le=5.0)
    estimation_disclaimer: str = Field(
        default=(
            "Local heuristic token estimate (conservative char/structure ratio); NOT a provider-verified "
            "tokenizer count. Actual Gemini token counting and context window verification occur in Phase 8."
        ),
        min_length=20,
        max_length=400,
    )

    @field_validator(
        "max_input_tokens",
        "output_token_reserve",
        "protocol_safety_margin_tokens",
        "max_knowledge_tokens",
        "max_evidence_tokens_per_batch",
        mode="before",
    )
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @field_validator("chars_per_token_conservative", mode="before")
    @classmethod
    def _strict_float(cls, v):
        return reject_bool_or_non_finite_float(v)

    @model_validator(mode="after")
    def _check_budget_sums(self) -> "TokenBudgetConfig":
        if self.output_token_reserve + self.protocol_safety_margin_tokens >= self.max_input_tokens:
            raise ValueError("output_token_reserve + protocol_safety_margin_tokens must be less than max_input_tokens.")
        return self


class TokenBudgetReport(StrictImmutableModel):
    """Auditable breakdown of estimated token usage across all request sections."""

    is_provider_verified_count: Literal[False] = False
    max_input_tokens: int = Field(..., gt=0)
    output_token_reserve: int = Field(..., gt=0)
    protocol_safety_margin_tokens: int = Field(..., gt=0)
    available_prompt_budget: int = Field(..., gt=0)
    system_instructions_tokens: int = Field(..., ge=0)
    output_schema_tokens: int = Field(..., ge=0)
    knowledge_tokens: int = Field(..., ge=0)
    evidence_tokens: int = Field(..., ge=0)
    payload_structure_and_facts_tokens: int = Field(..., ge=0)
    total_estimated_input_tokens: int = Field(..., ge=0)
    within_budget: bool
    dropped_optional_knowledge_ids: Tuple[str, ...] = ()
    notes: Tuple[str, ...] = ()


class PlannedBatch(StrictImmutableModel):
    """Single deterministic execution batch inside a `BatchPlan` (planning only — NOT analyzed)."""

    batch_id: str = Field(..., min_length=3, max_length=64)
    batch_index: int = Field(..., ge=0)
    task_type: AnalysisTaskType
    payload_scope: Literal["full_scan", "batch"]
    finding_ids: Tuple[str, ...] = ()
    asset_ids: Tuple[str, ...] = ()
    shared_context_asset_ids: Tuple[str, ...] = ()
    evidence_ids: Tuple[str, ...] = ()
    stage_names: Tuple[str, ...] = ()
    owned_unit_keys: Tuple[str, ...] = Field(..., min_length=1)
    estimated_tokens: int = Field(..., ge=0)
    planning_state: Literal["planned", "withheld_privacy", "unschedulable"] = "planned"


class SynthesisPlanContract(StrictImmutableModel):
    """Planning contract for future Phase 9 scan-level synthesis (does NOT execute synthesis)."""

    synthesis_unit_key: str = Field(..., min_length=4, max_length=128)
    required_prerequisite_batch_ids: Tuple[str, ...] = ()
    requires_all_batches_accepted: Literal[True] = True
    forbids_hiding_failed_or_missing_batches: Literal[True] = True
    planned_only_not_executed: Literal[True] = True


class BatchPlan(StrictImmutableModel):
    """
    Complete deterministic batch plan guaranteeing zero silent finding drops and zero coverage inflation.
    Explicitly separates planned units from future analysis execution (`analysis_executed=False`).
    """

    scan_id: str = Field(..., min_length=2, max_length=128)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    task_type: AnalysisTaskType
    analysis_executed: Literal[False] = False
    coverage_status_preview: CoverageStatus
    expected_unit_keys: Tuple[str, ...] = Field(..., min_length=1)
    planned_unit_keys: Tuple[str, ...] = ()
    unplanned_unit_keys: Tuple[str, ...] = ()
    batches: Tuple[PlannedBatch, ...] = ()
    synthesis_plan: Optional[SynthesisPlanContract] = None
    full_scan_statistics: ComputedStatistics
    planning_limitations: Tuple[str, ...] = ()
    plan_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)


class StructuredContextEnvelope(StrictImmutableModel):
    """
    Explicitly trust-separated analytical context combining trusted System Instructions,
    delimited untrusted scan payload (`ExternalAnalysisPayload`), allowlisted knowledge snippets,
    and model-only output schema (`AIAnalysisPayload`).
    """

    task_type: AnalysisTaskType
    batch_id: str = Field(..., min_length=3, max_length=64)
    prompt_bundle_version: str = Field(..., min_length=3, max_length=64)
    system_instruction: str = Field(..., min_length=40)
    trusted_repair_directive: Optional[str] = Field(default=None, max_length=4000)
    output_json_schema_json: str = Field(..., min_length=20)
    external_payload: ExternalAnalysisPayload
    delimited_untrusted_payload_json: str = Field(..., min_length=2)
    sections_present: Tuple[str, ...] = Field(..., min_length=1)
    prohibited_inferences: Tuple[str, ...] = Field(..., min_length=1)
    untrusted_signals_detected: Tuple[str, ...] = ()
    token_budget_report: TokenBudgetReport


class ContextManifest(StrictImmutableModel):
    """
    Internal auditable Context Manifest tracking exact versions, fingerprints, and references
    used to construct one analytical context (Phase 7 — Section 17).
    NEVER sent to external AI providers and NEVER stores raw secrets or PseudonymizationMap.
    """

    context_contract_version: str = Field(default=CONTEXT_CONTRACT_VERSION, min_length=3, max_length=32)
    owner_id: int = Field(..., gt=0)
    scan_id: str = Field(..., min_length=2, max_length=128)
    analysis_id: str = Field(..., min_length=2, max_length=128)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    snapshot_integrity_verified: Literal[True] = True
    task_type: AnalysisTaskType
    batch_id: str = Field(..., min_length=3, max_length=64)
    usage_mode: KnowledgeUsageMode
    expected_analysis_unit_keys: Tuple[str, ...] = Field(..., min_length=1)
    included_analysis_unit_keys: Tuple[str, ...] = Field(..., min_length=1)
    asset_aliases: Tuple[str, ...] = ()
    finding_aliases: Tuple[str, ...] = ()
    evidence_aliases: Tuple[str, ...] = ()
    enrichment_ref_aliases: Tuple[str, ...] = ()
    selected_pkb_ids: Tuple[str, ...] = ()
    selected_skb_ids: Tuple[str, ...] = ()
    pkb_version: str = Field(..., min_length=3, max_length=64)
    skb_version: str = Field(..., min_length=3, max_length=64)
    pkb_bundle_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    skb_bundle_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    prompt_bundle_version: str = Field(..., min_length=3, max_length=64)
    prompt_bundle_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    output_contract_version: str = Field(default=CONTRACT_VERSION, min_length=3, max_length=32)
    retrieval_policy_version: str = Field(..., min_length=3, max_length=64)
    retrieval_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    privacy_policy_version: str = Field(..., min_length=1, max_length=64)
    redaction_policy_version: str = Field(..., min_length=1, max_length=64)
    token_budget_config: TokenBudgetConfig
    data_limitations: Tuple[DataLimitationRecord, ...] = ()
    knowledge_limitations: Tuple[str, ...] = ()
    context_content_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)


class PayloadValidationIssue(StrictImmutableModel):
    """Single deterministic structural/governance/referential finding from `FinalPayloadValidator`."""

    code: str = Field(..., min_length=3, max_length=96)
    severity: Literal["blocking", "warning"]
    detail: str = Field(..., min_length=5, max_length=400)


class PayloadValidationResult(StrictImmutableModel):
    """Result of `FinalPayloadValidator` prior to `FinalPrivacyPolicyGate`."""

    valid: bool
    structural_only_notice: str = Field(
        default=(
            "Structural & referential validation passed; this does NOT guarantee secret absence—"
            "mandatory FinalPrivacyPolicyGate inspection must still follow."
        ),
        min_length=20,
        max_length=400,
    )
    blocking_issue_count: int = Field(..., ge=0)
    warning_issue_count: int = Field(..., ge=0)
    issues: Tuple[PayloadValidationIssue, ...] = ()


class PreparedProviderRequest(StrictImmutableModel):
    """
    Phase 7 finalized, Privacy-Gate-attested provider request wrapper (Phase 7 — Section 20).
    Explicitly binds `execution_environment` (`production` vs `isolated_dev_test`) so dev/test
    requests and attestations can NEVER be accepted as production requests.
    """

    execution_environment: Literal["production", "isolated_dev_test"]
    request_purpose: TaskPurpose
    gate_approved_request: GateApprovedRequest
    context_manifest: ContextManifest
    retrieval_manifest: RetrievalManifest
    is_production_eligible: bool
    prepared_at: datetime

    @model_validator(mode="after")
    def _enforce_env_vs_usage_mode(self) -> "PreparedProviderRequest":
        if self.prepared_at.tzinfo is None or self.prepared_at.utcoffset() is None:
            raise ValueError("PreparedProviderRequest.prepared_at must be timezone-aware UTC.")
        if self.execution_environment == "production":
            if self.context_manifest.usage_mode != "production_trusted" or not self.is_production_eligible:
                raise ValueError(
                    "Production PreparedProviderRequest requires usage_mode='production_trusted' and is_production_eligible=True."
                )
        else:
            if self.is_production_eligible:
                raise ValueError("isolated_dev_test PreparedProviderRequest cannot set is_production_eligible=True.")
        return self
