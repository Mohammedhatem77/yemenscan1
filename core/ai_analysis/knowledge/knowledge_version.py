"""
Project Knowledge Base (PKB) Versioning, Hashing, and Change-Governance Policy (Phase 5 — Section 26).

Provides:
- Canonical SHA-256 integrity hash computation for `ProjectKnowledgeItem` content (excluding the
  `integrity_hash` field itself to prevent circularity).
- Deterministic `bundle_fingerprint` computation for `KnowledgeManifest`.
- Formal change-governance matrix mapping project change triggers (tool added/removed, scan stage
  changed, normalizer/enrichment/contract/privacy/architecture change, planned->implemented transition)
  to required SemVer bump (`major` / `minor` / `patch`) and historical traceability rules.
- Binding helper connecting `KnowledgeManifest.kb_version` to Phase 3's `VersionManifest` and
  execution/checkpoint fingerprints (without modifying Phase 3 contracts).
"""

from __future__ import annotations

from typing import Any, Literal, Mapping, Sequence, Tuple

from pydantic import Field

from core.ai_analysis.contracts.base import StrictImmutableModel, require_non_blank_str
from core.ai_analysis.contracts.inputs import VersionManifest
from core.ai_analysis.knowledge.contracts import (
    PKB_SCHEMA_VERSION,
    SKB_SCHEMA_VERSION,
    KnowledgeManifest,
    KnowledgeManifestEntry,
    ProjectKnowledgeItem,
    SecurityKnowledgeItem,
    SecurityKnowledgeManifest,
    SecurityKnowledgeManifestEntry,
)
from core.ai_analysis.serialization import CANONICAL_SERIALIZATION_VERSION, sha256_canonical

ChangeTrigger = Literal[
    "tool_added",
    "tool_removed",
    "scan_stage_changed",
    "normalizer_logic_changed",
    "enrichment_system_changed",
    "data_contract_changed",
    "privacy_policy_changed",
    "architecture_changed",
    "project_scope_changed",
    "planned_to_implemented_transition",
    "clarification_without_semantic_change",
]

VersionBumpLevel = Literal["major", "minor", "patch"]


class PKBChangeRule(StrictImmutableModel):
    """Governance rule describing how a YemScan change must update PKB version and items."""

    trigger: ChangeTrigger
    required_bump: VersionBumpLevel
    invalidates_batch_checkpoints: bool
    requires_re_review: bool
    preserves_prior_knowledge_id_meaning: Literal[True] = True
    guidance: str = Field(..., min_length=10, max_length=500)


PKB_CHANGE_GOVERNANCE_RULES: Tuple[PKBChangeRule, ...] = (
    PKBChangeRule(
        trigger="tool_added",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Add a new stable PKB-TOOL-* item, update scanning/pipeline entries, and record pinned image/version.",
    ),
    PKBChangeRule(
        trigger="tool_removed",
        required_bump="major",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Mark removed tool item DEPRECATED (never delete/reuse its PKB ID for a different concept).",
    ),
    PKBChangeRule(
        trigger="scan_stage_changed",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Update PKB-SCAN-* stage ordering/transition rules and re-verify against core/pipeline.py.",
    ),
    PKBChangeRule(
        trigger="normalizer_logic_changed",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Update PKB-PROC-* and PKB-SEM-* semantics matching core/vuln_normalizer.py.",
    ),
    PKBChangeRule(
        trigger="enrichment_system_changed",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Update PKB-ENRICH-* and Data Semantics entries matching core/enrichment_service.py.",
    ),
    PKBChangeRule(
        trigger="data_contract_changed",
        required_bump="major",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Align PKB-SEM-* field names/types with core/ai_analysis/contracts/ and bump major PKB version.",
    ),
    PKBChangeRule(
        trigger="privacy_policy_changed",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Update PKB-GOV-* privacy entries and re-audit allow_external_use flags across all PKB items.",
    ),
    PKBChangeRule(
        trigger="architecture_changed",
        required_bump="major",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Update PKB-ARCH-* and architecture_doc_version after formal ADR adoption.",
    ),
    PKBChangeRule(
        trigger="project_scope_changed",
        required_bump="major",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Update PKB-CONCEPT-* scope/out-of-scope definitions and document any historical divergence.",
    ),
    PKBChangeRule(
        trigger="planned_to_implemented_transition",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Promote implementation_status from PLANNED to IMPLEMENTED ONLY after live code & tests exist.",
    ),
    PKBChangeRule(
        trigger="clarification_without_semantic_change",
        required_bump="patch",
        invalidates_batch_checkpoints=True,
        requires_re_review=True,
        guidance="Wording/typo fix that preserves exact meaning; still updates integrity_hash and manifest version.",
    ),
)

_RULE_BY_TRIGGER = {r.trigger: r for r in PKB_CHANGE_GOVERNANCE_RULES}


def get_change_governance_rule(trigger: ChangeTrigger) -> PKBChangeRule:
    """Returns the authoritative PKB update rule for a given project change trigger."""
    return _RULE_BY_TRIGGER[trigger]


def compute_pkb_item_integrity_hash(item_or_dict: ProjectKnowledgeItem | Mapping[str, Any]) -> str:
    """
    Computes the non-circular canonical SHA-256 content hash of a `ProjectKnowledgeItem`
    (excluding `integrity_hash` itself).
    """
    if isinstance(item_or_dict, ProjectKnowledgeItem):
        payload = item_or_dict.model_dump(mode="json")
    else:
        payload = dict(item_or_dict)
    payload.pop("integrity_hash", None)
    return sha256_canonical(
        {
            "pkb_schema_version": PKB_SCHEMA_VERSION,
            "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
            "item": payload,
        }
    )


def compute_pkb_bundle_fingerprint(
    *,
    kb_version: str,
    schema_version: str,
    project_version: str,
    architecture_doc_version: str,
    entries: Sequence[KnowledgeManifestEntry | Mapping[str, Any]],
) -> str:
    """Computes a deterministic SHA-256 fingerprint over the sorted manifest entries and metadata."""
    normalized_entries = []
    for e in entries:
        d = e.model_dump(mode="json") if isinstance(e, KnowledgeManifestEntry) else dict(e)
        normalized_entries.append(
            {
                "knowledge_id": d["knowledge_id"],
                "domain": d["domain"],
                "file_path": d["file_path"],
                "review_status": d["review_status"],
                "implementation_status": d["implementation_status"],
                "sensitivity_class": d["sensitivity_class"],
                "allow_external_use": d["allow_external_use"],
                "integrity_hash": d["integrity_hash"],
                "depends_on": sorted(d.get("depends_on", ())),
            }
        )
    normalized_entries.sort(key=lambda x: x["knowledge_id"])
    return sha256_canonical(
        {
            "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
            "kb_version": kb_version,
            "schema_version": schema_version,
            "project_version": project_version,
            "architecture_doc_version": architecture_doc_version,
            "entries": normalized_entries,
        }
    )


def bind_pkb_to_version_manifest(
    manifest: KnowledgeManifest,
    *,
    security_kb_version: str,
    policy_version: str,
    system_prompt_version: str,
    privacy_policy_version: str,
    redaction_policy_version: str,
) -> VersionManifest:
    """
    Binds the verified PKB version into Phase 3's `VersionManifest` contract so future
    analyses and `Batch Checkpoints` deterministically record and invalidate on PKB version changes.
    """
    return VersionManifest(
        project_kb_version=manifest.kb_version,
        security_kb_version=require_non_blank_str(security_kb_version, "security_kb_version"),
        policy_version=require_non_blank_str(policy_version, "policy_version"),
        system_prompt_version=require_non_blank_str(system_prompt_version, "system_prompt_version"),
        privacy_policy_version=require_non_blank_str(privacy_policy_version, "privacy_policy_version"),
        redaction_policy_version=require_non_blank_str(redaction_policy_version, "redaction_policy_version"),
    )


def is_pkb_version_compatible_with_manifest(
    pkb_manifest: KnowledgeManifest,
    version_manifest: VersionManifest,
) -> bool:
    """Returns True iff the runtime PKB version matches the exact `project_kb_version` pinned in `VersionManifest`."""
    return pkb_manifest.kb_version == version_manifest.project_kb_version


# ===========================================================================
# Security Knowledge Base (SKB) Hashing, Governance & VersionManifest Binding
# ===========================================================================

SKBChangeTrigger = Literal[
    "official_standard_major_release",
    "official_standard_minor_update",
    "new_security_domain_or_concept_added",
    "concept_deprecated_or_superseded",
    "source_conflict_resolved_or_documented",
    "human_signoff_promoted",
    "clarification_without_semantic_change",
]


class SKBChangeRule(StrictImmutableModel):
    """Governance rule describing how an external standard/security knowledge change updates SKB."""

    trigger: SKBChangeTrigger
    required_bump: VersionBumpLevel
    invalidates_batch_checkpoints: bool
    requires_source_reverification: bool
    preserves_historical_knowledge_id: Literal[True] = True
    guidance: str = Field(..., min_length=10, max_length=500)


SKB_CHANGE_GOVERNANCE_RULES: Tuple[SKBChangeRule, ...] = (
    SKBChangeRule(
        trigger="official_standard_major_release",
        required_bump="major",
        invalidates_batch_checkpoints=True,
        requires_source_reverification=True,
        guidance="Bump major SKB version when adopting a new major standard (e.g., OWASP Top 10 or CVSS major version) while preserving historical version traceability.",
    ),
    SKBChangeRule(
        trigger="official_standard_minor_update",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_source_reverification=True,
        guidance="Re-verify affected SKB items against updated official standard minor release and update source_version and reviewed_at.",
    ),
    SKBChangeRule(
        trigger="new_security_domain_or_concept_added",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_source_reverification=True,
        guidance="Add new unique SKB-* item backed by verified official source without altering meanings of prior SKB IDs.",
    ),
    SKBChangeRule(
        trigger="concept_deprecated_or_superseded",
        required_bump="major",
        invalidates_batch_checkpoints=True,
        requires_source_reverification=True,
        guidance="Mark superseded SKB item governance_state='deprecated' and review_status='deprecated'; never silently overwrite or reuse ID.",
    ),
    SKBChangeRule(
        trigger="source_conflict_resolved_or_documented",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_source_reverification=True,
        guidance="Document multi-source differences explicitly in source_conflicts and additional_sources without fabricating consensus.",
    ),
    SKBChangeRule(
        trigger="human_signoff_promoted",
        required_bump="minor",
        invalidates_batch_checkpoints=True,
        requires_source_reverification=False,
        guidance="Promote human_signoff_status to human_signed_off and governance_state to approved only after recorded human review.",
    ),
    SKBChangeRule(
        trigger="clarification_without_semantic_change",
        required_bump="patch",
        invalidates_batch_checkpoints=True,
        requires_source_reverification=True,
        guidance="Editorial clarity fix preserving meaning; recompute integrity_hash and bundle_fingerprint.",
    ),
)

_SKB_RULE_BY_TRIGGER = {r.trigger: r for r in SKB_CHANGE_GOVERNANCE_RULES}


def get_skb_change_governance_rule(trigger: SKBChangeTrigger) -> SKBChangeRule:
    """Returns the authoritative SKB change-governance rule for a given trigger."""
    return _SKB_RULE_BY_TRIGGER[trigger]


def compute_skb_item_integrity_hash(item_or_dict: SecurityKnowledgeItem | Mapping[str, Any]) -> str:
    """Computes non-circular canonical SHA-256 content hash of a `SecurityKnowledgeItem`."""
    if isinstance(item_or_dict, SecurityKnowledgeItem):
        payload = item_or_dict.model_dump(mode="json")
    else:
        payload = dict(item_or_dict)
    payload.pop("integrity_hash", None)
    return sha256_canonical(
        {
            "skb_schema_version": SKB_SCHEMA_VERSION,
            "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
            "item": payload,
        }
    )


def compute_skb_bundle_fingerprint(
    *,
    kb_version: str,
    schema_version: str,
    architecture_doc_version: str,
    content_approval_status: str,
    entries: Sequence[SecurityKnowledgeManifestEntry | Mapping[str, Any]],
) -> str:
    """Computes deterministic SHA-256 fingerprint over sorted SKB manifest entries and metadata."""
    normalized_entries = []
    for e in entries:
        d = e.model_dump(mode="json") if isinstance(e, SecurityKnowledgeManifestEntry) else dict(e)
        normalized_entries.append(
            {
                "knowledge_id": d["knowledge_id"],
                "domain": d["domain"],
                "file_path": d["file_path"],
                "source_name": d["source_name"],
                "source_url": d["source_url"],
                "source_version": d["source_version"],
                "source_status": d.get("source_status", "current"),
                "review_status": d["review_status"],
                "governance_state": d["governance_state"],
                "human_signoff_status": d["human_signoff_status"],
                "requires_human_review": d.get("requires_human_review", False),
                "sensitivity_class": d["sensitivity_class"],
                "allow_external_use": d["allow_external_use"],
                "integrity_hash": d["integrity_hash"],
                "depends_on": sorted(d.get("depends_on", ())),
            }
        )
    normalized_entries.sort(key=lambda x: x["knowledge_id"])
    return sha256_canonical(
        {
            "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
            "kb_version": kb_version,
            "schema_version": schema_version,
            "architecture_doc_version": architecture_doc_version,
            "content_approval_status": content_approval_status,
            "entries": normalized_entries,
        }
    )


def bind_pkb_and_skb_to_version_manifest(
    pkb_manifest: KnowledgeManifest,
    skb_manifest: SecurityKnowledgeManifest,
    *,
    policy_version: str,
    system_prompt_version: str,
    privacy_policy_version: str,
    redaction_policy_version: str,
) -> VersionManifest:
    """Binds both verified PKB and SKB versions independently into Phase 3's `VersionManifest`."""
    return VersionManifest(
        project_kb_version=pkb_manifest.kb_version,
        security_kb_version=skb_manifest.kb_version,
        policy_version=require_non_blank_str(policy_version, "policy_version"),
        system_prompt_version=require_non_blank_str(system_prompt_version, "system_prompt_version"),
        privacy_policy_version=require_non_blank_str(privacy_policy_version, "privacy_policy_version"),
        redaction_policy_version=require_non_blank_str(redaction_policy_version, "redaction_policy_version"),
    )


def is_skb_version_compatible_with_manifest(
    skb_manifest: SecurityKnowledgeManifest,
    version_manifest: VersionManifest,
) -> bool:
    """Returns True iff runtime SKB version matches `security_kb_version` pinned in `VersionManifest`."""
    return skb_manifest.kb_version == version_manifest.security_kb_version
