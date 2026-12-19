"""
Project Knowledge Base (PKB) Contracts for YemScan ISAE (Phase 5 — Architecture v2.2).

Design invariants:
- Reuses Phase 3 canonical contracts (`KnowledgeReference`, `ExternalKnowledgeSnippet`,
  `InformationTrustCategory`, `SensitivityClass`, `StrictImmutableModel`, `SHA256_HEX_PATTERN`)
  without duplicating or breaking frozen Phase 3 schemas.
- Strictly enforces `PKB-` prefix and `knowledge_type == "project_kb"` (never mixes SKB).
- Explicitly models `ImplementationStatus` so live behavior is never conflated with planned design.
- Supports repo-backed sources via `InternalSourceRef` without fabricating public HTTP URLs,
  while keeping internal source locators out of `ExternalKnowledgeSnippet`.
- Zero DB, Redis, Celery, FastAPI, Gemini SDK, Vector DB, or network dependencies.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from typing import ClassVar, Literal, Optional, Tuple
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.contracts.provenance import ExternalKnowledgeSnippet, KnowledgeReference
from core.ai_analysis.enums import InformationTrustCategory, SensitivityClass
from core.ai_analysis.exceptions import KnowledgeGovernanceError

PKB_SCHEMA_VERSION: str = "1.0.0"
PKB_VERSION: str = "pkb-1.0.0"
PKB_ARCHITECTURE_DOC_VERSION: str = "v2.2"
PKB_PROJECT_BASELINE_VERSION: str = "yemenscan-live-2026.12"

SKB_SCHEMA_VERSION: str = "1.1.0"
SKB_VERSION: str = "skb-1.2.0"
SKB_ID_PATTERN = r"^SKB-[A-Z0-9][A-Z0-9_-]{1,63}$"
_SKB_ID_RE = re.compile(SKB_ID_PATTERN)
_SKB_SEMVER_RE = re.compile(r"^skb-\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")

PKB_ID_PATTERN = r"^PKB-[A-Z0-9][A-Z0-9_-]{1,63}$"
_PKB_ID_RE = re.compile(PKB_ID_PATTERN)
_SEMVER_RE = re.compile(r"^(?:pkb-)?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")

_DISALLOWED_PLACEHOLDER_HOSTS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "example.com",
        "example.org",
        "example.net",
        "yemenscan.local",
        "yemenscan.internal",
        "internal",
    }
)


class ImplementationStatus(str, Enum):
    """Explicit lifecycle state distinguishing live behavior from planned or out-of-scope design."""

    IMPLEMENTED = "IMPLEMENTED"
    PARTIALLY_IMPLEMENTED = "PARTIALLY_IMPLEMENTED"
    PLANNED = "PLANNED"
    DEPRECATED = "DEPRECATED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNKNOWN = "UNKNOWN"


class ProjectKnowledgeDomain(str, Enum):
    """The 10 structured knowledge domains of YemScan's Project Knowledge Base (PKB)."""

    CONCEPTS = "concepts"
    ARCHITECTURE = "architecture"
    SCANNING = "scanning"
    TOOLS = "tools"
    PROCESSING = "processing"
    ENRICHMENT = "enrichment"
    EVIDENCE = "evidence"
    DATA_SEMANTICS = "data_semantics"
    ANALYSIS = "analysis"
    GOVERNANCE = "governance"


class InternalSourceRef(StrictImmutableModel):
    """
    Structured, verifiable citation to an actual repository file, contract, test, or official doc.
    Uses repo-relative logical paths ONLY (never absolute host OS paths like `C:\\Users\\...`),
    and is NEVER exported inside `ExternalKnowledgeSnippet`.
    """

    source_kind: Literal["code", "contract", "doc", "test", "config", "external_official_doc"]
    artifact_name: str = Field(..., min_length=2, max_length=256)
    symbol_or_section: str = Field(..., min_length=1, max_length=256)
    line_range: Optional[str] = Field(default=None, max_length=64)
    verified_scope: Literal["live_runtime", "target_design", "isae_implemented", "official_tool_doc"]

    @field_validator("artifact_name", "symbol_or_section")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        cleaned = require_non_blank_str(v, "internal source ref field")
        if "\\" in cleaned or cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned) or ".." in cleaned.split("/"):
            raise ValueError(
                f"artifact_name must be a safe repo-relative logical identifier without host paths or traversal: {v!r}"
            )
        return cleaned


class DataSemanticsEntry(StrictImmutableModel):
    """
    Analytical Data Semantics Dictionary record explaining a real field/concept from YemScan contracts/code.
    """

    field_name: str = Field(..., min_length=2, max_length=160)
    data_type: str = Field(..., min_length=2, max_length=160)
    meaning: str = Field(..., min_length=10, max_length=1200)
    authoritative_source: str = Field(..., min_length=2, max_length=256)
    unit: Optional[str] = Field(default=None, max_length=64)
    allowed_values: Tuple[str, ...] = ()
    missing_value_meaning: str = Field(..., min_length=5, max_length=600)
    related_fields: Tuple[str, ...] = ()
    valid_analytical_usage: Tuple[str, ...] = Field(..., min_length=1)
    forbidden_interpretations: Tuple[str, ...] = Field(..., min_length=1)
    field_status: ImplementationStatus = ImplementationStatus.IMPLEMENTED

    @field_validator("field_name", "data_type", "meaning", "authoritative_source", "missing_value_meaning")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "data semantics field")


def _validate_optional_official_url(url: Optional[str]) -> Optional[str]:
    if url is None:
        return None
    cleaned = require_non_blank_str(url, "source_url").strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(
            f"PKB source_url must be a verified public https:// URL or None for repo-only sources: {url!r}"
        )
    host = (parsed.hostname or "").lower()
    if not host or host in _DISALLOWED_PLACEHOLDER_HOSTS or host.endswith(".example") or host.endswith(".local"):
        raise ValueError(f"Placeholder or non-public URL is forbidden in PKB source_url: {url!r}")
    return cleaned


class ProjectKnowledgeItem(StrictImmutableModel):
    """
    Canonical Project Knowledge Base (PKB) item contract.

    Carries all 13 governance fields aligned with `KnowledgeReference` plus PKB-specific
    domain, implementation_status, sensitivity, external-use flag, internal source refs,
    and optional Data Semantics Dictionary entry.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.KNOWLEDGE_FACT

    # --- Core 13 KnowledgeReference-aligned governance fields ---
    knowledge_id: str = Field(..., pattern=PKB_ID_PATTERN)
    knowledge_type: Literal["project_kb"] = "project_kb"
    title: str = Field(..., min_length=3, max_length=300)
    content: str = Field(..., min_length=20, max_length=4000)
    source_name: str = Field(..., min_length=2, max_length=200)
    source_url: Optional[str] = Field(default=None, max_length=2048)
    source_version: str = Field(..., min_length=1, max_length=100)
    retrieved_at: datetime
    reviewed_at: datetime
    applicability: Tuple[str, ...] = Field(..., min_length=1)
    limitations: Tuple[str, ...] = Field(..., min_length=1)
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    review_status: Literal["approved", "draft", "deprecated"]

    # --- Extended PKB governance & traceability fields ---
    domain: ProjectKnowledgeDomain
    implementation_status: ImplementationStatus
    project_version: str = Field(..., min_length=2, max_length=100)
    architecture_doc_version: str = Field(default=PKB_ARCHITECTURE_DOC_VERSION, min_length=2, max_length=32)
    related_knowledge_ids: Tuple[str, ...] = ()
    sensitivity_class: SensitivityClass = SensitivityClass.PUBLIC_KB
    allow_external_use: bool = True
    internal_source_refs: Tuple[InternalSourceRef, ...] = Field(..., min_length=1)
    data_semantics: Optional[DataSemanticsEntry] = None
    conflicts_with_docs: Tuple[str, ...] = ()

    @field_validator("allow_external_use", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @field_validator("title", "content", "source_name", "source_version", "project_version", "architecture_doc_version")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "project knowledge field")

    @field_validator("source_url")
    @classmethod
    def _valid_url(cls, v: Optional[str]) -> Optional[str]:
        return _validate_optional_official_url(v)

    @field_validator("applicability", "limitations")
    @classmethod
    def _non_blank_tuples(cls, values: Tuple[str, ...]) -> Tuple[str, ...]:
        return tuple(require_non_blank_str(item, "knowledge list item") for item in values)

    @field_validator("related_knowledge_ids")
    @classmethod
    def _validate_related_ids(cls, values: Tuple[str, ...]) -> Tuple[str, ...]:
        seen: set[str] = set()
        out: list[str] = []
        for kid in values:
            if not isinstance(kid, str) or not _PKB_ID_RE.match(kid):
                raise ValueError(f"related_knowledge_ids must contain valid PKB-* IDs only: {kid!r}")
            if kid in seen:
                raise ValueError(f"Duplicate related knowledge ID {kid!r}.")
            seen.add(kid)
            out.append(kid)
        return tuple(out)

    @model_validator(mode="after")
    def _enforce_governance_invariants(self) -> "ProjectKnowledgeItem":
        if self.retrieved_at.tzinfo is None or self.retrieved_at.utcoffset() is None:
            raise ValueError("retrieved_at must be timezone-aware UTC.")
        if self.reviewed_at.tzinfo is None or self.reviewed_at.utcoffset() is None:
            raise ValueError("reviewed_at must be timezone-aware UTC.")
        if self.reviewed_at < self.retrieved_at:
            raise ValueError("reviewed_at cannot precede retrieved_at.")

        # PKB MUST NEVER hold target-specific sensitive data or restricted secrets
        if self.sensitivity_class not in (SensitivityClass.PUBLIC_KB, SensitivityClass.INTERNAL):
            raise ValueError(
                f"PKB item sensitivity_class must be PUBLIC_KB or INTERNAL (got {self.sensitivity_class.value!r}). "
                "Target-sensitive data and secrets are strictly prohibited in PKB."
            )

        # Internal-only or non-approved knowledge MUST NOT be marked allow_external_use=True
        if self.sensitivity_class == SensitivityClass.INTERNAL and self.allow_external_use:
            raise ValueError("INTERNAL PKB items cannot have allow_external_use=True.")
        if self.review_status != "approved" and self.allow_external_use:
            raise ValueError(f"PKB item with review_status={self.review_status!r} cannot have allow_external_use=True.")

        if self.knowledge_id in self.related_knowledge_ids:
            raise ValueError(f"PKB item {self.knowledge_id!r} cannot reference itself in related_knowledge_ids.")

        if self.domain == ProjectKnowledgeDomain.DATA_SEMANTICS and self.data_semantics is None:
            raise ValueError("DATA_SEMANTICS domain items must include a structured data_semantics entry.")

        return self

    def to_external_knowledge_snippet(self) -> ExternalKnowledgeSnippet:
        """
        Projects this PKB item into Phase 3's allowlisted `ExternalKnowledgeSnippet` contract.
        Strips `internal_source_refs`, `integrity_hash`, and internal metadata.
        Raises `KnowledgeGovernanceError` if the item is not approved or not externally shareable.
        NOTE: Outbound requests containing snippets MUST STILL pass Phase 4 `FinalPrivacyPolicyGate`.
        """
        if self.review_status != "approved":
            raise KnowledgeGovernanceError(
                f"Cannot export PKB item {self.knowledge_id!r} with review_status={self.review_status!r}."
            )
        if not self.allow_external_use or self.sensitivity_class != SensitivityClass.PUBLIC_KB:
            raise KnowledgeGovernanceError(
                f"PKB item {self.knowledge_id!r} is restricted to internal use only."
            )
        return ExternalKnowledgeSnippet(
            knowledge_id=self.knowledge_id,
            knowledge_type="project_kb",
            title=self.title,
            content=self.content,
            source_name=self.source_name,
            source_version=self.source_version,
            limitations=self.limitations,
        )

    def to_knowledge_reference(self) -> KnowledgeReference:
        """
        Converts an officially URL-backed PKB item into Phase 3's exact `KnowledgeReference` contract.
        Raises `KnowledgeGovernanceError` for repository-only items that have no public HTTP URL
        (never fabricates a URL).
        """
        if self.source_url is None:
            raise KnowledgeGovernanceError(
                f"PKB item {self.knowledge_id!r} is repository-backed without a public source_url; "
                "cannot fabricate an HTTP URL for KnowledgeReference."
            )
        return KnowledgeReference(
            knowledge_id=self.knowledge_id,
            knowledge_type="project_kb",
            title=self.title,
            content=self.content,
            source_name=self.source_name,
            source_url=self.source_url,
            source_version=self.source_version,
            retrieved_at=self.retrieved_at,
            reviewed_at=self.reviewed_at,
            applicability=self.applicability,
            limitations=self.limitations,
            integrity_hash=self.integrity_hash,
            review_status=self.review_status,
        )


class KnowledgeManifestEntry(StrictImmutableModel):
    """Per-item entry inside PKB `manifest.json` linking ID, file path, hash, review status, and dependencies."""

    knowledge_id: str = Field(..., pattern=PKB_ID_PATTERN)
    domain: ProjectKnowledgeDomain
    file_path: str = Field(..., min_length=5, max_length=256)
    title: str = Field(..., min_length=3, max_length=300)
    source_name: str = Field(..., min_length=2, max_length=200)
    review_status: Literal["approved", "draft", "deprecated"]
    implementation_status: ImplementationStatus
    sensitivity_class: SensitivityClass
    allow_external_use: bool
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    depends_on: Tuple[str, ...] = ()

    @field_validator("allow_external_use", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @field_validator("file_path")
    @classmethod
    def _safe_rel_path(cls, v: str) -> str:
        cleaned = require_non_blank_str(v, "file_path")
        if "\\" in cleaned or cleaned.startswith("/") or ".." in cleaned.split("/") or not cleaned.endswith(".json"):
            raise ValueError(f"Manifest file_path must be a relative .json path inside PKB root: {v!r}")
        return cleaned

    @field_validator("depends_on")
    @classmethod
    def _valid_deps(cls, values: Tuple[str, ...]) -> Tuple[str, ...]:
        for kid in values:
            if not _PKB_ID_RE.match(kid):
                raise ValueError(f"Invalid PKB dependency ID in manifest: {kid!r}")
        return values


class KnowledgeManifest(StrictImmutableModel):
    """
    Authoritative local manifest for the Project Knowledge Base (`manifest.json`).
    Note: Unkeyed SHA-256 hashes detect accidental corruption and unintended drift,
    NOT cryptographic authenticity against an adversary with write access to disk.
    """

    knowledge_base_id: Literal["yemenscan-pkb"] = "yemenscan-pkb"
    knowledge_type: Literal["project_kb"] = "project_kb"
    kb_version: str = Field(..., min_length=3, max_length=64)
    schema_version: Literal["1.0.0"] = PKB_SCHEMA_VERSION  # type: ignore[assignment]
    project_version: str = Field(..., min_length=2, max_length=100)
    architecture_doc_version: str = Field(..., min_length=2, max_length=32)
    created_at: datetime
    reviewed_at: datetime
    integrity_hash_notice: str = Field(
        default=(
            "Unkeyed SHA-256 content hashes verify structural integrity and drift detection only; "
            "they are not cryptographic signatures proving source authenticity against disk tampering."
        ),
        min_length=20,
        max_length=500,
    )
    domains: Tuple[ProjectKnowledgeDomain, ...] = Field(..., min_length=1)
    entries: Tuple[KnowledgeManifestEntry, ...] = Field(..., min_length=1)
    bundle_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)

    @field_validator("kb_version")
    @classmethod
    def _valid_kb_version(cls, v: str) -> str:
        cleaned = require_non_blank_str(v, "kb_version")
        if not _SEMVER_RE.match(cleaned):
            raise ValueError(f"Invalid PKB version format: {v!r}")
        return cleaned

    @model_validator(mode="after")
    def _validate_manifest_uniqueness(self) -> "KnowledgeManifest":
        if self.created_at.tzinfo is None or self.reviewed_at.tzinfo is None:
            raise ValueError("Manifest timestamps must be timezone-aware UTC.")
        if self.reviewed_at < self.created_at:
            raise ValueError("Manifest reviewed_at cannot precede created_at.")

        ids: set[str] = set()
        for e in self.entries:
            if e.knowledge_id in ids:
                raise ValueError(f"Duplicate knowledge_id {e.knowledge_id!r} in PKB manifest.")
            ids.add(e.knowledge_id)
            if e.domain not in self.domains:
                raise ValueError(f"Entry {e.knowledge_id!r} uses domain {e.domain.value!r} not listed in manifest.domains.")

        for e in self.entries:
            for dep in e.depends_on:
                if dep not in ids:
                    raise ValueError(f"Manifest entry {e.knowledge_id!r} depends on unknown PKB ID {dep!r}.")
        return self


class KnowledgeValidationIssue(StrictImmutableModel):
    """Single structured issue reported by `ProjectKnowledgeValidator`."""

    code: str = Field(..., min_length=2, max_length=120)
    severity: Literal["blocking", "warning"]
    knowledge_id: Optional[str] = Field(default=None, max_length=80)
    detail: str = Field(..., min_length=3, max_length=600)


class KnowledgeValidationReport(StrictImmutableModel):
    """
    Structured output of `ProjectKnowledgeValidator`.
    Explicitly separates structural/governance verification from substantive factual accuracy.
    """

    valid: bool
    structural_validation_passed: bool
    substantive_accuracy_guaranteed: Literal[False] = False
    accuracy_disclaimer: str = (
        "Structural, integrity, governance, and poisoning checks do NOT prove substantive factual "
        "accuracy; every PKB item must be human-reviewed against actual YemScan code and official docs."
    )
    items_checked: int = Field(..., ge=0)
    approved_items_count: int = Field(..., ge=0)
    blocking_issue_count: int = Field(..., ge=0)
    warning_issue_count: int = Field(..., ge=0)
    issues: Tuple[KnowledgeValidationIssue, ...] = ()


# ===========================================================================
# Security Knowledge Base (SKB) Contracts — Phase 6 (Architecture v2.2)
# Reuses shared enums, validation helpers, KnowledgeReference & ExternalKnowledgeSnippet
# ===========================================================================

class SecurityKnowledgeDomain(str, Enum):
    """The 20 official Security Knowledge Base (SKB) domains defined in ISAE v2.2 Section 9.1."""

    FUNDAMENTALS = "fundamentals"
    WEB_SECURITY = "web_security"
    API_SECURITY = "api_security"
    NETWORK_SECURITY = "network_security"
    HTTP_TLS = "http_tls"
    IDENTITY_ACCESS = "identity_access"
    VULNERABILITIES = "vulnerabilities"
    PRECONDITIONS = "preconditions"
    EVIDENCE = "evidence"
    IMPACT = "impact"
    EXPLOITABILITY = "exploitability"
    ATTACK_SURFACE = "attack_surface"
    MISCONFIGURATION = "misconfiguration"
    STANDARDS = "standards"
    RISK = "risk"
    SECURE_CONFIGURATION = "secure_configuration"
    UNCERTAINTY = "uncertainty"
    TESTING_LIMITATIONS = "testing_limitations"
    REMEDIATION = "remediation"
    TERMINOLOGY = "terminology"


class GovernanceState(str, Enum):
    """Explicit 6-state knowledge review governance lifecycle (Phase 6 — Section 31)."""

    DRAFT = "draft"
    SOURCE_VERIFIED = "source_verified"
    APPROVED = "approved"
    NEEDS_REVIEW = "needs_review"
    DEPRECATED = "deprecated"
    REJECTED = "rejected"


class HumanSignoffStatus(str, Enum):
    """Distinguishes official-source verification from actual recorded human security sign-off."""

    NOT_YET_HUMAN_SIGNED_OFF = "not_yet_human_signed_off"
    HUMAN_SIGNED_OFF = "human_signed_off"


class SourceStatus(str, Enum):
    """Official lifecycle status of a cited external security standard or reference document."""

    CURRENT = "current"
    SUPERSEDED = "superseded"
    WITHDRAWN = "withdrawn"
    DEPRECATED = "deprecated"
    HISTORICAL_REFERENCE = "historical_reference"


KnowledgeUsageMode = Literal["production_trusted", "isolated_dev_test"]


class KnowledgeUsagePolicy(StrictImmutableModel):
    """
    Control-Plane-only policy governing whether an SKB item may be used or projected into
    `KnowledgeReference` / `ExternalKnowledgeSnippet`.

    Design invariants (Phase 6 Closure — Sections 2, 3 & Semantic Corrections Section 8):
    - Default mode is strictly `production_trusted`.
    - `policy_source` MUST be `"control_plane"`. HONEST BOUNDARY: this literal field is a typed
      contract guard—NOT standalone cryptographic proof of caller identity; future Phase 7+
      orchestration MUST instantiate `KnowledgeUsagePolicy` exclusively inside trusted Control-Plane
      wiring and NEVER construct or override it from API requests, user inputs, or model outputs.
    - In `production_trusted` mode:
      * `governance_state` MUST be `APPROVED`,
      * `human_signoff_status` MUST be `HUMAN_SIGNED_OFF`,
      * `review_status` MUST be `"approved"`,
      * `source_status` MUST NOT be `SUPERSEDED`, `WITHDRAWN`, or `DEPRECATED`
        (unless explicitly `HISTORICAL_REFERENCE` for version reconciliation),
      * `requires_human_review=True` items are strictly blocked unless already `HUMAN_SIGNED_OFF`.
    - In `isolated_dev_test` mode (strictly non-production local testing):
      * `SOURCE_VERIFIED` items may be tested explicitly without marking them human-approved;
      * `DRAFT`, `NEEDS_REVIEW`, `DEPRECATED`, `REJECTED`, and `INTERNAL` items remain blocked
        from external projection.
    """

    mode: KnowledgeUsageMode = "production_trusted"
    policy_source: Literal["control_plane"] = "control_plane"
    allow_source_verified_in_dev_test: bool = False
    allow_pending_human_review_in_dev_test: bool = False

    @field_validator("allow_source_verified_in_dev_test", "allow_pending_human_review_in_dev_test", mode="before")
    @classmethod
    def _strict_policy_bools(cls, v):
        return reject_non_bool(v)

    @model_validator(mode="after")
    def _enforce_production_immutability(self) -> "KnowledgeUsagePolicy":
        if self.mode == "production_trusted":
            if self.allow_source_verified_in_dev_test or self.allow_pending_human_review_in_dev_test:
                raise ValueError(
                    "production_trusted KnowledgeUsagePolicy cannot permit unapproved or pending-human-review items."
                )
        if self.allow_pending_human_review_in_dev_test and not self.allow_source_verified_in_dev_test:
            raise ValueError(
                "allow_pending_human_review_in_dev_test requires allow_source_verified_in_dev_test=True."
            )
        return self

    @classmethod
    def production_default(cls) -> "KnowledgeUsagePolicy":
        """Strict default Control-Plane policy for production security analysis."""
        return cls(
            mode="production_trusted",
            policy_source="control_plane",
            allow_source_verified_in_dev_test=False,
            allow_pending_human_review_in_dev_test=False,
        )

    @classmethod
    def isolated_dev_test(cls, *, allow_pending_human_review: bool = False) -> "KnowledgeUsagePolicy":
        """Explicit non-production Control-Plane policy strictly for isolated local testing."""
        return cls(
            mode="isolated_dev_test",
            policy_source="control_plane",
            allow_source_verified_in_dev_test=True,
            allow_pending_human_review_in_dev_test=allow_pending_human_review,
        )

    def assert_item_allowed(
        self,
        item: "SecurityKnowledgeItem",
        *,
        for_external_projection: bool,
    ) -> None:
        """Enforces all governance axes BEFORE allowing retrieval or projection."""
        # 1. Always reject non-usable lifecycle states and withdrawn/superseded primary sources
        if item.governance_state in (
            GovernanceState.DRAFT,
            GovernanceState.NEEDS_REVIEW,
            GovernanceState.DEPRECATED,
            GovernanceState.REJECTED,
        ):
            raise KnowledgeGovernanceError(
                f"SKB item {item.knowledge_id!r} (governance_state={item.governance_state.value!r}) "
                "is not eligible for trusted use or projection."
            )
        if item.source_status in (SourceStatus.SUPERSEDED, SourceStatus.WITHDRAWN, SourceStatus.DEPRECATED):
            raise KnowledgeGovernanceError(
                f"SKB item {item.knowledge_id!r} cites a {item.source_status.value!r} primary source and cannot be used."
            )

        # 2. Enforce Sensitivity / External Eligibility independently of review status
        if for_external_projection:
            if item.sensitivity_class != SensitivityClass.PUBLIC_KB or not item.allow_external_use:
                raise KnowledgeGovernanceError(
                    f"SKB item {item.knowledge_id!r} is restricted from external use "
                    f"(sensitivity={item.sensitivity_class.value!r}, allow_external_use={item.allow_external_use})."
                )

        # 3. Production Trusted Mode: requires FULL human sign-off and approved state
        if self.mode == "production_trusted":
            if item.governance_state != GovernanceState.APPROVED:
                raise KnowledgeGovernanceError(
                    f"SKB item {item.knowledge_id!r} (governance_state={item.governance_state.value!r}) "
                    "is blocked in production_trusted mode; human-approved state is mandatory."
                )
            if item.human_signoff_status != HumanSignoffStatus.HUMAN_SIGNED_OFF:
                raise KnowledgeGovernanceError(
                    f"SKB item {item.knowledge_id!r} has not received human sign-off "
                    f"({item.human_signoff_status.value!r}) and cannot enter production analysis."
                )
            if item.review_status != "approved":
                raise KnowledgeGovernanceError(
                    f"SKB item {item.knowledge_id!r} has review_status={item.review_status!r}; "
                    "'approved' with human sign-off is required in production_trusted mode."
                )
            return

        # 4. Isolated Dev/Test Mode: may exercise source_verified items without faking human sign-off
        if item.governance_state == GovernanceState.SOURCE_VERIFIED:
            if not self.allow_source_verified_in_dev_test:
                raise KnowledgeGovernanceError(
                    f"SKB item {item.knowledge_id!r} (source_verified) not permitted by current policy."
                )
            if item.requires_human_review and not self.allow_pending_human_review_in_dev_test:
                raise KnowledgeGovernanceError(
                    f"SKB item {item.knowledge_id!r} carries requires_human_review=True and is blocked "
                    "unless isolated_dev_test explicitly permits pending-review testing."
                )
            return


TRUSTED_SKB_GOVERNANCE_STATES = frozenset({GovernanceState.APPROVED})
DEV_TEST_ELIGIBLE_SKB_GOVERNANCE_STATES = frozenset({GovernanceState.SOURCE_VERIFIED, GovernanceState.APPROVED})


class SourceProvenanceRecord(StrictImmutableModel):
    """Additional authoritative source supporting or contrasting an SKB item."""

    source_name: str = Field(..., min_length=2, max_length=200)
    source_url: str = Field(..., min_length=12, max_length=2048)
    source_version: str = Field(..., min_length=1, max_length=100)
    source_section: str = Field(..., min_length=2, max_length=256)
    source_status: SourceStatus = SourceStatus.CURRENT
    divergence_note: Optional[str] = Field(default=None, max_length=500)

    @field_validator("source_name", "source_version", "source_section")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "source provenance field")

    @field_validator("source_url")
    @classmethod
    def _valid_https(cls, v: str) -> str:
        validated = _validate_optional_official_url(v)
        if validated is None:
            raise ValueError("source_url is mandatory for SKB source provenance records.")
        return validated


class AnalyticalGuidanceBlock(StrictImmutableModel):
    """
    Structured actionable security analysis guidance (Phase 6 — Sections 7 & 28).
    Attached to SKB items that guide finding interpretation, evidence sufficiency, impact,
    exploitability, risk, or defensive remediation without forcing empty fields on other items.
    """

    security_concept: str = Field(..., min_length=2, max_length=160)
    preconditions: Tuple[str, ...] = ()
    supporting_evidence_types: Tuple[str, ...] = ()
    insufficient_evidence_examples: Tuple[str, ...] = ()
    potential_impacts: Tuple[str, ...] = ()
    interpretation_rules: Tuple[str, ...] = Field(..., min_length=1)
    prohibited_inferences: Tuple[str, ...] = Field(..., min_length=1)
    remediation_guidance: Tuple[str, ...] = ()
    verification_requirements: Tuple[str, ...] = ()

    @field_validator("security_concept")
    @classmethod
    def _non_blank_concept(cls, v: str) -> str:
        return require_non_blank_str(v, "security_concept")

    @field_validator(
        "preconditions",
        "supporting_evidence_types",
        "insufficient_evidence_examples",
        "potential_impacts",
        "interpretation_rules",
        "prohibited_inferences",
        "remediation_guidance",
        "verification_requirements",
    )
    @classmethod
    def _non_blank_entries(cls, values: Tuple[str, ...]) -> Tuple[str, ...]:
        return tuple(require_non_blank_str(x, "analytical guidance item") for x in values)


class TerminologyEntry(StrictImmutableModel):
    """Structured glossary entry for Domain 20 (`terminology`) — general security meaning only."""

    term_en: str = Field(..., min_length=2, max_length=160)
    term_ar: Optional[str] = Field(default=None, max_length=200)
    definition: str = Field(..., min_length=10, max_length=1200)
    related_terms: Tuple[str, ...] = ()
    appropriate_context: str = Field(..., min_length=5, max_length=600)
    commonly_confused_with: Tuple[str, ...] = Field(..., min_length=1)

    @field_validator("term_en", "definition", "appropriate_context")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "terminology field")


class SecurityKnowledgeItem(StrictImmutableModel):
    """
    Canonical Security Knowledge Base (SKB) item contract (Phase 6 — Architecture v2.2).

    Enforces:
    - Strict `SKB-` prefix and `knowledge_type == "security_kb"` (zero PKB mixing).
    - Mandatory verified public `https://` `source_url`, `source_version`, and `source_section`.
    - Explicit separation between official source facts and `engineering_interpretation_note`.
    - Explicit `governance_state` (6 states) and `human_signoff_status` (never fakes human sign-off).
    - Direct projection to Phase 3 `KnowledgeReference` and `ExternalKnowledgeSnippet`.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.KNOWLEDGE_FACT

    # --- Core 13 KnowledgeReference-aligned fields ---
    knowledge_id: str = Field(..., pattern=SKB_ID_PATTERN)
    knowledge_type: Literal["security_kb"] = "security_kb"
    title: str = Field(..., min_length=3, max_length=300)
    content: str = Field(..., min_length=20, max_length=4000)
    source_name: str = Field(..., min_length=2, max_length=200)
    source_url: str = Field(..., min_length=12, max_length=2048)
    source_version: str = Field(..., min_length=1, max_length=100)
    retrieved_at: datetime
    reviewed_at: datetime
    applicability: Tuple[str, ...] = Field(..., min_length=1)
    limitations: Tuple[str, ...] = Field(..., min_length=1)
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    review_status: Literal["approved", "draft", "deprecated"]

    # --- SKB provenance, governance & domain metadata ---
    domain: SecurityKnowledgeDomain
    source_section: str = Field(..., min_length=2, max_length=256)
    source_status: SourceStatus = SourceStatus.CURRENT
    governance_state: GovernanceState
    human_signoff_status: HumanSignoffStatus = HumanSignoffStatus.NOT_YET_HUMAN_SIGNED_OFF
    requires_human_review: bool = False
    engineering_interpretation_note: str = Field(..., min_length=10, max_length=1000)
    additional_sources: Tuple[SourceProvenanceRecord, ...] = ()
    source_conflicts: Tuple[str, ...] = ()
    architecture_doc_version: str = Field(default=PKB_ARCHITECTURE_DOC_VERSION, min_length=2, max_length=32)
    related_knowledge_ids: Tuple[str, ...] = ()
    sensitivity_class: SensitivityClass = SensitivityClass.PUBLIC_KB
    allow_external_use: bool = True

    # --- Typed optional specialized payloads ---
    analytical_guidance: Optional[AnalyticalGuidanceBlock] = None
    terminology: Optional[TerminologyEntry] = None

    @field_validator("allow_external_use", "requires_human_review", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator(
        "title",
        "content",
        "source_name",
        "source_version",
        "source_section",
        "engineering_interpretation_note",
        "architecture_doc_version",
    )
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "security knowledge field")

    @field_validator("source_url")
    @classmethod
    def _valid_official_url(cls, v: str) -> str:
        validated = _validate_optional_official_url(v)
        if validated is None:
            raise ValueError("SKB items must cite a verified official public https:// source_url.")
        return validated

    @field_validator("applicability", "limitations")
    @classmethod
    def _non_blank_tuples(cls, values: Tuple[str, ...]) -> Tuple[str, ...]:
        return tuple(require_non_blank_str(item, "skb list item") for item in values)

    @field_validator("related_knowledge_ids")
    @classmethod
    def _validate_related_ids(cls, values: Tuple[str, ...]) -> Tuple[str, ...]:
        seen: set[str] = set()
        out: list[str] = []
        for kid in values:
            if not isinstance(kid, str) or not _SKB_ID_RE.match(kid):
                raise ValueError(f"related_knowledge_ids in SKB must contain valid SKB-* IDs only: {kid!r}")
            if kid in seen:
                raise ValueError(f"Duplicate related SKB ID {kid!r}.")
            seen.add(kid)
            out.append(kid)
        return tuple(out)

    @model_validator(mode="after")
    def _enforce_skb_governance(self) -> "SecurityKnowledgeItem":
        if self.retrieved_at.tzinfo is None or self.retrieved_at.utcoffset() is None:
            raise ValueError("retrieved_at must be timezone-aware UTC.")
        if self.reviewed_at.tzinfo is None or self.reviewed_at.utcoffset() is None:
            raise ValueError("reviewed_at must be timezone-aware UTC.")
        if self.reviewed_at < self.retrieved_at:
            raise ValueError("reviewed_at cannot precede retrieved_at.")

        if self.sensitivity_class not in (SensitivityClass.PUBLIC_KB, SensitivityClass.INTERNAL):
            raise ValueError(
                f"SKB sensitivity_class must be PUBLIC_KB or INTERNAL (got {self.sensitivity_class.value!r})."
            )

        # Strict non-contradiction rules across governance_state, human_signoff_status, and review_status:
        # 1. review_status == "approved" is ONLY valid after recorded human sign-off AND governance_state == APPROVED.
        if self.review_status == "approved":
            if (
                self.governance_state != GovernanceState.APPROVED
                or self.human_signoff_status != HumanSignoffStatus.HUMAN_SIGNED_OFF
            ):
                raise ValueError(
                    "Contradictory SKB governance: review_status='approved' is permitted ONLY when "
                    "governance_state='approved' AND human_signoff_status='human_signed_off'."
                )

        # 2. governance_state == APPROVED requires human_signed_off + review_status == 'approved'.
        if self.governance_state == GovernanceState.APPROVED:
            if (
                self.human_signoff_status != HumanSignoffStatus.HUMAN_SIGNED_OFF
                or self.review_status != "approved"
            ):
                raise ValueError(
                    "governance_state='approved' requires human_signoff_status='human_signed_off' "
                    "and review_status='approved'; use governance_state='source_verified' with "
                    "review_status='draft' prior to human sign-off."
                )

        # 3. governance_state == SOURCE_VERIFIED MUST remain review_status='draft' until human sign-off.
        if self.governance_state == GovernanceState.SOURCE_VERIFIED:
            if self.review_status != "draft":
                raise ValueError(
                    "governance_state='source_verified' MUST carry review_status='draft' prior to human approval."
                )
            if self.human_signoff_status != HumanSignoffStatus.NOT_YET_HUMAN_SIGNED_OFF:
                raise ValueError(
                    "Items with human_signoff_status='human_signed_off' should be promoted to governance_state='approved'."
                )

        # 4. DRAFT / NEEDS_REVIEW / REJECTED must be review_status='draft' and never externally usable.
        if self.governance_state in (GovernanceState.DRAFT, GovernanceState.NEEDS_REVIEW, GovernanceState.REJECTED):
            if self.review_status != "draft":
                raise ValueError(
                    f"review_status must be 'draft' when governance_state={self.governance_state.value!r}."
                )
            if self.allow_external_use:
                raise ValueError(
                    f"Non-verified SKB item (governance_state={self.governance_state.value!r}) "
                    "cannot have allow_external_use=True."
                )

        # 5. DEPRECATED must be review_status='deprecated' and never externally usable.
        if self.governance_state == GovernanceState.DEPRECATED:
            if self.review_status != "deprecated":
                raise ValueError("review_status must be 'deprecated' when governance_state is 'deprecated'.")
            if self.allow_external_use:
                raise ValueError("Deprecated SKB item cannot have allow_external_use=True.")

        # 6. INTERNAL items can never be marked externally usable.
        if self.sensitivity_class == SensitivityClass.INTERNAL and self.allow_external_use:
            raise ValueError("INTERNAL SKB items cannot have allow_external_use=True.")

        # 7. Active/usable SKB items cannot rely on an un-remediated superseded/withdrawn/deprecated primary source.
        if self.governance_state in (GovernanceState.SOURCE_VERIFIED, GovernanceState.APPROVED):
            if self.source_status in (SourceStatus.SUPERSEDED, SourceStatus.WITHDRAWN, SourceStatus.DEPRECATED):
                raise ValueError(
                    f"Active SKB item cannot cite a {self.source_status.value!r} primary source; "
                    "update to the current standard or justify explicitly as 'historical_reference'."
                )

        if self.knowledge_id in self.related_knowledge_ids:
            raise ValueError(f"SKB item {self.knowledge_id!r} cannot reference itself in related_knowledge_ids.")

        if self.domain == SecurityKnowledgeDomain.TERMINOLOGY and self.terminology is None:
            raise ValueError("TERMINOLOGY domain SKB items must include a structured terminology entry.")

        return self

    def to_knowledge_reference(
        self,
        *,
        policy: Optional[KnowledgeUsagePolicy] = None,
    ) -> KnowledgeReference:
        """
        Projects this SKB item into Phase 3's `KnowledgeReference` contract ONLY AFTER enforcing
        the Control-Plane `KnowledgeUsagePolicy` (default: `production_trusted`).
        Prevents governance loss across projection boundaries.
        """
        active_policy = policy if policy is not None else KnowledgeUsagePolicy.production_default()
        active_policy.assert_item_allowed(self, for_external_projection=False)
        return KnowledgeReference(
            knowledge_id=self.knowledge_id,
            knowledge_type="security_kb",
            title=self.title,
            content=self.content,
            source_name=self.source_name,
            source_url=self.source_url,
            source_version=self.source_version,
            retrieved_at=self.retrieved_at,
            reviewed_at=self.reviewed_at,
            applicability=self.applicability,
            limitations=self.limitations,
            integrity_hash=self.integrity_hash,
            review_status=self.review_status,
        )

    def to_external_knowledge_snippet(
        self,
        *,
        policy: Optional[KnowledgeUsagePolicy] = None,
    ) -> ExternalKnowledgeSnippet:
        """
        Projects this SKB item into Phase 3's allowlisted `ExternalKnowledgeSnippet` contract
        ONLY AFTER enforcing the Control-Plane `KnowledgeUsagePolicy` (default: `production_trusted`).
        NOTE: Outbound payloads containing snippets MUST STILL pass Phase 4 `FinalPrivacyPolicyGate`.
        """
        active_policy = policy if policy is not None else KnowledgeUsagePolicy.production_default()
        active_policy.assert_item_allowed(self, for_external_projection=True)
        return ExternalKnowledgeSnippet(
            knowledge_id=self.knowledge_id,
            knowledge_type="security_kb",
            title=self.title,
            content=self.content,
            source_name=self.source_name,
            source_version=self.source_version,
            limitations=self.limitations,
        )


class SecurityKnowledgeManifestEntry(StrictImmutableModel):
    """Per-item entry inside SKB `manifest.json` linking ID, file, source provenance, governance, hash, and deps."""

    knowledge_id: str = Field(..., pattern=SKB_ID_PATTERN)
    domain: SecurityKnowledgeDomain
    file_path: str = Field(..., min_length=5, max_length=256)
    title: str = Field(..., min_length=3, max_length=300)
    source_name: str = Field(..., min_length=2, max_length=200)
    source_url: str = Field(..., min_length=12, max_length=2048)
    source_version: str = Field(..., min_length=1, max_length=100)
    source_status: SourceStatus = SourceStatus.CURRENT
    review_status: Literal["approved", "draft", "deprecated"]
    governance_state: GovernanceState
    human_signoff_status: HumanSignoffStatus
    requires_human_review: bool = False
    sensitivity_class: SensitivityClass
    allow_external_use: bool
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    depends_on: Tuple[str, ...] = ()

    @field_validator("allow_external_use", "requires_human_review", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator("file_path")
    @classmethod
    def _safe_rel_path(cls, v: str) -> str:
        cleaned = require_non_blank_str(v, "file_path")
        if "\\" in cleaned or cleaned.startswith("/") or ".." in cleaned.split("/") or not cleaned.endswith(".json"):
            raise ValueError(f"SKB manifest file_path must be a relative .json path inside SKB root: {v!r}")
        return cleaned

    @field_validator("source_url")
    @classmethod
    def _valid_url(cls, v: str) -> str:
        validated = _validate_optional_official_url(v)
        if validated is None:
            raise ValueError("SKB manifest entry requires a valid official https:// source_url.")
        return validated

    @field_validator("depends_on")
    @classmethod
    def _valid_deps(cls, values: Tuple[str, ...]) -> Tuple[str, ...]:
        for kid in values:
            if not _SKB_ID_RE.match(kid):
                raise ValueError(f"Invalid SKB dependency ID in manifest: {kid!r}")
        return values


class SecurityKnowledgeManifest(StrictImmutableModel):
    """
    Independent local manifest for YemScan's Security Knowledge Base (`knowledge/security/manifest.json`).
    Explicitly separates source verification from human sign-off and notes unkeyed SHA-256 limits.
    """

    knowledge_base_id: Literal["yemenscan-skb"] = "yemenscan-skb"
    knowledge_type: Literal["security_kb"] = "security_kb"
    kb_version: str = Field(..., min_length=5, max_length=64)
    schema_version: Literal["1.1.0"] = SKB_SCHEMA_VERSION  # type: ignore[assignment]
    architecture_doc_version: str = Field(..., min_length=2, max_length=32)
    created_at: datetime
    reviewed_at: datetime
    content_approval_status: Literal["source_verified_pending_human_signoff", "human_approved", "draft"] = (
        "source_verified_pending_human_signoff"
    )
    integrity_hash_notice: str = Field(
        default=(
            "Unkeyed SHA-256 content hashes detect accidental corruption and drift only; "
            "they are not cryptographic signatures protecting against intentional disk tampering."
        ),
        min_length=20,
        max_length=500,
    )
    domains: Tuple[SecurityKnowledgeDomain, ...] = Field(..., min_length=1)
    entries: Tuple[SecurityKnowledgeManifestEntry, ...] = Field(..., min_length=1)
    bundle_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)

    @field_validator("kb_version")
    @classmethod
    def _valid_skb_version(cls, v: str) -> str:
        cleaned = require_non_blank_str(v, "kb_version")
        if not _SKB_SEMVER_RE.match(cleaned):
            raise ValueError(f"Invalid SKB version format (expected 'skb-X.Y.Z'): {v!r}")
        return cleaned

    @model_validator(mode="after")
    def _validate_skb_manifest(self) -> "SecurityKnowledgeManifest":
        if self.created_at.tzinfo is None or self.reviewed_at.tzinfo is None:
            raise ValueError("SKB manifest timestamps must be timezone-aware UTC.")
        if self.reviewed_at < self.created_at:
            raise ValueError("SKB manifest reviewed_at cannot precede created_at.")

        ids: set[str] = set()
        for e in self.entries:
            if e.knowledge_id in ids:
                raise ValueError(f"Duplicate knowledge_id {e.knowledge_id!r} in SKB manifest.")
            ids.add(e.knowledge_id)
            if e.domain not in self.domains:
                raise ValueError(f"Entry {e.knowledge_id!r} domain {e.domain.value!r} not in manifest.domains.")

        for e in self.entries:
            for dep in e.depends_on:
                if dep not in ids:
                    raise ValueError(f"SKB manifest entry {e.knowledge_id!r} depends on unknown SKB ID {dep!r}.")
        return self
