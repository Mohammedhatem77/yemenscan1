"""
Deterministic Local Project Knowledge Base (PKB) Registry (Phase 5 — Section 24).

Supports strictly deterministic lookup and filtering ONLY:
- Lookup by `knowledge_id`
- Filtering by `domain`, `review_status`, `applicability`, `implementation_status`,
  `sensitivity_class`, and `allow_external_use`
- Bounded deterministic traversal of `related_knowledge_ids`
- Approved-only default queries (unapproved/draft/deprecated items never leak into active knowledge)
- Safe projection to Phase 3 `ExternalKnowledgeSnippet` (strictly approved + PUBLIC_KB + allow_external_use)

Explicit Phase 5 Scope Boundaries:
- ZERO semantic search, ZERO embeddings, ZERO vector databases, ZERO LLM ranking (deferred to Phase 7).
- ZERO runtime network calls, ZERO database/Redis/Celery coupling.
"""

from __future__ import annotations

from collections import deque
from pathlib import Path
from types import MappingProxyType
from typing import Dict, List, Literal, Mapping, Optional, Sequence, Tuple

from core.ai_analysis.contracts.inputs import VersionManifest
from core.ai_analysis.contracts.provenance import ExternalKnowledgeSnippet, KnowledgeReference
from core.ai_analysis.enums import SensitivityClass
from core.ai_analysis.exceptions import KnowledgeError, KnowledgeGovernanceError
from core.ai_analysis.knowledge.contracts import (
    DEV_TEST_ELIGIBLE_SKB_GOVERNANCE_STATES,
    TRUSTED_SKB_GOVERNANCE_STATES,
    GovernanceState,
    HumanSignoffStatus,
    ImplementationStatus,
    KnowledgeManifest,
    KnowledgeUsagePolicy,
    KnowledgeValidationReport,
    ProjectKnowledgeDomain,
    ProjectKnowledgeItem,
    SecurityKnowledgeDomain,
    SecurityKnowledgeItem,
    SecurityKnowledgeManifest,
    SourceStatus,
)
from core.ai_analysis.knowledge.knowledge_loader import (
    LoadedProjectKnowledgeBase,
    LoadedSecurityKnowledgeBase,
    ProjectKnowledgeLoader,
    SecurityKnowledgeLoader,
)
from core.ai_analysis.knowledge.knowledge_version import (
    bind_pkb_and_skb_to_version_manifest,
    bind_pkb_to_version_manifest,
)
from core.ai_analysis.knowledge.project import get_default_pkb_root
from core.ai_analysis.knowledge.security import get_default_skb_root

ReviewStatusFilter = Literal["approved", "draft", "deprecated", "any"]


class ProjectKnowledgeRegistry:
    """Immutable, read-only deterministic registry for YemScan's Project Knowledge Base (PKB)."""

    def __init__(self, bundle: LoadedProjectKnowledgeBase) -> None:
        self._manifest: KnowledgeManifest = bundle.manifest
        self._validation_report: KnowledgeValidationReport = bundle.validation_report
        sorted_items = tuple(sorted(bundle.items, key=lambda it: it.knowledge_id))
        self._items: Tuple[ProjectKnowledgeItem, ...] = sorted_items
        self._by_id: Mapping[str, ProjectKnowledgeItem] = MappingProxyType(
            {it.knowledge_id: it for it in sorted_items}
        )

    @classmethod
    def from_directory(
        cls,
        pkb_root: Path | str,
        *,
        expected_kb_version: Optional[str] = None,
        require_all_approved: bool = False,
        loader: Optional[ProjectKnowledgeLoader] = None,
    ) -> "ProjectKnowledgeRegistry":
        ldr = loader if loader is not None else ProjectKnowledgeLoader()
        bundle = ldr.load(
            pkb_root,
            expected_kb_version=expected_kb_version,
            require_all_approved=require_all_approved,
        )
        return cls(bundle)

    @classmethod
    def load_default(cls, *, require_all_approved: bool = True) -> "ProjectKnowledgeRegistry":
        """Loads and validates the bundled YemScan Project Knowledge Base from `knowledge/project/`."""
        return cls.from_directory(
            get_default_pkb_root(),
            require_all_approved=require_all_approved,
        )

    @property
    def kb_version(self) -> str:
        return self._manifest.kb_version

    @property
    def manifest(self) -> KnowledgeManifest:
        return self._manifest

    @property
    def validation_report(self) -> KnowledgeValidationReport:
        return self._validation_report

    def count(self, *, approved_only: bool = True) -> int:
        if approved_only:
            return sum(1 for it in self._items if it.review_status == "approved")
        return len(self._items)

    def all_ids(self, *, approved_only: bool = True) -> Tuple[str, ...]:
        if approved_only:
            return tuple(it.knowledge_id for it in self._items if it.review_status == "approved")
        return tuple(it.knowledge_id for it in self._items)

    def get(
        self,
        knowledge_id: str,
        *,
        require_approved: bool = True,
    ) -> ProjectKnowledgeItem:
        """Deterministically retrieves a PKB item by exact `knowledge_id`."""
        item = self._by_id.get(knowledge_id)
        if item is None:
            raise KnowledgeError(f"PKB knowledge_id not found: {knowledge_id!r}.")
        if require_approved and item.review_status != "approved":
            raise KnowledgeGovernanceError(
                f"PKB item {knowledge_id!r} has review_status={item.review_status!r} and is excluded from approved access."
            )
        return item

    def filter_items(
        self,
        *,
        domain: Optional[ProjectKnowledgeDomain] = None,
        review_status: ReviewStatusFilter = "approved",
        applicability: Optional[str] = None,
        implementation_status: Optional[ImplementationStatus] = None,
        sensitivity_class: Optional[SensitivityClass] = None,
        allow_external_use: Optional[bool] = None,
    ) -> Tuple[ProjectKnowledgeItem, ...]:
        """
        Deterministically filters PKB items (sorted by `knowledge_id`).
        Defaults to `review_status='approved'` so draft/deprecated items never leak accidentally.
        """
        app_norm = applicability.strip().lower() if isinstance(applicability, str) and applicability.strip() else None
        results: List[ProjectKnowledgeItem] = []
        for item in self._items:
            if review_status != "any" and item.review_status != review_status:
                continue
            if domain is not None and item.domain != domain:
                continue
            if implementation_status is not None and item.implementation_status != implementation_status:
                continue
            if sensitivity_class is not None and item.sensitivity_class != sensitivity_class:
                continue
            if allow_external_use is not None and item.allow_external_use != allow_external_use:
                continue
            if app_norm is not None:
                if not any(a.strip().lower() == app_norm for a in item.applicability):
                    continue
            results.append(item)
        return tuple(results)

    def get_related(
        self,
        knowledge_id: str,
        *,
        max_depth: int = 1,
        require_approved: bool = True,
    ) -> Tuple[ProjectKnowledgeItem, ...]:
        """
        Deterministically retrieves related PKB items up to `max_depth` (1..3) hops,
        excluding the starting item and preserving deterministic `knowledge_id` sort order.
        """
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not (1 <= max_depth <= 3):
            raise KnowledgeError("max_depth must be an integer between 1 and 3.")

        root = self.get(knowledge_id, require_approved=require_approved)
        visited: set[str] = {root.knowledge_id}
        collected: Dict[str, ProjectKnowledgeItem] = {}
        queue: deque[Tuple[ProjectKnowledgeItem, int]] = deque([(root, 0)])

        while queue:
            current, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for rel_id in sorted(current.related_knowledge_ids):
                if rel_id in visited:
                    continue
                visited.add(rel_id)
                rel_item = self._by_id.get(rel_id)
                if rel_item is None:
                    continue
                if require_approved and rel_item.review_status != "approved":
                    continue
                collected[rel_id] = rel_item
                queue.append((rel_item, depth + 1))

        return tuple(collected[k] for k in sorted(collected))

    def export_external_snippets(
        self,
        knowledge_ids: Sequence[str],
    ) -> Tuple[ExternalKnowledgeSnippet, ...]:
        """
        Projects selected PKB IDs into Phase 3 allowlisted `ExternalKnowledgeSnippet` objects.
        Strictly rejects unapproved or internal-only items (`KnowledgeGovernanceError`).
        """
        snippets: List[ExternalKnowledgeSnippet] = []
        seen: set[str] = set()
        for kid in sorted(set(knowledge_ids)):
            if kid in seen:
                continue
            seen.add(kid)
            item = self.get(kid, require_approved=True)
            snippets.append(item.to_external_knowledge_snippet())
        return tuple(snippets)

    def domain_counts(self, *, approved_only: bool = True) -> Mapping[str, int]:
        counts: Dict[str, int] = {d.value: 0 for d in ProjectKnowledgeDomain}
        for item in self._items:
            if approved_only and item.review_status != "approved":
                continue
            counts[item.domain.value] += 1
        return MappingProxyType(counts)

    def bind_version_manifest(
        self,
        *,
        security_kb_version: str,
        policy_version: str,
        system_prompt_version: str,
        privacy_policy_version: str,
        redaction_policy_version: str,
    ) -> VersionManifest:
        return bind_pkb_to_version_manifest(
            self._manifest,
            security_kb_version=security_kb_version,
            policy_version=policy_version,
            system_prompt_version=system_prompt_version,
            privacy_policy_version=privacy_policy_version,
            redaction_policy_version=redaction_policy_version,
        )


class SecurityKnowledgeRegistry:
    """
    Immutable, read-only deterministic registry for YemScan's Security Knowledge Base (SKB).
    ZERO semantic search, ZERO embeddings, ZERO vector databases (deferred to Phase 7).
    """

    def __init__(self, bundle: LoadedSecurityKnowledgeBase) -> None:
        self._manifest: SecurityKnowledgeManifest = bundle.manifest
        self._validation_report: KnowledgeValidationReport = bundle.validation_report
        sorted_items = tuple(sorted(bundle.items, key=lambda it: it.knowledge_id))
        self._items: Tuple[SecurityKnowledgeItem, ...] = sorted_items
        self._by_id: Mapping[str, SecurityKnowledgeItem] = MappingProxyType(
            {it.knowledge_id: it for it in sorted_items}
        )

    @classmethod
    def from_directory(
        cls,
        skb_root: Path | str,
        *,
        expected_kb_version: Optional[str] = None,
        require_all_trusted: bool = False,
        require_all_human_approved: bool = False,
        loader: Optional[SecurityKnowledgeLoader] = None,
    ) -> "SecurityKnowledgeRegistry":
        ldr = loader if loader is not None else SecurityKnowledgeLoader()
        bundle = ldr.load(
            skb_root,
            expected_kb_version=expected_kb_version,
            require_all_trusted=require_all_trusted,
            require_all_human_approved=require_all_human_approved,
        )
        return cls(bundle)

    @classmethod
    def load_default(
        cls,
        *,
        require_all_trusted: bool = False,
        require_all_human_approved: bool = False,
    ) -> "SecurityKnowledgeRegistry":
        """Loads and validates the bundled YemScan Security Knowledge Base from `knowledge/security/`."""
        return cls.from_directory(
            get_default_skb_root(),
            require_all_trusted=require_all_trusted,
            require_all_human_approved=require_all_human_approved,
        )

    @property
    def kb_version(self) -> str:
        return self._manifest.kb_version

    @property
    def bundle_fingerprint(self) -> str:
        return self._manifest.bundle_fingerprint

    @property
    def manifest(self) -> SecurityKnowledgeManifest:
        return self._manifest

    @property
    def validation_report(self) -> KnowledgeValidationReport:
        return self._validation_report

    @staticmethod
    def _is_permitted_by_policy(
        item: SecurityKnowledgeItem,
        policy: KnowledgeUsagePolicy,
        *,
        for_external_projection: bool = False,
    ) -> bool:
        try:
            policy.assert_item_allowed(item, for_external_projection=for_external_projection)
            return True
        except KnowledgeGovernanceError:
            return False

    def _resolve_policy(self, policy: Optional[KnowledgeUsagePolicy]) -> KnowledgeUsagePolicy:
        return policy if policy is not None else KnowledgeUsagePolicy.production_default()

    def count(
        self,
        *,
        policy: Optional[KnowledgeUsagePolicy] = None,
        include_all_loaded: bool = False,
    ) -> int:
        if include_all_loaded:
            return len(self._items)
        active = self._resolve_policy(policy)
        return sum(1 for it in self._items if self._is_permitted_by_policy(it, active))

    def all_ids(
        self,
        *,
        policy: Optional[KnowledgeUsagePolicy] = None,
        include_all_loaded: bool = False,
    ) -> Tuple[str, ...]:
        if include_all_loaded:
            return tuple(it.knowledge_id for it in self._items)
        active = self._resolve_policy(policy)
        return tuple(it.knowledge_id for it in self._items if self._is_permitted_by_policy(it, active))

    def get(
        self,
        knowledge_id: str,
        *,
        policy: Optional[KnowledgeUsagePolicy] = None,
        allow_untrusted_inspection: bool = False,
    ) -> SecurityKnowledgeItem:
        """
        Retrieves an SKB item by ID.
        Enforces Control-Plane `KnowledgeUsagePolicy` (default: `production_trusted`) unless
        `allow_untrusted_inspection=True` is explicitly passed for read-only audit/review inspection.
        """
        item = self._by_id.get(knowledge_id)
        if item is None:
            raise KnowledgeError(f"SKB knowledge_id not found: {knowledge_id!r}.")
        if not allow_untrusted_inspection:
            active = self._resolve_policy(policy)
            active.assert_item_allowed(item, for_external_projection=False)
        return item

    def filter_items(
        self,
        *,
        domain: Optional[SecurityKnowledgeDomain] = None,
        review_status: ReviewStatusFilter = "any",
        governance_state: Optional[GovernanceState] = None,
        source_status: Optional[SourceStatus] = None,
        policy: Optional[KnowledgeUsagePolicy] = None,
        include_all_loaded: bool = False,
        applicability: Optional[str] = None,
        sensitivity_class: Optional[SensitivityClass] = None,
        allow_external_use: Optional[bool] = None,
        requires_human_review: Optional[bool] = None,
    ) -> Tuple[SecurityKnowledgeItem, ...]:
        """Deterministically filters SKB items sorted by `knowledge_id`."""
        active = self._resolve_policy(policy)
        app_norm = applicability.strip().lower() if isinstance(applicability, str) and applicability.strip() else None
        results: List[SecurityKnowledgeItem] = []
        for item in self._items:
            if not include_all_loaded and not self._is_permitted_by_policy(item, active):
                continue
            if review_status != "any" and item.review_status != review_status:
                continue
            if governance_state is not None and item.governance_state != governance_state:
                continue
            if source_status is not None and item.source_status != source_status:
                continue
            if domain is not None and item.domain != domain:
                continue
            if sensitivity_class is not None and item.sensitivity_class != sensitivity_class:
                continue
            if allow_external_use is not None and item.allow_external_use != allow_external_use:
                continue
            if requires_human_review is not None and item.requires_human_review != requires_human_review:
                continue
            if app_norm is not None:
                if not any(a.strip().lower() == app_norm for a in item.applicability):
                    continue
            results.append(item)
        return tuple(results)

    def get_related(
        self,
        knowledge_id: str,
        *,
        max_depth: int = 1,
        policy: Optional[KnowledgeUsagePolicy] = None,
        allow_untrusted_inspection: bool = False,
    ) -> Tuple[SecurityKnowledgeItem, ...]:
        if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not (1 <= max_depth <= 3):
            raise KnowledgeError("max_depth must be an integer between 1 and 3.")

        active = self._resolve_policy(policy)
        root = self.get(knowledge_id, policy=active, allow_untrusted_inspection=allow_untrusted_inspection)
        visited: set[str] = {root.knowledge_id}
        collected: Dict[str, SecurityKnowledgeItem] = {}
        queue: deque[Tuple[SecurityKnowledgeItem, int]] = deque([(root, 0)])

        while queue:
            current, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for rel_id in sorted(current.related_knowledge_ids):
                if rel_id in visited:
                    continue
                visited.add(rel_id)
                rel_item = self._by_id.get(rel_id)
                if rel_item is None:
                    continue
                if not allow_untrusted_inspection and not self._is_permitted_by_policy(rel_item, active):
                    continue
                collected[rel_id] = rel_item
                queue.append((rel_item, depth + 1))

        return tuple(collected[k] for k in sorted(collected))

    def export_knowledge_references(
        self,
        knowledge_ids: Sequence[str],
        *,
        policy: Optional[KnowledgeUsagePolicy] = None,
    ) -> Tuple[KnowledgeReference, ...]:
        """
        Projects selected SKB IDs into Phase 3 `KnowledgeReference` objects ONLY AFTER enforcing
        the Control-Plane `KnowledgeUsagePolicy` (default: `production_trusted`).
        """
        active = self._resolve_policy(policy)
        refs: List[KnowledgeReference] = []
        for kid in sorted(set(knowledge_ids)):
            item = self.get(kid, policy=active, allow_untrusted_inspection=False)
            refs.append(item.to_knowledge_reference(policy=active))
        return tuple(refs)

    def export_external_snippets(
        self,
        knowledge_ids: Sequence[str],
        *,
        policy: Optional[KnowledgeUsagePolicy] = None,
    ) -> Tuple[ExternalKnowledgeSnippet, ...]:
        """
        Projects selected SKB IDs into Phase 3 allowlisted `ExternalKnowledgeSnippet` objects
        ONLY AFTER enforcing the Control-Plane `KnowledgeUsagePolicy` (default: `production_trusted`).
        There is NO caller boolean bypass (`require_human_signoff=False` is forbidden).
        """
        active = self._resolve_policy(policy)
        snippets: List[ExternalKnowledgeSnippet] = []
        for kid in sorted(set(knowledge_ids)):
            item = self.get(kid, policy=active, allow_untrusted_inspection=False)
            snippets.append(item.to_external_knowledge_snippet(policy=active))
        return tuple(snippets)

    def domain_counts(
        self,
        *,
        policy: Optional[KnowledgeUsagePolicy] = None,
        include_all_loaded: bool = False,
    ) -> Mapping[str, int]:
        active = self._resolve_policy(policy)
        counts: Dict[str, int] = {d.value: 0 for d in SecurityKnowledgeDomain}
        for item in self._items:
            if not include_all_loaded and not self._is_permitted_by_policy(item, active):
                continue
            counts[item.domain.value] += 1
        return MappingProxyType(counts)

    def bind_version_manifest(
        self,
        *,
        pkb_manifest: KnowledgeManifest,
        policy_version: str,
        system_prompt_version: str,
        privacy_policy_version: str,
        redaction_policy_version: str,
    ) -> VersionManifest:
        return bind_pkb_and_skb_to_version_manifest(
            pkb_manifest,
            self._manifest,
            policy_version=policy_version,
            system_prompt_version=system_prompt_version,
            privacy_policy_version=privacy_policy_version,
            redaction_policy_version=redaction_policy_version,
        )
