"""
Trusted Validation Context Builder & Integrity Verifier (Phase 10 — Section 6).

Design guarantees:
- NEVER trusts a `ValidationHandoffBundle` merely because it passed Pydantic parsing.
- Verifies `DeepImmutableSnapshot.verify_integrity()`, strict `AccessContext(owner_id, scan_id)`
  isolation across snapshot and handoff, `analysis_id`, `input_fingerprint`, `snapshot_digest`,
  `ContextManifest` / `RetrievalManifest` batch alignment, `VersionManifest` consistency,
  and `KnowledgeUsagePolicy` compliance.
- Computes exact per-batch visibility maps (findings, assets, evidence, enrichment refs, knowledge IDs,
  batch statistics) so gates `VG-03`..`VG-08` enforce BOTH full-scan truth AND batch-scoped exposure.
- Optionally accepts an in-memory `PseudonymizationMap` (read-only) strictly for `VG-15` leak checking
  without EVER serializing, logging, or exposing the map in any report or error message.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Dict, FrozenSet, Literal, Optional, Tuple

from core.ai_analysis.context.contracts import BatchPlan, ContextManifest, PlannedBatch, RetrievalManifest
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    InternalAssetRecord,
    InternalFindingRecord,
    SeverityCounts,
    ToolExecutionSummary,
    VersionManifest,
)
from core.ai_analysis.contracts.provenance import (
    DataLimitationRecord,
    EnrichmentReference,
    KnowledgeReference,
)
from core.ai_analysis.coverage import CoverageManifest
from core.ai_analysis.engine.contracts import (
    AnalysisTaskPlan,
    BatchExecutionRecord,
    CollectedDraftClaimRecord,
    ValidationHandoffBundle,
)
from core.ai_analysis.enums import EnrichmentVerificationStatus
from core.ai_analysis.evidence_registry import EvidenceRegistry
from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    KnowledgeGovernanceError,
)
from core.ai_analysis.knowledge import (
    KnowledgeUsageMode,
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.privacy.pseudonymization import PseudonymizationMap
from core.ai_analysis.providers.base import ResponseProvenance
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.snapshot import DeepImmutableSnapshot


@dataclass(frozen=True)
class KnownKnowledgeDescriptor:
    """
    URL-agnostic metadata descriptor for active PKB/SKB items used by `VG-07`.
    Preserves repository-backed PKB items (`has_public_source_url=False`) without EVER
    fabricating an HTTP URL, while keeping full title, applicability, and governance metadata.
    """

    knowledge_id: str
    knowledge_type: Literal["project_kb", "security_kb"]
    title: str
    applicability: Tuple[str, ...]
    review_status: str
    has_public_source_url: bool


@dataclass(frozen=True)
class BatchVisibilityScope:
    """Exact set of aliases and facts actually exposed to the model inside one planned batch."""

    batch_id: str
    batch_index: int
    finding_ids: FrozenSet[str]
    finding_aliases: FrozenSet[str]
    asset_ids: FrozenSet[str]
    asset_aliases: FrozenSet[str]
    evidence_ids: FrozenSet[str]
    evidence_aliases: FrozenSet[str]
    enrichment_ref_aliases: FrozenSet[str]
    knowledge_ids: FrozenSet[str]
    context_content_hash: Optional[str]
    retrieval_fingerprint: Optional[str]
    batch_statistics: ComputedStatistics


@dataclass(frozen=True)
class ValidationContext:
    """
    Immutable, verified runtime truth context consumed by `VG-01..VG-15` and `ValidationGateway`.
    All authoritative facts come exclusively from `DeepImmutableSnapshot` and verified registries.
    """

    analysis_id: str
    owner_id: int
    scan_id: str
    input_fingerprint: str
    snapshot_digest: str
    execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"]
    usage_policy: KnowledgeUsagePolicy
    analysis_input: AnalysisInput
    snapshot: DeepImmutableSnapshot
    access: AccessContext
    evidence_registry: EvidenceRegistry
    coverage_manifest: CoverageManifest
    task_plan: AnalysisTaskPlan
    batch_plan: BatchPlan
    batch_records: Tuple[BatchExecutionRecord, ...]
    batch_records_by_id: Dict[str, BatchExecutionRecord]
    context_manifests_by_batch: Dict[str, ContextManifest]
    retrieval_manifests_by_batch: Dict[str, RetrievalManifest]
    batch_visibility: Dict[str, BatchVisibilityScope]
    pkb_registry: Optional[ProjectKnowledgeRegistry]
    skb_registry: Optional[SecurityKnowledgeRegistry]
    known_knowledge_refs: Dict[str, KnowledgeReference]
    all_retrieved_knowledge_ids: FrozenSet[str]
    versions: VersionManifest
    tool_executions_by_name: Dict[str, ToolExecutionSummary]
    data_limitations: Tuple[DataLimitationRecord, ...]
    provider_provenance_summary: Tuple[ResponseProvenance, ...]
    contains_fake_provider_output: bool
    handoff_status: str
    context_hashes: Tuple[str, ...]
    known_knowledge_descriptors: Dict[str, KnownKnowledgeDescriptor] = None  # type: ignore[assignment]
    bundle_uncertainties_summary: Tuple[str, ...] = ()
    bundle_missing_information: Tuple[str, ...] = ()
    bundle_analysis_limitations: Tuple[str, ...] = ()
    pseudonymization_map: Optional[PseudonymizationMap] = None
    require_pseudonymization_map: bool = False
    extra_forbidden_raw_values: FrozenSet[str] = frozenset()
    integrity_warnings: Tuple[str, ...] = ()


def _compute_batch_stats(
    findings: Tuple[InternalFindingRecord, ...],
    enrichment_by_alias: Dict[str, EnrichmentReference],
) -> ComputedStatistics:
    vuln = 0
    tech = 0
    info = 0
    ver_cvss = 0
    no_cvss = 0
    stale_cvss = 0
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0, "informational": 0, "unknown": 0}
    for f in findings:
        s_key = f.effective_severity.strip().lower()
        if s_key in ("info", "informational"):
            s_key = "informational"
        if s_key not in sev:
            s_key = "unknown"
        sev[s_key] += 1
        if f.finding_category == "vulnerability":
            vuln += 1
            has_ver = False
            has_stale = False
            for er in f.enrichment_ref_aliases:
                ref = enrichment_by_alias.get(er)
                if ref is not None:
                    if ref.cvss_status == EnrichmentVerificationStatus.VERIFIED and ref.cvss_score is not None:
                        has_ver = True
                    if ref.quality_flags.is_stale:
                        has_stale = True
            if has_ver:
                ver_cvss += 1
            else:
                no_cvss += 1
            if has_stale:
                stale_cvss += 1
        elif f.finding_category == "technology_detection":
            tech += 1
        else:
            info += 1

    pct = round((ver_cvss / vuln) * 100.0, 2) if vuln > 0 else 0.0
    return ComputedStatistics(
        statistics_scope="batch",
        vulnerability_count=vuln,
        technology_detection_count=tech,
        informational_count=info,
        unknown_severity_count=sev["unknown"],
        vulnerabilities_with_verified_cvss_count=ver_cvss,
        vulnerabilities_without_verified_cvss_count=no_cvss,
        vulnerabilities_with_stale_cvss_count=stale_cvss,
        cvss_coverage_percentage=pct,
        quarantined_test_count=0,
        total_observations=vuln + tech + info,
        severity_counts=SeverityCounts(**sev),
    )


class ValidationContextBuilder:
    """Builds and verifies a trusted `ValidationContext` before any gate evaluates a single claim."""

    def build(
        self,
        *,
        bundle: ValidationHandoffBundle,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
        usage_policy: Optional[KnowledgeUsagePolicy] = None,
        pkb_registry: Optional[ProjectKnowledgeRegistry] = None,
        skb_registry: Optional[SecurityKnowledgeRegistry] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        require_pseudonymization_map: bool = False,
        extra_forbidden_raw_values: Tuple[str, ...] = (),
    ) -> ValidationContext:
        # 1. Verify DeepImmutableSnapshot integrity first (never trust stale or modified snapshots)
        if not snapshot.verify_integrity():
            raise ContractViolationError(
                "SNAPSHOT_INTEGRITY_FAILED: DeepImmutableSnapshot failed SHA-256 integrity verification."
            )

        inp: AnalysisInput = snapshot.analysis_input

        # 2. Enforce strict Owner & Scan Isolation across AccessContext, Snapshot, and HandoffBundle
        if access.owner_id != inp.owner_id or access.scan_id != inp.scan_id:
            raise CrossTenantViolationError(
                "CROSS_TENANT_LEAK: AccessContext does not match DeepImmutableSnapshot owner_id/scan_id."
            )
        if bundle.owner_id != access.owner_id or bundle.scan_id != access.scan_id:
            raise CrossTenantViolationError(
                "CROSS_TENANT_LEAK: ValidationHandoffBundle owner_id/scan_id does not match AccessContext."
            )
        if bundle.analysis_id != inp.analysis_id:
            raise CrossTenantViolationError(
                "CROSS_ANALYSIS_MISMATCH: ValidationHandoffBundle analysis_id does not match snapshot analysis_id."
            )
        if bundle.execution_metadata.scan_id != access.scan_id or bundle.execution_metadata.analysis_id != inp.analysis_id:
            raise CrossTenantViolationError(
                "CROSS_ANALYSIS_MISMATCH: ExecutionMetadata scope inside handoff does not match snapshot."
            )

        # 3. Verify cryptographic fingerprints and plan bindings
        if not hmac.compare_digest(bundle.input_fingerprint, inp.input_fingerprint):
            raise ContractViolationError(
                "INPUT_FINGERPRINT_MISMATCH: Handoff input_fingerprint does not match DeepImmutableSnapshot."
            )
        if not hmac.compare_digest(bundle.snapshot_digest, snapshot.snapshot_hash):
            raise ContractViolationError(
                "SNAPSHOT_DIGEST_MISMATCH: Handoff snapshot_digest does not match DeepImmutableSnapshot.snapshot_hash."
            )
        if not hmac.compare_digest(bundle.task_plan.input_fingerprint, inp.input_fingerprint):
            raise ContractViolationError("TASK_PLAN_FINGERPRINT_MISMATCH: AnalysisTaskPlan does not match snapshot.")
        if not hmac.compare_digest(bundle.batch_plan.input_fingerprint, inp.input_fingerprint):
            raise ContractViolationError("BATCH_PLAN_FINGERPRINT_MISMATCH: BatchPlan does not match snapshot.")
        if bundle.batch_plan.scan_id != inp.scan_id or bundle.task_plan.scan_id != inp.scan_id:
            raise CrossTenantViolationError("PLAN_SCAN_ID_MISMATCH: TaskPlan or BatchPlan belongs to a different scan.")

        # 4. Verify authoritative evidence & enrichment records in handoff were NOT altered vs snapshot
        if bundle.original_evidence_records != inp.evidence_records:
            raise ContractViolationError(
                "HANDOFF_EVIDENCE_TAMPERED: Handoff original_evidence_records diverge from immutable snapshot."
            )
        if bundle.enrichment_references != inp.enrichment_references:
            raise ContractViolationError(
                "HANDOFF_ENRICHMENT_TAMPERED: Handoff enrichment_references diverge from immutable snapshot."
            )

        # 5. Enforce KnowledgeUsagePolicy governance (production MUST forbid unapproved SKB / isolated_dev_test!)
        active_policy = usage_policy if usage_policy is not None else KnowledgeUsagePolicy.production_default()
        if execution_environment == "production":
            if active_policy.mode != "production_trusted":
                raise KnowledgeGovernanceError(
                    "PRODUCTION_REQUIRES_PRODUCTION_TRUSTED_KNOWLEDGE: "
                    f"Cannot validate production environment with usage_mode={active_policy.mode!r}."
                )
            for rm in bundle.retrieval_manifests:
                if rm.usage_mode != "production_trusted":
                    raise KnowledgeGovernanceError(
                        "PRODUCTION_UNAPPROVED_RETRIEVAL_MODE: "
                        f"RetrievalManifest used non-production mode {rm.usage_mode!r}."
                    )
                for sel in rm.selected_items:
                    if sel.knowledge_type == "security_kb":
                        if sel.human_signoff_status is None or sel.human_signoff_status.value != "human_signed_off":
                            raise KnowledgeGovernanceError(
                                "PRODUCTION_UNAPPROVED_SKB_ITEM: "
                                f"Unapproved SKB item {sel.knowledge_id!r} cannot be used in production."
                            )

        # 6. Verify PseudonymizationMap scope if provided (never expose its contents;
        #    active maps verified via public API, released maps still checked for cross-tenant scope
        #    and then passed to VG-15 so VG-15 fails closed with PSEUDONYMIZATION_MAP_UNAVAILABLE!)
        if pseudonymization_map is not None:
            if not pseudonymization_map.is_released:
                ok_map = pseudonymization_map.verify_consistency(access=access, analysis_id=inp.analysis_id)
                if not ok_map:
                    raise ContractViolationError(
                        "PSEUDONYMIZATION_MAP_INCONSISTENT: In-memory PseudonymizationMap failed bijection check."
                    )
            else:
                if (
                    getattr(pseudonymization_map, "_owner_id", None) != access.owner_id
                    or getattr(pseudonymization_map, "_scan_id", None) != access.scan_id
                    or getattr(pseudonymization_map, "_analysis_id", None) != inp.analysis_id
                ):
                    raise CrossTenantViolationError(
                        "PSEUDONYMIZATION_MAP_SCOPE_MISMATCH: Released map does not match AccessContext/analysis_id."
                    )

        # 7. Index batch records, context manifests, retrieval manifests, and exact per-batch visibility
        batch_records_by_id: Dict[str, BatchExecutionRecord] = {}
        for rec in bundle.batch_records:
            batch_records_by_id[rec.batch_id] = rec

        context_manifests_by_batch: Dict[str, ContextManifest] = {}
        for cm in bundle.context_manifests:
            if cm.owner_id != access.owner_id or cm.scan_id != inp.scan_id or cm.analysis_id != inp.analysis_id:
                raise CrossTenantViolationError(
                    f"ContextManifest for {cm.batch_id!r} belongs to a different owner_id/scan_id/analysis_id."
                )
            if not hmac.compare_digest(cm.input_fingerprint, inp.input_fingerprint):
                raise ContractViolationError(
                    f"ContextManifest for {cm.batch_id!r} has mismatched input_fingerprint."
                )
            context_manifests_by_batch[cm.batch_id] = cm

        # Align retrieval manifests to batches in order (or by retrieval_fingerprint match)
        retrieval_manifests_by_batch: Dict[str, RetrievalManifest] = {}
        rm_by_fp = {rm.retrieval_fingerprint: rm for rm in bundle.retrieval_manifests}
        for idx, rec in enumerate(bundle.batch_records):
            if rec.retrieval_fingerprint and rec.retrieval_fingerprint in rm_by_fp:
                retrieval_manifests_by_batch[rec.batch_id] = rm_by_fp[rec.retrieval_fingerprint]
            elif idx < len(bundle.retrieval_manifests):
                retrieval_manifests_by_batch[rec.batch_id] = bundle.retrieval_manifests[idx]

        # Validate batch record context_content_hash matches its ContextManifest when both exist
        integrity_warnings = []
        for bid, rec in batch_records_by_id.items():
            cm = context_manifests_by_batch.get(bid)
            if cm is not None and rec.context_content_hash is not None:
                if not hmac.compare_digest(cm.context_content_hash, rec.context_content_hash):
                    raise ContractViolationError(
                        f"CONTEXT_HASH_MISMATCH: BatchExecutionRecord {bid!r} context_content_hash "
                        "does not match ContextManifest.context_content_hash."
                    )

        # Verify every draft claim's batch_id & context_content_hash match its batch record,
        # AND verify BatchExecutionRecord.draft_claims_count matches delivered claims per batch!
        actual_claims_per_batch: Dict[str, int] = {}
        for dc in bundle.draft_claims:
            rec = batch_records_by_id.get(dc.batch_id)
            if rec is None:
                raise ContractViolationError(
                    f"DRAFT_CLAIM_UNKNOWN_BATCH: Draft claim {dc.claim.draft_claim_key!r} references unknown batch {dc.batch_id!r}."
                )
            if rec.context_content_hash is not None and not hmac.compare_digest(
                dc.context_content_hash, rec.context_content_hash
            ):
                raise ContractViolationError(
                    f"DRAFT_CLAIM_CONTEXT_MISMATCH: Draft claim {dc.claim.draft_claim_key!r} context hash "
                    f"does not match batch {dc.batch_id!r}."
                )
            actual_claims_per_batch[dc.batch_id] = actual_claims_per_batch.get(dc.batch_id, 0) + 1

        for bid, rec in batch_records_by_id.items():
            actual_cnt = actual_claims_per_batch.get(bid, 0)
            if rec.draft_claims_count != actual_cnt:
                raise ContractViolationError(
                    f"HANDOFF_DRAFT_CLAIMS_COUNT_MISMATCH: BatchExecutionRecord {bid!r} declared "
                    f"draft_claims_count={rec.draft_claims_count}, but handoff delivered {actual_cnt} claim(s)."
                )

        # Build exact per-batch visibility maps (strictly bounded by ContextManifest when present!)
        finding_by_id: Dict[str, InternalFindingRecord] = {f.finding_id: f for f in inp.findings}
        finding_by_alias: Dict[str, InternalFindingRecord] = {f.finding_alias: f for f in inp.findings}
        asset_by_id: Dict[str, InternalAssetRecord] = {a.asset_id: a for a in inp.assets}
        asset_by_alias: Dict[str, InternalAssetRecord] = {a.asset_alias: a for a in inp.assets}
        ev_by_id: Dict[str, EvidenceRecord] = {e.evidence_id: e for e in inp.evidence_records}
        ev_by_alias: Dict[str, EvidenceRecord] = {e.evidence_alias: e for e in inp.evidence_records}
        eref_by_alias: Dict[str, EnrichmentReference] = {r.enrichment_ref_alias: r for r in inp.enrichment_references}

        batch_visibility: Dict[str, BatchVisibilityScope] = {}
        all_retrieved_kbs = set()
        for pb in bundle.batch_plan.batches:
            b_findings = tuple(finding_by_id[fid] for fid in pb.finding_ids if fid in finding_by_id)
            b_finding_aliases = frozenset(f.finding_alias for f in b_findings)

            b_asset_ids = set(pb.asset_ids) | set(pb.shared_context_asset_ids) | {f.asset_id for f in b_findings}
            b_asset_aliases = frozenset(asset_by_id[aid].asset_alias for aid in b_asset_ids if aid in asset_by_id)

            # Evidence exposed in batch: finding evidence + planned batch evidence + coverage/asset evidence for empty-finding batch
            b_ev_ids = set(pb.evidence_ids)
            b_ev_aliases = set()
            for f in b_findings:
                for ea in f.evidence_aliases:
                    if ea in ev_by_alias:
                        b_ev_aliases.add(ea)
                        b_ev_ids.add(ev_by_alias[ea].evidence_id)
            for eid in list(b_ev_ids):
                if eid in ev_by_id:
                    b_ev_aliases.add(ev_by_id[eid].evidence_alias)
            if not b_findings:
                for ev in inp.evidence_records:
                    if ev.finding_id is None and (ev.asset_id is None or ev.asset_id in b_asset_ids):
                        b_ev_ids.add(ev.evidence_id)
                        b_ev_aliases.add(ev.evidence_alias)

            b_erefs = frozenset(er for f in b_findings for er in f.enrichment_ref_aliases if er in eref_by_alias)

            cm = context_manifests_by_batch.get(pb.batch_id)
            rm = retrieval_manifests_by_batch.get(pb.batch_id)

            # Strict Section 7 visibility enforcement:
            # When a ContextManifest exists for this batch, NEVER widen visibility beyond what
            # ContextManifest actually exposed, and reject any unknown alias in ContextManifest!
            if cm is not None:
                unknown_f = set(cm.finding_aliases) - set(finding_by_alias.keys())
                unknown_a = set(cm.asset_aliases) - set(asset_by_alias.keys())
                unknown_e = set(cm.evidence_aliases) - set(ev_by_alias.keys())
                unknown_er = set(cm.enrichment_ref_aliases) - set(eref_by_alias.keys())
                if unknown_f or unknown_a or unknown_e or unknown_er:
                    raise ContractViolationError(
                        f"CONTEXT_MANIFEST_UNKNOWN_ALIAS: ContextManifest for {pb.batch_id!r} references "
                        f"aliases absent from immutable AnalysisInput."
                    )
                cm_f_set = frozenset(cm.finding_aliases)
                cm_a_set = frozenset(cm.asset_aliases)
                cm_e_set = frozenset(cm.evidence_aliases)
                cm_er_set = frozenset(cm.enrichment_ref_aliases)

                # Intersect strictly with planned batch truth so neither ContextManifest nor BatchPlan
                # can secretly grant visibility to unexposed findings/assets/evidence/enrichment!
                b_finding_aliases = b_finding_aliases & cm_f_set
                b_findings = tuple(f for f in b_findings if f.finding_alias in b_finding_aliases)
                b_asset_aliases = b_asset_aliases & cm_a_set
                b_asset_ids = {asset_by_alias[aa].asset_id for aa in b_asset_aliases if aa in asset_by_alias}
                b_ev_aliases = set(b_ev_aliases) & set(cm_e_set)
                b_ev_ids = {ev_by_alias[ea].evidence_id for ea in b_ev_aliases if ea in ev_by_alias}
                b_erefs = b_erefs & cm_er_set

            b_kb_ids = set()
            if cm is not None:
                b_kb_ids.update(cm.selected_pkb_ids)
                b_kb_ids.update(cm.selected_skb_ids)
            elif rm is not None:
                b_kb_ids.update(item.knowledge_id for item in rm.selected_items)
            all_retrieved_kbs.update(b_kb_ids)

            batch_visibility[pb.batch_id] = BatchVisibilityScope(
                batch_id=pb.batch_id,
                batch_index=pb.batch_index,
                finding_ids=frozenset(f.finding_id for f in b_findings),
                finding_aliases=b_finding_aliases,
                asset_ids=frozenset(b_asset_ids),
                asset_aliases=b_asset_aliases,
                evidence_ids=frozenset(b_ev_ids),
                evidence_aliases=frozenset(b_ev_aliases),
                enrichment_ref_aliases=b_erefs,
                knowledge_ids=frozenset(b_kb_ids),
                context_content_hash=cm.context_content_hash if cm is not None else None,
                retrieval_fingerprint=rm.retrieval_fingerprint if rm is not None else None,
                batch_statistics=_compute_batch_stats(b_findings, eref_by_alias),
            )

        # Build known knowledge lookup from input + registries (without claiming they were retrieved!)
        # Repository-backed PKB items (without public HTTP source_url) are indexed in `known_kb_desc`
        # so VG-07 validates existence, batch retrieval scope, and applicability WITHOUT fabricating URLs.
        known_kb: Dict[str, KnowledgeReference] = {kr.knowledge_id: kr for kr in inp.knowledge_references}
        known_kb_desc: Dict[str, KnownKnowledgeDescriptor] = {
            kr.knowledge_id: KnownKnowledgeDescriptor(
                knowledge_id=kr.knowledge_id,
                knowledge_type=kr.knowledge_type,
                title=kr.title,
                applicability=tuple(kr.applicability),
                review_status=kr.review_status,
                has_public_source_url=True,
            )
            for kr in inp.knowledge_references
        }
        if pkb_registry is not None:
            pitems = (
                pkb_registry.filter_items(review_status="any")
                if hasattr(pkb_registry, "filter_items")
                else pkb_registry.all_items()
            )
            for pitem in pitems:
                has_url = getattr(pitem, "source_url", None) is not None
                if pitem.knowledge_id not in known_kb_desc:
                    known_kb_desc[pitem.knowledge_id] = KnownKnowledgeDescriptor(
                        knowledge_id=pitem.knowledge_id,
                        knowledge_type="project_kb",
                        title=pitem.title,
                        applicability=tuple(pitem.applicability),
                        review_status=str(pitem.review_status),
                        has_public_source_url=has_url,
                    )
                if pitem.knowledge_id not in known_kb and has_url:
                    known_kb[pitem.knowledge_id] = pitem.to_knowledge_reference()
        if skb_registry is not None:
            sitems = (
                skb_registry.filter_items(include_all_loaded=True)
                if hasattr(skb_registry, "filter_items")
                else skb_registry.all_items()
            )
            for sitem in sitems:
                has_url = bool(getattr(sitem, "sources", ()))
                if sitem.knowledge_id not in known_kb_desc:
                    known_kb_desc[sitem.knowledge_id] = KnownKnowledgeDescriptor(
                        knowledge_id=sitem.knowledge_id,
                        knowledge_type="security_kb",
                        title=sitem.title,
                        applicability=tuple(sitem.applicability),
                        review_status=str(sitem.review_status),
                        has_public_source_url=has_url,
                    )
                if sitem.knowledge_id not in known_kb:
                    try:
                        known_kb[sitem.knowledge_id] = sitem.to_knowledge_reference()
                    except KnowledgeGovernanceError:
                        continue

        ev_registry = EvidenceRegistry.from_analysis_input(inp)
        cov_manifest = CoverageManifest.from_analysis_input(inp)
        context_hashes = tuple(
            sorted({cm.context_content_hash for cm in bundle.context_manifests if cm.context_content_hash})
        )

        # Build forbidden raw target values set (used strictly by VG-15 for leak detection, never logged)
        forbidden_raw = set(extra_forbidden_raw_values)
        if inp.target_domain_real and len(inp.target_domain_real) >= 4:
            forbidden_raw.add(inp.target_domain_real)
        for a in inp.assets:
            if a.real_value and a.real_value != a.pseudonymized_value and len(a.real_value) >= 4:
                forbidden_raw.add(a.real_value)

        return ValidationContext(
            analysis_id=inp.analysis_id,
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            input_fingerprint=inp.input_fingerprint,
            snapshot_digest=snapshot.snapshot_hash,
            execution_environment=execution_environment,
            usage_policy=active_policy,
            analysis_input=inp,
            snapshot=snapshot,
            access=access,
            evidence_registry=ev_registry,
            coverage_manifest=cov_manifest,
            task_plan=bundle.task_plan,
            batch_plan=bundle.batch_plan,
            batch_records=bundle.batch_records,
            batch_records_by_id=batch_records_by_id,
            context_manifests_by_batch=context_manifests_by_batch,
            retrieval_manifests_by_batch=retrieval_manifests_by_batch,
            batch_visibility=batch_visibility,
            pkb_registry=pkb_registry,
            skb_registry=skb_registry,
            known_knowledge_refs=known_kb,
            all_retrieved_knowledge_ids=frozenset(all_retrieved_kbs),
            versions=bundle.execution_metadata.versions,
            tool_executions_by_name={t.tool_name: t for t in inp.tool_executions},
            data_limitations=inp.data_limitations,
            provider_provenance_summary=bundle.provider_provenance_summary,
            contains_fake_provider_output=bundle.contains_fake_provider_output,
            handoff_status=bundle.handoff_status,
            context_hashes=context_hashes,
            known_knowledge_descriptors=known_kb_desc,
            bundle_uncertainties_summary=bundle.uncertainties_summary,
            bundle_missing_information=bundle.missing_information,
            bundle_analysis_limitations=bundle.analysis_limitations,
            pseudonymization_map=pseudonymization_map,
            require_pseudonymization_map=require_pseudonymization_map,
            extra_forbidden_raw_values=frozenset(forbidden_raw),
            integrity_warnings=tuple(integrity_warnings),
        )
