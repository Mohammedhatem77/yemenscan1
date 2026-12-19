"""
Deterministic Relational Attribution Index (Phase 10 — Section 7).

Indexes the full authoritative provenance chain from `DeepImmutableSnapshot`:
    Finding -> Asset -> Evidence -> Enrichment Reference -> Source -> Value -> Version -> Status

Covers ALL 13 authoritative domains defined in ISAE v2.2 Section 10.2:
 1. CVE
 2. CWE
 3. CVSS (score, vector, version, severity, source, source_type, status, multi-source assessments, quality_flags)
 4. EPSS (score, percentile, date, status bound strictly to CVE/finding)
 5. CISA KEV (is_cisa_kev, kev_status, ransomware_use bound strictly to CVE/finding)
 6. OWASP (2025 vs 2021 Web Top 10 vs API Security Top 10 2023 + is_api_context)
 7. Assets (aliases, types, scope_status, third-party/external/CDN flags)
 8. Services (open_ports, status_code, webserver per exact asset)
 9. Technologies (technologies, cpes, parsed name+version per exact asset)
10. URLs (pseudonymized_affected_url, pseudonymized_value, API paths per exact finding/asset)
11. Statistics (full_scan ComputedStatistics + per-batch BatchStatistics)
12. Evidence (evidence_alias -> finding/asset/scan binding + per-batch exposure)
13. Knowledge References (retrieved per-batch IDs, applicability tags, governance/review state)

NEVER treats global presence of a CVE, CWE, CVSS, Evidence ID, Service, or Technology anywhere in
the scan as proof of valid attribution to a different finding, asset, source, version, or batch!
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import (
    ComputedStatistics,
    InternalAssetRecord,
    InternalFindingRecord,
)
from core.ai_analysis.contracts.provenance import (
    CVSSAssessmentRecord,
    EnrichmentReference,
    KnowledgeReference,
)
from core.ai_analysis.enums import EnrichmentVerificationStatus
from core.ai_analysis.validation.validation_context import ValidationContext

_THIRD_PARTY_SCOPE_MARKERS = (
    "third_party",
    "third-party",
    "saas",
    "cdn",
    "external",
    "shared",
    "out_of_scope",
)


@dataclass(frozen=True)
class CVSSFactEntry:
    """One authoritative CVSS record bound to a specific enrichment_ref & finding."""

    enrichment_ref_alias: str
    score: float
    version: str
    severity: str
    vector: Optional[str]
    source: Optional[str]
    source_type: Optional[str]
    status: EnrichmentVerificationStatus
    is_stale: bool
    has_internal_conflict: bool
    has_source_divergence: bool
    is_disputed: bool


@dataclass(frozen=True)
class FindingAttributionRecord:
    """Complete deterministic attribution slice for a single finding."""

    finding: InternalFindingRecord
    asset: InternalAssetRecord
    evidence_aliases: FrozenSet[str]
    enrichment_ref_aliases: FrozenSet[str]
    enrichment_refs: Tuple[EnrichmentReference, ...]
    cves: FrozenSet[str]
    cwes: FrozenSet[str]
    cvss_entries: Tuple[CVSSFactEntry, ...]
    epss_by_cve: Dict[str, Tuple[Optional[float], Optional[float], Optional[str], EnrichmentVerificationStatus]]
    kev_true_cves: FrozenSet[str]
    has_kev_true: bool
    owasp_2025: FrozenSet[str]
    owasp_2021: FrozenSet[str]
    owasp_api_2023: FrozenSet[str]
    has_stale_ref: bool
    has_conflict_ref: bool
    has_disputed_ref: bool


@dataclass(frozen=True)
class AssetAttributionRecord:
    """Complete deterministic attribution slice for a single asset."""

    asset: InternalAssetRecord
    finding_aliases: FrozenSet[str]
    evidence_aliases: FrozenSet[str]
    enrichment_ref_aliases: FrozenSet[str]
    cwes: FrozenSet[str]
    cves: FrozenSet[str]
    open_ports: FrozenSet[int]
    technologies_lower: FrozenSet[str]
    technology_names_lower: FrozenSet[str]
    webserver_lower: Optional[str]
    urls_lower: FrozenSet[str]
    is_third_party_or_external: bool


def _extract_tech_base_name(tech: str) -> str:
    """Extracts normalized technology name (e.g. 'nginx/1.18.0' -> 'nginx', 'OpenSSH 8.9' -> 'openssh')."""
    cleaned = tech.strip().lower()
    m = re.split(r"[/:\s]+", cleaned, maxsplit=1)
    return m[0] if m else cleaned


class RelationalAttributionIndex:
    """
    Deterministic, read-only index over all 13 attribution domains for one verified `ValidationContext`.
    """

    def __init__(self, ctx: ValidationContext) -> None:
        self.ctx = ctx
        inp = ctx.analysis_input

        self.assets_by_alias: Dict[str, InternalAssetRecord] = {a.asset_alias: a for a in inp.assets}
        self.assets_by_id: Dict[str, InternalAssetRecord] = {a.asset_id: a for a in inp.assets}
        self.findings_by_alias: Dict[str, InternalFindingRecord] = {f.finding_alias: f for f in inp.findings}
        self.findings_by_id: Dict[str, InternalFindingRecord] = {f.finding_id: f for f in inp.findings}
        self.evidence_by_alias: Dict[str, EvidenceRecord] = {e.evidence_alias: e for e in inp.evidence_records}
        self.enrichment_by_alias: Dict[str, EnrichmentReference] = {
            r.enrichment_ref_alias: r for r in inp.enrichment_references
        }
        self.valid_stage_refs: FrozenSet[str] = frozenset(
            {t.tool_name for t in inp.tool_executions}
            | {f"stage:{t.tool_name}" for t in inp.tool_executions}
            | {f"tool:{t.tool_name}" for t in inp.tool_executions}
        )
        self.valid_scan_scope_refs: FrozenSet[str] = frozenset({"scan_scope", inp.scan_id})

        # Global sets (strictly used to distinguish "exists elsewhere -> wrong attribution" vs "fabricated")
        self.all_scan_cves: Set[str] = set()
        self.all_scan_cwes: Set[str] = set()
        self.all_scan_cvss_scores: Set[float] = set()
        self.all_scan_cvss_vectors: Set[str] = set()
        self.all_scan_ports: Set[int] = set()
        self.all_scan_tech_names: Set[str] = set()
        self.all_scan_webservers: Set[str] = set()
        self.all_scan_urls: Set[str] = set()

        # Index Findings
        self.finding_records: Dict[str, FindingAttributionRecord] = {}
        findings_by_asset_alias: Dict[str, List[InternalFindingRecord]] = {a.asset_alias: [] for a in inp.assets}

        for f in inp.findings:
            asset = self.assets_by_alias[f.asset_alias]
            findings_by_asset_alias.setdefault(f.asset_alias, []).append(f)

            erefs = tuple(
                self.enrichment_by_alias[er]
                for er in f.enrichment_ref_aliases
                if er in self.enrichment_by_alias
            )
            cves: Set[str] = set()
            cwes: Set[str] = set()
            cvss_entries: List[CVSSFactEntry] = []
            epss_by_cve: Dict[str, Tuple[Optional[float], Optional[float], Optional[str], EnrichmentVerificationStatus]] = {}
            kev_true_cves: Set[str] = set()
            has_kev_true = False
            owasp_2025: Set[str] = set()
            owasp_2021: Set[str] = set()
            owasp_api_2023: Set[str] = set()
            has_stale = False
            has_conflict = False
            has_disputed = False

            for r in erefs:
                if r.cve_id:
                    cves.add(r.cve_id.upper())
                    self.all_scan_cves.add(r.cve_id.upper())
                for cwe in r.cwe_ids:
                    cwes.add(cwe.upper())
                    self.all_scan_cwes.add(cwe.upper())
                if r.cvss_score is not None and r.cvss_version is not None and r.cvss_severity is not None:
                    cvss_entries.append(
                        CVSSFactEntry(
                            enrichment_ref_alias=r.enrichment_ref_alias,
                            score=r.cvss_score,
                            version=r.cvss_version,
                            severity=r.cvss_severity,
                            vector=r.cvss_vector,
                            source=r.cvss_source,
                            source_type=r.cvss_source_type,
                            status=r.cvss_status,
                            is_stale=r.quality_flags.is_stale,
                            has_internal_conflict=r.quality_flags.has_internal_conflict,
                            has_source_divergence=r.quality_flags.has_source_divergence,
                            is_disputed=r.quality_flags.is_disputed,
                        )
                    )
                    self.all_scan_cvss_scores.add(round(r.cvss_score, 1))
                    if r.cvss_vector:
                        self.all_scan_cvss_vectors.add(r.cvss_vector)
                for rec_cvss in r.cvss_assessments:
                    cvss_entries.append(
                        CVSSFactEntry(
                            enrichment_ref_alias=r.enrichment_ref_alias,
                            score=rec_cvss.score,
                            version=rec_cvss.version,
                            severity=rec_cvss.severity,
                            vector=rec_cvss.vector,
                            source=rec_cvss.source,
                            source_type=rec_cvss.source_type,
                            status=r.cvss_status,
                            is_stale=rec_cvss.is_stale or r.quality_flags.is_stale,
                            has_internal_conflict=r.quality_flags.has_internal_conflict,
                            has_source_divergence=r.quality_flags.has_source_divergence,
                            is_disputed=r.quality_flags.is_disputed,
                        )
                    )
                    self.all_scan_cvss_scores.add(round(rec_cvss.score, 1))
                    if rec_cvss.vector:
                        self.all_scan_cvss_vectors.add(rec_cvss.vector)
                if r.epss_score is not None or r.epss_percentile is not None:
                    key_cve = r.cve_id.upper() if r.cve_id else r.enrichment_ref_alias
                    epss_by_cve[key_cve] = (r.epss_score, r.epss_percentile, r.epss_date, r.epss_status)
                if r.is_cisa_kev is True:
                    has_kev_true = True
                    if r.cve_id:
                        kev_true_cves.add(r.cve_id.upper())
                owasp_2025.update(x.upper() for x in r.owasp_2025_categories)
                owasp_2021.update(x.upper() for x in r.owasp_2021_categories)
                owasp_api_2023.update(x.upper() for x in r.owasp_api_2023_categories)
                if r.quality_flags.is_stale:
                    has_stale = True
                if r.quality_flags.has_internal_conflict or r.quality_flags.has_source_divergence:
                    has_conflict = True
                if r.quality_flags.is_disputed:
                    has_disputed = True

            self.all_scan_urls.add(f.pseudonymized_affected_url.lower())
            self.finding_records[f.finding_alias] = FindingAttributionRecord(
                finding=f,
                asset=asset,
                evidence_aliases=frozenset(f.evidence_aliases),
                enrichment_ref_aliases=frozenset(f.enrichment_ref_aliases),
                enrichment_refs=erefs,
                cves=frozenset(cves),
                cwes=frozenset(cwes),
                cvss_entries=tuple(cvss_entries),
                epss_by_cve=epss_by_cve,
                kev_true_cves=frozenset(kev_true_cves),
                has_kev_true=has_kev_true,
                owasp_2025=frozenset(owasp_2025),
                owasp_2021=frozenset(owasp_2021),
                owasp_api_2023=frozenset(owasp_api_2023),
                has_stale_ref=has_stale,
                has_conflict_ref=has_conflict,
                has_disputed_ref=has_disputed,
            )

        # Index Assets
        self.asset_records: Dict[str, AssetAttributionRecord] = {}
        for a in inp.assets:
            a_findings = findings_by_asset_alias.get(a.asset_alias, [])
            a_ev = {
                e.evidence_alias
                for e in inp.evidence_records
                if e.asset_id == a.asset_id
            }
            for f in a_findings:
                a_ev.update(f.evidence_aliases)

            a_erefs: Set[str] = set()
            a_cves: Set[str] = set()
            a_cwes: Set[str] = set()
            a_urls: Set[str] = {a.pseudonymized_value.lower()}
            for f in a_findings:
                f_rec = self.finding_records[f.finding_alias]
                a_erefs.update(f_rec.enrichment_ref_aliases)
                a_cves.update(f_rec.cves)
                a_cwes.update(f_rec.cwes)
                a_urls.add(f.pseudonymized_affected_url.lower())

            ports = frozenset(a.open_ports)
            self.all_scan_ports.update(ports)
            tech_lower = frozenset(t.strip().lower() for t in a.technologies if t.strip())
            tech_names = frozenset(_extract_tech_base_name(t) for t in a.technologies if t.strip())
            ws_lower = a.webserver.strip().lower() if a.webserver else None
            if ws_lower:
                self.all_scan_webservers.add(ws_lower)
                self.all_scan_tech_names.add(_extract_tech_base_name(ws_lower))
            self.all_scan_tech_names.update(tech_names)
            self.all_scan_urls.update(a_urls)

            scope_low = a.scope_status.strip().lower()
            is_third_party = any(m in scope_low for m in _THIRD_PARTY_SCOPE_MARKERS)

            self.asset_records[a.asset_alias] = AssetAttributionRecord(
                asset=a,
                finding_aliases=frozenset(f.finding_alias for f in a_findings),
                evidence_aliases=frozenset(a_ev),
                enrichment_ref_aliases=frozenset(a_erefs),
                cwes=frozenset(a_cwes),
                cves=frozenset(a_cves),
                open_ports=ports,
                technologies_lower=tech_lower,
                technology_names_lower=tech_names,
                webserver_lower=ws_lower,
                urls_lower=frozenset(a_urls),
                is_third_party_or_external=is_third_party,
            )

        # Scan/stage-level evidence (not tied to a specific finding)
        self.scan_level_evidence_aliases: FrozenSet[str] = frozenset(
            e.evidence_alias for e in inp.evidence_records if e.finding_id is None
        )

    # ------------------------------------------------------------------
    # Deterministic Scope & Relational Lookup Helpers
    # ------------------------------------------------------------------

    def is_valid_subject_ref(self, ref: str) -> bool:
        return (
            ref in self.findings_by_alias
            or ref in self.assets_by_alias
            or ref in self.valid_stage_refs
            or ref in self.valid_scan_scope_refs
        )

    def classify_subject_ref(self, ref: str) -> str:
        if ref in self.findings_by_alias:
            return "finding"
        if ref in self.assets_by_alias:
            return "asset"
        if ref in self.valid_stage_refs:
            return "scan_stage"
        if ref in self.valid_scan_scope_refs:
            return "scan_scope"
        return "unknown"

    def resolve_allowed_evidence_for_subjects(self, subject_refs: Tuple[str, ...]) -> FrozenSet[str]:
        allowed: Set[str] = set()
        for s in subject_refs:
            if s in self.finding_records:
                f_rec = self.finding_records[s]
                allowed.update(f_rec.evidence_aliases)
            elif s in self.asset_records:
                a_rec = self.asset_records[s]
                allowed.update(a_rec.evidence_aliases)
            elif s in self.valid_stage_refs or s in self.valid_scan_scope_refs:
                allowed.update(self.scan_level_evidence_aliases)
                # For scan_scope posture/coverage, any scan evidence is structurally in-scan
                if s in self.valid_scan_scope_refs:
                    allowed.update(self.evidence_by_alias.keys())
        return frozenset(allowed)

    def resolve_allowed_enrichments_for_subjects(self, subject_refs: Tuple[str, ...]) -> FrozenSet[str]:
        allowed: Set[str] = set()
        for s in subject_refs:
            if s in self.finding_records:
                allowed.update(self.finding_records[s].enrichment_ref_aliases)
            elif s in self.asset_records:
                allowed.update(self.asset_records[s].enrichment_ref_aliases)
            elif s in self.valid_scan_scope_refs:
                allowed.update(self.enrichment_by_alias.keys())
        return frozenset(allowed)

    def resolve_enrichment_records_for_subjects(self, subject_refs: Tuple[str, ...]) -> Tuple[EnrichmentReference, ...]:
        aliases = self.resolve_allowed_enrichments_for_subjects(subject_refs)
        return tuple(self.enrichment_by_alias[a] for a in sorted(aliases) if a in self.enrichment_by_alias)

    def resolve_cvss_entries_for_subjects(self, subject_refs: Tuple[str, ...]) -> Tuple[CVSSFactEntry, ...]:
        entries: List[CVSSFactEntry] = []
        for s in subject_refs:
            if s in self.finding_records:
                entries.extend(self.finding_records[s].cvss_entries)
            elif s in self.asset_records:
                for fa in self.asset_records[s].finding_aliases:
                    entries.extend(self.finding_records[fa].cvss_entries)
            elif s in self.valid_scan_scope_refs:
                for fr in self.finding_records.values():
                    entries.extend(fr.cvss_entries)
        return tuple(entries)

    def resolve_assets_for_subjects(self, subject_refs: Tuple[str, ...]) -> Tuple[AssetAttributionRecord, ...]:
        seen: Set[str] = set()
        out: List[AssetAttributionRecord] = []
        for s in subject_refs:
            if s in self.finding_records:
                aa = self.finding_records[s].asset.asset_alias
                if aa not in seen:
                    seen.add(aa)
                    out.append(self.asset_records[aa])
            elif s in self.asset_records:
                if s not in seen:
                    seen.add(s)
                    out.append(self.asset_records[s])
            elif s in self.valid_scan_scope_refs:
                for aa, rec in self.asset_records.items():
                    if aa not in seen:
                        seen.add(aa)
                        out.append(rec)
        return tuple(out)

    def get_batch_statistics(self, batch_id: str) -> Optional[ComputedStatistics]:
        vis = self.ctx.batch_visibility.get(batch_id)
        return vis.batch_statistics if vis is not None else None

    def get_full_scan_statistics(self) -> ComputedStatistics:
        return self.ctx.analysis_input.computed_statistics

    def get_knowledge_ref(self, knowledge_id: str) -> Optional[KnowledgeReference]:
        return self.ctx.known_knowledge_refs.get(knowledge_id)

    def get_knowledge_descriptor(self, knowledge_id: str):
        """
        Returns URL-agnostic `KnownKnowledgeDescriptor` (including repository-backed PKB items
        without public HTTP URLs), falling back to URL-backed `KnowledgeReference` if present.
        """
        if self.ctx.known_knowledge_descriptors:
            desc = self.ctx.known_knowledge_descriptors.get(knowledge_id)
            if desc is not None:
                return desc
        return self.ctx.known_knowledge_refs.get(knowledge_id)
