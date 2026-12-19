"""
Authorized Analysis Input Builder & In-Memory Test Repository (Phase 7 — Sections 6 & 7).

Design guarantees:
- Reuses Phase 3 canonical contracts (`AnalysisInput`, `DeepImmutableSnapshot`, `EvidenceRegistry`,
  `ComputedStatistics`, `SeverityCounts`, `VersionManifest`, `AccessContext`, `AuthorizedScanDataRepository`).
- Strictly isolates owner_id and scan_id; refuses cross-owner/cross-scan mixing (`CrossTenantViolationError`).
- Preserves EVERY authoritative CVE/CWE/CVSS/EPSS/KEV/OWASP field and unavailable state verbatim.
- Strictly blocks `QUARANTINED_TEST` records from authorized `enrichment_references` while counting them
  in `ComputedStatistics.quarantined_test_count` if reported separately.
- Computes deterministic `input_fingerprint` via `compute_input_fingerprint` and returns a verified
  `DeepImmutableSnapshot` alongside a scoped `EvidenceRegistry`.
- Zero database, SQLAlchemy, Redis, Celery, or network dependencies (Phase 11 handles DB3 wiring).
"""

from __future__ import annotations

from typing import Dict, Mapping, Optional, Sequence, Tuple

from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    InternalAssetRecord,
    InternalFindingRecord,
    ModelFingerprintParams,
    SeverityCounts,
    ToolExecutionSummary,
    VersionManifest,
)
from core.ai_analysis.contracts.provenance import (
    DataLimitationRecord,
    EnrichmentReference,
    KnowledgeReference,
)
from core.ai_analysis.enums import DataAvailabilityState, EnrichmentVerificationStatus
from core.ai_analysis.evidence_registry import EvidenceRegistry
from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    RepositoryAccessError,
)
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import compute_input_fingerprint
from core.ai_analysis.snapshot import DeepImmutableSnapshot


def compute_authoritative_statistics(
    *,
    findings: Sequence[InternalFindingRecord],
    enrichment_references: Sequence[EnrichmentReference],
    statistics_scope: str = "full_scan",
    quarantined_test_count: int = 0,
) -> ComputedStatistics:
    """
    Deterministically computes `ComputedStatistics` strictly from observed findings & authoritative
    enrichment references without fabricating or altering any CVSS/severity values.
    """
    eref_by_alias = {r.enrichment_ref_alias: r for r in enrichment_references}
    vuln_findings = [f for f in findings if f.finding_category == "vulnerability"]
    tech_count = sum(1 for f in findings if f.finding_category == "technology_detection")
    info_count = sum(1 for f in findings if f.finding_category == "informational")

    sev_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "none": 0,
        "informational": 0,
        "unknown": 0,
    }
    verified_cvss = 0
    stale_cvss = 0
    for f in findings:
        sev = f.effective_severity.strip().lower()
        if sev in sev_counts:
            sev_counts[sev] += 1
        elif sev == "info":
            sev_counts["informational"] += 1
        else:
            sev_counts["unknown"] += 1

    for f in vuln_findings:
        refs = [eref_by_alias[a] for a in f.enrichment_ref_aliases if a in eref_by_alias]
        if any(r.cvss_status == EnrichmentVerificationStatus.VERIFIED and r.cvss_score is not None for r in refs):
            verified_cvss += 1
        if any(r.quality_flags.is_stale for r in refs):
            stale_cvss += 1

    vuln_total = len(vuln_findings)
    without_cvss = vuln_total - verified_cvss
    cvss_pct = round((verified_cvss / vuln_total) * 100.0, 2) if vuln_total > 0 else 0.0

    return ComputedStatistics(
        statistics_scope=statistics_scope,  # type: ignore[arg-type]
        vulnerability_count=vuln_total,
        technology_detection_count=tech_count,
        informational_count=info_count,
        severity_counts=SeverityCounts(**sev_counts),
        unknown_severity_count=sev_counts["unknown"],
        vulnerabilities_with_verified_cvss_count=verified_cvss,
        vulnerabilities_without_verified_cvss_count=without_cvss,
        vulnerabilities_with_stale_cvss_count=stale_cvss,
        cvss_coverage_percentage=cvss_pct,
        quarantined_test_count=quarantined_test_count,
        total_observations=vuln_total + tech_count + info_count,
    )


class BuiltAnalysisBundle:
    """Immutable in-memory bundle produced by `AnalysisInputBuilder`."""

    def __init__(
        self,
        *,
        analysis_input: AnalysisInput,
        snapshot: DeepImmutableSnapshot,
        evidence_registry: EvidenceRegistry,
    ) -> None:
        self.analysis_input = analysis_input
        self.snapshot = snapshot
        self.evidence_registry = evidence_registry


class AnalysisInputBuilder:
    """
    Constructs a strictly validated `AnalysisInput`, verified `DeepImmutableSnapshot`,
    and owner/scan-isolated `EvidenceRegistry` from authorized internal scan records.
    """

    def build(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        scan_mode: str,
        scan_status: str,
        target_domain_real: str,
        target_domain_alias: str,
        waf_present: Optional[bool],
        waf_provider: Optional[str],
        waf_bypassed: Optional[bool],
        origin_ip_availability: DataAvailabilityState,
        assets: Sequence[InternalAssetRecord],
        findings: Sequence[InternalFindingRecord],
        enrichment_references: Sequence[EnrichmentReference],
        evidence_records: Sequence[EvidenceRecord],
        tool_executions: Sequence[ToolExecutionSummary],
        versions: VersionManifest,
        knowledge_references: Sequence[KnowledgeReference] = (),
        data_limitations: Sequence[DataLimitationRecord] = (),
        quarantined_test_count: int = 0,
        model_params: Optional[ModelFingerprintParams] = None,
    ) -> BuiltAnalysisBundle:
        # 1. Verify strict scan scope on every evidence record before building
        for ev in evidence_records:
            if ev.scan_id != access.scan_id:
                raise CrossTenantViolationError(
                    f"EvidenceRecord {ev.evidence_id!r} belongs to scan={ev.scan_id!r}, "
                    f"violating authorized AccessContext(owner={access.owner_id}, scan={access.scan_id!r})."
                )

        # 2. Compute deterministic statistics (never mutating reference values)
        stats = compute_authoritative_statistics(
            findings=findings,
            enrichment_references=enrichment_references,
            statistics_scope="full_scan",
            quarantined_test_count=quarantined_test_count,
        )

        # 3. Compute canonical input_fingerprint
        input_fp = compute_input_fingerprint(
            scan_id=access.scan_id,
            scan_mode=scan_mode,
            scan_status=scan_status,
            target_domain_real=target_domain_real,
            waf_present=waf_present,
            waf_provider=waf_provider,
            waf_bypassed=waf_bypassed,
            origin_ip_availability=origin_ip_availability,
            assets=assets,
            findings=findings,
            evidence_records=evidence_records,
            enrichment_references=enrichment_references,
            computed_statistics=stats,
            tool_executions=tool_executions,
            knowledge_references=knowledge_references,
            data_limitations=data_limitations,
            versions=versions,
            model_params=model_params,
        )

        # 4. Construct validated AnalysisInput (enforces referential integrity & rejects QUARANTINED_TEST)
        try:
            analysis_input = AnalysisInput(
                analysis_id=analysis_id,
                owner_id=access.owner_id,
                scan_id=access.scan_id,
                input_fingerprint=input_fp,
                scan_mode=scan_mode,  # type: ignore[arg-type]
                scan_status=scan_status,
                target_domain_real=target_domain_real,
                target_domain_alias=target_domain_alias,
                waf_present=waf_present,
                waf_provider=waf_provider,
                waf_bypassed=waf_bypassed,
                origin_ip_availability=origin_ip_availability,
                assets=tuple(assets),
                findings=tuple(findings),
                enrichment_references=tuple(enrichment_references),
                evidence_records=tuple(evidence_records),
                computed_statistics=stats,
                tool_executions=tuple(tool_executions),
                knowledge_references=tuple(knowledge_references),
                data_limitations=tuple(data_limitations),
            )
        except Exception as exc:
            raise ContractViolationError(f"AnalysisInput contract validation failed: {exc}") from exc

        # 5. Build scoped EvidenceRegistry & DeepImmutableSnapshot
        ev_reg = EvidenceRegistry.from_analysis_input(analysis_input, register_existing=True)
        snapshot = DeepImmutableSnapshot.create(analysis_input)
        return BuiltAnalysisBundle(
            analysis_input=analysis_input,
            snapshot=snapshot,
            evidence_registry=ev_reg,
        )


class InMemoryAuthorizedScanRepository:
    """
    Pure in-memory implementation of `AuthorizedScanDataRepository` strictly for isolated Phase 7 tests.
    Enforces Owner -> Scan -> Analysis isolation with ZERO disk or database persistence.
    """

    def __init__(self) -> None:
        self._store: Dict[Tuple[int, str, str], Tuple[AnalysisInput, DeepImmutableSnapshot]] = {}

    def put(self, access: AccessContext, bundle: BuiltAnalysisBundle) -> None:
        if bundle.analysis_input.owner_id != access.owner_id or bundle.analysis_input.scan_id != access.scan_id:
            raise CrossTenantViolationError("Refused storing AnalysisInput outside authorized AccessContext.")
        key = (access.owner_id, access.scan_id, bundle.analysis_input.analysis_id)
        self._store[key] = (bundle.analysis_input, bundle.snapshot)

    def get_analysis_input(self, access: AccessContext, *, analysis_id: str) -> AnalysisInput:
        rec = self._store.get((access.owner_id, access.scan_id, analysis_id))
        if rec is None:
            raise RepositoryAccessError(
                f"No authorized AnalysisInput found for owner={access.owner_id}, scan={access.scan_id!r}, analysis={analysis_id!r}."
            )
        return rec[0]

    def get_immutable_snapshot(self, access: AccessContext, *, analysis_id: str) -> DeepImmutableSnapshot:
        rec = self._store.get((access.owner_id, access.scan_id, analysis_id))
        if rec is None:
            raise RepositoryAccessError(
                f"No authorized DeepImmutableSnapshot found for owner={access.owner_id}, scan={access.scan_id!r}, analysis={analysis_id!r}."
            )
        return rec[1]
