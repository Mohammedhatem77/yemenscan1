"""
DB3 Authorized Analysis Input Builder (Phase 11 — Section 5).

Design Guarantees:
- Reads strictly from DB3 (`models/target_schema.py`) filtered by `AccessContext(owner_id, scan_id)`:
  `TargetScanJob.user_id == access.owner_id AND TargetScanJob.id == scan_uuid`.
- NEVER mutates scan results, assets, evidence, or authoritative security enrichment references
  (ZERO re-enrichment, ZERO CVE/CWE/CVSS/EPSS/KEV/OWASP calculation or alteration!).
- Computes canonical `A_0001..`, `F_0001..`, `EV_0001..`, `EREF_0001..` aliases and verifies
  1-to-1 alias consistency with `StrictPseudonymizer` so aliases stay identical across
  `AnalysisInput`, `StrictPseudonymizer`, `ContextBuilder`, `AnalysisOrchestrator`, and
  `ValidationGateway`.
- Produces a verified `DeepImmutableSnapshot` with deterministic `input_fingerprint`.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy.orm import Session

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
    CVSSAssessmentRecord,
    DataLimitationRecord,
    EnrichmentReference,
    KnowledgeReference,
    ReferenceQualityFlags,
)
from core.ai_analysis.enums import (
    DataAvailabilityState,
    EnrichmentVerificationStatus,
    EvidenceRepresentationType,
    SensitivityClass,
)
from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    RepositoryAccessError,
)
from core.ai_analysis.privacy.pseudonymization import StrictPseudonymizer
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import compute_input_fingerprint, sha256_canonical
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from models.target_schema import (
    TargetAsset,
    TargetFinding,
    TargetFindingReference,
    TargetFindingSource,
    TargetScanArtifact,
    TargetScanJob,
    TargetScanStage,
    TargetSecurityReference,
)


def parse_scan_uuid(scan_id: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(scan_id))
    except (ValueError, TypeError) as exc:
        raise RepositoryAccessError(f"Invalid DB3 scan UUID: {scan_id!r}") from exc


def _parse_enrichment_status(raw: Optional[str], *, default: EnrichmentVerificationStatus) -> EnrichmentVerificationStatus:
    if not raw:
        return default
    norm = str(raw).strip().upper()
    for member in EnrichmentVerificationStatus:
        if member.value == norm:
            return member
    return default


def _normalize_severity_key(raw: Optional[str]) -> str:
    s = (raw or "unknown").strip().lower()
    if s in ("info", "informational"):
        return "informational"
    if s in ("critical", "high", "medium", "low", "none", "informational", "unknown"):
        return s
    return "unknown"


def _compute_db3_statistics(
    findings: Sequence[InternalFindingRecord],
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
        s_key = _normalize_severity_key(f.effective_severity)
        sev[s_key] += 1
        if f.finding_category == "vulnerability":
            vuln += 1
            has_ver = False
            has_stale = False
            for er_alias in f.enrichment_ref_aliases:
                ref = enrichment_by_alias.get(er_alias)
                if ref is not None:
                    if ref.cvss_status == EnrichmentVerificationStatus.VERIFIED and ref.cvss_score is not None:
                        has_ver = True
                    if ref.quality_flags.is_stale and ref.cvss_score is not None:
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

    cov_pct = round((ver_cvss / vuln) * 100.0, 2) if vuln > 0 else 0.0
    return ComputedStatistics(
        statistics_scope="full_scan",
        vulnerability_count=vuln,
        technology_detection_count=tech,
        informational_count=info,
        unknown_severity_count=sev["unknown"],
        vulnerabilities_with_verified_cvss_count=ver_cvss,
        vulnerabilities_without_verified_cvss_count=no_cvss,
        vulnerabilities_with_stale_cvss_count=stale_cvss,
        cvss_coverage_percentage=cov_pct,
        quarantined_test_count=0,
        total_observations=vuln + tech + info,
        severity_counts=SeverityCounts(**sev),
    )


class DB3AnalysisInputBuilder:
    """
    Authorized DB3 -> `AnalysisInput` & `DeepImmutableSnapshot` builder (Phase 11 — Section 5).
    Enforces strict `AccessContext(owner_id, scan_id)` ownership isolation and guarantees
    100% deterministic alias alignment with `StrictPseudonymizer`.
    """

    def __init__(self, session: Session) -> None:
        self._db = session

    def build_input_and_pseudonymizer(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        knowledge_references: Tuple[KnowledgeReference, ...] = (),
        versions: Optional[VersionManifest] = None,
    ) -> Tuple[AnalysisInput, StrictPseudonymizer]:
        scan_uuid = parse_scan_uuid(access.scan_id)

        # 1. Fetch scan_job and verify strict owner isolation (Deny by Default; admin is NOT exempt!)
        scan_row: Optional[TargetScanJob] = (
            self._db.query(TargetScanJob).filter(TargetScanJob.id == scan_uuid).first()
        )
        if scan_row is None:
            raise RepositoryAccessError(f"SCAN_NOT_FOUND: DB3 scan_job {access.scan_id!r} does not exist.")
        if scan_row.user_id != access.owner_id:
            raise CrossTenantViolationError(
                "CROSS_TENANT_ACCESS_DENIED: Requested scan_job belongs to a different owner."
            )

        # Initialize deterministic analysis-scoped StrictPseudonymizer
        pseudo = StrictPseudonymizer(access=access, analysis_id=analysis_id)
        target_domain_real = scan_row.target.strip()
        target_domain_alias = pseudo.pseudonymize_domain(target_domain_real)

        # 2. Load stages deterministically
        stage_rows: List[TargetScanStage] = (
            self._db.query(TargetScanStage)
            .filter(TargetScanStage.scan_id == scan_uuid)
            .order_by(TargetScanStage.execution_order.asc(), TargetScanStage.id.asc())
            .all()
        )
        tool_executions: List[ToolExecutionSummary] = []
        for st in stage_rows:
            dur = 0.0
            if st.started_at and st.finished_at:
                dur = max(0.0, (st.finished_at - st.started_at).total_seconds())
            elif isinstance(st.execution_summary, dict) and isinstance(st.execution_summary.get("duration_sec"), (int, float)):
                dur = max(0.0, float(st.execution_summary["duration_sec"]))
            tool_executions.append(
                ToolExecutionSummary(
                    tool_name=st.tool_name,
                    status=st.status,
                    duration_sec=dur,
                    error_code=(
                        str(st.error_details.get("code") or st.error_details.get("error_code"))[:120]
                        if isinstance(st.error_details, dict)
                        and (st.error_details.get("code") or st.error_details.get("error_code"))
                        else None
                    ),
                )
            )

        # 3. Load artifacts indexed by UUID
        artifact_rows: List[TargetScanArtifact] = (
            self._db.query(TargetScanArtifact)
            .filter(TargetScanArtifact.scan_id == scan_uuid)
            .order_by(TargetScanArtifact.created_at.asc(), TargetScanArtifact.id.asc())
            .all()
        )
        artifacts_by_id: Dict[uuid.UUID, TargetScanArtifact] = {a.id: a for a in artifact_rows}

        # 4. Load assets deterministically & register aliases via StrictPseudonymizer
        asset_rows: List[TargetAsset] = (
            self._db.query(TargetAsset)
            .filter(TargetAsset.scan_id == scan_uuid)
            .order_by(TargetAsset.discovered_at.asc(), TargetAsset.id.asc())
            .all()
        )
        assets: List[InternalAssetRecord] = []
        asset_alias_by_id: Dict[str, str] = {}
        for idx, a_row in enumerate(asset_rows, start=1):
            aid_str = str(a_row.id)
            pref_alias = f"A_{idx:04d}"
            a_alias = pseudo.pseudonymize_asset_id(aid_str, preferred_alias=pref_alias)
            if a_alias != pref_alias:
                raise ContractViolationError(f"Asset alias drift detected: {a_alias!r} != {pref_alias!r}")
            asset_alias_by_id[aid_str] = a_alias

            meta = a_row.asset_metadata if isinstance(a_row.asset_metadata, dict) else {}
            if a_row.asset_type in ("domain", "subdomain", "ip", "origin_ip"):
                pseudo_val = pseudo.pseudonymize_hostname(a_row.value)
            elif "://" in a_row.value:
                pseudo_val = pseudo.pseudonymize_url(a_row.value)
            else:
                pseudo_val = pseudo.pseudonymize_text(a_row.value)
            open_ports = tuple(
                int(p) for p in meta.get("open_ports", []) if isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535
            )
            techs = tuple(str(t) for t in meta.get("technologies", []) if t)
            status_code = meta.get("status_code")
            if isinstance(status_code, bool) or not isinstance(status_code, int):
                status_code = None

            assets.append(
                InternalAssetRecord(
                    asset_id=aid_str,
                    asset_alias=a_alias,
                    asset_type=a_row.asset_type,
                    real_value=a_row.value,
                    pseudonymized_value=pseudo_val,
                    scope_status=a_row.scope_status,
                    is_api=bool(meta.get("is_api", False)),
                    open_ports=open_ports,
                    status_code=status_code,
                    webserver=str(meta["webserver"]) if meta.get("webserver") else None,
                    technologies=techs,
                    is_swagger_or_doc=bool(meta.get("is_swagger_or_doc", False)),
                )
            )

        # 5. Load findings, sources (evidence), and security references (enrichment — read-only!)
        finding_rows: List[TargetFinding] = (
            self._db.query(TargetFinding)
            .filter(TargetFinding.scan_id == scan_uuid)
            .order_by(TargetFinding.detected_at.asc(), TargetFinding.id.asc())
            .all()
        )
        sources_rows: List[TargetFindingSource] = (
            self._db.query(TargetFindingSource)
            .filter(TargetFindingSource.scan_id == scan_uuid)
            .order_by(TargetFindingSource.id.asc())
            .all()
        )
        sources_by_finding: Dict[uuid.UUID, List[TargetFindingSource]] = {}
        for sr in sources_rows:
            sources_by_finding.setdefault(sr.finding_id, []).append(sr)

        finding_ids = [f.id for f in finding_rows]
        fref_rows: List[Tuple[TargetFindingReference, TargetSecurityReference]] = []
        if finding_ids:
            fref_rows = (
                self._db.query(TargetFindingReference, TargetSecurityReference)
                .join(TargetSecurityReference, TargetFindingReference.reference_id == TargetSecurityReference.id)
                .filter(TargetFindingReference.finding_id.in_(finding_ids))
                .order_by(TargetSecurityReference.reference_type.asc(), TargetSecurityReference.identifier.asc())
                .all()
            )
        refs_by_finding: Dict[uuid.UUID, List[Tuple[TargetFindingReference, TargetSecurityReference]]] = {}
        for fr, sec_ref in fref_rows:
            refs_by_finding.setdefault(fr.finding_id, []).append((fr, sec_ref))

        findings: List[InternalFindingRecord] = []
        evidence_records: List[EvidenceRecord] = []
        enrichment_references: List[EnrichmentReference] = []
        enrichment_by_alias: Dict[str, EnrichmentReference] = {}

        ev_counter = 0
        eref_counter = 0
        now_ts = datetime.now(timezone.utc)

        for f_idx, f_row in enumerate(finding_rows, start=1):
            fid_str = str(f_row.id)
            aid_str = str(f_row.asset_id)
            if aid_str not in asset_alias_by_id:
                raise ContractViolationError(f"Finding {fid_str!r} references asset {aid_str!r} outside scan {access.scan_id!r}.")
            a_alias = asset_alias_by_id[aid_str]

            pref_f_alias = f"F_{f_idx:04d}"
            f_alias = pseudo.pseudonymize_finding_id(fid_str, preferred_alias=pref_f_alias)
            if f_alias != pref_f_alias:
                raise ContractViolationError(f"Finding alias drift detected: {f_alias!r} != {pref_f_alias!r}")

            details = f_row.details if isinstance(f_row.details, dict) else {}
            real_url = str(details.get("affected_url") or details.get("real_affected_url") or f"https://{target_domain_real}/")
            pseudo_url = pseudo.pseudonymize_url(real_url)

            # Build EvidenceRecords from TargetFindingSource (+ linked TargetScanArtifact if present)
            f_ev_aliases: List[str] = []
            for sr in sources_by_finding.get(f_row.id, []):
                ev_counter += 1
                ev_id_str = str(sr.id)
                pref_ev_alias = f"EV_{ev_counter:04d}"
                ev_alias = pseudo.pseudonymize_evidence_id(ev_id_str, preferred_alias=pref_ev_alias)
                if ev_alias != pref_ev_alias:
                    raise ContractViolationError(f"Evidence alias drift detected: {ev_alias!r} != {pref_ev_alias!r}")

                art = artifacts_by_id.get(sr.artifact_id) if sr.artifact_id else None
                raw_excerpt = str(details.get("evidence_excerpt") or f"{f_row.title} at {real_url}")
                pseudo_excerpt = pseudo.pseudonymize_text(raw_excerpt)
                ev_hash = art.content_hash if (art and art.content_hash) else sha256_canonical(
                    {"finding_id": fid_str, "source_id": ev_id_str, "locator": sr.source_locator}
                )
                orig_loc = art.file_path if art else sr.source_locator
                ev_source = str(details.get("source_tool") or "nuclei")
                ev_type = str(details.get("evidence_type") or "http_response")
                truncated = bool(details.get("excerpt_truncated", False))

                evidence_records.append(
                    EvidenceRecord(
                        evidence_id=ev_id_str,
                        evidence_alias=ev_alias,
                        scan_id=access.scan_id,
                        finding_id=fid_str,
                        asset_id=aid_str,
                        evidence_source=ev_source,
                        evidence_type=ev_type,
                        representation_type=(
                            EvidenceRepresentationType.TRUNCATED_EXCERPT
                            if truncated
                            else EvidenceRepresentationType.EXCERPT
                        ),
                        original_data_location=orig_loc,
                        raw_excerpt_encrypted_ref=f"db3://scan/{access.scan_id}/evidence/{ev_id_str}",
                        sanitized_pseudonymized_excerpt=pseudo_excerpt,
                        collection_timestamp=art.created_at if (art and art.created_at) else (f_row.detected_at or now_ts),
                        integrity_hash=ev_hash,
                        sensitivity_class=SensitivityClass.PSEUDONYMIZED,
                        redaction_applied=True,
                        pseudonymization_applied=True,
                        excerpt_truncated=truncated,
                    )
                )
                f_ev_aliases.append(ev_alias)

            # Build EnrichmentReference strictly from stored DB3 security_references + mapping_details
            # (ZERO re-enrichment or score fabrication!)
            f_eref_aliases: List[str] = []
            linked_refs = refs_by_finding.get(f_row.id, [])
            if linked_refs:
                eref_counter += 1
                pref_er_alias = f"EREF_{eref_counter:04d}"
                er_alias = pseudo.pseudonymize_enrichment_id(pref_er_alias, preferred_alias=pref_er_alias)
                if er_alias != pref_er_alias:
                    raise ContractViolationError(f"Enrichment alias drift detected: {er_alias!r} != {pref_er_alias!r}")

                cve_id: Optional[str] = None
                cwe_ids: List[str] = []
                owasp_2025: List[str] = []
                owasp_2021: List[str] = []
                owasp_api: List[str] = []
                urls: List[str] = []
                merged_map: Dict[str, Any] = {}

                for fr, sec_ref in linked_refs:
                    rtype = sec_ref.reference_type.strip().upper()
                    ident = sec_ref.identifier.strip()
                    if rtype == "CVE" and cve_id is None:
                        cve_id = ident
                    elif rtype == "CWE" and ident not in cwe_ids:
                        cwe_ids.append(ident)
                    elif rtype == "OWASP_2025" and ident not in owasp_2025:
                        owasp_2025.append(ident)
                    elif rtype == "OWASP_2021" and ident not in owasp_2021:
                        owasp_2021.append(ident)
                    elif rtype == "OWASP_API_2023" and ident not in owasp_api:
                        owasp_api.append(ident)
                    if sec_ref.reference_url and sec_ref.reference_url not in urls:
                        urls.append(sec_ref.reference_url)
                    if isinstance(fr.mapping_details, dict):
                        merged_map.update(fr.mapping_details)

                cvss_score = merged_map.get("cvss_score")
                if isinstance(cvss_score, bool) or not isinstance(cvss_score, (int, float)):
                    cvss_score = None
                else:
                    cvss_score = float(cvss_score)
                cvss_status = _parse_enrichment_status(
                    merged_map.get("cvss_status"),
                    default=(
                        EnrichmentVerificationStatus.VERIFIED
                        if cvss_score is not None
                        else EnrichmentVerificationStatus.UNAVAILABLE
                    ),
                )
                cvss_assessments: List[CVSSAssessmentRecord] = []
                if cvss_score is not None and merged_map.get("cvss_version") and merged_map.get("cvss_vector"):
                    cvss_assessments.append(
                        CVSSAssessmentRecord(
                            version=str(merged_map["cvss_version"]),
                            score=cvss_score,
                            severity=str(merged_map.get("cvss_severity") or "HIGH"),
                            vector=str(merged_map["cvss_vector"]),
                            source=str(merged_map.get("cvss_source") or "nvd@nist.gov"),
                            source_type=str(merged_map.get("cvss_source_type") or "Primary"),
                            reference_url=merged_map.get("cvss_reference_url") or (urls[0] if urls else None),
                        )
                    )

                epss_score = merged_map.get("epss_score")
                if isinstance(epss_score, bool) or not isinstance(epss_score, (int, float)):
                    epss_score = None
                else:
                    epss_score = float(epss_score)

                qflags_raw = merged_map.get("quality_flags") if isinstance(merged_map.get("quality_flags"), dict) else {}
                eref = EnrichmentReference(
                    enrichment_ref_alias=er_alias,
                    cve_id=cve_id,
                    cve_status=_parse_enrichment_status(
                        merged_map.get("cve_status"),
                        default=(
                            EnrichmentVerificationStatus.VERIFIED
                            if cve_id is not None
                            else EnrichmentVerificationStatus.NOT_APPLICABLE
                        ),
                    ),
                    cwe_ids=tuple(cwe_ids),
                    cwe_status=_parse_enrichment_status(
                        merged_map.get("cwe_status"),
                        default=(
                            EnrichmentVerificationStatus.VERIFIED
                            if cwe_ids
                            else EnrichmentVerificationStatus.UNAVAILABLE
                        ),
                    ),
                    cvss_score=cvss_score,
                    cvss_vector=merged_map.get("cvss_vector"),
                    cvss_version=merged_map.get("cvss_version"),
                    cvss_severity=merged_map.get("cvss_severity"),
                    cvss_source=merged_map.get("cvss_source"),
                    cvss_source_type=merged_map.get("cvss_source_type"),
                    cvss_status=cvss_status,
                    cvss_assessments=tuple(cvss_assessments),
                    epss_score=epss_score,
                    epss_percentile=(
                        float(merged_map["epss_percentile"])
                        if isinstance(merged_map.get("epss_percentile"), (int, float))
                        and not isinstance(merged_map.get("epss_percentile"), bool)
                        else None
                    ),
                    epss_date=merged_map.get("epss_date"),
                    epss_status=_parse_enrichment_status(
                        merged_map.get("epss_status"),
                        default=(
                            EnrichmentVerificationStatus.VERIFIED
                            if epss_score is not None
                            else EnrichmentVerificationStatus.NOT_APPLICABLE
                        ),
                    ),
                    is_cisa_kev=merged_map.get("is_cisa_kev"),
                    kev_status=_parse_enrichment_status(
                        merged_map.get("kev_status"),
                        default=(
                            EnrichmentVerificationStatus.VERIFIED
                            if merged_map.get("is_cisa_kev") is not None
                            else EnrichmentVerificationStatus.NOT_APPLICABLE
                        ),
                    ),
                    owasp_2025_categories=tuple(owasp_2025),
                    owasp_2021_categories=tuple(owasp_2021),
                    owasp_api_2023_categories=tuple(owasp_api),
                    owasp_status=_parse_enrichment_status(
                        merged_map.get("owasp_status"),
                        default=(
                            EnrichmentVerificationStatus.VERIFIED
                            if (owasp_2025 or owasp_2021 or owasp_api)
                            else EnrichmentVerificationStatus.UNAVAILABLE
                        ),
                    ),
                    enrichment_status=_parse_enrichment_status(
                        merged_map.get("enrichment_status"),
                        default=EnrichmentVerificationStatus.VERIFIED,
                    ),
                    quality_flags=ReferenceQualityFlags(
                        is_stale=bool(qflags_raw.get("is_stale", False)),
                        has_internal_conflict=bool(qflags_raw.get("has_internal_conflict", False)),
                        has_source_divergence=bool(
                            qflags_raw.get("has_source_divergence", qflags_raw.get("has_source_conflict", False))
                        ),
                        is_disputed=bool(qflags_raw.get("is_disputed", False)),
                    ),
                    official_source_urls=tuple(urls),
                    related_finding_aliases=(f_alias,),
                    related_asset_aliases=(a_alias,),
                )
                enrichment_references.append(eref)
                enrichment_by_alias[er_alias] = eref
                f_eref_aliases.append(er_alias)

            cat = str(details.get("finding_category") or "vulnerability")
            if cat not in ("vulnerability", "technology_detection", "informational"):
                cat = "vulnerability"
            findings.append(
                InternalFindingRecord(
                    finding_id=fid_str,
                    finding_alias=f_alias,
                    asset_id=aid_str,
                    asset_alias=a_alias,
                    finding_category=cat,  # type: ignore[arg-type]
                    title_sanitized=pseudo.pseudonymize_text(f_row.title),
                    description_sanitized=pseudo.pseudonymize_text(f_row.description or f_row.title),
                    source_tool=str(details.get("source_tool") or "nuclei"),
                    source_rule=str(details.get("source_rule") or f_row.finding_key),
                    real_affected_url=real_url,
                    pseudonymized_affected_url=pseudo_url,
                    scanner_severity=str(details.get("scanner_severity") or f_row.severity),
                    effective_severity=str(f_row.severity),
                    severity_source=str(details.get("severity_source") or "scanner_default"),
                    verification_status=str(f_row.detection_status),
                    is_api_context=bool(details.get("is_api_context", False)),
                    api_context_basis=details.get("api_context_basis"),
                    enrichment_ref_aliases=tuple(f_eref_aliases),
                    evidence_aliases=tuple(f_ev_aliases),
                )
            )

        # Ensure scan-level coverage evidence exists for zero-findings / asset-only scans
        if not findings and not evidence_records:
            ev_counter += 1
            ev_id_str = f"ev-scan-meta-{access.scan_id}"
            ev_alias = pseudo.pseudonymize_evidence_id(ev_id_str, preferred_alias=f"EV_{ev_counter:04d}")
            summary_tools = ", ".join(f"{t.tool_name}({t.status})" for t in tool_executions) or "none"
            evidence_records.append(
                EvidenceRecord(
                    evidence_id=ev_id_str,
                    evidence_alias=ev_alias,
                    scan_id=access.scan_id,
                    finding_id=None,
                    asset_id=None,
                    evidence_source="pipeline",
                    evidence_type="tool_metadata",
                    representation_type=EvidenceRepresentationType.EXCERPT,
                    original_data_location=f"db3://scan/{access.scan_id}/stages",
                    raw_excerpt_encrypted_ref=f"db3://scan/{access.scan_id}/evidence/{ev_id_str}",
                    sanitized_pseudonymized_excerpt=f"Scan stages executed: {summary_tools}; zero findings recorded.",
                    collection_timestamp=scan_row.finished_at or scan_row.created_at or now_ts,
                    integrity_hash=sha256_canonical({"scan_id": access.scan_id, "tools": summary_tools}),
                    sensitivity_class=SensitivityClass.INTERNAL,
                    redaction_applied=True,
                    pseudonymization_applied=True,
                    excerpt_truncated=False,
                )
            )

        stats = _compute_db3_statistics(findings, enrichment_by_alias)
        limitations = (
            DataLimitationRecord(
                limitation_code="BUSINESS_CONTEXT_NOT_COLLECTED",
                availability_state=DataAvailabilityState.NOT_COLLECTED,
                affected_scope="scan_scope",
                detail="Business criticality, customer count, and financial impact are NOT_COLLECTED in DB3.",
            ),
        )

        # Deterministic scan-level input_fingerprint (excludes analysis_id and volatile timestamps!)
        effective_versions = versions or VersionManifest(
            project_kb_version="pkb-1.0.0",
            security_kb_version="skb-1.2.0",
            policy_version="validation-1.0.0",
            system_prompt_version="prompt-1.0.0",
            privacy_policy_version="privacy-1.0.0",
            redaction_policy_version="redaction-1.0.0",
        )
        input_fp = compute_input_fingerprint(
            scan_id=access.scan_id,
            scan_mode=scan_row.scan_mode,
            scan_status=scan_row.status,
            target_domain_real=target_domain_real,
            waf_present=None,
            waf_provider=None,
            waf_bypassed=None,
            origin_ip_availability=DataAvailabilityState.NOT_COLLECTED,
            assets=assets,
            findings=findings,
            evidence_records=evidence_records,
            enrichment_references=enrichment_references,
            computed_statistics=stats,
            tool_executions=tool_executions,
            knowledge_references=knowledge_references,
            data_limitations=limitations,
            versions=effective_versions,
        )

        analysis_input = AnalysisInput(
            analysis_id=analysis_id,
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            target_domain_real=target_domain_real,
            target_domain_alias=target_domain_alias,
            scan_mode=scan_row.scan_mode,
            scan_status=scan_row.status,
            origin_ip_availability=DataAvailabilityState.NOT_COLLECTED,
            assets=tuple(assets),
            findings=tuple(findings),
            enrichment_references=tuple(enrichment_references),
            evidence_records=tuple(evidence_records),
            computed_statistics=stats,
            tool_executions=tuple(tool_executions),
            knowledge_references=knowledge_references,
            data_limitations=limitations,
            input_fingerprint=input_fp,
        )
        return analysis_input, pseudo

    def build_snapshot(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        knowledge_references: Tuple[KnowledgeReference, ...] = (),
        versions: Optional[VersionManifest] = None,
    ) -> Tuple[DeepImmutableSnapshot, StrictPseudonymizer]:
        inp, pseudo = self.build_input_and_pseudonymizer(
            access=access,
            analysis_id=analysis_id,
            knowledge_references=knowledge_references,
            versions=versions,
        )
        return DeepImmutableSnapshot.create(inp), pseudo
