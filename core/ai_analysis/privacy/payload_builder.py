"""
External Payload Builder (Explicit Allowlist) for YemScan ISAE (Phase 4 — Section 9).

Constructs `ExternalAnalysisPayload` strictly from allowlisted fields ONLY:
- NEVER serializes `AnalysisInput` and strips keys.
- NEVER includes owner_id, real scan_id, analysis_id, real domains/IPs, PseudonymizationMap,
  API keys, credentials, internal file paths, raw evidence integrity hashes, or input_fingerprint.
- Preserves authoritative CVE/CWE/CVSS/EPSS/KEV/OWASP references and computed statistics.
- When an evidence excerpt is completely blocked or fails redaction, removes it cleanly from
  `evidence` AND from `ExternalFindingView.evidence_aliases` (zero dangling refs!) and adds
  an explicit `DataLimitationRecord` without fabricating replacement data.
"""

from __future__ import annotations

from typing import Dict, List, Literal, Optional, Sequence, Set, Tuple

from core.ai_analysis.contracts.base import StrictImmutableModel
from core.ai_analysis.contracts.evidence import ExternalEvidenceView
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    ExternalAnalysisPayload,
    ExternalAssetView,
    ExternalFindingView,
    SeverityCounts,
)
from core.ai_analysis.contracts.provenance import (
    DataLimitationRecord,
    EnrichmentReference,
    ExternalKnowledgeSnippet,
)
from core.ai_analysis.enums import DataAvailabilityState, EnrichmentVerificationStatus
from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    RedactionError,
)
from core.ai_analysis.privacy.ip_detection import extract_host_from_value
from core.ai_analysis.privacy.pseudonymization import StrictPseudonymizer
from core.ai_analysis.privacy.redaction import (
    RedactionAuditEntry,
    RedactionReport,
    SensitiveDataRedactor,
)
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.snapshot import DeepImmutableSnapshot


class PayloadBuildResult(StrictImmutableModel):
    """Immutable result of building an allowlisted `ExternalAnalysisPayload`."""

    payload: ExternalAnalysisPayload
    redaction_report: RedactionReport
    withheld_evidence_aliases: Tuple[str, ...] = ()
    privacy_limitations_added: Tuple[DataLimitationRecord, ...] = ()


class ExternalPayloadBuilder:
    """
    Explicit-Allowlist builder transforming an internal `AnalysisInput` or `DeepImmutableSnapshot`
    into an outbound `ExternalAnalysisPayload` ready for `FinalPrivacyPolicyGate`.
    """

    def __init__(
        self,
        *,
        redactor: Optional[SensitiveDataRedactor] = None,
    ) -> None:
        self._redactor = redactor if redactor is not None else SensitiveDataRedactor()

    def build(
        self,
        source: AnalysisInput | DeepImmutableSnapshot,
        *,
        access: AccessContext,
        pseudonymizer: StrictPseudonymizer,
        payload_scope: Literal["full_scan", "batch"] = "full_scan",
        batch_finding_ids: Optional[Sequence[str]] = None,
        batch_asset_ids: Optional[Sequence[str]] = None,
        allow_empty_finding_batch: bool = False,
        external_knowledge_snippets: Tuple[ExternalKnowledgeSnippet, ...] = (),
        extra_origin_ips: Tuple[str, ...] = (),
    ) -> PayloadBuildResult:
        """
        Builds `ExternalAnalysisPayload` strictly via Explicit Allowlist without mutating `source`.
        """
        if isinstance(source, DeepImmutableSnapshot):
            if not source.verify_integrity():
                raise ContractViolationError("DeepImmutableSnapshot failed integrity check prior to payload build.")
            inp = source.analysis_input
        elif isinstance(source, AnalysisInput):
            inp = source
        else:
            raise ContractViolationError(f"Expected AnalysisInput or DeepImmutableSnapshot, got {type(source).__name__}.")

        if access.owner_id != inp.owner_id or access.scan_id != inp.scan_id:
            raise CrossTenantViolationError("AccessContext does not match AnalysisInput owner_id/scan_id.")

        if payload_scope == "full_scan" and batch_finding_ids is not None:
            raise ContractViolationError("batch_finding_ids cannot be provided when payload_scope='full_scan'.")
        if payload_scope == "batch" and not batch_finding_ids and not allow_empty_finding_batch:
            raise ContractViolationError("batch_finding_ids must be non-empty when payload_scope='batch'.")

        audit_entries: List[RedactionAuditEntry] = []
        added_limitations: List[DataLimitationRecord] = []
        withheld_evidence_aliases: List[str] = []

        # 1. Register scan, root target domain, and any origin IPs first so subdomains/text resolve consistently
        scan_alias = pseudonymizer.pseudonymize_scan_id(inp.scan_id)
        target_domain_alias = pseudonymizer.pseudonymize_domain(inp.target_domain_real)
        for origin_ip in extra_origin_ips:
            pseudonymizer.pseudonymize_ip(origin_ip, is_origin=True)

        # Pre-register all internal asset/finding/evidence/enrichment aliases deterministically
        asset_id_to_alias: Dict[str, str] = {}
        for a in inp.assets:
            a_alias = pseudonymizer.pseudonymize_asset_id(a.asset_id, preferred_alias=a.asset_alias)
            asset_id_to_alias[a.asset_id] = a_alias
            # Pre-register any domain/subdomain/IP contained in asset real_value
            self._pre_register_host_from_value(a.real_value, root_domain=inp.target_domain_real, pseudonymizer=pseudonymizer)

        finding_id_to_alias: Dict[str, str] = {}
        for f in inp.findings:
            f_alias = pseudonymizer.pseudonymize_finding_id(f.finding_id, preferred_alias=f.finding_alias)
            finding_id_to_alias[f.finding_id] = f_alias
            self._pre_register_host_from_value(
                f.real_affected_url, root_domain=inp.target_domain_real, pseudonymizer=pseudonymizer
            )

        ev_id_to_alias: Dict[str, str] = {}
        for ev in inp.evidence_records:
            ev_alias = pseudonymizer.pseudonymize_evidence_id(ev.evidence_id, preferred_alias=ev.evidence_alias)
            ev_id_to_alias[ev.evidence_id] = ev_alias

        for er in inp.enrichment_references:
            pseudonymizer.pseudonymize_enrichment_id(er.enrichment_ref_alias, preferred_alias=er.enrichment_ref_alias)

        # 2. Select scope subset (full_scan vs batch)
        if payload_scope == "batch":
            batch_fid_set = set(batch_finding_ids or ())
            known_fids = {f.finding_id for f in inp.findings}
            unknown_fids = batch_fid_set - known_fids
            if unknown_fids:
                raise ContractViolationError(f"Unknown batch_finding_ids requested: {sorted(unknown_fids)}")
            selected_findings = tuple(f for f in inp.findings if f.finding_id in batch_fid_set)
            selected_asset_ids = {f.asset_id for f in selected_findings}
            if batch_asset_ids:
                known_aids = {a.asset_id for a in inp.assets}
                unknown_aids = set(batch_asset_ids) - known_aids
                if unknown_aids:
                    raise ContractViolationError(f"Unknown batch_asset_ids requested: {sorted(unknown_aids)}")
                selected_asset_ids.update(batch_asset_ids)
            selected_assets = tuple(a for a in inp.assets if a.asset_id in selected_asset_ids)
            selected_ev_aliases_req = {ea for f in selected_findings for ea in f.evidence_aliases}
            if allow_empty_finding_batch and not selected_findings:
                # Preserve asset-level and scan/stage-level coverage evidence for empty-finding batches
                # (e.g., Asset-Only or Scan-Coverage batches) without converting to full_scan or dangling refs.
                selected_evidence_recs = tuple(
                    ev
                    for ev in inp.evidence_records
                    if ev.finding_id is None and (ev.asset_id is None or ev.asset_id in selected_asset_ids)
                )
            else:
                selected_evidence_recs = tuple(
                    ev for ev in inp.evidence_records if ev.evidence_alias in selected_ev_aliases_req
                )
            selected_eref_aliases = {er for f in selected_findings for er in f.enrichment_ref_aliases}
            selected_enrichments = tuple(
                r for r in inp.enrichment_references if r.enrichment_ref_alias in selected_eref_aliases
            )
        else:
            selected_findings = inp.findings
            selected_assets = inp.assets
            selected_evidence_recs = inp.evidence_records
            selected_enrichments = inp.enrichment_references

        selected_finding_aliases = {finding_id_to_alias[f.finding_id] for f in selected_findings}
        selected_asset_aliases = {asset_id_to_alias[a.asset_id] for a in selected_assets}

        # 3. Build allowlisted ExternalAssetView items (explicitly omitting asset_id and real_value)
        ext_assets: List[ExternalAssetView] = []
        for a in selected_assets:
            a_alias = asset_id_to_alias[a.asset_id]
            red_val = self._safe_redact_url_or_text(
                a.real_value, field_path=f"assets.{a_alias}.value", entries=audit_entries
            )
            pseudo_val = pseudonymizer.pseudonymize_url(red_val) if "://" in red_val else pseudonymizer.pseudonymize_text(red_val)
            ext_assets.append(
                ExternalAssetView(
                    asset_alias=a_alias,
                    asset_type=a.asset_type,
                    pseudonymized_value=pseudo_val,
                    scope_status=a.scope_status,
                    is_api=a.is_api,
                    open_ports=a.open_ports,
                    status_code=a.status_code,
                    webserver=self._redact_optional_short(
                        a.webserver,
                        field_path=f"assets.{a_alias}.webserver",
                        pseudonymizer=pseudonymizer,
                        entries=audit_entries,
                        field_context="webserver",
                    ),
                    technologies=tuple(
                        clean_tech
                        for t_idx, tech in enumerate(a.technologies)
                        if (
                            clean_tech := self._redact_optional_short(
                                tech,
                                field_path=f"assets.{a_alias}.technologies[{t_idx}]",
                                pseudonymizer=pseudonymizer,
                                entries=audit_entries,
                                field_context="technologies",
                            )
                        )
                        is not None
                    ),
                    cpes=tuple(
                        clean_cpe
                        for c_idx, cpe in enumerate(a.cpes)
                        if (
                            clean_cpe := self._redact_optional_short(
                                cpe,
                                field_path=f"assets.{a_alias}.cpes[{c_idx}]",
                                pseudonymizer=pseudonymizer,
                                entries=audit_entries,
                                field_context="cpes",
                            )
                        )
                        is not None
                    ),
                    is_swagger_or_doc=a.is_swagger_or_doc,
                    is_auth_endpoint=a.is_auth_endpoint,
                    is_actuator=a.is_actuator,
                )
            )

        # 4. Build allowlisted ExternalEvidenceView items (omitting evidence_id, scan_id, original_data_location, raw_excerpt_encrypted_ref, integrity_hash!)
        ext_evidence: List[ExternalEvidenceView] = []
        surviving_ev_aliases: Set[str] = set()
        for ev in selected_evidence_recs:
            ev_alias = ev_id_to_alias[ev.evidence_id]
            f_alias = finding_id_to_alias.get(ev.finding_id) if ev.finding_id is not None else None
            a_alias = asset_id_to_alias.get(ev.asset_id) if ev.asset_id is not None else None
            try:
                red_res = self._redactor.redact_text(
                    ev.sanitized_pseudonymized_excerpt,
                    field_path=f"evidence.{ev_alias}.excerpt",
                )
                audit_entries.extend(red_res.report.entries)
            except RedactionError:
                withheld_evidence_aliases.append(ev_alias)
                added_limitations.append(
                    DataLimitationRecord(
                        limitation_code="EVIDENCE_WITHHELD_REDACTION_FAILURE",
                        availability_state=DataAvailabilityState.UNAVAILABLE,
                        affected_scope=f_alias or a_alias or "scan_scope",
                        detail=f"Evidence item {ev_alias} was withheld because it exceeded redaction safety bounds.",
                    )
                )
                continue

            if red_res.blocked_completely:
                withheld_evidence_aliases.append(ev_alias)
                added_limitations.append(
                    DataLimitationRecord(
                        limitation_code="EVIDENCE_WITHHELD_FOR_PRIVACY",
                        availability_state=DataAvailabilityState.UNAVAILABLE,
                        affected_scope=f_alias or a_alias or "scan_scope",
                        detail=f"Evidence item {ev_alias} was withheld completely due to encoded/unredactable sensitive content.",
                    )
                )
                continue

            pseudo_excerpt = pseudonymizer.pseudonymize_text(red_res.redacted_text)
            ext_evidence.append(
                ExternalEvidenceView(
                    evidence_alias=ev_alias,
                    finding_alias=f_alias if f_alias in selected_finding_aliases else None,
                    asset_alias=a_alias if a_alias in selected_asset_aliases else None,
                    evidence_source=ev.evidence_source,
                    evidence_type=ev.evidence_type,
                    sanitized_pseudonymized_excerpt=pseudo_excerpt,
                    excerpt_truncated=ev.excerpt_truncated,
                )
            )
            surviving_ev_aliases.add(ev_alias)

        # 5. Build allowlisted ExternalFindingView items (zero dangling aliases if evidence was withheld!)
        ext_findings: List[ExternalFindingView] = []
        for f in selected_findings:
            f_alias = finding_id_to_alias[f.finding_id]
            a_alias = asset_id_to_alias[f.asset_id]

            red_url = self._safe_redact_url_or_text(
                f.real_affected_url, field_path=f"findings.{f_alias}.url", entries=audit_entries
            )
            pseudo_url = pseudonymizer.pseudonymize_url(red_url)

            title_res = self._redactor.redact_text(f.title_sanitized, field_path=f"findings.{f_alias}.title")
            audit_entries.extend(title_res.report.entries)
            pseudo_title = pseudonymizer.pseudonymize_text(title_res.redacted_text)

            pseudo_desc: Optional[str] = None
            if f.description_sanitized is not None:
                desc_res = self._redactor.redact_text(
                    f.description_sanitized, field_path=f"findings.{f_alias}.description"
                )
                audit_entries.extend(desc_res.report.entries)
                if desc_res.blocked_completely:
                    pseudo_desc = None
                    added_limitations.append(
                        DataLimitationRecord(
                            limitation_code="DESCRIPTION_WITHHELD_FOR_PRIVACY",
                            availability_state=DataAvailabilityState.UNAVAILABLE,
                            affected_scope=f_alias,
                            detail=f"Description for {f_alias} was withheld due to sensitive content.",
                        )
                    )
                else:
                    pseudo_desc = pseudonymizer.pseudonymize_text(desc_res.redacted_text)

            # Filter evidence aliases strictly to surviving evidence (zero dangling references!)
            clean_ev_aliases = tuple(ea for ea in f.evidence_aliases if ea in surviving_ev_aliases)

            clean_source_rule = self._redact_optional_short(
                f.source_rule,
                field_path=f"findings.{f_alias}.source_rule",
                pseudonymizer=pseudonymizer,
                entries=audit_entries,
            )
            clean_api_basis = self._redact_optional_short(
                f.api_context_basis,
                field_path=f"findings.{f_alias}.api_context_basis",
                pseudonymizer=pseudonymizer,
                entries=audit_entries,
            )

            ext_findings.append(
                ExternalFindingView(
                    finding_alias=f_alias,
                    asset_alias=a_alias,
                    finding_category=f.finding_category,
                    title_sanitized=pseudo_title,
                    description_sanitized=pseudo_desc,
                    source_tool=f.source_tool,
                    source_rule=clean_source_rule,
                    template_id=f.template_id,
                    pseudonymized_affected_url=pseudo_url,
                    scanner_severity=f.scanner_severity,
                    effective_severity=f.effective_severity,
                    severity_source=f.severity_source,
                    verification_status=f.verification_status,
                    is_api_context=f.is_api_context,
                    api_context_basis=clean_api_basis,
                    enrichment_ref_aliases=f.enrichment_ref_aliases,
                    evidence_aliases=clean_ev_aliases,
                )
            )

        # 6. Preserve authoritative EnrichmentReferences intact (only scoping related_* aliases cleanly for batch)
        ext_enrichments: List[EnrichmentReference] = []
        for er in selected_enrichments:
            scoped_f_aliases = tuple(fa for fa in er.related_finding_aliases if fa in selected_finding_aliases)
            scoped_a_aliases = tuple(aa for aa in er.related_asset_aliases if aa in selected_asset_aliases)
            if scoped_f_aliases != er.related_finding_aliases or scoped_a_aliases != er.related_asset_aliases:
                ext_enrichments.append(
                    er.model_copy(
                        update={
                            "related_finding_aliases": scoped_f_aliases,
                            "related_asset_aliases": scoped_a_aliases,
                        }
                    )
                )
            else:
                ext_enrichments.append(er)

        # 7. Compute batch_statistics accurately when payload_scope == 'batch'
        batch_stats: Optional[ComputedStatistics] = None
        if payload_scope == "batch":
            batch_stats = self._compute_batch_statistics(ext_findings, ext_enrichments)

        # 8. Combine existing data_limitations + newly disclosed privacy limitations (redacted/pseudonymized)
        all_limitations: List[DataLimitationRecord] = []
        for lim in inp.data_limitations:
            lim_res = self._redactor.redact_text(lim.detail, field_path=f"data_limitations.{lim.limitation_code}")
            audit_entries.extend(lim_res.report.entries)
            all_limitations.append(
                DataLimitationRecord(
                    limitation_code=lim.limitation_code,
                    availability_state=lim.availability_state,
                    affected_scope=pseudonymizer.pseudonymize_text(lim.affected_scope),
                    detail=pseudonymizer.pseudonymize_text(lim_res.redacted_text),
                )
            )
        all_limitations.extend(added_limitations)

        # 9. Construct strictly validated ExternalAnalysisPayload
        payload = ExternalAnalysisPayload(
            contract_version=inp.contract_version,
            payload_scope=payload_scope,
            scan_alias=scan_alias,
            target_domain_alias=target_domain_alias,
            scan_mode=inp.scan_mode,
            scan_status=inp.scan_status,
            waf_present=inp.waf_present,
            waf_provider=self._redact_optional_short(
                inp.waf_provider,
                field_path="scan.waf_provider",
                pseudonymizer=pseudonymizer,
                entries=audit_entries,
                field_context="technology",
            ),
            waf_bypassed=inp.waf_bypassed,
            assets=tuple(ext_assets),
            findings=tuple(ext_findings),
            enrichment_references=tuple(ext_enrichments),
            evidence=tuple(ext_evidence),
            computed_statistics=inp.computed_statistics,
            batch_statistics=batch_stats,
            tool_executions=inp.tool_executions,
            knowledge_snippets=external_knowledge_snippets,
            data_limitations=tuple(all_limitations),
        )

        blocked_paths = tuple(sorted({e.field_path for e in audit_entries if e.action == "blocked_completely"}))
        failed_paths = tuple(sorted({e.field_path for e in audit_entries if e.action == "failed"}))
        report = RedactionReport(
            redaction_policy_version=self._redactor.policy_version,
            total_redactions=sum(e.count for e in audit_entries),
            blocked_field_paths=blocked_paths,
            failed_field_paths=failed_paths,
            entries=tuple(audit_entries),
        )
        return PayloadBuildResult(
            payload=payload,
            redaction_report=report,
            withheld_evidence_aliases=tuple(withheld_evidence_aliases),
            privacy_limitations_added=tuple(added_limitations),
        )

    def _pre_register_host_from_value(
        self,
        value: str,
        *,
        root_domain: str,
        pseudonymizer: StrictPseudonymizer,
    ) -> None:
        host = extract_host_from_value(value)
        if not host:
            return
        try:
            if "." in host and host.lower() != root_domain.lower() and host.lower().endswith(f".{root_domain.lower()}"):
                pseudonymizer.pseudonymize_subdomain(host, root_domain=root_domain)
            else:
                pseudonymizer.pseudonymize_hostname(host)
        except Exception:
            pass

    def _safe_redact_url_or_text(
        self,
        value: str,
        *,
        field_path: str,
        entries: List[RedactionAuditEntry],
    ) -> str:
        res = (
            self._redactor.redact_url(value, field_path=field_path)
            if "://" in value
            else self._redactor.redact_text(value, field_path=field_path)
        )
        entries.extend(res.report.entries)
        return res.redacted_text

    def _redact_optional_short(
        self,
        value: Optional[str],
        *,
        field_path: str,
        pseudonymizer: StrictPseudonymizer,
        entries: List[RedactionAuditEntry],
        field_context: Optional[str] = None,
    ) -> Optional[str]:
        if value is None:
            return None
        res = self._redactor.redact_text(value, field_path=field_path)
        entries.extend(res.report.entries)
        if res.blocked_completely:
            return None
        return pseudonymizer.pseudonymize_text(res.redacted_text, field_context=field_context)

    @staticmethod
    def _compute_batch_statistics(
        findings: Sequence[ExternalFindingView],
        enrichments: Sequence[EnrichmentReference],
    ) -> ComputedStatistics:
        eref_map = {r.enrichment_ref_alias: r for r in enrichments}
        vulns = [f for f in findings if f.finding_category == "vulnerability"]
        tech = sum(1 for f in findings if f.finding_category == "technology_detection")
        info = sum(1 for f in findings if f.finding_category == "informational")

        verified_cvss = sum(
            1
            for f in vulns
            if any(
                eref_map[er].cvss_status == EnrichmentVerificationStatus.VERIFIED
                and eref_map[er].cvss_score is not None
                for er in f.enrichment_ref_aliases
                if er in eref_map
            )
        )
        stale_cvss = sum(
            1
            for f in vulns
            if any(eref_map[er].quality_flags.is_stale for er in f.enrichment_ref_aliases if er in eref_map)
        )
        without_cvss = len(vulns) - verified_cvss
        pct = round((verified_cvss / len(vulns)) * 100.0, 2) if vulns else 0.0

        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0, "informational": 0, "unknown": 0}
        unknown_sev = 0
        for f in findings:
            s = f.effective_severity.strip().lower()
            if s in sev_counts:
                sev_counts[s] += 1
            else:
                sev_counts["unknown"] += 1
                unknown_sev += 1

        return ComputedStatistics(
            statistics_scope="batch",
            vulnerability_count=len(vulns),
            technology_detection_count=tech,
            informational_count=info,
            unknown_severity_count=unknown_sev,
            vulnerabilities_with_verified_cvss_count=verified_cvss,
            vulnerabilities_without_verified_cvss_count=without_cvss,
            vulnerabilities_with_stale_cvss_count=stale_cvss,
            cvss_coverage_percentage=pct,
            quarantined_test_count=0,
            total_observations=len(findings),
            severity_counts=SeverityCounts(**sev_counts),
        )
