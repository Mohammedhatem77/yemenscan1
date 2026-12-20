"""
Input & Outbound Allowlist Contracts for ISAE v2.1:
- SeverityCounts, ComputedStatistics (COMPUTED_FACT)
- ToolExecutionSummary, VersionManifest, ModelFingerprintParams
- InternalAssetRecord, InternalFindingRecord, AnalysisInput (Contract 1 — INTERNAL ONLY)
- ExternalAssetView, ExternalFindingView, ExternalAnalysisPayload (Contract 2 — OUTBOUND ALLOWLIST)

Strict separation guarantee:
- AnalysisInput holds owner_id, real scan_id, target_domain_real, real_value, real_affected_url,
  input_fingerprint, EvidenceRecord (with internal paths & raw hashes), and KnowledgeReference.
- ExternalAnalysisPayload accepts ONLY allowlisted pseudonymized aliases & public references
  with `extra="forbid"`, preventing accidental serialization of AnalysisInput as outbound payload.
- NOTE: Structural validation of ExternalAnalysisPayload does NOT guarantee that free-text fields
  are secret-free; runtime redaction and Final Privacy Policy Gate belong to Phase 4.
"""

from __future__ import annotations

from typing import ClassVar, Literal, Optional, Tuple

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
from core.ai_analysis.contracts.evidence import EvidenceRecord, ExternalEvidenceView
from core.ai_analysis.contracts.provenance import (
    DataLimitationRecord,
    EnrichmentReference,
    ExternalKnowledgeSnippet,
    KnowledgeReference,
)
from core.ai_analysis.enums import (
    DataAvailabilityState,
    EnrichmentVerificationStatus,
    InformationTrustCategory,
)


def _assert_no_quarantined_test_references(enrichment_references: Tuple[EnrichmentReference, ...]) -> None:
    """
    Enforces YemScan policy: QUARANTINED_TEST enrichment records are quarantined test artifacts
    and MUST NEVER enter authorized AnalysisInput or ExternalAnalysisPayload enrichment_references
    (they are counted only in ComputedStatistics.quarantined_test_count).
    """
    for ref in enrichment_references:
        statuses = (
            ("cve_status", ref.cve_status),
            ("cwe_status", ref.cwe_status),
            ("cvss_status", ref.cvss_status),
            ("epss_status", ref.epss_status),
            ("kev_status", ref.kev_status),
            ("owasp_status", ref.owasp_status),
            ("enrichment_status", ref.enrichment_status),
        )
        for field_name, st in statuses:
            if st == EnrichmentVerificationStatus.QUARANTINED_TEST:
                raise ValueError(
                    f"EnrichmentReference {ref.enrichment_ref_alias!r} has {field_name}='QUARANTINED_TEST'; "
                    "quarantined test data is forbidden in authorized analysis payloads."
                )


def _has_verified_cvss(ref: EnrichmentReference) -> bool:
    if ref.cvss_status == EnrichmentVerificationStatus.VERIFIED and ref.cvss_score is not None:
        return True
    return False


def _validate_statistics_against_findings(
    *,
    stats: "ComputedStatistics",
    findings: Tuple[InternalFindingRecord, ...] | Tuple[ExternalFindingView, ...],
    enrichment_by_alias: dict[str, EnrichmentReference],
    exact_match: bool,
) -> None:
    """
    Validates consistency between ComputedStatistics and payload findings/enrichment:
    - When `exact_match=True` (full_scan scope OR batch_statistics on a batch):
      finding category counts MUST match payload findings, and verified CVSS count MUST NOT
      exceed vulnerability findings that actually link to a VERIFIED CVSS EnrichmentReference.
    - When `exact_match=False` (full_scan context stats accompanying a batch):
      full-scan totals MUST be >= the batch's own finding counts.
    """
    vuln_findings = [f for f in findings if f.finding_category == "vulnerability"]
    tech_count = sum(1 for f in findings if f.finding_category == "technology_detection")
    info_count = sum(1 for f in findings if f.finding_category == "informational")

    verified_cvss_vulns = sum(
        1
        for f in vuln_findings
        if any(_has_verified_cvss(enrichment_by_alias[er]) for er in f.enrichment_ref_aliases)
    )

    if exact_match:
        if stats.vulnerability_count != len(vuln_findings):
            raise ValueError(
                f"ComputedStatistics.vulnerability_count ({stats.vulnerability_count}) does not match "
                f"payload vulnerability findings ({len(vuln_findings)}) for scope={stats.statistics_scope!r}."
            )
        if stats.technology_detection_count != tech_count:
            raise ValueError(
                f"ComputedStatistics.technology_detection_count ({stats.technology_detection_count}) does not match "
                f"payload technology_detection findings ({tech_count}) for scope={stats.statistics_scope!r}."
            )
        if stats.informational_count != info_count:
            raise ValueError(
                f"ComputedStatistics.informational_count ({stats.informational_count}) does not match "
                f"payload informational findings ({info_count}) for scope={stats.statistics_scope!r}."
            )
        if stats.vulnerabilities_with_verified_cvss_count > verified_cvss_vulns:
            raise ValueError(
                f"ComputedStatistics.vulnerabilities_with_verified_cvss_count ({stats.vulnerabilities_with_verified_cvss_count}) "
                f"exceeds vulnerability findings with VERIFIED CVSS enrichment in payload ({verified_cvss_vulns})."
            )
    else:
        if stats.vulnerability_count < len(vuln_findings):
            raise ValueError("Full-scan vulnerability_count cannot be smaller than batch vulnerability count.")
        if stats.technology_detection_count < tech_count:
            raise ValueError("Full-scan technology_detection_count cannot be smaller than batch count.")
        if stats.informational_count < info_count:
            raise ValueError("Full-scan informational_count cannot be smaller than batch count.")
        if stats.total_observations < len(findings):
            raise ValueError("Full-scan total_observations cannot be smaller than batch finding count.")


class SeverityCounts(StrictImmutableModel):
    """Authoritative computed severity breakdown matching core/vuln_normalizer.py."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    critical: int = Field(..., ge=0)
    high: int = Field(..., ge=0)
    medium: int = Field(..., ge=0)
    low: int = Field(..., ge=0)
    none: int = Field(..., ge=0)
    informational: int = Field(..., ge=0)
    unknown: int = Field(..., ge=0)

    @field_validator("critical", "high", "medium", "low", "none", "informational", "unknown", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)


class ComputedStatistics(StrictImmutableModel):
    """Authoritative operational scan statistics — never generated or edited by the AI model."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    statistics_scope: Literal["full_scan", "batch"] = "full_scan"
    vulnerability_count: int = Field(..., ge=0)
    technology_detection_count: int = Field(..., ge=0)
    informational_count: int = Field(..., ge=0)
    unknown_severity_count: int = Field(..., ge=0)
    vulnerabilities_with_verified_cvss_count: int = Field(..., ge=0)
    vulnerabilities_without_verified_cvss_count: int = Field(..., ge=0)
    vulnerabilities_with_stale_cvss_count: int = Field(..., ge=0)
    cvss_coverage_percentage: float = Field(..., ge=0.0, le=100.0)
    quarantined_test_count: int = Field(..., ge=0)
    total_observations: int = Field(..., ge=0)
    severity_counts: SeverityCounts

    @field_validator(
        "vulnerability_count",
        "technology_detection_count",
        "informational_count",
        "unknown_severity_count",
        "vulnerabilities_with_verified_cvss_count",
        "vulnerabilities_without_verified_cvss_count",
        "vulnerabilities_with_stale_cvss_count",
        "quarantined_test_count",
        "total_observations",
        mode="before",
    )
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @field_validator("cvss_coverage_percentage", mode="before")
    @classmethod
    def _strict_pct(cls, v):
        return reject_bool_or_non_finite_float(v)

    @model_validator(mode="after")
    def _check_arithmetic_consistency(self) -> "ComputedStatistics":
        cvss_sum = self.vulnerabilities_with_verified_cvss_count + self.vulnerabilities_without_verified_cvss_count
        if cvss_sum != self.vulnerability_count:
            raise ValueError(
                "vulnerabilities_with_verified_cvss_count + vulnerabilities_without_verified_cvss_count "
                "must equal vulnerability_count."
            )
        if self.vulnerabilities_with_stale_cvss_count > self.vulnerability_count:
            raise ValueError("vulnerabilities_with_stale_cvss_count cannot exceed vulnerability_count.")
        obs_sum = self.vulnerability_count + self.technology_detection_count + self.informational_count
        if obs_sum != self.total_observations:
            raise ValueError(
                "vulnerability_count + technology_detection_count + informational_count must equal total_observations."
            )
        if self.vulnerability_count == 0:
            if self.cvss_coverage_percentage != 0.0:
                raise ValueError("cvss_coverage_percentage must be 0.0 when vulnerability_count is 0.")
        else:
            expected_pct = (self.vulnerabilities_with_verified_cvss_count / self.vulnerability_count) * 100.0
            if abs(self.cvss_coverage_percentage - expected_pct) > 0.15:
                raise ValueError(
                    f"cvss_coverage_percentage ({self.cvss_coverage_percentage}) is inconsistent with "
                    f"{self.vulnerabilities_with_verified_cvss_count}/{self.vulnerability_count} ({expected_pct:.2f}%)."
                )
        return self


class ToolExecutionSummary(StrictImmutableModel):
    """Execution status of each YemScan scanning tool for coverage transparency."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    tool_name: Literal["origin_recon", "subfinder", "naabu", "httpx", "kiterunner", "nuclei", "wapiti"]
    status: Literal["success", "empty", "failed", "skipped", "timeout", "not_run"]
    duration_sec: Optional[float] = Field(default=None, ge=0.0)
    error_code: Optional[str] = Field(default=None, max_length=120)

    @field_validator("duration_sec", mode="before")
    @classmethod
    def _strict_duration(cls, v):
        return reject_bool_or_non_finite_float(v)


class VersionManifest(StrictImmutableModel):
    """Exact version bundle governing contract, knowledge bases, policies, prompts, and privacy."""

    contract_version: Literal["1.1.0"] = CONTRACT_VERSION  # type: ignore[assignment]
    project_kb_version: str = Field(..., min_length=1, max_length=64)
    security_kb_version: str = Field(..., min_length=1, max_length=64)
    policy_version: str = Field(..., min_length=1, max_length=64)
    system_prompt_version: str = Field(..., min_length=1, max_length=64)
    privacy_policy_version: str = Field(..., min_length=1, max_length=64)
    redaction_policy_version: str = Field(..., min_length=1, max_length=64)

    @field_validator(
        "project_kb_version",
        "security_kb_version",
        "policy_version",
        "system_prompt_version",
        "privacy_policy_version",
        "redaction_policy_version",
    )
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "version identifier")


class ModelFingerprintParams(StrictImmutableModel):
    """
    Analytical model configuration parameters included in execution identity / fingerprinting.
    NEVER holds API keys, env var names, secrets, or account credentials.
    """

    provider_name: str = Field(..., min_length=1, max_length=100)
    model_id: str = Field(..., min_length=1, max_length=120)
    temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    top_p: float = Field(default=0.85, gt=0.0, le=1.0)
    max_output_tokens: int = Field(default=8192, gt=256)
    structured_output_mode: Literal["native_json_schema"] = "native_json_schema"

    @field_validator("provider_name", "model_id")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "model fingerprint field")

    @field_validator("temperature", "top_p", mode="before")
    @classmethod
    def _strict_floats(cls, v):
        return reject_bool_or_non_finite_float(v)

    @field_validator("max_output_tokens", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)


class InternalAssetRecord(StrictImmutableModel):
    """INTERNAL ONLY asset record holding both real and pseudonymized values."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    asset_id: str = Field(..., min_length=1, max_length=128)
    asset_alias: str = Field(..., pattern=r"^A_\d{4,}$", max_length=32)
    asset_type: Literal["root_target", "subdomain", "port", "web_service", "api_endpoint"]
    real_value: str = Field(..., min_length=1, max_length=2048)
    pseudonymized_value: str = Field(..., min_length=1, max_length=2048)
    scope_status: str = Field(..., min_length=1, max_length=64)
    is_api: bool
    open_ports: Tuple[int, ...] = ()
    status_code: Optional[int] = Field(default=None, ge=100, le=599)
    webserver: Optional[str] = Field(default=None, max_length=256)
    technologies: Tuple[str, ...] = ()
    cpes: Tuple[str, ...] = ()
    is_swagger_or_doc: bool = False
    is_auth_endpoint: bool = False
    is_actuator: bool = False

    @field_validator("is_api", "is_swagger_or_doc", "is_auth_endpoint", "is_actuator", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator("status_code", mode="before")
    @classmethod
    def _strict_status_code(cls, v):
        if v is None:
            return None
        return reject_bool_as_int(v)

    @field_validator("open_ports", mode="before")
    @classmethod
    def _strict_ports(cls, v):
        if v is None:
            return ()
        for p in v:
            reject_bool_as_int(p)
            if not (1 <= p <= 65535):
                raise ValueError(f"Port number out of valid TCP/UDP range (1..65535): {p}")
        return tuple(v)

    @field_validator("asset_id", "real_value", "pseudonymized_value", "scope_status")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "asset field")


class InternalFindingRecord(StrictImmutableModel):
    """INTERNAL ONLY finding record; scanner signal is NOT an independently confirmed exploit."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    finding_id: str = Field(..., min_length=1, max_length=128)
    finding_alias: str = Field(..., pattern=r"^F_\d{4,}$", max_length=32)
    asset_id: str = Field(..., min_length=1, max_length=128)
    asset_alias: str = Field(..., pattern=r"^A_\d{4,}$", max_length=32)
    finding_category: Literal["vulnerability", "technology_detection", "informational"]
    title_sanitized: str = Field(..., min_length=1, max_length=500)
    description_sanitized: Optional[str] = Field(default=None, max_length=4000)
    source_tool: str = Field(..., min_length=1, max_length=64)
    source_rule: Optional[str] = Field(default=None, max_length=256)
    template_id: Optional[str] = Field(default=None, max_length=256)
    real_affected_url: str = Field(..., min_length=1, max_length=2048)
    pseudonymized_affected_url: str = Field(..., min_length=1, max_length=2048)
    scanner_severity: str = Field(..., min_length=1, max_length=32)
    effective_severity: str = Field(..., min_length=1, max_length=32)
    severity_source: str = Field(..., min_length=1, max_length=128)
    verification_status: Literal["open", "confirmed", "false_positive", "resolved"]
    is_api_context: bool
    api_context_basis: Optional[str] = Field(default=None, max_length=256)
    enrichment_ref_aliases: Tuple[str, ...] = ()
    evidence_aliases: Tuple[str, ...] = ()

    @field_validator("is_api_context", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @field_validator(
        "finding_id",
        "asset_id",
        "title_sanitized",
        "source_tool",
        "real_affected_url",
        "pseudonymized_affected_url",
        "scanner_severity",
        "effective_severity",
        "severity_source",
    )
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "finding field")


class AnalysisInput(StrictImmutableModel):
    """
    Contract 1 (v2.1 Section 8.3): INTERNAL IMMUTABLE SNAPSHOT CONTRACT.
    Contains real owner_id, real scan_id, target_domain_real, and internal evidence records.
    MUST NEVER be serialized directly for outbound AI transmission.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    contract_version: Literal["1.1.0"] = CONTRACT_VERSION  # type: ignore[assignment]
    analysis_id: str = Field(..., min_length=2, max_length=128)
    owner_id: int = Field(..., gt=0)
    scan_id: str = Field(..., min_length=2, max_length=128)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    scan_mode: Literal["sequential", "independent"]
    scan_status: str = Field(..., min_length=1, max_length=64)
    target_domain_real: str = Field(..., min_length=1, max_length=512)
    target_domain_alias: str = Field(..., min_length=1, max_length=128)
    waf_present: Optional[bool] = None
    waf_provider: Optional[str] = Field(default=None, max_length=128)
    waf_bypassed: Optional[bool] = None
    origin_ip_availability: DataAvailabilityState
    assets: Tuple[InternalAssetRecord, ...]
    findings: Tuple[InternalFindingRecord, ...]
    enrichment_references: Tuple[EnrichmentReference, ...]
    evidence_records: Tuple[EvidenceRecord, ...]
    computed_statistics: ComputedStatistics
    tool_executions: Tuple[ToolExecutionSummary, ...]
    knowledge_references: Tuple[KnowledgeReference, ...]
    data_limitations: Tuple[DataLimitationRecord, ...]

    @field_validator("owner_id", mode="before")
    @classmethod
    def _strict_owner_id(cls, v):
        return reject_bool_as_int(v)

    @field_validator("waf_present", "waf_bypassed", mode="before")
    @classmethod
    def _strict_opt_bools(cls, v):
        return reject_non_bool(v)

    @field_validator("analysis_id", "scan_id", "scan_status", "target_domain_real", "target_domain_alias")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "analysis input field")

    @model_validator(mode="after")
    def _validate_internal_referential_integrity(self) -> "AnalysisInput":
        _assert_no_quarantined_test_references(self.enrichment_references)

        if self.computed_statistics.statistics_scope != "full_scan":
            raise ValueError("AnalysisInput.computed_statistics must have statistics_scope='full_scan'.")

        asset_by_id = {a.asset_id: a for a in self.assets}
        asset_by_alias = {a.asset_alias: a for a in self.assets}
        if len(asset_by_id) != len(self.assets):
            raise ValueError("Duplicate asset_id detected in AnalysisInput.assets.")
        if len(asset_by_alias) != len(self.assets):
            raise ValueError("Duplicate asset_alias detected in AnalysisInput.assets.")

        finding_by_id = {f.finding_id: f for f in self.findings}
        finding_by_alias = {f.finding_alias: f for f in self.findings}
        if len(finding_by_id) != len(self.findings):
            raise ValueError("Duplicate finding_id detected in AnalysisInput.findings.")
        if len(finding_by_alias) != len(self.findings):
            raise ValueError("Duplicate finding_alias detected in AnalysisInput.findings.")

        eref_by_alias = {r.enrichment_ref_alias: r for r in self.enrichment_references}
        if len(eref_by_alias) != len(self.enrichment_references):
            raise ValueError("Duplicate enrichment_ref_alias detected in AnalysisInput.enrichment_references.")

        ev_by_id = {e.evidence_id: e for e in self.evidence_records}
        ev_by_alias = {e.evidence_alias: e for e in self.evidence_records}
        if len(ev_by_id) != len(self.evidence_records):
            raise ValueError("Duplicate evidence_id detected in AnalysisInput.evidence_records.")
        if len(ev_by_alias) != len(self.evidence_records):
            raise ValueError("Duplicate evidence_alias detected in AnalysisInput.evidence_records.")

        kb_ids = {k.knowledge_id for k in self.knowledge_references}
        if len(kb_ids) != len(self.knowledge_references):
            raise ValueError("Duplicate knowledge_id detected in AnalysisInput.knowledge_references.")

        tool_names = [t.tool_name for t in self.tool_executions]
        if len(set(tool_names)) != len(tool_names):
            raise ValueError("Duplicate tool_name detected in AnalysisInput.tool_executions.")

        # 1. Findings -> Assets, Enrichment, Evidence
        for f in self.findings:
            if f.asset_id not in asset_by_id:
                raise ValueError(f"Finding {f.finding_id!r} references unknown asset_id {f.asset_id!r}.")
            if f.asset_alias not in asset_by_alias:
                raise ValueError(f"Finding {f.finding_id!r} references unknown asset_alias {f.asset_alias!r}.")
            if asset_by_id[f.asset_id].asset_alias != f.asset_alias:
                raise ValueError(
                    f"Finding {f.finding_id!r} asset_id {f.asset_id!r} maps to alias "
                    f"{asset_by_id[f.asset_id].asset_alias!r}, not {f.asset_alias!r}."
                )
            if len(set(f.enrichment_ref_aliases)) != len(f.enrichment_ref_aliases):
                raise ValueError(f"Finding {f.finding_id!r} contains duplicate enrichment_ref_aliases.")
            if len(set(f.evidence_aliases)) != len(f.evidence_aliases):
                raise ValueError(f"Finding {f.finding_id!r} contains duplicate evidence_aliases.")
            for er in f.enrichment_ref_aliases:
                if er not in eref_by_alias:
                    raise ValueError(f"Finding {f.finding_id!r} references unknown enrichment_ref_alias {er!r}.")
            for eva in f.evidence_aliases:
                if eva not in ev_by_alias:
                    raise ValueError(f"Finding {f.finding_id!r} references unknown evidence_alias {eva!r}.")

        # 2. Evidence -> Scan, Asset, Finding & Bidirectional Finding <-> Evidence
        for ev in self.evidence_records:
            if ev.scan_id != self.scan_id:
                raise ValueError(
                    f"EvidenceRecord {ev.evidence_id!r} belongs to scan_id {ev.scan_id!r}, expected {self.scan_id!r}."
                )
            if ev.asset_id is not None and ev.asset_id not in asset_by_id:
                raise ValueError(f"EvidenceRecord {ev.evidence_id!r} references unknown asset_id {ev.asset_id!r}.")
            if ev.finding_id is not None:
                if ev.finding_id not in finding_by_id:
                    raise ValueError(
                        f"EvidenceRecord {ev.evidence_id!r} references unknown finding_id {ev.finding_id!r}."
                    )
                owner_finding = finding_by_id[ev.finding_id]
                if ev.asset_id is not None and owner_finding.asset_id != ev.asset_id:
                    raise ValueError(
                        f"EvidenceRecord {ev.evidence_id!r} asset_id {ev.asset_id!r} conflicts with "
                        f"finding {ev.finding_id!r} asset_id {owner_finding.asset_id!r}."
                    )
                if ev.evidence_alias not in owner_finding.evidence_aliases:
                    raise ValueError(
                        f"Bidirectional mismatch: EvidenceRecord {ev.evidence_alias!r} binds to finding "
                        f"{ev.finding_id!r}, which does not reference it in evidence_aliases."
                    )
                for other_f in self.findings:
                    if other_f.finding_id != ev.finding_id and ev.evidence_alias in other_f.evidence_aliases:
                        raise ValueError(
                            f"Single-finding EvidenceRecord {ev.evidence_alias!r} belongs to {ev.finding_id!r} "
                            f"and cannot also be claimed by {other_f.finding_id!r}."
                        )
            elif ev.asset_id is not None:
                # Asset-bound evidence referenced by findings must only link to findings on that same asset
                for f in self.findings:
                    if ev.evidence_alias in f.evidence_aliases and f.asset_id != ev.asset_id:
                        raise ValueError(
                            f"Asset-bound EvidenceRecord {ev.evidence_alias!r} (asset {ev.asset_id!r}) "
                            f"cannot be referenced by finding {f.finding_id!r} on asset {f.asset_id!r}."
                        )

        # 3. Bidirectional EnrichmentReference <-> Finding & Asset
        for eref in self.enrichment_references:
            if len(set(eref.related_finding_aliases)) != len(eref.related_finding_aliases):
                raise ValueError(f"EnrichmentReference {eref.enrichment_ref_alias!r} has duplicate related_finding_aliases.")
            if len(set(eref.related_asset_aliases)) != len(eref.related_asset_aliases):
                raise ValueError(f"EnrichmentReference {eref.enrichment_ref_alias!r} has duplicate related_asset_aliases.")
            for fa in eref.related_finding_aliases:
                if fa not in finding_by_alias:
                    raise ValueError(
                        f"EnrichmentReference {eref.enrichment_ref_alias!r} references unknown finding_alias {fa!r}."
                    )
                if eref.enrichment_ref_alias not in finding_by_alias[fa].enrichment_ref_aliases:
                    raise ValueError(
                        f"Bidirectional mismatch: EnrichmentReference {eref.enrichment_ref_alias!r} lists "
                        f"finding {fa!r}, which does not reference it."
                    )
            for aa in eref.related_asset_aliases:
                if aa not in asset_by_alias:
                    raise ValueError(
                        f"EnrichmentReference {eref.enrichment_ref_alias!r} references unknown asset_alias {aa!r}."
                    )
            if eref.related_finding_aliases:
                for f in self.findings:
                    if (
                        eref.enrichment_ref_alias in f.enrichment_ref_aliases
                        and f.finding_alias not in eref.related_finding_aliases
                    ):
                        raise ValueError(
                            f"Finding {f.finding_alias!r} references EnrichmentReference {eref.enrichment_ref_alias!r}, "
                            f"which is scoped to related_finding_aliases={eref.related_finding_aliases!r}."
                        )

        # 4. Full-scan statistics consistency
        _validate_statistics_against_findings(
            stats=self.computed_statistics,
            findings=self.findings,
            enrichment_by_alias=eref_by_alias,
            exact_match=True,
        )
        return self


class ExternalAssetView(StrictImmutableModel):
    """Allowlisted outbound view of an asset (no real_value, no internal asset_id)."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    asset_alias: str = Field(..., pattern=r"^A_\d{4,}$", max_length=32)
    asset_type: Literal["root_target", "subdomain", "port", "web_service", "api_endpoint"]
    pseudonymized_value: str = Field(..., min_length=1, max_length=2048)
    scope_status: str = Field(..., min_length=1, max_length=64)
    is_api: bool
    open_ports: Tuple[int, ...] = ()
    status_code: Optional[int] = Field(default=None, ge=100, le=599)
    webserver: Optional[str] = Field(default=None, max_length=256)
    technologies: Tuple[str, ...] = ()
    cpes: Tuple[str, ...] = ()
    is_swagger_or_doc: bool = False
    is_auth_endpoint: bool = False
    is_actuator: bool = False

    @field_validator("is_api", "is_swagger_or_doc", "is_auth_endpoint", "is_actuator", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator("status_code", mode="before")
    @classmethod
    def _strict_status_code(cls, v):
        if v is None:
            return None
        return reject_bool_as_int(v)

    @field_validator("open_ports", mode="before")
    @classmethod
    def _strict_ports(cls, v):
        if v is None:
            return ()
        for p in v:
            reject_bool_as_int(p)
            if not (1 <= p <= 65535):
                raise ValueError(f"Port number out of valid TCP/UDP range (1..65535): {p}")
        return tuple(v)


class ExternalFindingView(StrictImmutableModel):
    """Allowlisted outbound view of a finding (no real_affected_url, no permanent finding_id)."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    finding_alias: str = Field(..., pattern=r"^F_\d{4,}$", max_length=32)
    asset_alias: str = Field(..., pattern=r"^A_\d{4,}$", max_length=32)
    finding_category: Literal["vulnerability", "technology_detection", "informational"]
    title_sanitized: str = Field(..., min_length=1, max_length=500)
    description_sanitized: Optional[str] = Field(default=None, max_length=4000)
    source_tool: str = Field(..., min_length=1, max_length=64)
    source_rule: Optional[str] = Field(default=None, max_length=256)
    template_id: Optional[str] = Field(default=None, max_length=256)
    pseudonymized_affected_url: str = Field(..., min_length=1, max_length=2048)
    scanner_severity: str = Field(..., min_length=1, max_length=32)
    effective_severity: str = Field(..., min_length=1, max_length=32)
    severity_source: str = Field(..., min_length=1, max_length=128)
    verification_status: Literal["open", "confirmed", "false_positive", "resolved"]
    is_api_context: bool
    api_context_basis: Optional[str] = Field(default=None, max_length=256)
    enrichment_ref_aliases: Tuple[str, ...] = ()
    evidence_aliases: Tuple[str, ...] = ()

    @field_validator("is_api_context", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)


class ExternalAnalysisPayload(StrictImmutableModel):
    """
    Contract 2 (v2.1 Section 8.3): STRICT ALLOWLIST OUTBOUND CONTRACT.
    - Rejects any internal/restricted fields (`owner_id`, `scan_id`, `target_domain_real`,
      `api_key`, `access_token`, `pseudonymization_map`, `original_data_location`,
      `integrity_hash`, etc.) via `extra="forbid"`.
    - IMPORTANT: Structural contract validation does NOT prove that free-text values are
      free of secrets or real target names; runtime redaction and Final Privacy Policy Gate
      will be implemented in Phase 4.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    contract_version: Literal["1.1.0"] = CONTRACT_VERSION  # type: ignore[assignment]
    payload_scope: Literal["full_scan", "batch"] = "full_scan"
    scan_alias: str = Field(..., pattern=r"^SCAN_\d{2,}$", max_length=32)
    target_domain_alias: str = Field(..., pattern=r"^TARGET_DOMAIN_\d+$", max_length=64)
    scan_mode: Literal["sequential", "independent"]
    scan_status: str = Field(..., min_length=1, max_length=64)
    waf_present: Optional[bool] = None
    waf_provider: Optional[str] = Field(default=None, max_length=128)
    waf_bypassed: Optional[bool] = None
    assets: Tuple[ExternalAssetView, ...]
    findings: Tuple[ExternalFindingView, ...]
    enrichment_references: Tuple[EnrichmentReference, ...]
    evidence: Tuple[ExternalEvidenceView, ...]
    computed_statistics: ComputedStatistics
    batch_statistics: Optional[ComputedStatistics] = None
    tool_executions: Tuple[ToolExecutionSummary, ...]
    knowledge_snippets: Tuple[ExternalKnowledgeSnippet, ...]
    data_limitations: Tuple[DataLimitationRecord, ...]

    @field_validator("waf_present", "waf_bypassed", mode="before")
    @classmethod
    def _strict_opt_bools(cls, v):
        return reject_non_bool(v)

    @model_validator(mode="after")
    def _validate_alias_integrity(self) -> "ExternalAnalysisPayload":
        _assert_no_quarantined_test_references(self.enrichment_references)

        # Uniqueness checks
        asset_by_alias = {a.asset_alias: a for a in self.assets}
        if len(asset_by_alias) != len(self.assets):
            raise ValueError("Duplicate asset_alias detected in ExternalAnalysisPayload.assets.")

        finding_by_alias = {f.finding_alias: f for f in self.findings}
        if len(finding_by_alias) != len(self.findings):
            raise ValueError("Duplicate finding_alias detected in ExternalAnalysisPayload.findings.")

        eref_by_alias = {e.enrichment_ref_alias: e for e in self.enrichment_references}
        if len(eref_by_alias) != len(self.enrichment_references):
            raise ValueError("Duplicate enrichment_ref_alias detected in ExternalAnalysisPayload.enrichment_references.")

        ev_by_alias = {ev.evidence_alias: ev for ev in self.evidence}
        if len(ev_by_alias) != len(self.evidence):
            raise ValueError("Duplicate evidence_alias detected in ExternalAnalysisPayload.evidence.")

        kb_ids = {k.knowledge_id for k in self.knowledge_snippets}
        if len(kb_ids) != len(self.knowledge_snippets):
            raise ValueError("Duplicate knowledge_id detected in ExternalAnalysisPayload.knowledge_snippets.")

        tool_names = [t.tool_name for t in self.tool_executions]
        if len(set(tool_names)) != len(tool_names):
            raise ValueError("Duplicate tool_name detected in ExternalAnalysisPayload.tool_executions.")

        # 1. Findings -> Asset, Enrichment, Evidence
        for f in self.findings:
            if f.asset_alias not in asset_by_alias:
                raise ValueError(f"ExternalFindingView {f.finding_alias!r} references unknown asset_alias {f.asset_alias!r}.")
            if len(set(f.enrichment_ref_aliases)) != len(f.enrichment_ref_aliases):
                raise ValueError(f"ExternalFindingView {f.finding_alias!r} contains duplicate enrichment_ref_aliases.")
            if len(set(f.evidence_aliases)) != len(f.evidence_aliases):
                raise ValueError(f"ExternalFindingView {f.finding_alias!r} contains duplicate evidence_aliases.")
            for er in f.enrichment_ref_aliases:
                if er not in eref_by_alias:
                    raise ValueError(f"ExternalFindingView {f.finding_alias!r} references unknown enrichment_ref_alias {er!r}.")
            for eva in f.evidence_aliases:
                if eva not in ev_by_alias:
                    raise ValueError(f"ExternalFindingView {f.finding_alias!r} references unknown evidence_alias {eva!r}.")

        # 2. Evidence -> Asset, Finding & Bidirectional Finding <-> Evidence
        for ev in self.evidence:
            if ev.asset_alias is not None and ev.asset_alias not in asset_by_alias:
                raise ValueError(
                    f"ExternalEvidenceView {ev.evidence_alias!r} references unknown asset_alias {ev.asset_alias!r}."
                )
            if ev.finding_alias is not None:
                if ev.finding_alias not in finding_by_alias:
                    raise ValueError(
                        f"ExternalEvidenceView {ev.evidence_alias!r} references unknown finding_alias {ev.finding_alias!r}."
                    )
                owner_finding = finding_by_alias[ev.finding_alias]
                if ev.asset_alias is not None and owner_finding.asset_alias != ev.asset_alias:
                    raise ValueError(
                        f"ExternalEvidenceView {ev.evidence_alias!r} asset_alias {ev.asset_alias!r} conflicts with "
                        f"finding {ev.finding_alias!r} asset_alias {owner_finding.asset_alias!r}."
                    )
                if ev.evidence_alias not in owner_finding.evidence_aliases:
                    raise ValueError(
                        f"Bidirectional mismatch: ExternalEvidenceView {ev.evidence_alias!r} binds to finding "
                        f"{ev.finding_alias!r}, which does not list it in evidence_aliases."
                    )
                for other_f in self.findings:
                    if other_f.finding_alias != ev.finding_alias and ev.evidence_alias in other_f.evidence_aliases:
                        raise ValueError(
                            f"Single-finding ExternalEvidenceView {ev.evidence_alias!r} belongs to "
                            f"{ev.finding_alias!r} and cannot also be claimed by {other_f.finding_alias!r}."
                        )
            elif ev.asset_alias is not None:
                for f in self.findings:
                    if ev.evidence_alias in f.evidence_aliases and f.asset_alias != ev.asset_alias:
                        raise ValueError(
                            f"Asset-bound ExternalEvidenceView {ev.evidence_alias!r} (asset {ev.asset_alias!r}) "
                            f"cannot be referenced by finding {f.finding_alias!r} on asset {f.asset_alias!r}."
                        )

        # 3. Bidirectional EnrichmentReference <-> Finding & Asset
        for eref in self.enrichment_references:
            if len(set(eref.related_finding_aliases)) != len(eref.related_finding_aliases):
                raise ValueError(f"EnrichmentReference {eref.enrichment_ref_alias!r} has duplicate related_finding_aliases.")
            if len(set(eref.related_asset_aliases)) != len(eref.related_asset_aliases):
                raise ValueError(f"EnrichmentReference {eref.enrichment_ref_alias!r} has duplicate related_asset_aliases.")
            for fa in eref.related_finding_aliases:
                if fa not in finding_by_alias:
                    raise ValueError(
                        f"EnrichmentReference {eref.enrichment_ref_alias!r} references unknown finding_alias {fa!r}."
                    )
                if eref.enrichment_ref_alias not in finding_by_alias[fa].enrichment_ref_aliases:
                    raise ValueError(
                        f"Bidirectional mismatch: EnrichmentReference {eref.enrichment_ref_alias!r} lists "
                        f"finding {fa!r}, which does not reference it."
                    )
            for aa in eref.related_asset_aliases:
                if aa not in asset_by_alias:
                    raise ValueError(
                        f"EnrichmentReference {eref.enrichment_ref_alias!r} references unknown asset_alias {aa!r}."
                    )
            if eref.related_finding_aliases:
                for f in self.findings:
                    if (
                        eref.enrichment_ref_alias in f.enrichment_ref_aliases
                        and f.finding_alias not in eref.related_finding_aliases
                    ):
                        raise ValueError(
                            f"ExternalFindingView {f.finding_alias!r} references EnrichmentReference "
                            f"{eref.enrichment_ref_alias!r}, which is scoped to {eref.related_finding_aliases!r}."
                        )

        # 4. Strict distinction between full_scan statistics vs batch statistics
        if self.computed_statistics.statistics_scope != "full_scan":
            raise ValueError(
                "ExternalAnalysisPayload.computed_statistics MUST have statistics_scope='full_scan' "
                "(use batch_statistics with statistics_scope='batch' for batch-local totals)."
            )
        if self.payload_scope == "full_scan":
            if self.batch_statistics is not None:
                raise ValueError("batch_statistics is forbidden when payload_scope='full_scan'.")
            _validate_statistics_against_findings(
                stats=self.computed_statistics,
                findings=self.findings,
                enrichment_by_alias=eref_by_alias,
                exact_match=True,
            )
        else:
            _validate_statistics_against_findings(
                stats=self.computed_statistics,
                findings=self.findings,
                enrichment_by_alias=eref_by_alias,
                exact_match=False,
            )
            if self.batch_statistics is not None:
                if self.batch_statistics.statistics_scope != "batch":
                    raise ValueError("batch_statistics MUST have statistics_scope='batch'.")
                _validate_statistics_against_findings(
                    stats=self.batch_statistics,
                    findings=self.findings,
                    enrichment_by_alias=eref_by_alias,
                    exact_match=True,
                )
        return self
