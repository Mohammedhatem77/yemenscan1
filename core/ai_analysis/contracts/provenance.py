"""
Provenance Contracts for ISAE v2.1:
- ReferenceQualityFlags
- CVSSAssessmentRecord (supports multiple CVSS versions/sources without merging conflicts)
- EnrichmentReference (ENRICHED_FACT)
- KnowledgeReference (KNOWLEDGE_FACT — 13 required governance fields)
- ExternalKnowledgeSnippet (allowlisted outbound KB view)
- DataLimitationRecord (explicit missing/not-collected disclosure)

Notice:
- Official references do NOT automatically confirm target exploitability.
- These contracts hold read-only provenance metadata only; they never fetch or generate enrichment data.
"""

from __future__ import annotations

from datetime import datetime
from typing import ClassVar, Literal, Optional, Tuple
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_bool_or_non_finite_float,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.enums import (
    DataAvailabilityState,
    EnrichmentVerificationStatus,
    InformationTrustCategory,
)


def _validate_official_http_url(url: str) -> str:
    cleaned = require_non_blank_str(url, "url").strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Official reference URL must use http:// or https:// with a valid host: {url!r}")
    return cleaned


class ReferenceQualityFlags(StrictImmutableModel):
    """Independent quality indicators — strictly separated from DataAvailabilityState."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.ENRICHED_FACT

    is_stale: bool = False
    has_internal_conflict: bool = False
    has_source_divergence: bool = False
    is_disputed: bool = False

    @field_validator("is_stale", "has_internal_conflict", "has_source_divergence", "is_disputed", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)


class CVSSAssessmentRecord(StrictImmutableModel):
    """
    Represents a single published CVSS assessment from a specific authority/version
    so multiple CVSS records (e.g. NVD Primary v3.1 vs CNA v4.0) are preserved independently
    without merging conflicting scores.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.ENRICHED_FACT

    version: Literal["2.0", "3.0", "3.1", "4.0"]
    score: float = Field(..., ge=0.0, le=10.0)
    severity: Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    vector: str = Field(..., min_length=5, max_length=256)
    source: str = Field(..., min_length=1, max_length=200)
    source_type: Optional[str] = Field(default=None, max_length=64)
    reference_url: Optional[str] = Field(default=None, max_length=2048)
    last_modified: Optional[datetime] = None
    is_stale: bool = False

    @field_validator("score", mode="before")
    @classmethod
    def _strict_score(cls, v):
        return reject_bool_or_non_finite_float(v)

    @field_validator("is_stale", mode="before")
    @classmethod
    def _strict_stale(cls, v):
        return reject_non_bool(v)

    @field_validator("vector", "source")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "cvss field")

    @field_validator("reference_url")
    @classmethod
    def _valid_url(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return _validate_official_http_url(v)


class EnrichmentReference(StrictImmutableModel):
    """
    Contract 8 (v2.1 Section 8.3): Authoritative security enrichment provenance record.
    - Preserves official CVE, CWE, CVSS (primary + optional multi-source `cvss_assessments`),
      EPSS, CISA KEV, and OWASP classifications alongside verification status and quality flags.
    - Missing values remain None with explicit `*_status` (never converted to 0 or guessed labels).
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.ENRICHED_FACT

    enrichment_ref_alias: str = Field(..., pattern=r"^EREF_\d{4,}$", max_length=32)
    cve_id: Optional[str] = Field(default=None, pattern=r"^CVE-\d{4}-\d{4,7}$")
    cve_status: EnrichmentVerificationStatus
    cwe_ids: Tuple[str, ...] = ()
    cwe_name: Optional[str] = Field(default=None, max_length=256)
    cwe_status: EnrichmentVerificationStatus
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: Optional[str] = Field(default=None, max_length=256)
    cvss_version: Optional[Literal["2.0", "3.0", "3.1", "4.0"]] = None
    cvss_severity: Optional[Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]] = None
    cvss_source: Optional[str] = Field(default=None, max_length=200)
    cvss_source_type: Optional[str] = Field(default=None, max_length=64)
    cvss_status: EnrichmentVerificationStatus
    cvss_assessments: Tuple[CVSSAssessmentRecord, ...] = ()
    epss_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    epss_percentile: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    epss_date: Optional[str] = Field(default=None, max_length=32)
    epss_status: EnrichmentVerificationStatus
    is_cisa_kev: Optional[bool] = None
    kev_status: EnrichmentVerificationStatus
    cisa_ransomware_use: Optional[str] = Field(default=None, max_length=128)
    owasp_2025_categories: Tuple[str, ...] = ()
    owasp_2021_categories: Tuple[str, ...] = ()
    owasp_api_2023_categories: Tuple[str, ...] = ()
    owasp_status: EnrichmentVerificationStatus
    enrichment_status: EnrichmentVerificationStatus
    enrichment_source: Optional[str] = Field(default=None, max_length=200)
    enrichment_version: Optional[str] = Field(default=None, max_length=120)
    quality_flags: ReferenceQualityFlags
    official_source_urls: Tuple[str, ...] = ()
    availability_state: DataAvailabilityState = DataAvailabilityState.AVAILABLE
    retrieved_at: Optional[datetime] = None
    applicability_scope: Tuple[str, ...] = ()
    limitations: Tuple[str, ...] = ()
    related_finding_aliases: Tuple[str, ...] = ()
    related_asset_aliases: Tuple[str, ...] = ()

    @field_validator("cvss_score", "epss_score", "epss_percentile", mode="before")
    @classmethod
    def _strict_floats(cls, v):
        return reject_bool_or_non_finite_float(v)

    @field_validator("is_cisa_kev", mode="before")
    @classmethod
    def _strict_kev_bool(cls, v):
        return reject_non_bool(v)

    @field_validator("cwe_ids")
    @classmethod
    def _validate_cwes(cls, values: Tuple[str, ...]) -> Tuple[str, ...]:
        import re

        for cwe in values:
            if not isinstance(cwe, str) or not re.match(r"^CWE-\d{1,5}$", cwe):
                raise ValueError(f"Invalid CWE identifier: {cwe!r}")
        return values

    @field_validator("official_source_urls")
    @classmethod
    def _validate_urls(cls, urls: Tuple[str, ...]) -> Tuple[str, ...]:
        return tuple(_validate_official_http_url(u) for u in urls)

    @model_validator(mode="after")
    def _validate_reference_consistency(self) -> "EnrichmentReference":
        # If cvss_score is present, cvss_version and cvss_severity must accompany it
        if self.cvss_score is not None and (self.cvss_version is None or self.cvss_severity is None):
            raise ValueError("When cvss_score is provided, cvss_version and cvss_severity must also be set.")
        # Prevent marking VERIFIED status while omitting required score/value where applicable
        if self.cve_status == EnrichmentVerificationStatus.VERIFIED and self.cve_id is None:
            raise ValueError("cve_status cannot be VERIFIED when cve_id is None.")
        return self


class KnowledgeReference(StrictImmutableModel):
    """
    Contract 7 (v2.1 Section 8.3 & 9.2): Governed PKB/SKB reference with all 13 required fields.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.KNOWLEDGE_FACT

    knowledge_id: str = Field(..., pattern=r"^(PKB|SKB)-[A-Z0-9][A-Z0-9_-]{1,63}$")
    knowledge_type: Literal["project_kb", "security_kb"]
    title: str = Field(..., min_length=3, max_length=300)
    content: str = Field(..., min_length=5, max_length=4000)
    source_name: str = Field(..., min_length=2, max_length=200)
    source_url: str = Field(..., min_length=8, max_length=2048)
    source_version: str = Field(..., min_length=1, max_length=100)
    retrieved_at: datetime
    reviewed_at: datetime
    applicability: Tuple[str, ...] = Field(..., min_length=1)
    limitations: Tuple[str, ...] = ()
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    review_status: Literal["approved", "draft", "deprecated"]

    @field_validator("title", "content", "source_name", "source_version")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "knowledge field")

    @field_validator("source_url")
    @classmethod
    def _valid_source_url(cls, v: str) -> str:
        return _validate_official_http_url(v)

    @model_validator(mode="after")
    def _validate_prefix_matches_type(self) -> "KnowledgeReference":
        if self.knowledge_type == "project_kb" and not self.knowledge_id.startswith("PKB-"):
            raise ValueError("project_kb knowledge_id must start with 'PKB-'.")
        if self.knowledge_type == "security_kb" and not self.knowledge_id.startswith("SKB-"):
            raise ValueError("security_kb knowledge_id must start with 'SKB-'.")
        return self


class ExternalKnowledgeSnippet(StrictImmutableModel):
    """Allowlisted outbound view of retrieved PKB/SKB knowledge (no internal hashes/paths)."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.KNOWLEDGE_FACT

    knowledge_id: str = Field(..., pattern=r"^(PKB|SKB)-[A-Z0-9][A-Z0-9_-]{1,63}$")
    knowledge_type: Literal["project_kb", "security_kb"]
    title: str = Field(..., min_length=3, max_length=300)
    content: str = Field(..., min_length=5, max_length=4000)
    source_name: str = Field(..., min_length=2, max_length=200)
    source_version: str = Field(..., min_length=1, max_length=100)
    limitations: Tuple[str, ...] = ()

    @field_validator("title", "content", "source_name", "source_version")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "knowledge snippet field")


class DataLimitationRecord(StrictImmutableModel):
    """Explicit disclosure of unavailable, unknown, not-applicable, or not-collected data."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    limitation_code: str = Field(..., min_length=2, max_length=120)
    availability_state: DataAvailabilityState
    affected_scope: str = Field(..., min_length=1, max_length=200)
    detail: str = Field(..., min_length=3, max_length=1000)

    @field_validator("limitation_code", "affected_scope", "detail")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "data limitation field")
