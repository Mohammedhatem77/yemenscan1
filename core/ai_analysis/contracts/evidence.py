"""
Evidence Contracts for ISAE v2.1:
- EvidenceRecord (INTERNAL ONLY — contains original_data_location, raw_excerpt_encrypted_ref, integrity_hash)
- ExternalEvidenceView (ALLOWLISTED OUTBOUND VIEW — ephemeral aliases and sanitized excerpt ONLY)
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import ClassVar, Optional

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.enums import (
    EvidenceRepresentationType,
    InformationTrustCategory,
    SensitivityClass,
)


class EvidenceRecord(StrictImmutableModel):
    """
    Contract 6 (v2.1 Section 8.3): INTERNAL ONLY evidence record.
    Holds `original_data_location`, `raw_excerpt_encrypted_ref`, and `integrity_hash`.
    NEVER transmitted raw externally.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    evidence_id: str = Field(..., min_length=2, max_length=128)
    evidence_alias: str = Field(..., pattern=r"^EV_\d{4,}$", max_length=32)
    scan_id: str = Field(..., min_length=2, max_length=128)
    finding_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    asset_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    evidence_source: str = Field(..., min_length=1, max_length=128)
    evidence_type: str = Field(..., min_length=1, max_length=128)
    representation_type: EvidenceRepresentationType = EvidenceRepresentationType.EXCERPT
    original_data_location: str = Field(..., min_length=1, max_length=1024)
    raw_excerpt_encrypted_ref: str = Field(..., min_length=1, max_length=512)
    sanitized_pseudonymized_excerpt: str = Field(..., max_length=2000)
    collection_timestamp: datetime
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    sanitized_excerpt_hash: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    source_reference_id: Optional[str] = Field(default=None, max_length=128)
    sensitivity_class: SensitivityClass
    redaction_applied: bool
    pseudonymization_applied: bool
    excerpt_truncated: bool = False

    @field_validator("redaction_applied", "pseudonymization_applied", "excerpt_truncated", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator(
        "evidence_id",
        "scan_id",
        "evidence_source",
        "evidence_type",
        "original_data_location",
        "raw_excerpt_encrypted_ref",
    )
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "evidence field")

    @model_validator(mode="after")
    def _check_representation_consistency(self) -> "EvidenceRecord":
        if self.representation_type == EvidenceRepresentationType.TRUNCATED_EXCERPT and not self.excerpt_truncated:
            raise ValueError("excerpt_truncated must be True when representation_type is TRUNCATED_EXCERPT.")
        if self.representation_type == EvidenceRepresentationType.UNAVAILABLE and self.sanitized_pseudonymized_excerpt.strip():
            raise ValueError("sanitized_pseudonymized_excerpt must be empty when representation_type is UNAVAILABLE.")
        if self.sanitized_excerpt_hash is not None:
            actual_excerpt_hash = hashlib.sha256(
                self.sanitized_pseudonymized_excerpt.encode("utf-8")
            ).hexdigest()
            if self.sanitized_excerpt_hash != actual_excerpt_hash:
                raise ValueError(
                    "sanitized_excerpt_hash does not match SHA-256 of sanitized_pseudonymized_excerpt "
                    "(note: integrity_hash is strictly reserved for raw evidence, not the sanitized excerpt)."
                )
        return self


class ExternalEvidenceView(StrictImmutableModel):
    """
    Allowlisted outbound view of an evidence record.
    Contains ZERO permanent IDs, ZERO raw integrity hashes, and ZERO internal file paths.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.OBSERVED_FACT

    evidence_alias: str = Field(..., pattern=r"^EV_\d{4,}$", max_length=32)
    finding_alias: Optional[str] = Field(default=None, pattern=r"^F_\d{4,}$", max_length=32)
    asset_alias: Optional[str] = Field(default=None, pattern=r"^A_\d{4,}$", max_length=32)
    evidence_source: str = Field(..., min_length=1, max_length=128)
    evidence_type: str = Field(..., min_length=1, max_length=128)
    sanitized_pseudonymized_excerpt: str = Field(..., max_length=2000)
    excerpt_truncated: bool = False

    @field_validator("excerpt_truncated", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @field_validator("evidence_source", "evidence_type")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "external evidence field")
