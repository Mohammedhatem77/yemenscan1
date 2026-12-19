"""
Versioned Canonical Serialization, Deep Freeze, and Deterministic Fingerprinting (ISAE v2.1 Section 9 & 15.2).

Important cryptographic distinction (v2.1 Section 14.2):
- SHA-256 provides deterministic content addressing and accidental-change detection.
- SHA-256 is NOT encryption, NOT a digital signature, and NOT a standalone authentication,
  authorization, or database concurrency control mechanism.

Canonicalization rules (`CANONICAL_SERIALIZATION_VERSION = "1.0.0"`):
- Dict / Mapping keys are sorted lexicographically by Unicode code point (UTF-8).
- Semantically unordered sets (`set`, `frozenset`) are sorted deterministically by their canonical JSON representation.
- Functionally ordered sequences (`list`, `tuple`) preserve their order (never randomly reordered).
- Strings are Unicode NFC-normalized and serialized with `ensure_ascii=False` (preserving Arabic/UTF-8).
- Datetimes MUST be timezone-aware and are normalized to UTC ISO-8601 ending in 'Z'.
  Naive datetimes are rejected with `CanonicalSerializationError` to prevent timezone drift.
- UUIDs are normalized to lowercase hyphenated strings; Enums serialize to `.value`.
- `bool` is handled strictly before `int`; floats reject `NaN` and `Infinity` (`allow_nan=False`),
  and `-0.0` is normalized to `0.0`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import unicodedata
from collections.abc import Mapping
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Optional, Sequence
from uuid import UUID

from pydantic import BaseModel

from core.ai_analysis.contracts.base import strict_json_loads
from core.ai_analysis.contracts.claims import SecurityClaim
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    InternalAssetRecord,
    InternalFindingRecord,
    ModelFingerprintParams,
    ToolExecutionSummary,
    VersionManifest,
)
from core.ai_analysis.contracts.lifecycle import AnalysisOutput, CoverageDetails
from core.ai_analysis.contracts.provenance import (
    DataLimitationRecord,
    EnrichmentReference,
    KnowledgeReference,
)
from core.ai_analysis.contracts.validation import ValidationReport
from core.ai_analysis.enums import DataAvailabilityState
from core.ai_analysis.exceptions import CanonicalSerializationError

# Version 1.1.0 (Phase 3 Closure -> Phase 4 baseline):
# - Rejects duplicate JSON keys and Unicode NFC key collisions (no silent overwrite).
# - Includes explicit `sanitized_excerpt_sha256` alongside raw `integrity_hash` in `input_fingerprint`.
CANONICAL_SERIALIZATION_VERSION: str = "1.1.0"


def sha256_raw_bytes(data: bytes) -> str:
    """Computes raw SHA-256 hex digest WITHOUT any Unicode or JSON normalization (for raw evidence)."""
    if not isinstance(data, (bytes, bytearray)):
        raise CanonicalSerializationError(f"sha256_raw_bytes requires bytes, got {type(data).__name__}.")
    return hashlib.sha256(data).hexdigest()


def sha256_raw_text_utf8(text: str) -> str:
    """Computes SHA-256 hex digest over exact UTF-8 bytes WITHOUT applying Unicode NFC normalization."""
    if not isinstance(text, str):
        raise CanonicalSerializationError(f"sha256_raw_text_utf8 requires str, got {type(text).__name__}.")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def deep_freeze(obj: Any) -> Any:
    """
    Recursively converts mutable Python containers into immutable equivalents
    (`dict` -> `MappingProxyType`, `list` -> `tuple`, `set` -> `frozenset`)
    after defensive copying so mutating original inputs cannot affect frozen views.
    """
    if isinstance(obj, Mapping):
        frozen_dict = {k: deep_freeze(v) for k, v in obj.items()}
        return MappingProxyType(frozen_dict)
    if isinstance(obj, list):
        return tuple(deep_freeze(item) for item in obj)
    if isinstance(obj, tuple):
        return tuple(deep_freeze(item) for item in obj)
    if isinstance(obj, set):
        return frozenset(deep_freeze(item) for item in obj)
    if isinstance(obj, frozenset):
        return frozenset(deep_freeze(item) for item in obj)
    if isinstance(obj, BaseModel):
        # StrictImmutableModel instances are already frozen with tuple fields
        return obj
    return copy.deepcopy(obj)


def _normalize_datetime_utc(dt: datetime) -> str:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise CanonicalSerializationError(
            "Naive datetime without timezone info is forbidden in canonical serialization; use timezone-aware UTC datetimes."
        )
    utc_dt = dt.astimezone(timezone.utc)
    if utc_dt.microsecond == 0:
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonicalize_value(value: Any) -> Any:
    """Recursively transforms Python/Pydantic objects into canonical JSON-compatible structures."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise CanonicalSerializationError(
                f"Non-finite float value ({value!r}) is forbidden in canonical serialization."
            )
        # Normalize -0.0 to 0.0 for deterministic hashing
        return 0.0 if value == 0.0 else value
    if isinstance(value, Enum):
        return canonicalize_value(value.value)
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, UUID):
        return str(value).lower()
    if isinstance(value, datetime):
        return _normalize_datetime_utc(value)
    if isinstance(value, BaseModel):
        # Dump in python mode so datetime/Enum/UUID/nested models go through our exact rules
        return canonicalize_value(value.model_dump(mode="python"))
    if isinstance(value, Mapping):
        normalized_items = []
        seen_norm_keys: dict[str, str] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalSerializationError(
                    f"Canonical JSON requires string mapping keys, got {type(k).__name__}."
                )
            norm_key = unicodedata.normalize("NFC", k)
            if norm_key in seen_norm_keys:
                raise CanonicalSerializationError(
                    f"Mapping keys {seen_norm_keys[norm_key]!r} and {k!r} collide after Unicode NFC normalization."
                )
            seen_norm_keys[norm_key] = k
            normalized_items.append((norm_key, canonicalize_value(v)))
        normalized_items.sort(key=lambda kv: kv[0])
        return {k: v for k, v in normalized_items}
    if isinstance(value, (set, frozenset)):
        # Semantically unordered sets are canonically sorted by their canonical JSON form
        canon_elements = [canonicalize_value(item) for item in value]
        canon_elements.sort(
            key=lambda elem: json.dumps(elem, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        )
        return canon_elements
    if isinstance(value, (list, tuple)):
        # Functionally ordered sequences preserve their order
        return [canonicalize_value(item) for item in value]

    raise CanonicalSerializationError(
        f"Unsupported type for canonical serialization: {type(value).__name__}."
    )


def canonical_dumps(value: Any) -> str:
    """Serializes a value to deterministic UTF-8 canonical JSON (sorted keys, compact separators, no NaN/Inf)."""
    canonical_obj = canonicalize_value(value)
    try:
        return json.dumps(
            canonical_obj,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CanonicalSerializationError(f"Failed to serialize canonical JSON: {exc}") from exc


def sha256_canonical(value: Any) -> str:
    """
    Computes lowercase 64-char hex SHA-256 digest over canonical JSON representation.
    Provides deterministic content addressing and integrity detection (NOT encryption or signing).
    """
    payload_bytes = canonical_dumps(value).encode("utf-8")
    return hashlib.sha256(payload_bytes).hexdigest()


def compute_input_fingerprint(
    *,
    scan_id: str,
    scan_mode: str,
    scan_status: str,
    target_domain_real: str,
    waf_present: Optional[bool],
    waf_provider: Optional[str],
    waf_bypassed: Optional[bool],
    origin_ip_availability: DataAvailabilityState,
    assets: Sequence[InternalAssetRecord],
    findings: Sequence[InternalFindingRecord],
    evidence_records: Sequence[EvidenceRecord],
    enrichment_references: Sequence[EnrichmentReference],
    computed_statistics: ComputedStatistics,
    tool_executions: Sequence[ToolExecutionSummary],
    knowledge_references: Sequence[KnowledgeReference],
    data_limitations: Sequence[DataLimitationRecord],
    versions: VersionManifest,
    model_params: Optional[ModelFingerprintParams] = None,
) -> str:
    """
    Computes deterministic SHA-256 `input_fingerprint` over analytically meaningful inputs ONLY:
    - Includes scan scope, assets, findings, evidence (with integrity_hash), enrichment references,
      computed statistics, tool executions, knowledge references, data limitations, VersionManifest
      (contract, PKB, SKB, policy, prompt, privacy, redaction versions), and optional ModelFingerprintParams.
    - Explicitly EXCLUDES transient non-analytical fields (`analysis_id`, `request_id`,
      `requested_at`, `created_at`, `started_at`, `completed_at`, `celery_task_id`) and ALL secrets/API keys.
    - Semantically unordered collections (assets, findings, evidence, enrichment refs, tools, KB refs,
      limitations) are deterministically sorted by stable identifier before hashing.
    """
    sorted_assets = sorted(assets, key=lambda a: a.asset_id)
    sorted_findings = sorted(findings, key=lambda f: f.finding_id)
    sorted_evidence = sorted(evidence_records, key=lambda e: (e.evidence_id, e.integrity_hash))
    sorted_enrichment = sorted(enrichment_references, key=lambda r: r.enrichment_ref_alias)
    sorted_tools = sorted(tool_executions, key=lambda t: t.tool_name)
    sorted_kb = sorted(knowledge_references, key=lambda k: (k.knowledge_id, k.integrity_hash))
    sorted_limitations = sorted(
        data_limitations,
        key=lambda d: (d.limitation_code, d.affected_scope, d.availability_state.value),
    )

    canonical_payload = {
        "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
        "scan_id": scan_id,
        "scan_mode": scan_mode,
        "scan_status": scan_status,
        "target_domain_real": target_domain_real,
        "waf_present": waf_present,
        "waf_provider": waf_provider,
        "waf_bypassed": waf_bypassed,
        "origin_ip_availability": origin_ip_availability,
        "assets": [a.model_dump(mode="python") for a in sorted_assets],
        "findings": [f.model_dump(mode="python") for f in sorted_findings],
        "evidence_records": [
            {
                "evidence_id": e.evidence_id,
                "evidence_alias": e.evidence_alias,
                "finding_id": e.finding_id,
                "asset_id": e.asset_id,
                "evidence_source": e.evidence_source,
                "evidence_type": e.evidence_type,
                "representation_type": e.representation_type,
                "integrity_hash": e.integrity_hash,
                "sanitized_excerpt_sha256": (
                    e.sanitized_excerpt_hash
                    if e.sanitized_excerpt_hash is not None
                    else sha256_raw_text_utf8(e.sanitized_pseudonymized_excerpt)
                ),
                "sensitivity_class": e.sensitivity_class,
                "excerpt_truncated": e.excerpt_truncated,
            }
            for e in sorted_evidence
        ],
        "enrichment_references": [r.model_dump(mode="python") for r in sorted_enrichment],
        "computed_statistics": computed_statistics.model_dump(mode="python"),
        "tool_executions": [t.model_dump(mode="python") for t in sorted_tools],
        "knowledge_references": [
            {
                "knowledge_id": k.knowledge_id,
                "knowledge_type": k.knowledge_type,
                "source_version": k.source_version,
                "integrity_hash": k.integrity_hash,
                "review_status": k.review_status,
            }
            for k in sorted_kb
        ],
        "data_limitations": [d.model_dump(mode="python") for d in sorted_limitations],
        "versions": versions.model_dump(mode="python"),
        "model_params": model_params.model_dump(mode="python") if model_params is not None else None,
    }
    return sha256_canonical(canonical_payload)


def compute_input_fingerprint_from_model(
    analysis_input: AnalysisInput,
    versions: VersionManifest,
    model_params: Optional[ModelFingerprintParams] = None,
) -> str:
    """Convenience wrapper computing `input_fingerprint` directly from an `AnalysisInput` contract."""
    return compute_input_fingerprint(
        scan_id=analysis_input.scan_id,
        scan_mode=analysis_input.scan_mode,
        scan_status=analysis_input.scan_status,
        target_domain_real=analysis_input.target_domain_real,
        waf_present=analysis_input.waf_present,
        waf_provider=analysis_input.waf_provider,
        waf_bypassed=analysis_input.waf_bypassed,
        origin_ip_availability=analysis_input.origin_ip_availability,
        assets=analysis_input.assets,
        findings=analysis_input.findings,
        evidence_records=analysis_input.evidence_records,
        enrichment_references=analysis_input.enrichment_references,
        computed_statistics=analysis_input.computed_statistics,
        tool_executions=analysis_input.tool_executions,
        knowledge_references=analysis_input.knowledge_references,
        data_limitations=analysis_input.data_limitations,
        versions=versions,
        model_params=model_params,
    )


def compute_execution_identity_hash(
    *,
    scan_id: str,
    input_fingerprint: str,
    versions: VersionManifest,
    model_params: ModelFingerprintParams,
    owner_id: Optional[int] = None,
) -> str:
    """
    Computes the execution/checkpoint reuse identity hash separating data input identity
    from model/version execution context (v2.1 Section 13.4).
    Supports optional `owner_id` binding so tenant-scoped checkpoint reuse keys never collide
    across users; NEVER serves as a substitute for AccessContext authorization and NEVER accepts secrets.
    """
    if owner_id is not None and (isinstance(owner_id, bool) or not isinstance(owner_id, int) or owner_id <= 0):
        raise CanonicalSerializationError("owner_id must be a positive integer when provided.")
    payload = {
        "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
        "scan_id": scan_id,
        "input_fingerprint": input_fingerprint,
        "versions": versions.model_dump(mode="python"),
        "model_params": model_params.model_dump(mode="python"),
    }
    if owner_id is not None:
        payload["owner_id"] = owner_id
    return sha256_canonical(payload)


def compute_output_content_hash(
    *,
    input_fingerprint: str,
    versions: VersionManifest,
    claims: Sequence[SecurityClaim],
    uncertainties_summary: Sequence[str],
    missing_information: Sequence[str],
    analysis_limitations: Sequence[str],
    validation_report: ValidationReport,
    coverage_details: CoverageDetails,
) -> str:
    """
    Pure, non-circular computation of SHA-256 `content_hash` over finalized analytical content
    (EXCLUDES `execution_metadata.content_hash`, timestamps, and transient IDs so there is
    zero circular dependency during ExecutionMetadata / AnalysisOutput construction).
    """
    payload = {
        "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
        "contract_version": versions.contract_version,
        "input_fingerprint": input_fingerprint,
        "versions": versions.model_dump(mode="python"),
        "claims": [c.model_dump(mode="python") for c in claims],
        "uncertainties_summary": list(uncertainties_summary),
        "missing_information": list(missing_information),
        "analysis_limitations": list(analysis_limitations),
        "validation_report": validation_report.model_dump(mode="python"),
        "coverage_details": coverage_details.model_dump(mode="python"),
    }
    return sha256_canonical(payload)


def compute_content_hash(analysis_output: AnalysisOutput) -> str:
    """
    Computes deterministic SHA-256 `content_hash` over finalized AnalysisOutput analytical content
    (matching v2.1 Section 15.2) without circular dependence on `execution_metadata.content_hash`.
    """
    return compute_output_content_hash(
        input_fingerprint=analysis_output.execution_metadata.input_fingerprint,
        versions=analysis_output.execution_metadata.versions,
        claims=analysis_output.claims,
        uncertainties_summary=analysis_output.uncertainties_summary,
        missing_information=analysis_output.missing_information,
        analysis_limitations=analysis_output.analysis_limitations,
        validation_report=analysis_output.validation_report,
        coverage_details=analysis_output.coverage_details,
    )
