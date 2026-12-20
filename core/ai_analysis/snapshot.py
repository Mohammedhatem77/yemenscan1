"""
Deep Immutable Input Snapshot for YemScan ISAE (Phase 3 — Section 8).

Why `frozen=True` alone is insufficient:
- Pydantic's `frozen=True` blocks direct attribute reassignment, but nested mutable containers
  (lists, dicts, sets) or shared source references could still be mutated outside the model.

DeepImmutableSnapshot guarantees:
1. Defensive deep copy + full Pydantic re-validation of `AnalysisInput` (preventing bypass via
   `model_construct` or mutating source dicts/lists after creation).
2. All nested sequences are immutable `Tuple[...]` and all internal lookup maps are wrapped in
   read-only `types.MappingProxyType`.
3. Direct attribute reassignment/deletion on `DeepImmutableSnapshot` raises `DeepImmutabilityError`.
4. Stores canonical JSON + SHA-256 `snapshot_hash` for integrity verification (`verify_integrity()`)
   and lossless validated round-trip serialization (`to_canonical_json()` / `from_canonical_json()`).
5. Explicitly carries `sensitivity_class = SensitivityClass.SENSITIVE_TARGET` because internal
   snapshots contain real target domains, URLs, and owner identifiers (encryption at rest is Phase 4/11).
"""

from __future__ import annotations

import copy
import json
from types import MappingProxyType
from typing import Any, Mapping

from pydantic import ValidationError

from core.ai_analysis.contracts.base import strict_json_loads
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    InternalAssetRecord,
    InternalFindingRecord,
)
from core.ai_analysis.contracts.provenance import EnrichmentReference
from core.ai_analysis.enums import SensitivityClass
from core.ai_analysis.exceptions import (
    CanonicalSerializationError,
    ContractViolationError,
    DeepImmutabilityError,
)
from core.ai_analysis.serialization import (
    CANONICAL_SERIALIZATION_VERSION,
    canonical_dumps,
    sha256_canonical,
)

# Version 1.1.0: aligned with CANONICAL_SERIALIZATION_VERSION 1.1.0 and strict_json_loads read boundary.
SNAPSHOT_FORMAT_VERSION: str = "1.1.0"


class DeepImmutableSnapshot:
    """
    Deeply immutable, integrity-checked wrapper around an internal `AnalysisInput`.
    Internal sensitive artifact — NEVER transmitted externally.
    """

    __slots__ = (
        "_snapshot_version",
        "_serialization_version",
        "_sensitivity_class",
        "_analysis_input",
        "_canonical_json",
        "_snapshot_hash",
        "_assets_by_id",
        "_assets_by_alias",
        "_findings_by_id",
        "_findings_by_alias",
        "_evidence_by_id",
        "_evidence_by_alias",
        "_enrichment_by_alias",
        "_locked",
    )

    def __init__(
        self,
        analysis_input: AnalysisInput,
        *,
        snapshot_version: str = SNAPSHOT_FORMAT_VERSION,
    ) -> None:
        if not isinstance(analysis_input, AnalysisInput):
            raise ContractViolationError(
                f"DeepImmutableSnapshot requires an AnalysisInput instance, got {type(analysis_input).__name__}."
            )
        if not isinstance(snapshot_version, str) or not snapshot_version.strip():
            raise ContractViolationError("snapshot_version must be a non-empty string.")

        # Defensive deep copy + full Pydantic validation (blocks model_construct bypass & shared refs)
        try:
            raw_copy = copy.deepcopy(analysis_input.model_dump(mode="python"))
            validated_input = AnalysisInput.model_validate(raw_copy)
        except (ValidationError, TypeError, AttributeError, ValueError) as exc:
            raise ContractViolationError(f"Invalid AnalysisInput for snapshot creation: {exc}") from exc

        envelope = {
            "snapshot_version": snapshot_version,
            "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
            "sensitivity_class": SensitivityClass.SENSITIVE_TARGET.value,
            "analysis_input": validated_input.model_dump(mode="python"),
        }
        canonical_str = canonical_dumps(envelope)
        snap_hash = sha256_canonical(envelope)

        object.__setattr__(self, "_snapshot_version", snapshot_version)
        object.__setattr__(self, "_serialization_version", CANONICAL_SERIALIZATION_VERSION)
        object.__setattr__(self, "_sensitivity_class", SensitivityClass.SENSITIVE_TARGET)
        object.__setattr__(self, "_analysis_input", validated_input)
        object.__setattr__(self, "_canonical_json", canonical_str)
        object.__setattr__(self, "_snapshot_hash", snap_hash)
        object.__setattr__(
            self,
            "_assets_by_id",
            MappingProxyType({a.asset_id: a for a in validated_input.assets}),
        )
        object.__setattr__(
            self,
            "_assets_by_alias",
            MappingProxyType({a.asset_alias: a for a in validated_input.assets}),
        )
        object.__setattr__(
            self,
            "_findings_by_id",
            MappingProxyType({f.finding_id: f for f in validated_input.findings}),
        )
        object.__setattr__(
            self,
            "_findings_by_alias",
            MappingProxyType({f.finding_alias: f for f in validated_input.findings}),
        )
        object.__setattr__(
            self,
            "_evidence_by_id",
            MappingProxyType({e.evidence_id: e for e in validated_input.evidence_records}),
        )
        object.__setattr__(
            self,
            "_evidence_by_alias",
            MappingProxyType({e.evidence_alias: e for e in validated_input.evidence_records}),
        )
        object.__setattr__(
            self,
            "_enrichment_by_alias",
            MappingProxyType({r.enrichment_ref_alias: r for r in validated_input.enrichment_references}),
        )
        object.__setattr__(self, "_locked", True)

    def __setattr__(self, name: str, value: Any) -> None:
        raise DeepImmutabilityError(
            f"DeepImmutableSnapshot is strictly immutable; cannot assign attribute {name!r}."
        )

    def __delattr__(self, name: str) -> None:
        raise DeepImmutabilityError(
            f"DeepImmutableSnapshot is strictly immutable; cannot delete attribute {name!r}."
        )

    @classmethod
    def create(
        cls,
        analysis_input: AnalysisInput,
        *,
        snapshot_version: str = SNAPSHOT_FORMAT_VERSION,
    ) -> "DeepImmutableSnapshot":
        """Factory creating a verified, deeply immutable snapshot from an `AnalysisInput`."""
        return cls(analysis_input, snapshot_version=snapshot_version)

    @property
    def snapshot_version(self) -> str:
        return self._snapshot_version

    @property
    def serialization_version(self) -> str:
        return self._serialization_version

    @property
    def sensitivity_class(self) -> SensitivityClass:
        return self._sensitivity_class

    @property
    def analysis_input(self) -> AnalysisInput:
        return self._analysis_input

    @property
    def snapshot_hash(self) -> str:
        return self._snapshot_hash

    @property
    def input_fingerprint(self) -> str:
        return self._analysis_input.input_fingerprint

    @property
    def assets_by_id(self) -> Mapping[str, InternalAssetRecord]:
        return self._assets_by_id

    @property
    def assets_by_alias(self) -> Mapping[str, InternalAssetRecord]:
        return self._assets_by_alias

    @property
    def findings_by_id(self) -> Mapping[str, InternalFindingRecord]:
        return self._findings_by_id

    @property
    def findings_by_alias(self) -> Mapping[str, InternalFindingRecord]:
        return self._findings_by_alias

    @property
    def evidence_by_id(self) -> Mapping[str, EvidenceRecord]:
        return self._evidence_by_id

    @property
    def evidence_by_alias(self) -> Mapping[str, EvidenceRecord]:
        return self._evidence_by_alias

    @property
    def enrichment_by_alias(self) -> Mapping[str, EnrichmentReference]:
        return self._enrichment_by_alias

    def verify_integrity(self) -> bool:
        """Re-computes SHA-256 over current in-memory canonical representation and compares to stored hash."""
        current_envelope = {
            "snapshot_version": self._snapshot_version,
            "canonical_serialization_version": self._serialization_version,
            "sensitivity_class": self._sensitivity_class.value,
            "analysis_input": self._analysis_input.model_dump(mode="python"),
        }
        return sha256_canonical(current_envelope) == self._snapshot_hash

    def to_canonical_json(self) -> str:
        """Serializes the snapshot envelope with its version and SHA-256 integrity hash."""
        wrapped = {
            "snapshot_version": self._snapshot_version,
            "canonical_serialization_version": self._serialization_version,
            "sensitivity_class": self._sensitivity_class.value,
            "snapshot_hash": self._snapshot_hash,
            "analysis_input": self._analysis_input.model_dump(mode="python"),
        }
        return canonical_dumps(wrapped)

    @classmethod
    def from_canonical_json(cls, payload: str) -> "DeepImmutableSnapshot":
        """
        Restores a `DeepImmutableSnapshot` from canonical JSON with full Pydantic re-validation
        and SHA-256 integrity verification. Never bypasses validation.
        """
        if not isinstance(payload, str) or not payload.strip():
            raise ContractViolationError("Serialized snapshot payload must be a non-empty JSON string.")
        try:
            parsed = strict_json_loads(payload)
        except CanonicalSerializationError as exc:
            raise ContractViolationError(f"Invalid or ambiguous snapshot JSON: {exc}") from exc

        if not isinstance(parsed, dict):
            raise ContractViolationError("Serialized snapshot must decode to a JSON object.")

        expected_keys = {
            "snapshot_version",
            "canonical_serialization_version",
            "sensitivity_class",
            "snapshot_hash",
            "analysis_input",
        }
        unknown_keys = set(parsed.keys()) - expected_keys
        if unknown_keys:
            raise ContractViolationError(f"Unknown keys in serialized snapshot envelope: {sorted(unknown_keys)}")

        missing_keys = expected_keys - set(parsed.keys())
        if missing_keys:
            raise ContractViolationError(f"Missing keys in serialized snapshot envelope: {sorted(missing_keys)}")

        if parsed["canonical_serialization_version"] != CANONICAL_SERIALIZATION_VERSION:
            raise ContractViolationError(
                f"Unsupported snapshot serialization version: {parsed['canonical_serialization_version']!r}."
            )

        try:
            restored_input = AnalysisInput.model_validate(parsed["analysis_input"])
        except ValidationError as exc:
            raise ContractViolationError(f"Restored snapshot failed AnalysisInput validation: {exc}") from exc

        rebuilt = cls(restored_input, snapshot_version=str(parsed["snapshot_version"]))
        if rebuilt.snapshot_hash != parsed["snapshot_hash"]:
            raise DeepImmutabilityError(
                "Snapshot integrity hash mismatch during restoration; payload was altered or corrupted."
            )
        return rebuilt
