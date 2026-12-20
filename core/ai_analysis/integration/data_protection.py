"""
ADR-007 Integration Boundary for `YemScan Centralized Data Protection & Key Management` (Phase 11 — Section 11).

Strict Architectural Rules (ADR-007):
- This module implements ZERO cryptographic algorithms (NO AES-256-GCM, NO Envelope Encryption,
  NO DEK/KEK generation or key rotation, NO Mock Encryption, NO Identity Encryption!).
- Defines the clean integration Protocol (`CentralizedDataProtectionBoundary`) that ISAE will call
  once the independent `YemScan Centralized Data Protection & Key Management` system is built.
- Enforces STRICT FAIL-CLOSED protection for real/customer data:
    * Any persistence request with `data_origin != "synthetic_test"` OR
      `execution_environment != "isolated_dev_test"` REQUIRES a real, verified
      `CentralizedDataProtectionBoundary` (which is unavailable in Phase 11 -> raises
      `DataProtectionUnavailableError`!).
    * Unencrypted JSON persistence is permitted ONLY for explicitly synthetic test fixtures
      (`data_origin == "synthetic_test"`) inside `execution_environment == "isolated_dev_test"`
      against an isolated non-production test database.
- Strictly forbids persisting `PseudonymizationMap` or operational HMAC keys under ALL circumstances.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Literal, Optional, Protocol, Tuple, runtime_checkable

from core.ai_analysis.exceptions import ISAEError
from core.ai_analysis.privacy.mapping import PseudonymizationMap

ProtectedArtifactKind = Literal[
    "analysis_result",
    "reference_snapshot",
    "sensitive_evidence",
    "validation_artifact",
    "batch_checkpoint",
    "human_review_content",
    "generated_report",
]

PROTECTED_ARTIFACT_KINDS: Tuple[ProtectedArtifactKind, ...] = (
    "analysis_result",
    "reference_snapshot",
    "sensitive_evidence",
    "validation_artifact",
    "batch_checkpoint",
    "human_review_content",
    "generated_report",
)


class DataProtectionUnavailableError(ISAEError):
    """Raised fail-closed when real/sensitive data persistence is attempted without Centralized Data Protection."""


class ForbiddenPersistenceArtifactError(ISAEError):
    """Raised when an attempt is made to persist PseudonymizationMap, HMAC keys, or mock-encrypted production data."""


@dataclass(frozen=True)
class ProtectedStorageEnvelope:
    """
    Result returned by `DataProtectionStorageGuard.prepare_for_storage(...)`.
    Explicitly distinguishes unencrypted synthetic-test storage from real centralized protection.
    """

    payload_for_db: Dict[str, Any]
    envelope_metadata: Dict[str, Any]
    production_protected: bool


@runtime_checkable
class CentralizedDataProtectionBoundary(Protocol):
    """
    Future integration contract implemented by the independent
    `YemScan Centralized Data Protection & Key Management` subsystem (ADR-007).
    NOT implemented in Phase 11!
    """

    @property
    def is_production_ready(self) -> bool:
        """Must return True ONLY for a real production key-management + AEAD implementation (never mock/identity)."""
        ...

    def protect_payload(
        self,
        *,
        artifact_kind: ProtectedArtifactKind,
        owner_id: int,
        scan_id: str,
        analysis_id: str,
        plaintext_payload: Dict[str, Any],
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Protects `plaintext_payload` and returns `(protected_payload, envelope_metadata)`."""
        ...

    def unprotect_payload(
        self,
        *,
        artifact_kind: ProtectedArtifactKind,
        owner_id: int,
        scan_id: str,
        analysis_id: str,
        protected_payload: Dict[str, Any],
        envelope_metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Recovers `plaintext_payload` using authorized scope AAD."""
        ...


class DataProtectionStorageGuard:
    """
    Enforces ADR-007 storage protection policy before ANY ISAE artifact is persisted to DB3.

    Fail-Closed Guarantees:
    1. Real/customer data (`data_origin != "synthetic_test"`) or non-isolated environments
       (`execution_environment != "isolated_dev_test"`) FAIL CLOSED if a real production-ready
       `CentralizedDataProtectionBoundary` is absent (`DataProtectionUnavailableError`).
    2. `PseudonymizationMap` instances and keys containing `hmac` / `private_key` / `dek` / `kek`
       are ALWAYS rejected from persistence (`ForbiddenPersistenceArtifactError`).
    3. Mock / identity encryption is NEVER accepted as production protection.
    """

    _FORBIDDEN_KEY_SUBSTRINGS = (
        "pseudonymization_map",
        "orig_to_alias",
        "alias_to_orig",
        "hmac_key",
        "signing_key",
        "dek_plaintext",
        "kek_plaintext",
        "gemini_api_key",
    )

    def __init__(
        self,
        *,
        centralized_boundary: Optional[CentralizedDataProtectionBoundary] = None,
        allow_unencrypted_synthetic_test_storage: bool = False,
    ) -> None:
        self._boundary = centralized_boundary
        self._allow_synthetic_unencrypted = bool(allow_unencrypted_synthetic_test_storage)

    def assert_no_forbidden_objects(self, payload: Any) -> None:
        """Recursively ensures PseudonymizationMap and HMAC/key material never enter DB persistence."""
        if isinstance(payload, PseudonymizationMap):
            raise ForbiddenPersistenceArtifactError(
                "PSEUDONYMIZATION_MAP_PERSISTENCE_FORBIDDEN: PseudonymizationMap is strictly in-memory only (ADR-007)."
            )
        if isinstance(payload, dict):
            for k, v in payload.items():
                k_low = str(k).lower()
                if any(bad in k_low for bad in self._FORBIDDEN_KEY_SUBSTRINGS):
                    raise ForbiddenPersistenceArtifactError(
                        f"FORBIDDEN_PERSISTENCE_FIELD: Field {k!r} cannot be persisted to DB3."
                    )
                self.assert_no_forbidden_objects(v)
        elif isinstance(payload, (list, tuple)):
            for item in payload:
                self.assert_no_forbidden_objects(item)

    def prepare_for_storage(
        self,
        *,
        artifact_kind: ProtectedArtifactKind,
        owner_id: int,
        scan_id: str,
        analysis_id: str,
        payload: Dict[str, Any],
        data_origin: str,
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"],
    ) -> ProtectedStorageEnvelope:
        if artifact_kind not in PROTECTED_ARTIFACT_KINDS:
            raise ForbiddenPersistenceArtifactError(f"Unknown protected artifact kind: {artifact_kind!r}")
        self.assert_no_forbidden_objects(payload)

        # Case 1: Real Centralized Data Protection Boundary is configured and production-ready
        if self._boundary is not None:
            if not getattr(self._boundary, "is_production_ready", False):
                raise DataProtectionUnavailableError(
                    "MOCK_OR_NON_PRODUCTION_PROTECTION_REJECTED: CentralizedDataProtectionBoundary "
                    "is not production-ready; mock/identity encryption cannot protect persisted data."
                )
            protected_payload, env_meta = self._boundary.protect_payload(
                artifact_kind=artifact_kind,
                owner_id=owner_id,
                scan_id=scan_id,
                analysis_id=analysis_id,
                plaintext_payload=payload,
            )
            return ProtectedStorageEnvelope(
                payload_for_db=protected_payload,
                envelope_metadata=env_meta,
                production_protected=True,
            )

        # Case 2: No Centralized Data Protection Boundary -> ONLY isolated synthetic test fixtures permitted!
        if (
            self._allow_synthetic_unencrypted
            and data_origin == "synthetic_test"
            and execution_environment == "isolated_dev_test"
        ):
            return ProtectedStorageEnvelope(
                payload_for_db=payload,
                envelope_metadata={
                    "status": "synthetic_test_unencrypted_only",
                    "artifact_kind": artifact_kind,
                    "production_protected": False,
                    "adr": "ADR-007",
                    "note": "Unencrypted persistence allowed strictly for isolated synthetic test fixtures only.",
                },
                production_protected=False,
            )

        # Case 3: Real/customer data or non-isolated environment -> STRICT FAIL-CLOSED!
        raise DataProtectionUnavailableError(
            "CENTRALIZED_DATA_PROTECTION_REQUIRED: Persisting real or non-isolated ISAE artifacts "
            f"(artifact_kind={artifact_kind!r}, data_origin={data_origin!r}, env={execution_environment!r}) "
            "is strictly blocked until YemScan Centralized Data Protection & Key Management (ADR-007) is active."
        )

    def restore_from_storage(
        self,
        *,
        artifact_kind: ProtectedArtifactKind,
        owner_id: int,
        scan_id: str,
        analysis_id: str,
        stored_payload: Optional[Dict[str, Any]],
        envelope_metadata: Optional[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        if stored_payload is None:
            return None
        meta = envelope_metadata or {}
        if meta.get("status") == "synthetic_test_unencrypted_only" and meta.get("production_protected") is False:
            if not self._allow_synthetic_unencrypted:
                raise DataProtectionUnavailableError(
                    "SYNTHETIC_UNENCRYPTED_STORAGE_READ_BLOCKED: Unencrypted test artifact cannot be read in protected mode."
                )
            return stored_payload
        if self._boundary is None or not getattr(self._boundary, "is_production_ready", False):
            raise DataProtectionUnavailableError(
                "CENTRALIZED_DATA_PROTECTION_REQUIRED: Protected artifact cannot be decrypted without active centralized service."
            )
        return self._boundary.unprotect_payload(
            artifact_kind=artifact_kind,
            owner_id=owner_id,
            scan_id=scan_id,
            analysis_id=analysis_id,
            protected_payload=stored_payload,
            envelope_metadata=meta,
        )
