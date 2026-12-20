"""
In-Memory PseudonymizationMap for YemScan ISAE (Phase 4 — Section 8, ADR-007).

Mandatory Phase 4 Storage Policy (ADR-007):
- IN-MEMORY ONLY (`Non-Persistent`, `Non-Exportable`).
- NEVER persisted to PostgreSQL, Redis, disk, temporary files, JSON exports, logs,
  Batch Checkpoints, or exception messages.
- Persistent storage is strictly deferred until integration with the independent
  `YemScan Centralized Data Protection & Key Management` system (Phase 11).

Isolation & Safety Invariants:
- Strictly scoped to `(owner_id, scan_id, analysis_id)` via `AccessContext`.
- Rejects cross-owner, cross-scan, and cross-analysis access (`CrossTenantViolationError` / `PseudonymizationError`).
- NEVER stores redacted secrets (`RESTRICTED_SECRET` or credential categories).
- Prevents alias collisions and original-value collisions (strict bijection per namespace).
- Safe `__repr__` / `__str__` (zero original values exposed).
- Blocks pickling/serialization (`__getstate__`, `__reduce__`) to prevent accidental export.
- Explicit `release()` clears in-memory references; lookups after release fail closed
  without guessing (note: Python memory cannot guarantee physical RAM zeroization).
"""

from __future__ import annotations

from typing import Dict, Literal, Optional, Set, Tuple

from core.ai_analysis.enums import SensitivityClass
from core.ai_analysis.exceptions import CrossTenantViolationError, PseudonymizationError
from core.ai_analysis.repositories import AccessContext

PseudonymNamespace = Literal[
    "domain",
    "subdomain",
    "hostname",
    "ipv4",
    "ipv6",
    "origin_ip",
    "scan_id",
    "asset_id",
    "finding_id",
    "evidence_id",
    "enrichment_id",
]

ALLOWED_MAP_NAMESPACES: frozenset[str] = frozenset(
    {
        "domain",
        "subdomain",
        "hostname",
        "ipv4",
        "ipv6",
        "origin_ip",
        "scan_id",
        "asset_id",
        "finding_id",
        "evidence_id",
        "enrichment_id",
    }
)

FORBIDDEN_SECRET_NAMESPACES: frozenset[str] = frozenset(
    {
        "password",
        "api_key",
        "jwt",
        "access_token",
        "refresh_token",
        "cookie",
        "set_cookie",
        "private_key",
        "credential",
        "secret",
        "session_id",
        "authorization_header",
        "db_connection_string",
        "pii",
    }
)


class PseudonymizationMap:
    """
    Owner-, Scan-, and Analysis-isolated in-memory mapping between original target
    identifiers and ephemeral Phase 3 contract-compliant aliases.

    Non-persistent and non-exportable during Phase 4 (ADR-007).
    """

    __slots__ = (
        "_owner_id",
        "_scan_id",
        "_analysis_id",
        "_orig_to_alias",
        "_alias_to_orig",
        "_alias_to_namespace",
        "_all_aliases",
        "_released",
    )

    def __init__(self, *, access: AccessContext, analysis_id: str) -> None:
        if not isinstance(access, AccessContext):
            raise PseudonymizationError("PseudonymizationMap requires a validated AccessContext.")
        if not isinstance(analysis_id, str) or not analysis_id.strip():
            raise PseudonymizationError("analysis_id must be a non-empty string.")

        self._owner_id: int = access.owner_id
        self._scan_id: str = access.scan_id
        self._analysis_id: str = analysis_id
        self._orig_to_alias: Dict[Tuple[str, str], str] = {}
        self._alias_to_orig: Dict[str, str] = {}
        self._alias_to_namespace: Dict[str, str] = {}
        self._all_aliases: Set[str] = set()
        self._released: bool = False

    def __repr__(self) -> str:
        state = "released" if self._released else "active"
        return (
            f"PseudonymizationMap(state={state!r}, entries={len(self._alias_to_orig)}, "
            f"persistence='in_memory_only')"
        )

    __str__ = __repr__

    def __getstate__(self):
        raise PseudonymizationError(
            "PseudonymizationMap is strictly non-persistent and non-exportable in Phase 4 (ADR-007)."
        )

    def __reduce__(self):
        raise PseudonymizationError(
            "PseudonymizationMap cannot be pickled or serialized in Phase 4 (ADR-007)."
        )

    @property
    def is_released(self) -> bool:
        return self._released

    @property
    def entry_count(self) -> int:
        return len(self._alias_to_orig)

    def _assert_active_and_authorized(self, *, access: AccessContext, analysis_id: str) -> None:
        if self._released:
            raise PseudonymizationError(
                "PseudonymizationMap has been released or lost; original values cannot be guessed. "
                "Terminate or rebuild cleanly from authorized AnalysisInput."
            )
        if not isinstance(access, AccessContext):
            raise CrossTenantViolationError("Valid AccessContext is mandatory for PseudonymizationMap access.")
        if access.owner_id != self._owner_id:
            raise CrossTenantViolationError("Cross-owner access to PseudonymizationMap denied.")
        if access.scan_id != self._scan_id:
            raise CrossTenantViolationError("Cross-scan access to PseudonymizationMap denied.")
        if analysis_id != self._analysis_id:
            raise PseudonymizationError("Cross-analysis access to PseudonymizationMap denied.")

    def register(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        namespace: str,
        original_value: str,
        alias: str,
        sensitivity_class: SensitivityClass = SensitivityClass.SENSITIVE_TARGET,
    ) -> str:
        """
        Registers a 1-to-1 binding `(namespace, original_value) <-> alias`.
        Strictly rejects `RESTRICTED_SECRET` or forbidden secret namespaces.
        """
        self._assert_active_and_authorized(access=access, analysis_id=analysis_id)

        ns = namespace.strip().lower() if isinstance(namespace, str) else ""
        if sensitivity_class == SensitivityClass.RESTRICTED_SECRET or ns in FORBIDDEN_SECRET_NAMESPACES:
            raise PseudonymizationError(
                "Redacted secrets and credentials are strictly forbidden inside PseudonymizationMap."
            )
        if ns not in ALLOWED_MAP_NAMESPACES:
            raise PseudonymizationError(f"Unsupported pseudonymization namespace: {ns!r}.")
        if not isinstance(original_value, str) or not original_value.strip():
            raise PseudonymizationError("original_value must be a non-empty string.")
        if not isinstance(alias, str) or not alias.strip():
            raise PseudonymizationError("alias must be a non-empty string.")

        key = (ns, original_value)
        if key in self._orig_to_alias:
            existing_alias = self._orig_to_alias[key]
            if existing_alias != alias:
                raise PseudonymizationError(
                    f"Conflicting alias registration for existing value in namespace {ns!r}."
                )
            return existing_alias

        if alias in self._all_aliases:
            raise PseudonymizationError(
                f"Alias collision rejected: alias {alias!r} is already bound to a different value."
            )

        self._orig_to_alias[key] = alias
        self._alias_to_orig[alias] = original_value
        self._alias_to_namespace[alias] = ns
        self._all_aliases.add(alias)
        return alias

    def get_alias(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        namespace: str,
        original_value: str,
    ) -> Optional[str]:
        self._assert_active_and_authorized(access=access, analysis_id=analysis_id)
        return self._orig_to_alias.get((namespace.strip().lower(), original_value))

    def restore_original(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        alias: str,
    ) -> str:
        """
        Controlled local restoration by structured alias ONLY (never global free-text substitution).
        Requires matching `(owner_id, scan_id, analysis_id)`.
        """
        self._assert_active_and_authorized(access=access, analysis_id=analysis_id)
        if alias not in self._alias_to_orig:
            raise PseudonymizationError(f"Alias {alias!r} is not registered in this PseudonymizationMap.")
        return self._alias_to_orig[alias]

    def get_namespace_for_alias(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        alias: str,
    ) -> Optional[str]:
        self._assert_active_and_authorized(access=access, analysis_id=analysis_id)
        return self._alias_to_namespace.get(alias)

    def get_forbidden_originals_for_gate(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
    ) -> Tuple[Tuple[str, str], ...]:
        """
        Authorized internal interface used ONLY by `FinalPrivacyPolicyGate` to verify that
        zero original target values/IDs leaked into an outbound payload.
        Returns `(namespace, original_value)` pairs.
        """
        self._assert_active_and_authorized(access=access, analysis_id=analysis_id)
        return tuple(
            (ns, orig)
            for (ns, orig), alias in self._orig_to_alias.items()
            if orig != alias
        )

    def verify_consistency(self, *, access: AccessContext, analysis_id: str) -> bool:
        """Verifies bijective consistency between forward and reverse tables."""
        self._assert_active_and_authorized(access=access, analysis_id=analysis_id)
        if len(self._orig_to_alias) != len(self._alias_to_orig):
            return False
        for (_, orig), alias in self._orig_to_alias.items():
            if self._alias_to_orig.get(alias) != orig:
                return False
        return True

    def release(self, *, access: AccessContext, analysis_id: str) -> None:
        """
        Releases in-memory mapping references at end of analysis context.
        Note: Python's runtime cannot guarantee physical RAM wiping of immutable str objects;
        this releases strong references and locks the map against further use.
        """
        self._assert_active_and_authorized(access=access, analysis_id=analysis_id)
        self._orig_to_alias.clear()
        self._alias_to_orig.clear()
        self._alias_to_namespace.clear()
        self._all_aliases.clear()
        self._released = True
