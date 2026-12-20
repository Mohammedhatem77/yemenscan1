"""
Evidence Registry & Relational Ownership Enforcement for YemScan ISAE (Phase 3 — Section 10).

Enforces the strict relational ownership chain:
    Owner -> Scan -> Asset -> Finding -> Evidence

Guarantees:
- Unique `evidence_id` and unique `evidence_alias` per registry scope.
- Rejects cross-owner and cross-scan registration or retrieval (`CrossTenantViolationError`).
- Rejects unregistered/unauthorized `asset_id` or `finding_id`, and rejects mismatches where
  a finding belongs to a different asset than `record.asset_id`.
- Explicitly distinguishes:
  - Finding-bound evidence (single finding or explicit multi-finding bindings).
  - Asset-bound evidence (without finding binding).
  - Scan-wide evidence (`is_scan_wide=True`, no finding binding).
- Preserves `EvidenceRepresentationType`, `SensitivityClass`, and redaction/pseudonymization flags.
- Pure in-memory, fully testable without database or filesystem reads.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Dict, Iterable, List, Mapping, Set, Tuple

from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import AnalysisInput
from core.ai_analysis.exceptions import CrossTenantViolationError, EvidenceRegistryError


class EvidenceRegistry:
    """
    In-memory scoped registry enforcing Owner -> Scan -> Asset -> Finding -> Evidence integrity.
    Never reads filesystem paths (`original_data_location`) and has zero DB/network dependencies.
    """

    def __init__(
        self,
        *,
        owner_id: int,
        scan_id: str,
        authorized_asset_ids: Iterable[str] = (),
        authorized_finding_to_asset: Mapping[str, str] = MappingProxyType({}),
    ) -> None:
        if isinstance(owner_id, bool) or not isinstance(owner_id, int) or owner_id <= 0:
            raise EvidenceRegistryError("owner_id must be a positive integer.")
        if not isinstance(scan_id, str) or not scan_id.strip():
            raise EvidenceRegistryError("scan_id must be a non-empty string.")

        asset_set: Set[str] = set()
        for aid in authorized_asset_ids:
            if not isinstance(aid, str) or not aid.strip():
                raise EvidenceRegistryError("All authorized_asset_ids must be non-empty strings.")
            asset_set.add(aid)

        finding_map: Dict[str, str] = {}
        for fid, aid in authorized_finding_to_asset.items():
            if not isinstance(fid, str) or not fid.strip():
                raise EvidenceRegistryError("All authorized finding IDs must be non-empty strings.")
            if aid not in asset_set:
                raise EvidenceRegistryError(
                    f"Authorized finding {fid!r} maps to unknown asset_id {aid!r}; "
                    "every authorized finding must belong to an authorized asset."
                )
            finding_map[fid] = aid

        self._owner_id: int = owner_id
        self._scan_id: str = scan_id
        self._authorized_asset_ids: frozenset[str] = frozenset(asset_set)
        self._authorized_finding_to_asset: Mapping[str, str] = MappingProxyType(finding_map)

        self._records_by_id: Dict[str, EvidenceRecord] = {}
        self._records_by_alias: Dict[str, EvidenceRecord] = {}
        self._registration_order: List[str] = []
        self._evidence_to_findings: Dict[str, Tuple[str, ...]] = {}
        self._finding_to_evidence_ids: Dict[str, List[str]] = {fid: [] for fid in finding_map}
        self._asset_to_evidence_ids: Dict[str, List[str]] = {aid: [] for aid in asset_set}
        self._scan_wide_evidence_ids: List[str] = []
        self._scan_wide_set: Set[str] = set()

    @classmethod
    def from_analysis_input(
        cls,
        analysis_input: AnalysisInput,
        *,
        register_existing: bool = True,
    ) -> "EvidenceRegistry":
        """Constructs an EvidenceRegistry scoped to an AnalysisInput's owner, scan, assets, and findings."""
        if not isinstance(analysis_input, AnalysisInput):
            raise EvidenceRegistryError(
                f"from_analysis_input requires an AnalysisInput, got {type(analysis_input).__name__}."
            )
        registry = cls(
            owner_id=analysis_input.owner_id,
            scan_id=analysis_input.scan_id,
            authorized_asset_ids=(a.asset_id for a in analysis_input.assets),
            authorized_finding_to_asset={f.finding_id: f.asset_id for f in analysis_input.findings},
        )
        if register_existing:
            # Determine explicit multi-finding aliases referenced on findings
            alias_to_fids: Dict[str, List[str]] = {}
            for finding in analysis_input.findings:
                for ev_alias in finding.evidence_aliases:
                    alias_to_fids.setdefault(ev_alias, []).append(finding.finding_id)

            for record in analysis_input.evidence_records:
                linked_fids = tuple(alias_to_fids.get(record.evidence_alias, ()))
                is_wide = record.finding_id is None and record.asset_id is None and not linked_fids
                registry.register(
                    record,
                    owner_id=analysis_input.owner_id,
                    finding_ids=linked_fids,
                    is_scan_wide=is_wide,
                )
        return registry

    @property
    def owner_id(self) -> int:
        return self._owner_id

    @property
    def scan_id(self) -> str:
        return self._scan_id

    @property
    def authorized_asset_ids(self) -> frozenset[str]:
        return self._authorized_asset_ids

    @property
    def authorized_finding_to_asset(self) -> Mapping[str, str]:
        return self._authorized_finding_to_asset

    def _assert_scope(self, *, owner_id: int, scan_id: str) -> None:
        if isinstance(owner_id, bool) or not isinstance(owner_id, int) or owner_id != self._owner_id:
            raise CrossTenantViolationError(
                f"Cross-owner access denied: requested owner_id={owner_id!r}, registry owner_id={self._owner_id!r}."
            )
        if not isinstance(scan_id, str) or scan_id != self._scan_id:
            raise CrossTenantViolationError(
                f"Cross-scan access denied: requested scan_id={scan_id!r}, registry scan_id={self._scan_id!r}."
            )

    def register(
        self,
        record: EvidenceRecord,
        *,
        owner_id: int,
        finding_ids: Tuple[str, ...] = (),
        is_scan_wide: bool = False,
    ) -> None:
        """
        Registers an `EvidenceRecord` after enforcing Owner -> Scan -> Asset -> Finding -> Evidence.
        """
        if not isinstance(record, EvidenceRecord):
            raise EvidenceRegistryError(
                f"EvidenceRegistry.register requires an EvidenceRecord, got {type(record).__name__}."
            )
        if isinstance(is_scan_wide, bool) is False:
            raise EvidenceRegistryError("is_scan_wide must be a strict boolean.")

        self._assert_scope(owner_id=owner_id, scan_id=record.scan_id)

        if record.evidence_id in self._records_by_id:
            raise EvidenceRegistryError(
                f"Duplicate evidence_id rejected: {record.evidence_id!r} is already registered."
            )
        if record.evidence_alias in self._records_by_alias:
            raise EvidenceRegistryError(
                f"Duplicate evidence_alias rejected: {record.evidence_alias!r} is already registered."
            )

        # Combine record.finding_id and explicit multi-finding bindings preserving order
        combined_findings: List[str] = []
        if record.finding_id is not None:
            for fid in finding_ids:
                if fid != record.finding_id:
                    raise EvidenceRegistryError(
                        f"Single-finding EvidenceRecord {record.evidence_id!r} (finding_id={record.finding_id!r}) "
                        f"cannot also be attached to unrelated finding_id {fid!r}; set record.finding_id=None "
                        "for explicit multi-finding evidence."
                    )
            combined_findings.append(record.finding_id)
        else:
            for fid in finding_ids:
                if not isinstance(fid, str) or not fid.strip():
                    raise EvidenceRegistryError("All finding_ids must be non-empty strings.")
                if fid not in combined_findings:
                    combined_findings.append(fid)

        if is_scan_wide and (combined_findings or record.asset_id is not None):
            raise EvidenceRegistryError(
                f"Evidence {record.evidence_id!r} marked is_scan_wide=True cannot also bind to "
                "specific asset_id or finding_ids."
            )

        if not is_scan_wide and record.asset_id is None and not combined_findings:
            raise EvidenceRegistryError(
                f"Evidence {record.evidence_id!r} has neither asset_id nor finding_ids; "
                "pass is_scan_wide=True explicitly for scan-wide evidence."
            )

        if record.asset_id is not None and record.asset_id not in self._authorized_asset_ids:
            raise EvidenceRegistryError(
                f"Evidence {record.evidence_id!r} references unauthorized asset_id {record.asset_id!r}."
            )

        for fid in combined_findings:
            if fid not in self._authorized_finding_to_asset:
                raise EvidenceRegistryError(
                    f"Evidence {record.evidence_id!r} references unauthorized finding_id {fid!r}."
                )
            finding_asset_id = self._authorized_finding_to_asset[fid]
            if record.asset_id is not None and finding_asset_id != record.asset_id:
                raise EvidenceRegistryError(
                    f"Evidence {record.evidence_id!r} asset_id {record.asset_id!r} does not match "
                    f"finding {fid!r} owning asset_id {finding_asset_id!r}."
                )

        # Commit bindings atomically after all checks pass
        self._records_by_id[record.evidence_id] = record
        self._records_by_alias[record.evidence_alias] = record
        self._registration_order.append(record.evidence_id)
        self._evidence_to_findings[record.evidence_id] = tuple(combined_findings)

        for fid in combined_findings:
            self._finding_to_evidence_ids[fid].append(record.evidence_id)

        if record.asset_id is not None:
            self._asset_to_evidence_ids[record.asset_id].append(record.evidence_id)
        elif combined_findings:
            # Explicitly link to each bound finding's asset when multi-finding evidence has no single asset_id
            seen_assets: Set[str] = set()
            for fid in combined_findings:
                aid = self._authorized_finding_to_asset[fid]
                if aid not in seen_assets:
                    seen_assets.add(aid)
                    self._asset_to_evidence_ids[aid].append(record.evidence_id)

        if is_scan_wide:
            self._scan_wide_evidence_ids.append(record.evidence_id)
            self._scan_wide_set.add(record.evidence_id)

    def get_by_id(self, evidence_id: str, *, owner_id: int, scan_id: str) -> EvidenceRecord:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        if evidence_id not in self._records_by_id:
            raise EvidenceRegistryError(f"Evidence ID {evidence_id!r} not found in scan {scan_id!r}.")
        return self._records_by_id[evidence_id]

    def get_by_alias(self, evidence_alias: str, *, owner_id: int, scan_id: str) -> EvidenceRecord:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        if evidence_alias not in self._records_by_alias:
            raise EvidenceRegistryError(f"Evidence alias {evidence_alias!r} not found in scan {scan_id!r}.")
        return self._records_by_alias[evidence_alias]

    def contains_id(self, evidence_id: str, *, owner_id: int, scan_id: str) -> bool:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        return evidence_id in self._records_by_id

    def contains_alias(self, evidence_alias: str, *, owner_id: int, scan_id: str) -> bool:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        return evidence_alias in self._records_by_alias

    def get_for_finding(self, finding_id: str, *, owner_id: int, scan_id: str) -> Tuple[EvidenceRecord, ...]:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        if finding_id not in self._authorized_finding_to_asset:
            raise EvidenceRegistryError(f"Unauthorized or unknown finding_id {finding_id!r} in scan {scan_id!r}.")
        return tuple(self._records_by_id[eid] for eid in self._finding_to_evidence_ids[finding_id])

    def get_for_asset(self, asset_id: str, *, owner_id: int, scan_id: str) -> Tuple[EvidenceRecord, ...]:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        if asset_id not in self._authorized_asset_ids:
            raise EvidenceRegistryError(f"Unauthorized or unknown asset_id {asset_id!r} in scan {scan_id!r}.")
        return tuple(self._records_by_id[eid] for eid in self._asset_to_evidence_ids[asset_id])

    def get_scan_wide(self, *, owner_id: int, scan_id: str) -> Tuple[EvidenceRecord, ...]:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        return tuple(self._records_by_id[eid] for eid in self._scan_wide_evidence_ids)

    def get_finding_bindings(self, evidence_id: str, *, owner_id: int, scan_id: str) -> Tuple[str, ...]:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        if evidence_id not in self._records_by_id:
            raise EvidenceRegistryError(f"Evidence ID {evidence_id!r} not found in scan {scan_id!r}.")
        return self._evidence_to_findings[evidence_id]

    def is_bound_to_finding(self, evidence_id: str, finding_id: str, *, owner_id: int, scan_id: str) -> bool:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        if evidence_id not in self._records_by_id:
            return False
        return finding_id in self._evidence_to_findings[evidence_id]

    def is_bound_to_asset(self, evidence_id: str, asset_id: str, *, owner_id: int, scan_id: str) -> bool:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        if evidence_id not in self._records_by_id or asset_id not in self._authorized_asset_ids:
            return False
        return evidence_id in self._asset_to_evidence_ids[asset_id]

    def is_scan_wide(self, evidence_id: str, *, owner_id: int, scan_id: str) -> bool:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        if evidence_id not in self._records_by_id:
            raise EvidenceRegistryError(f"Evidence ID {evidence_id!r} not found in scan {scan_id!r}.")
        return evidence_id in self._scan_wide_set

    def list_all(self, *, owner_id: int, scan_id: str) -> Tuple[EvidenceRecord, ...]:
        self._assert_scope(owner_id=owner_id, scan_id=scan_id)
        return tuple(self._records_by_id[eid] for eid in self._registration_order)

    def __len__(self) -> int:
        return len(self._records_by_id)
