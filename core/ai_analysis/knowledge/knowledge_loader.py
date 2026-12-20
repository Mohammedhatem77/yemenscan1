"""
Secure Local Project Knowledge Base (PKB) Loader (Phase 5 — Section 22).

Security & Determinism Guarantees:
- Loads ONLY authorized JSON files declared in `manifest.json` under the approved PKB root.
- Strictly blocks path traversal (`../`), absolute paths, backslashes, null bytes, non-JSON files,
  and symbolic links escaping or residing along the path (`os.path.islink` check on every segment
  plus `resolved.is_relative_to(root_resolved)`).
- Parses JSON strictly via Phase 3 `strict_json_loads` (rejects duplicate keys, Unicode NFC key
  collisions, NaN, and Infinity).
- Zero dynamic Python imports, zero `eval`/`exec`, zero runtime network/HTTP fetching, zero DB/RAG.
- Returns deterministically sorted, immutable `LoadedProjectKnowledgeBase`.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from pydantic import ValidationError

from core.ai_analysis.contracts.base import StrictImmutableModel, strict_json_loads
from core.ai_analysis.exceptions import (
    CanonicalSerializationError,
    KnowledgeIntegrityError,
    KnowledgeLoadError,
    KnowledgeValidationError,
)
from core.ai_analysis.knowledge.contracts import (
    PKB_SCHEMA_VERSION,
    SKB_SCHEMA_VERSION,
    KnowledgeManifest,
    KnowledgeValidationReport,
    ProjectKnowledgeItem,
    SecurityKnowledgeItem,
    SecurityKnowledgeManifest,
)
from core.ai_analysis.knowledge.knowledge_validator import (
    ProjectKnowledgeValidator,
    SecurityKnowledgeValidator,
)

DEFAULT_MAX_PKB_FILE_BYTES: int = 524_288  # 512 KiB per JSON file
DEFAULT_MAX_KB_JSON_DEPTH: int = 16
DEFAULT_MAX_SKB_ITEMS: int = 1000


class LoadedProjectKnowledgeBase(StrictImmutableModel):
    """Immutable loaded and verified Project Knowledge Base bundle."""

    manifest: KnowledgeManifest
    items: Tuple[ProjectKnowledgeItem, ...]
    validation_report: KnowledgeValidationReport


def _resolve_confined_json_path(root: Path, rel_path: str) -> Path:
    """
    Strictly resolves `rel_path` inside `root`, rejecting:
    - absolute paths, Windows drive letters, backslashes, null bytes, or `..` segments
    - non-`.json` files
    - symlinks on any intermediate or leaf component
    - resolved targets outside `root.resolve(strict=True)`
    """
    if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
        raise KnowledgeLoadError("Invalid relative PKB file path.")
    if "\\" in rel_path or rel_path.startswith("/") or ":" in rel_path:
        raise KnowledgeLoadError(f"Absolute or non-normalized PKB path rejected: {rel_path!r}")
    parts = rel_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise KnowledgeLoadError(f"Path traversal or empty segment rejected: {rel_path!r}")
    if not rel_path.endswith(".json"):
        raise KnowledgeLoadError(f"Only .json knowledge files are permitted: {rel_path!r}")

    if not root.exists() or not root.is_dir():
        raise KnowledgeLoadError(f"PKB root directory does not exist: {root.name!r}")
    if os.path.islink(root):
        raise KnowledgeLoadError("Symlink PKB root directory is forbidden.")

    root_resolved = root.resolve(strict=True)
    current = root_resolved
    for part in parts:
        current = current / part
        if os.path.islink(current):
            raise KnowledgeLoadError(f"Symbolic link rejected inside PKB root: {rel_path!r}")

    if not current.exists() or not current.is_file():
        raise KnowledgeLoadError(f"Authorized PKB file not found: {rel_path!r}")

    resolved = current.resolve(strict=True)
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise KnowledgeLoadError(f"PKB file escaped approved root directory: {rel_path!r}") from exc

    return resolved


def _read_strict_json_file(path: Path, *, max_bytes: int, label: str) -> object:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise KnowledgeLoadError(f"Unable to stat PKB file {label!r}: {exc}") from exc
    if size > max_bytes:
        raise KnowledgeLoadError(f"PKB file {label!r} exceeds maximum allowed size ({max_bytes} bytes).")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise KnowledgeLoadError(f"Failed to read UTF-8 PKB file {label!r}: {exc}") from exc
    try:
        return strict_json_loads(raw_text)
    except CanonicalSerializationError as exc:
        raise KnowledgeLoadError(f"Strict JSON parsing failed for PKB file {label!r}: {exc}") from exc


class ProjectKnowledgeLoader:
    """
    Loads, validates, and returns an immutable, deterministically ordered
    `LoadedProjectKnowledgeBase` from a local PKB directory.
    """

    def __init__(
        self,
        *,
        validator: Optional[ProjectKnowledgeValidator] = None,
        max_file_bytes: int = DEFAULT_MAX_PKB_FILE_BYTES,
    ) -> None:
        self._validator = validator if validator is not None else ProjectKnowledgeValidator()
        self._max_file_bytes = max_file_bytes

    def load(
        self,
        pkb_root: Path | str,
        *,
        expected_kb_version: Optional[str] = None,
        require_all_approved: bool = False,
        reject_undeclared_json_files: bool = True,
    ) -> LoadedProjectKnowledgeBase:
        """
        Loads `manifest.json` and all authorized domain JSON files under `pkb_root`,
        verifying confinement, strict JSON syntax, contract schemas, hashes, and governance.
        """
        root_path = Path(pkb_root)
        manifest_path = _resolve_confined_json_path(root_path, "manifest.json")
        manifest_raw = _read_strict_json_file(manifest_path, max_bytes=self._max_file_bytes, label="manifest.json")

        if not isinstance(manifest_raw, Mapping):
            raise KnowledgeLoadError("PKB manifest.json root must be a JSON object.")

        schema_v = manifest_raw.get("schema_version")
        if schema_v != PKB_SCHEMA_VERSION:
            raise KnowledgeIntegrityError(
                f"Incompatible PKB schema_version {schema_v!r}; expected {PKB_SCHEMA_VERSION!r}."
            )

        try:
            manifest = KnowledgeManifest.model_validate(manifest_raw)
        except ValidationError as exc:
            raise KnowledgeValidationError(
                f"PKB manifest.json contract validation failed ({len(exc.errors())} errors)."
            ) from exc

        if expected_kb_version is not None and manifest.kb_version != expected_kb_version:
            raise KnowledgeIntegrityError(
                f"PKB version mismatch: loaded {manifest.kb_version!r}, expected {expected_kb_version!r}."
            )

        authorized_rel_files = sorted({entry.file_path for entry in manifest.entries})

        if reject_undeclared_json_files:
            root_resolved = root_path.resolve(strict=True)
            allowed_set = set(authorized_rel_files) | {"manifest.json"}
            for candidate in root_resolved.rglob("*.json"):
                if os.path.islink(candidate):
                    raise KnowledgeLoadError(f"Symlink JSON file rejected inside PKB root: {candidate.name!r}")
                rel_posix = candidate.relative_to(root_resolved).as_posix()
                if rel_posix not in allowed_set:
                    raise KnowledgeLoadError(
                        f"Unauthorized undeclared JSON file inside PKB directory: {rel_posix!r}"
                    )

        loaded_items: List[ProjectKnowledgeItem] = []
        item_file_map: Dict[str, str] = {}
        seen_ids: set[str] = set()

        for rel_file in authorized_rel_files:
            resolved_file = _resolve_confined_json_path(root_path, rel_file)
            raw_obj = _read_strict_json_file(resolved_file, max_bytes=self._max_file_bytes, label=rel_file)
            if not isinstance(raw_obj, Mapping) or "items" not in raw_obj or not isinstance(raw_obj["items"], list):
                raise KnowledgeLoadError(
                    f"PKB domain file {rel_file!r} must be a JSON object with an 'items' list."
                )
            for idx, raw_item in enumerate(raw_obj["items"]):
                if not isinstance(raw_item, Mapping):
                    raise KnowledgeLoadError(f"Item #{idx} in {rel_file!r} must be a JSON object.")
                try:
                    item = ProjectKnowledgeItem.model_validate(raw_item)
                except ValidationError as exc:
                    raise KnowledgeValidationError(
                        f"PKB item #{idx} in {rel_file!r} failed contract validation ({len(exc.errors())} errors)."
                    ) from exc
                if item.knowledge_id in seen_ids:
                    raise KnowledgeValidationError(
                        f"Duplicate knowledge_id {item.knowledge_id!r} encountered in {rel_file!r}.",
                        reason_codes=("DUPLICATE_KNOWLEDGE_ID",),
                    )
                seen_ids.add(item.knowledge_id)
                loaded_items.append(item)
                item_file_map[item.knowledge_id] = rel_file

        # Deterministic ordering by knowledge_id
        loaded_items.sort(key=lambda it: it.knowledge_id)
        items_tuple = tuple(loaded_items)

        report = self._validator.assert_valid_bundle(
            manifest,
            items_tuple,
            expected_item_files=item_file_map,
            require_all_approved=require_all_approved,
        )

        return LoadedProjectKnowledgeBase(
            manifest=manifest,
            items=items_tuple,
            validation_report=report,
        )


def _measure_kb_json_depth(node: object, current: int = 0, *, limit: int = 32) -> int:
    if current > limit:
        return current
    if isinstance(node, Mapping):
        if not node:
            return current + 1
        return max(_measure_kb_json_depth(v, current + 1, limit=limit) for v in node.values())
    if isinstance(node, (list, tuple)):
        if not node:
            return current + 1
        return max(_measure_kb_json_depth(item, current + 1, limit=limit) for item in node)
    return current


class LoadedSecurityKnowledgeBase(StrictImmutableModel):
    """Immutable loaded and verified Security Knowledge Base (SKB) bundle."""

    manifest: SecurityKnowledgeManifest
    items: Tuple[SecurityKnowledgeItem, ...]
    validation_report: KnowledgeValidationReport


class SecurityKnowledgeLoader:
    """
    Reuses the exact path-confinement, symlink-blocking, and strict JSON parsing layer from
    Phase 5 to load and verify local SKB bundles within explicit size, depth, and item limits.
    """

    def __init__(
        self,
        *,
        validator: Optional[SecurityKnowledgeValidator] = None,
        max_file_bytes: int = DEFAULT_MAX_PKB_FILE_BYTES,
        max_json_depth: int = DEFAULT_MAX_KB_JSON_DEPTH,
        max_items: int = DEFAULT_MAX_SKB_ITEMS,
    ) -> None:
        self._validator = validator if validator is not None else SecurityKnowledgeValidator()
        self._max_file_bytes = max_file_bytes
        self._max_json_depth = max_json_depth
        self._max_items = max_items

    def load(
        self,
        skb_root: Path | str,
        *,
        expected_kb_version: Optional[str] = None,
        require_all_trusted: bool = False,
        require_all_human_approved: bool = False,
        reject_undeclared_json_files: bool = True,
    ) -> LoadedSecurityKnowledgeBase:
        root_path = Path(skb_root)
        manifest_path = _resolve_confined_json_path(root_path, "manifest.json")
        manifest_raw = _read_strict_json_file(manifest_path, max_bytes=self._max_file_bytes, label="manifest.json")

        if not isinstance(manifest_raw, Mapping):
            raise KnowledgeLoadError("SKB manifest.json root must be a JSON object.")
        if _measure_kb_json_depth(manifest_raw, limit=self._max_json_depth + 1) > self._max_json_depth:
            raise KnowledgeLoadError(f"SKB manifest.json exceeds max JSON depth ({self._max_json_depth}).")

        schema_v = manifest_raw.get("schema_version")
        if schema_v != SKB_SCHEMA_VERSION:
            raise KnowledgeIntegrityError(
                f"Incompatible SKB schema_version {schema_v!r}; expected {SKB_SCHEMA_VERSION!r}."
            )

        try:
            manifest = SecurityKnowledgeManifest.model_validate(manifest_raw)
        except ValidationError as exc:
            raise KnowledgeValidationError(
                f"SKB manifest.json contract validation failed ({len(exc.errors())} errors)."
            ) from exc

        if expected_kb_version is not None and manifest.kb_version != expected_kb_version:
            raise KnowledgeIntegrityError(
                f"SKB version mismatch: loaded {manifest.kb_version!r}, expected {expected_kb_version!r}."
            )

        authorized_rel_files = sorted({entry.file_path for entry in manifest.entries})

        if reject_undeclared_json_files:
            root_resolved = root_path.resolve(strict=True)
            allowed_set = set(authorized_rel_files) | {"manifest.json"}
            for candidate in root_resolved.rglob("*.json"):
                if os.path.islink(candidate):
                    raise KnowledgeLoadError(f"Symlink JSON file rejected inside SKB root: {candidate.name!r}")
                rel_posix = candidate.relative_to(root_resolved).as_posix()
                if rel_posix not in allowed_set:
                    raise KnowledgeLoadError(
                        f"Unauthorized undeclared JSON file inside SKB directory: {rel_posix!r}"
                    )

        loaded_items: List[SecurityKnowledgeItem] = []
        item_file_map: Dict[str, str] = {}
        seen_ids: set[str] = set()

        for rel_file in authorized_rel_files:
            resolved_file = _resolve_confined_json_path(root_path, rel_file)
            raw_obj = _read_strict_json_file(resolved_file, max_bytes=self._max_file_bytes, label=rel_file)
            if _measure_kb_json_depth(raw_obj, limit=self._max_json_depth + 1) > self._max_json_depth:
                raise KnowledgeLoadError(f"SKB file {rel_file!r} exceeds max JSON depth ({self._max_json_depth}).")
            if not isinstance(raw_obj, Mapping) or "items" not in raw_obj or not isinstance(raw_obj["items"], list):
                raise KnowledgeLoadError(f"SKB domain file {rel_file!r} must be a JSON object with an 'items' list.")
            for idx, raw_item in enumerate(raw_obj["items"]):
                if len(loaded_items) >= self._max_items:
                    raise KnowledgeLoadError(f"SKB bundle exceeds max_items limit ({self._max_items}).")
                if not isinstance(raw_item, Mapping):
                    raise KnowledgeLoadError(f"SKB item #{idx} in {rel_file!r} must be a JSON object.")
                try:
                    item = SecurityKnowledgeItem.model_validate(raw_item)
                except ValidationError as exc:
                    raise KnowledgeValidationError(
                        f"SKB item #{idx} in {rel_file!r} failed contract validation ({len(exc.errors())} errors)."
                    ) from exc
                if item.knowledge_id in seen_ids:
                    raise KnowledgeValidationError(
                        f"Duplicate SKB knowledge_id {item.knowledge_id!r} in {rel_file!r}.",
                        reason_codes=("DUPLICATE_KNOWLEDGE_ID",),
                    )
                seen_ids.add(item.knowledge_id)
                loaded_items.append(item)
                item_file_map[item.knowledge_id] = rel_file

        loaded_items.sort(key=lambda it: it.knowledge_id)
        items_tuple = tuple(loaded_items)

        report = self._validator.assert_valid_bundle(
            manifest,
            items_tuple,
            expected_item_files=item_file_map,
            require_all_trusted=require_all_trusted,
            require_all_human_approved=require_all_human_approved,
        )

        return LoadedSecurityKnowledgeBase(
            manifest=manifest,
            items=items_tuple,
            validation_report=report,
        )
