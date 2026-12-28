"""
Deterministic, Versioned Gemini Structured Output Schema Mapper (Phase 8 — Section 16).

Design guarantees:
- Transforms `AIAnalysisPayload` JSON Schema into Gemini `responseJsonSchema`-compatible JSON Schema.
- Dereferences `$ref` / `$defs` safely with recursion/depth guards.
- Converts Pydantic v2 nullable unions (`anyOf: [T, {"type": "null"}]`) cleanly while preserving
  nullability and required fields.
- Strips only non-semantic meta-keywords (`title`, `$schema`, `default`, `examples`) and documents
  EVERY transformed or locally-enforced constraint in `SchemaMappingReport`.
- STRICTLY REJECTS any schema containing `SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS` (`AnalysisOutput`
  cannot be mapped as a model output schema!).
- Fails closed (`ProviderError(STRUCTURED_OUTPUT_INVALID)`) on cyclic/unmappable/lossy schemas.
- Full local Pydantic v2 validation (`AIAnalysisPayload.model_validate`) is ALWAYS enforced after
  receiving provider output so constraints stripped for provider compatibility are NEVER weakened.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any, Dict, List, Set, Tuple

from pydantic import Field

from core.ai_analysis.contracts.base import StrictImmutableModel, strict_json_loads
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.prompts.registry import (
    SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS,
    build_model_output_schema_dict,
)
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.serialization import canonical_dumps, sha256_canonical

GEMINI_SCHEMA_MAPPER_VERSION: str = "1.0.0"

_STRIPPED_META_KEYWORDS = frozenset({"$schema", "title", "default", "examples", "additionalProperties"})
_LOCALLY_ENFORCED_KEYWORDS = frozenset(
    {
        "pattern",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "uniqueItems",
        "format",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "additionalProperties",
    }
)
_SUPPORTED_GEMINI_JSON_SCHEMA_KEYWORDS = frozenset(
    {
        "type",
        "description",
        "enum",
        "const",
        "properties",
        "required",
        "items",
        "prefixItems",
        "anyOf",
        "nullable",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minimum",
        "maximum",
        "pattern",
        "format",
    }
)


class SchemaMappingReport(StrictImmutableModel):
    """Auditable record of deterministic JSON Schema mapping for Gemini Structured Outputs."""

    mapper_version: str = GEMINI_SCHEMA_MAPPER_VERSION
    source_schema_sha256: str
    mapped_schema_sha256: str
    refs_inlined_count: int = Field(..., ge=0)
    nullable_unions_normalized_count: int = Field(..., ge=0)
    stripped_meta_keywords: Tuple[str, ...] = ()
    constraints_re_enforced_locally: Tuple[str, ...] = ()
    mapped_schema_json: str


class GeminiSchemaMapper:
    """
    Deterministic schema mapper converting `AIAnalysisPayload` JSON Schema into
    Gemini v1beta `generationConfig.responseJsonSchema`.
    """

    def __init__(self, *, max_depth: int = 14) -> None:
        self._max_depth = max_depth

    def map_schema_dict(self, source_schema: Mapping[str, Any]) -> Tuple[Dict[str, Any], SchemaMappingReport]:
        if not isinstance(source_schema, Mapping):
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                "Source output schema must be a JSON object.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("SCHEMA_NOT_OBJECT",),
            )

        # 1. Strictly reject ANY system-exclusive field anywhere in the schema!
        forbidden_found: List[str] = []
        self._scan_forbidden_fields(source_schema, forbidden_found)
        if forbidden_found:
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                f"Model output schema illegally exposes system-exclusive fields: {sorted(set(forbidden_found))}.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("SYSTEM_EXCLUSIVE_FIELD_IN_SCHEMA",),
            )

        defs = source_schema.get("$defs", {})
        if not isinstance(defs, Mapping):
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                "Invalid $defs block in source JSON Schema.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("INVALID_SCHEMA_DEFS",),
            )

        stats = {
            "refs_inlined": 0,
            "nullables": 0,
            "stripped": set(),
            "local_constraints": set(),
        }
        mapped = self._transform_node(
            copy.deepcopy(dict(source_schema)),
            defs=defs,
            active_refs=set(),
            depth=0,
            stats=stats,
        )
        if not isinstance(mapped, dict) or mapped.get("type") != "object":
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                "Mapped Gemini structured output root schema must be type='object'.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("SCHEMA_ROOT_NOT_OBJECT",),
            )
        mapped.pop("$defs", None)
        # Ensure Gemini constrained decoding always emits explicit reference & limitation arrays on every claim
        claims_items = (
            mapped.get("properties", {}).get("claims", {}).get("items")
            if isinstance(mapped.get("properties"), dict)
            else None
        )
        if isinstance(claims_items, dict) and isinstance(claims_items.get("properties"), dict):
            req_set = set(claims_items.get("required") or [])
            for key in (
                "evidence_refs",
                "enrichment_refs",
                "knowledge_refs",
                "limitations",
                "remediation_priority",
                "priority_rationale",
            ):
                if key in claims_items["properties"]:
                    req_set.add(key)
            claims_items["required"] = sorted(req_set)

        mapped_json = canonical_dumps(mapped)
        report = SchemaMappingReport(
            source_schema_sha256=sha256_canonical(dict(source_schema)),
            mapped_schema_sha256=sha256_canonical(mapped),
            refs_inlined_count=stats["refs_inlined"],
            nullable_unions_normalized_count=stats["nullables"],
            stripped_meta_keywords=tuple(sorted(stats["stripped"])),
            constraints_re_enforced_locally=tuple(sorted(stats["local_constraints"])),
            mapped_schema_json=mapped_json,
        )
        return mapped, report

    def map_schema_json(self, source_schema_json: str) -> Tuple[Dict[str, Any], SchemaMappingReport]:
        try:
            parsed = strict_json_loads(source_schema_json)
        except Exception as exc:
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                f"Source output schema JSON is invalid: {type(exc).__name__}.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("INVALID_SCHEMA_JSON",),
            ) from exc
        if not isinstance(parsed, Mapping):
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                "Source output schema JSON root must be an object.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("SCHEMA_NOT_OBJECT",),
            )
        return self.map_schema_dict(parsed)

    def map_default_isae_model_schema(self) -> Tuple[Dict[str, Any], SchemaMappingReport]:
        """Maps the canonical Phase 3/7 `AIAnalysisPayload` JSON Schema."""
        return self.map_schema_dict(build_model_output_schema_dict())

    def _scan_forbidden_fields(self, node: Any, found: List[str]) -> None:
        if isinstance(node, Mapping):
            props = node.get("properties")
            if isinstance(props, Mapping):
                for key in props.keys():
                    if str(key) in SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS:
                        found.append(str(key))
            for val in node.values():
                self._scan_forbidden_fields(val, found)
        elif isinstance(node, (list, tuple)):
            for item in node:
                self._scan_forbidden_fields(item, found)

    def _transform_node(
        self,
        node: Any,
        *,
        defs: Mapping[str, Any],
        active_refs: Set[str],
        depth: int,
        stats: Dict[str, Any],
    ) -> Any:
        if depth > self._max_depth:
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                f"Schema nesting depth exceeded safe Gemini limit ({self._max_depth}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=("SCHEMA_DEPTH_EXCEEDED",),
            )

        if not isinstance(node, Mapping):
            return node

        # Reject unsupported logical combinators that cannot be mapped without losing semantics
        for unsupported_kw in ("not", "oneOf", "allOf", "patternProperties", "dependentRequired", "if", "then", "else"):
            if unsupported_kw in node:
                raise ProviderError(
                    ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                    f"Unsupported JSON Schema keyword {unsupported_kw!r} cannot be safely mapped without weakening contract.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=(f"UNSUPPORTED_SCHEMA_KEYWORD_{unsupported_kw.upper()}",),
                )

        # Resolve local $ref safely (cycle-checked)
        if "$ref" in node:
            ref_str = str(node["$ref"])
            prefix = "#/$defs/"
            if not ref_str.startswith(prefix):
                raise ProviderError(
                    ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                    f"External or non-local JSON Schema $ref is forbidden: {ref_str!r}.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("EXTERNAL_SCHEMA_REF_FORBIDDEN",),
                )
            def_name = ref_str[len(prefix) :]
            if def_name in active_refs:
                raise ProviderError(
                    ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                    f"Cyclic JSON Schema $ref detected ({def_name!r}); unsupported by Gemini structured output.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("CYCLIC_SCHEMA_REF",),
                )
            if def_name not in defs:
                raise ProviderError(
                    ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                    f"Unresolved JSON Schema $ref: {ref_str!r}.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("UNRESOLVED_SCHEMA_REF",),
                )
            stats["refs_inlined"] += 1
            merged = copy.deepcopy(dict(defs[def_name]))
            # Preserve sibling description if present
            if "description" in node and "description" not in merged:
                merged["description"] = node["description"]
            return self._transform_node(
                merged,
                defs=defs,
                active_refs=active_refs | {def_name},
                depth=depth + 1,
                stats=stats,
            )

        # Normalize Pydantic v2 nullable unions: anyOf: [<concrete>, {"type": "null"}]
        if "anyOf" in node and isinstance(node["anyOf"], list):
            variants = node["anyOf"]
            non_null = [v for v in variants if not (isinstance(v, Mapping) and v.get("type") == "null")]
            has_null = len(non_null) < len(variants)
            if has_null and len(non_null) == 1:
                stats["nullables"] += 1
                inner = self._transform_node(
                    dict(non_null[0]),
                    defs=defs,
                    active_refs=active_refs,
                    depth=depth + 1,
                    stats=stats,
                )
                if isinstance(inner, dict):
                    if "enum" in inner:
                        union_node: Dict[str, Any] = {"anyOf": [inner, {"type": "null"}]}
                        if "description" in node:
                            union_node["description"] = node["description"]
                        return union_node
                    if "type" in inner and isinstance(inner["type"], str):
                        inner["type"] = [inner["type"], "null"]
                    else:
                        inner["nullable"] = True
                    if "description" in node and "description" not in inner:
                        inner["description"] = node["description"]
                    return inner

        out: Dict[str, Any] = {}
        for k, v in node.items():
            if k == "$defs":
                continue
            if k in _LOCALLY_ENFORCED_KEYWORDS:
                stats["local_constraints"].add(k)
                stats["stripped"].add(k)
                continue
            if k in _STRIPPED_META_KEYWORDS:
                stats["stripped"].add(k)
                continue
            if k not in _SUPPORTED_GEMINI_JSON_SCHEMA_KEYWORDS:
                raise ProviderError(
                    ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                    f"Unrecognized JSON Schema keyword {k!r} rejected fail-closed.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("UNRECOGNIZED_SCHEMA_KEYWORD",),
                )
            if k == "properties" and isinstance(v, Mapping):
                out["properties"] = {
                    prop_name: self._transform_node(
                        prop_schema,
                        defs=defs,
                        active_refs=active_refs,
                        depth=depth + 1,
                        stats=stats,
                    )
                    for prop_name, prop_schema in sorted(v.items())
                }
            elif k == "items":
                out["items"] = self._transform_node(
                    v,
                    defs=defs,
                    active_refs=active_refs,
                    depth=depth + 1,
                    stats=stats,
                )
            elif k in ("anyOf", "prefixItems") and isinstance(v, list):
                out[k] = [
                    self._transform_node(
                        sub,
                        defs=defs,
                        active_refs=active_refs,
                        depth=depth + 1,
                        stats=stats,
                    )
                    for sub in v
                ]
            elif k == "const":
                # Represent JSON Schema const cleanly as single-value enum for broad Gemini compatibility
                out["enum"] = [v]
            elif k == "required" and isinstance(v, list):
                out["required"] = sorted(str(x) for x in v)
            else:
                out[k] = v
        return out
