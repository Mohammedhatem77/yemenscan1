"""
Strict immutable Pydantic v2 base contract model for ISAE.

Enforces:
- `extra="forbid"` across all contracts and nested sub-models.
- `frozen=True` preventing attribute reassignment.
- `allow_inf_nan=False` rejecting NaN/Infinity floats at contract boundaries.
- `validate_default=True` and `revalidate_instances="always"` so copy/reconstruction paths
  never bypass validation.
- Strict non-bool integer and non-empty string validators reusable across contracts.
"""

from __future__ import annotations

import json
import math
import unicodedata
from typing import Any, ClassVar, Optional, Union

from pydantic import BaseModel, ConfigDict

from core.ai_analysis.enums import InformationTrustCategory
from core.ai_analysis.exceptions import CanonicalSerializationError

CONTRACT_VERSION: str = "1.1.0"
SHA256_HEX_PATTERN: str = r"^[0-9a-f]{64}$"


def _reject_duplicate_and_nfc_colliding_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """
    JSON object_pairs_hook rejecting both exact duplicate keys and distinct keys
    that collide after Unicode NFC normalization (preventing silent overwrite).
    """
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalSerializationError(f"Duplicate JSON object key rejected: {key!r}.")
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            raise CanonicalSerializationError(
                f"JSON object keys {seen_nfc[nfc_key]!r} and {key!r} collide after Unicode NFC normalization."
            )
        seen_nfc[nfc_key] = key
        result[key] = value
    return result


def _reject_non_standard_json_constant(token: str) -> Any:
    raise CanonicalSerializationError(f"Non-standard JSON numeric constant rejected: {token!r}.")


def strict_json_loads(json_data: Union[str, bytes, bytearray]) -> Any:
    """
    Strict JSON parser for approved ISAE read boundaries:
    - Rejects exact duplicate JSON keys.
    - Rejects Unicode NFC key collisions.
    - Rejects NaN, Infinity, and -Infinity constants.
    """
    if isinstance(json_data, (bytes, bytearray)):
        try:
            text = json_data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanonicalSerializationError(f"Invalid UTF-8 JSON bytes: {exc}") from exc
    elif isinstance(json_data, str):
        text = json_data
    else:
        raise CanonicalSerializationError(f"Expected str/bytes JSON input, got {type(json_data).__name__}.")

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_and_nfc_colliding_keys,
            parse_constant=_reject_non_standard_json_constant,
        )
    except CanonicalSerializationError:
        raise
    except json.JSONDecodeError as exc:
        raise CanonicalSerializationError(f"Malformed JSON payload: {exc}") from exc


def reject_bool_as_int(value: Any) -> Any:
    """Prevents Python `bool` (subclass of `int`) from silently coercing into integer fields."""
    if isinstance(value, bool):
        raise ValueError("Boolean value is not permitted for an integer field.")
    if isinstance(value, float):
        raise ValueError("Float value is not permitted for a strict integer field.")
    if isinstance(value, str):
        raise ValueError("String value is not permitted for a strict integer field.")
    return value


def reject_bool_or_non_finite_float(value: Any) -> Any:
    """Prevents bool/string coercion and NaN/Infinity values on strict float fields."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("Boolean value is not permitted for a float field.")
    if isinstance(value, str):
        raise ValueError("String value is not permitted for a strict float field.")
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isnan(fval) or math.isinf(fval):
            raise ValueError("Non-finite float values (NaN, Infinity) are forbidden.")
        return fval
    return value


def reject_non_bool(value: Any) -> Any:
    """Prevents implicit string/int coercion (e.g. 'true', 1, 0) into strict boolean fields."""
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ValueError("Strict boolean value (True/False) is required without implicit coercion.")
    return value


def require_non_blank_str(value: str, field_label: str = "field") -> str:
    """Ensures a required string field is not blank/whitespace-only."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_label} must be a non-empty, non-whitespace string.")
    return value


class StrictImmutableModel(BaseModel):
    """
    Base class for all ISAE v2.1 Pydantic v2 contracts.

    Notes on Deep Immutability:
    - `frozen=True` blocks direct attribute reassignment.
    - All collection fields in subclasses MUST use immutable `Tuple[...]` (never `list`/`dict`/`set`)
      so nested collections cannot be mutated in place.
    - `revalidate_instances="always"` guarantees nested models and reconstructed instances
      always pass full validation.
    """

    trust_category: ClassVar[Optional[InformationTrustCategory]] = None

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        allow_inf_nan=False,
        validate_default=True,
        revalidate_instances="always",
        ser_json_inf_nan="null",
    )

    @classmethod
    def model_validate_json(  # type: ignore[override]
        cls,
        json_data: Union[str, bytes, bytearray],
        *,
        strict: Optional[bool] = None,
        context: Optional[Any] = None,
        by_alias: Optional[bool] = None,
        by_name: Optional[bool] = None,
    ):
        """
        Approved JSON read boundary override: rejects duplicate JSON keys, Unicode NFC key
        collisions, and NaN/Infinity constants BEFORE Pydantic model validation.
        """
        parsed = strict_json_loads(json_data)
        return cls.model_validate(
            parsed,
            strict=strict,
            context=context,
            by_alias=by_alias,
            by_name=by_name,
        )

    def model_copy(self, *, update: Optional[dict[str, Any]] = None, deep: bool = False):  # type: ignore[override]
        """
        Override `model_copy` so copying with updates ALWAYS re-validates via `model_validate`,
        preventing validation bypass through `model_copy(update=...)`.
        """
        data = self.model_dump(mode="python")
        if update:
            data.update(update)
        return type(self).model_validate(data)
