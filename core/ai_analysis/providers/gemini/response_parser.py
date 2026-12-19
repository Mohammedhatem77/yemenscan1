"""
Strict Gemini REST Response Parser (Phase 8 — Sections 22 & 23).

Design guarantees:
- NEVER treats HTTP 200 as proof of a valid or complete response.
- Rejects empty responses, missing candidates, missing content, safety/prompt blocks,
  `MAX_TOKENS` truncation, malformed JSON, multiple concatenated JSON documents, duplicate
  JSON keys (`strict_json_loads`), unknown extra fields, and system-exclusive fields!
- Explicitly filters out internal reasoning/thought parts (`part.get("thought") is True`) so
  thought summaries are NEVER mixed into final JSON, stored, or published.
- Extracts real `usageMetadata` (`promptTokenCount`, `candidatesTokenCount`, `thoughtsTokenCount`,
  `cachedContentTokenCount`, `totalTokenCount`) and `modelVersion` without fabricating missing values.
- ALWAYS returns `validation_state="unvalidated_ai_output"` and `publishable=False` (Phase 10
  Validation Gateway `VG-01..VG-15` is NOT executed here).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, List, Literal, Optional

from pydantic import ValidationError

from core.ai_analysis.contracts.base import strict_json_loads
from core.ai_analysis.contracts.claims import AIAnalysisPayload
from core.ai_analysis.contracts.provider import ProviderResponse, TokenUsage
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.exceptions import CanonicalSerializationError
from core.ai_analysis.prompts.registry import SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS
from core.ai_analysis.providers.base import ProviderGenerationResult, ResponseProvenance
from core.ai_analysis.providers.capabilities import ModelCapabilitiesRegistry
from core.ai_analysis.providers.errors import ProviderError

_SAFETY_FINISH_REASONS = frozenset(
    {"SAFETY", "RECITATION", "PROHIBITED_CONTENT", "SPII", "BLOCKLIST", "MALFORMED_FUNCTION_CALL"}
)


def _scan_forbidden_system_keys(obj: Any, found: List[str]) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k) in SYSTEM_EXCLUSIVE_FORBIDDEN_MODEL_FIELDS:
                found.append(str(k))
            _scan_forbidden_system_keys(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _scan_forbidden_system_keys(item, found)


class GeminiResponseParser:
    """Strict parser converting official Gemini v1beta generateContent JSON into `ProviderGenerationResult`."""

    def parse_generate_content_response(
        self,
        *,
        body_bytes: bytes,
        request_id: str,
        requested_model_id: str,
        latency_ms: int,
        attempt_count: int = 1,
        response_provenance: ResponseProvenance = "actual_gemini",
        estimated_before_call: Optional[int] = None,
    ) -> ProviderGenerationResult:
        if not body_bytes or not body_bytes.strip():
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini returned an empty HTTP response body.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("EMPTY_RESPONSE_BODY",),
            )

        try:
            raw_envelope_text = body_bytes.decode("utf-8")
            envelope = strict_json_loads(raw_envelope_text)
        except (UnicodeDecodeError, CanonicalSerializationError) as exc:
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                f"Gemini HTTP envelope is not valid strict UTF-8 JSON ({type(exc).__name__}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MALFORMED_PROVIDER_ENVELOPE",),
            ) from exc

        if not isinstance(envelope, Mapping):
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini HTTP response envelope must be a JSON object.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("ENVELOPE_NOT_OBJECT",),
            )

        # Extract real usageMetadata and modelVersion upfront so even MAX_TOKENS / blocked / invalid
        # attempts preserve actual provider-reported token consumption without fabricating values.
        reported_model_version_raw = envelope.get("modelVersion")
        reported_model_version = (
            str(reported_model_version_raw).strip()
            if isinstance(reported_model_version_raw, str) and reported_model_version_raw.strip()
            else None
        )
        usage_meta = envelope.get("usageMetadata") if isinstance(envelope.get("usageMetadata"), Mapping) else None
        if usage_meta is not None and any(
            isinstance(usage_meta.get(k), int) and not isinstance(usage_meta.get(k), bool)
            for k in ("promptTokenCount", "candidatesTokenCount", "totalTokenCount", "thoughtsTokenCount")
        ):
            prompt_tok = int(usage_meta.get("promptTokenCount", 0) or 0)
            cand_tok = int(usage_meta.get("candidatesTokenCount", 0) or 0)
            thought_tok = (
                int(usage_meta["thoughtsTokenCount"])
                if isinstance(usage_meta.get("thoughtsTokenCount"), int)
                and not isinstance(usage_meta.get("thoughtsTokenCount"), bool)
                else None
            )
            cached_tok = (
                int(usage_meta["cachedContentTokenCount"])
                if isinstance(usage_meta.get("cachedContentTokenCount"), int)
                and not isinstance(usage_meta.get("cachedContentTokenCount"), bool)
                else None
            )
            raw_total = int(usage_meta.get("totalTokenCount", 0) or 0)
            effective_total = max(raw_total, prompt_tok + cand_tok + (thought_tok or 0))
            usage_source: Literal["actual_provider_reported", "estimated_local", "unknown"] = "actual_provider_reported"
        else:
            prompt_tok = 0
            cand_tok = 0
            thought_tok = None
            cached_tok = None
            effective_total = 0
            usage_source = "unknown"

        extracted_token_usage = TokenUsage(
            prompt_tokens=prompt_tok,
            output_tokens=cand_tok,
            total_tokens=effective_total,
            thinking_tokens=thought_tok,
            estimated_before_call=estimated_before_call,
            usage_source=usage_source,
        )

        # Check promptFeedback block (provider refusal before candidate generation)
        prompt_fb = envelope.get("promptFeedback")
        if isinstance(prompt_fb, Mapping) and prompt_fb.get("blockReason"):
            block_reason = str(prompt_fb["blockReason"])
            raise ProviderError(
                ProviderErrorCode.SAFETY_BLOCKED,
                f"Gemini blocked request via promptFeedback (blockReason={block_reason}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=(f"PROMPT_BLOCKED_{block_reason}",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                finish_reason="SAFETY",
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            )

        candidates = envelope.get("candidates")
        if not isinstance(candidates, list) or len(candidates) == 0:
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini response contained no candidates.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MISSING_CANDIDATES",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            )

        primary = candidates[0]
        if not isinstance(primary, Mapping):
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini primary candidate is malformed.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MALFORMED_CANDIDATE",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            )

        raw_finish = str(primary.get("finishReason") or "OTHER").upper()
        if raw_finish == "MAX_TOKENS":
            raise ProviderError(
                ProviderErrorCode.TRUNCATED_RESPONSE,
                (
                    "Gemini response was truncated due to MAX_TOKENS; truncated JSON is rejected fail-closed "
                    f"(prompt={prompt_tok}, output={cand_tok}, thinking={thought_tok}, total={effective_total}, source={usage_source})."
                ),
                provider_name="gemini",
                retryable=False,
                reason_codes=("OUTPUT_TRUNCATED_MAX_TOKENS",),
                token_usage=extracted_token_usage,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                finish_reason="MAX_TOKENS",
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            )
        if raw_finish in _SAFETY_FINISH_REASONS:
            raise ProviderError(
                ProviderErrorCode.SAFETY_BLOCKED,
                f"Gemini blocked candidate output (finishReason={raw_finish}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=(f"CANDIDATE_BLOCKED_{raw_finish}",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                finish_reason=raw_finish,
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            )

        mapped_finish: Literal["STOP", "MAX_TOKENS", "SAFETY", "RECITATION", "OTHER"] = (
            raw_finish if raw_finish in ("STOP", "MAX_TOKENS", "SAFETY", "RECITATION") else "OTHER"  # type: ignore[assignment]
        )

        # Extract ONLY non-thought text parts (NEVER mix thought summaries into JSON!)
        content = primary.get("content")
        if not isinstance(content, Mapping) or not isinstance(content.get("parts"), list):
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini candidate is missing content.parts.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MISSING_CONTENT_PARTS",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                finish_reason=raw_finish,
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            )

        text_parts: List[str] = []
        for part in content["parts"]:
            if not isinstance(part, Mapping):
                continue
            # Explicitly discard internal thinking / thought summary parts!
            if part.get("thought") is True:
                continue
            if "text" in part and isinstance(part["text"], str):
                text_parts.append(part["text"])

        combined_json_text = "".join(text_parts).strip()
        if not combined_json_text:
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini candidate contained no non-thought text output.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("EMPTY_CANDIDATE_TEXT",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                finish_reason=raw_finish,
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            )

        # Strict JSON parsing (rejects malformed JSON, trailing extra JSON docs, duplicate keys, NFC collisions!)
        try:
            parsed_model_obj = strict_json_loads(combined_json_text)
        except CanonicalSerializationError as exc:
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                f"Gemini output failed strict JSON parsing (malformed, duplicate keys, or multi-doc): {type(exc).__name__}.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("STRUCTURED_JSON_PARSE_FAILED",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                finish_reason=raw_finish,
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            ) from exc

        if not isinstance(parsed_model_obj, Mapping):
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                "Gemini structured JSON root must be an object conforming to AIAnalysisPayload.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("STRUCTURED_JSON_NOT_OBJECT",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                finish_reason=raw_finish,
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            )

        # Strictly block any system-exclusive fields emitted by the model
        forbidden_sys_keys: List[str] = []
        _scan_forbidden_system_keys(parsed_model_obj, forbidden_sys_keys)
        if forbidden_sys_keys:
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                f"Model emitted forbidden system-exclusive field(s): {sorted(set(forbidden_sys_keys))}.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MODEL_EMITTED_SYSTEM_EXCLUSIVE_FIELD",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                finish_reason=raw_finish,
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            )

        # Strict Pydantic v2 AIAnalysisPayload contract validation (extra='forbid')
        try:
            ai_payload = AIAnalysisPayload.model_validate(parsed_model_obj)
        except ValidationError as exc:
            errs = exc.errors()
            summary = "; ".join(
                f"{'.'.join(str(p) for p in e.get('loc', ()))}: {str(e.get('msg', ''))[:100]}"
                for e in errs[:2]
            )
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                f"Gemini JSON violated AIAnalysisPayload contract ({len(errs)} validation error(s): {summary}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=("AI_ANALYSIS_PAYLOAD_CONTRACT_VIOLATION",),
                token_usage=extracted_token_usage if usage_source == "actual_provider_reported" else None,
                thinking_tokens=thought_tok,
                cached_tokens=cached_tok,
                finish_reason=raw_finish,
                reported_model_version=reported_model_version,
                usage_source=usage_source,
            ) from exc

        # Check real reported model version against requested model (zero silent substitution!)
        mismatch_warn = ModelCapabilitiesRegistry.assert_reported_model_consistent(
            provider_id="gemini",
            requested_model_id=requested_model_id,
            reported_model_id=reported_model_version,
        )

        response_id = envelope.get("responseId")
        trace_id = str(response_id).strip()[:256] if isinstance(response_id, str) and response_id.strip() else None

        provider_resp = ProviderResponse(
            request_id=request_id,
            provider_name="gemini",
            requested_model_id=requested_model_id,
            actual_model_id=reported_model_version or requested_model_id,
            finish_reason=mapped_finish,
            raw_json_text=combined_json_text,
            token_usage=extracted_token_usage,
            latency_ms=max(0, int(latency_ms)),
            provider_trace_id=trace_id,
        )

        return ProviderGenerationResult(
            provider_response=provider_resp,
            parsed_payload=ai_payload,
            validation_state="unvalidated_ai_output",
            publishable=False,
            response_provenance=response_provenance,
            reported_model_version=reported_model_version,
            thinking_tokens=thought_tok,
            cached_tokens=cached_tok,
            attempt_count=attempt_count,
            model_mismatch_warning=mismatch_warn,
            safety_status="not_blocked",
        )

    def parse_basic_structured_probe_response(
        self,
        *,
        body_bytes: bytes,
        request_id: str,
        requested_model_id: str,
        latency_ms: int,
        attempt_count: int = 1,
        response_provenance: ResponseProvenance = "actual_gemini",
    ) -> dict[str, Any]:
        """
        Strict parser for Live Test 5 (`SYNTH-COMPAT-003` basic JSON schema compatibility probe).
        Applies the same fail-closed envelope checks, thought-part exclusion, strict JSON parsing,
        forbidden system-field checks, schema validation (`status='ok'`, `synthetic_probe=True`, `note`),
        and provenance extraction without weakening `AIAnalysisPayload`.
        """
        if not body_bytes or not body_bytes.strip():
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini returned an empty HTTP response body.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("EMPTY_RESPONSE_BODY",),
            )
        try:
            envelope = strict_json_loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, CanonicalSerializationError) as exc:
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                f"Gemini HTTP envelope is not valid strict UTF-8 JSON ({type(exc).__name__}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MALFORMED_PROVIDER_ENVELOPE",),
            ) from exc
        if not isinstance(envelope, Mapping):
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini HTTP response envelope must be a JSON object.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("ENVELOPE_NOT_OBJECT",),
            )
        prompt_fb = envelope.get("promptFeedback")
        if isinstance(prompt_fb, Mapping) and prompt_fb.get("blockReason"):
            block_reason = str(prompt_fb["blockReason"])
            raise ProviderError(
                ProviderErrorCode.SAFETY_BLOCKED,
                f"Gemini blocked request via promptFeedback (blockReason={block_reason}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=(f"PROMPT_BLOCKED_{block_reason}",),
            )
        candidates = envelope.get("candidates")
        if not isinstance(candidates, list) or not candidates or not isinstance(candidates[0], Mapping):
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini response contained no valid candidate.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MISSING_CANDIDATES",),
            )
        primary = candidates[0]
        raw_finish = str(primary.get("finishReason") or "OTHER").upper()
        if raw_finish == "MAX_TOKENS":
            raise ProviderError(
                ProviderErrorCode.TRUNCATED_RESPONSE,
                "Gemini basic probe response was truncated due to MAX_TOKENS.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("OUTPUT_TRUNCATED_MAX_TOKENS",),
            )
        if raw_finish in _SAFETY_FINISH_REASONS:
            raise ProviderError(
                ProviderErrorCode.SAFETY_BLOCKED,
                f"Gemini blocked candidate output (finishReason={raw_finish}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=(f"CANDIDATE_BLOCKED_{raw_finish}",),
            )
        content = primary.get("content")
        if not isinstance(content, Mapping) or not isinstance(content.get("parts"), list):
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini candidate is missing content.parts.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MISSING_CONTENT_PARTS",),
            )
        text_parts = [
            p["text"]
            for p in content["parts"]
            if isinstance(p, Mapping) and p.get("thought") is not True and isinstance(p.get("text"), str)
        ]
        combined = "".join(text_parts).strip()
        if not combined:
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini candidate contained no non-thought text output.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("EMPTY_CANDIDATE_TEXT",),
            )
        try:
            parsed = strict_json_loads(combined)
        except CanonicalSerializationError as exc:
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                f"Gemini basic probe output failed strict JSON parsing ({type(exc).__name__}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=("STRUCTURED_JSON_PARSE_FAILED",),
            ) from exc
        if not isinstance(parsed, Mapping):
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                "Gemini basic probe output must be a JSON object.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("STRUCTURED_JSON_NOT_OBJECT",),
            )
        forbidden_sys: List[str] = []
        _scan_forbidden_system_keys(parsed, forbidden_sys)
        if forbidden_sys:
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                f"Model emitted forbidden system-exclusive field(s): {sorted(set(forbidden_sys))}.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("MODEL_EMITTED_SYSTEM_EXCLUSIVE_FIELD",),
            )
        expected_keys = {"status", "synthetic_probe", "note"}
        if (
            set(parsed.keys()) != expected_keys
            or parsed.get("status") != "ok"
            or parsed.get("synthetic_probe") is not True
            or not isinstance(parsed.get("note"), str)
            or not (5 <= len(parsed["note"].strip()) <= 200)
        ):
            raise ProviderError(
                ProviderErrorCode.STRUCTURED_OUTPUT_INVALID,
                "Gemini basic structured output did not conform to the reviewed basic probe schema.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("BASIC_STRUCTURED_SCHEMA_VIOLATION",),
            )

        reported_model_version_raw = envelope.get("modelVersion")
        reported_model_version = (
            str(reported_model_version_raw).strip()
            if isinstance(reported_model_version_raw, str) and reported_model_version_raw.strip()
            else None
        )
        mismatch_warn = ModelCapabilitiesRegistry.assert_reported_model_consistent(
            provider_id="gemini",
            requested_model_id=requested_model_id,
            reported_model_id=reported_model_version,
        )
        usage_meta = envelope.get("usageMetadata") if isinstance(envelope.get("usageMetadata"), Mapping) else {}
        prompt_tok = int(usage_meta.get("promptTokenCount", 0) or 0)
        cand_tok = int(usage_meta.get("candidatesTokenCount", 0) or 0)
        thought_tok = (
            int(usage_meta["thoughtsTokenCount"])
            if isinstance(usage_meta.get("thoughtsTokenCount"), int)
            and not isinstance(usage_meta.get("thoughtsTokenCount"), bool)
            else None
        )
        total_tok = int(usage_meta.get("totalTokenCount", 0) or 0)
        response_id = envelope.get("responseId")
        return {
            "request_id": request_id,
            "requested_model_id": requested_model_id,
            "reported_model_version": reported_model_version,
            "model_mismatch_warning": mismatch_warn,
            "response_id": str(response_id).strip()[:256] if isinstance(response_id, str) and response_id.strip() else None,
            "finish_reason": raw_finish,
            "parsed_object": dict(parsed),
            "token_usage": {
                "prompt_tokens": prompt_tok,
                "output_tokens": cand_tok,
                "thinking_tokens": thought_tok,
                "total_tokens": max(total_tok, prompt_tok + cand_tok + (thought_tok or 0)),
            },
            "latency_ms": max(0, int(latency_ms)),
            "attempt_count": attempt_count,
            "response_provenance": response_provenance,
            "validation_state": "unvalidated_ai_output",
            "publishable": False,
        }
