"""
Explicit-Allowlist Gemini REST Request Mapper (Phase 8 — Section 15).

Design guarantees:
- Converts an abstract `PreparedProviderRequest` (or `ReviewedSyntheticFixture`) into official
  Gemini Developer API v1beta REST JSON wire payloads for `generateContent` and `countTokens`.
- Strict Explicit Allowlist: NEVER copies raw `PreparedProviderRequest`, `ContextManifest`,
  `owner_id`, `scan_id`, `analysis_id`, `PseudonymizationMap`, `input_fingerprint`,
  `privacy_gate_attestation_token`, or secrets onto the wire.
- Strictly separates `systemInstruction` (trusted prompt) from `contents` (untrusted delimited data).
- Explicitly disables/omits ALL external tools, Google Search Grounding, URL Context, Function Calling,
  Code Execution, File Upload, Agent Execution, and Persistent Context Caching.
- Validates model-supported parameters (e.g., rejects unsupported `thinkingConfig` when model does
  not support thinking or level is unsupported).
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from pydantic import Field

from core.ai_analysis.context.contracts import PreparedProviderRequest
from core.ai_analysis.contracts.base import StrictImmutableModel
from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.providers.capabilities import ModelCapabilityRecord
from core.ai_analysis.providers.config import (
    ProviderRuntimeSettings,
    ReviewedSyntheticFixture,
    ThinkingConfigSpec,
)
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.providers.gemini.schema_mapper import (
    GeminiSchemaMapper,
    SchemaMappingReport,
)
from core.ai_analysis.security.untrusted_content import UntrustedContentGuard
from core.ai_analysis.serialization import canonical_dumps


class MappedGeminiWireRequest(StrictImmutableModel):
    """Immutable mapped Gemini REST wire payload ready for FinalPrivacyPolicyGate."""

    operation: str = Field(..., pattern=r"^(generate_content|count_tokens)$")
    model_id: str = Field(..., min_length=1, max_length=120)
    endpoint_url: str = Field(..., min_length=8, max_length=2048)
    wire_body_json: str = Field(..., min_length=2)
    schema_mapping_report: Optional[SchemaMappingReport] = None

    @property
    def wire_body_bytes(self) -> bytes:
        return self.wire_body_json.encode("utf-8")


def build_gemini_endpoint_url(
    *,
    endpoint_base_url: str,
    api_version: str,
    model_id: Optional[str] = None,
    action: Optional[str] = None,
) -> str:
    """
    Constructs official Gemini Developer API REST URLs without EVER embedding API keys in query params.
    """
    base = endpoint_base_url.rstrip("/")
    ver = api_version.strip("/")
    if model_id is None:
        return f"{base}/{ver}/models"
    clean_model = model_id.strip().removeprefix("models/")
    if not clean_model or "/" in clean_model or "?" in clean_model or "#" in clean_model:
        raise ProviderError(
            ProviderErrorCode.INVALID_MODEL_ID,
            f"Unsafe or malformed Gemini model identifier: {model_id!r}.",
            provider_name="gemini",
            retryable=False,
            reason_codes=("MALFORMED_MODEL_ID",),
        )
    if action is None:
        return f"{base}/{ver}/models/{clean_model}"
    if action not in ("generateContent", "countTokens"):
        raise ProviderError(
            ProviderErrorCode.CONFIGURATION_ERROR,
            f"Unsupported Gemini REST action: {action!r}.",
            provider_name="gemini",
            retryable=False,
            reason_codes=("UNSUPPORTED_GEMINI_ACTION",),
        )
    return f"{base}/{ver}/models/{clean_model}:{action}"


class GeminiRequestMapper:
    """
    Deterministic Explicit-Allowlist mapper producing official Gemini v1beta REST wire JSON.
    """

    def __init__(self, *, schema_mapper: Optional[GeminiSchemaMapper] = None) -> None:
        self._schema_mapper = schema_mapper if schema_mapper is not None else GeminiSchemaMapper()

    def map_generate_content(
        self,
        prepared: PreparedProviderRequest,
        *,
        settings: ProviderRuntimeSettings,
        capability: Optional[ModelCapabilityRecord] = None,
    ) -> MappedGeminiWireRequest:
        """
        Maps an allowlisted `PreparedProviderRequest` to `POST /v1beta/models/{model}:generateContent`.
        """
        req = prepared.gate_approved_request.provider_request
        model_cfg = req.model_config_override
        self._assert_thinking_supported(settings.thinking_config, capability=capability, model_id=model_cfg.model_id)

        mapped_schema, schema_report = self._schema_mapper.map_schema_json(req.output_json_schema_json)
        delimited_user_content = UntrustedContentGuard.wrap_untrusted_data_envelope(
            "EXTERNAL_ANALYSIS_PAYLOAD_JSON",
            req.delimited_user_payload_json,
        )

        gen_cfg = self._build_generation_config(
            model_cfg=model_cfg,
            mapped_schema=mapped_schema,
            thinking_config=settings.thinking_config,
            capability=capability,
        )
        wire_obj: Dict[str, Any] = {
            "systemInstruction": {
                "parts": [{"text": req.system_instruction}],
            },
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": delimited_user_content}],
                }
            ],
            "generationConfig": gen_cfg,
        }
        # Explicit Allowlist: NO tools, NO toolConfig, NO cachedContent, NO safetySettings override!
        endpoint = build_gemini_endpoint_url(
            endpoint_base_url=settings.endpoint_base_url,
            api_version=settings.api_version,
            model_id=model_cfg.model_id,
            action="generateContent",
        )
        return MappedGeminiWireRequest(
            operation="generate_content",
            model_id=model_cfg.model_id,
            endpoint_url=endpoint,
            wire_body_json=canonical_dumps(wire_obj),
            schema_mapping_report=schema_report,
        )

    def map_count_tokens(
        self,
        prepared: PreparedProviderRequest,
        *,
        settings: ProviderRuntimeSettings,
        capability: Optional[ModelCapabilityRecord] = None,
    ) -> MappedGeminiWireRequest:
        """
        Maps a `PreparedProviderRequest` to `POST /v1beta/models/{model}:countTokens` using
        official Gemini `generateContentRequest` wrapper so systemInstruction and generationConfig
        are accounted for where supported by the API.
        """
        req = prepared.gate_approved_request.provider_request
        model_cfg = req.model_config_override
        mapped_schema, schema_report = self._schema_mapper.map_schema_json(req.output_json_schema_json)
        delimited_user_content = UntrustedContentGuard.wrap_untrusted_data_envelope(
            "EXTERNAL_ANALYSIS_PAYLOAD_JSON",
            req.delimited_user_payload_json,
        )
        gen_cfg = self._build_generation_config(
            model_cfg=model_cfg,
            mapped_schema=mapped_schema,
            thinking_config=settings.thinking_config,
            capability=capability,
        )
        clean_model = model_cfg.model_id.removeprefix("models/")
        wire_obj: Dict[str, Any] = {
            "generateContentRequest": {
                "model": f"models/{clean_model}",
                "systemInstruction": {
                    "parts": [{"text": req.system_instruction}],
                },
                "contents": [
                    {
                        "role": "user",
                        "parts": [{"text": delimited_user_content}],
                    }
                ],
                "generationConfig": gen_cfg,
            }
        }
        endpoint = build_gemini_endpoint_url(
            endpoint_base_url=settings.endpoint_base_url,
            api_version=settings.api_version,
            model_id=model_cfg.model_id,
            action="countTokens",
        )
        return MappedGeminiWireRequest(
            operation="count_tokens",
            model_id=model_cfg.model_id,
            endpoint_url=endpoint,
            wire_body_json=canonical_dumps(wire_obj),
            schema_mapping_report=schema_report,
        )

    def map_synthetic_fixture(
        self,
        fixture: ReviewedSyntheticFixture,
        *,
        operation: str,
        settings: ProviderRuntimeSettings,
        output_schema_json: Optional[str] = None,
        capability: Optional[ModelCapabilityRecord] = None,
    ) -> MappedGeminiWireRequest:
        """
        Maps a system-reviewed non-sensitive synthetic fixture for Section 14B / Section 28
        external compatibility verification.
        """
        model_cfg = settings.model_config_params
        self._assert_thinking_supported(settings.thinking_config, capability=capability, model_id=model_cfg.model_id)

        mapped_schema: Optional[Dict[str, Any]] = None
        schema_report: Optional[SchemaMappingReport] = None
        if output_schema_json is not None:
            mapped_schema, schema_report = self._schema_mapper.map_schema_json(output_schema_json)
        elif fixture.expected_schema_kind == "basic_json_schema" and fixture.custom_schema_json is not None:
            mapped_schema, schema_report = self._schema_mapper.map_schema_json(fixture.custom_schema_json)
        elif operation == "generate_content" or fixture.expected_schema_kind == "ai_analysis_payload":
            mapped_schema, schema_report = self._schema_mapper.map_default_isae_model_schema()

        delimited = UntrustedContentGuard.wrap_untrusted_data_envelope(
            fixture.fixture_id,
            fixture.user_payload_json,
        )
        if operation == "count_tokens":
            clean_model = model_cfg.model_id.removeprefix("models/")
            gen_req: Dict[str, Any] = {
                "model": f"models/{clean_model}",
                "systemInstruction": {"parts": [{"text": fixture.system_instruction}]},
                "contents": [{"role": "user", "parts": [{"text": delimited}]}],
            }
            if mapped_schema is not None:
                gen_req["generationConfig"] = self._build_generation_config(
                    model_cfg=model_cfg,
                    mapped_schema=mapped_schema,
                    thinking_config=settings.thinking_config,
                    capability=capability,
                )
            wire_obj: Dict[str, Any] = {"generateContentRequest": gen_req}
            action = "countTokens"
        elif operation == "generate_content":
            assert mapped_schema is not None
            gen_cfg = self._build_generation_config(
                model_cfg=model_cfg,
                mapped_schema=mapped_schema,
                thinking_config=settings.thinking_config,
                capability=capability,
            )
            wire_obj = {
                "systemInstruction": {"parts": [{"text": fixture.system_instruction}]},
                "contents": [{"role": "user", "parts": [{"text": delimited}]}],
                "generationConfig": gen_cfg,
            }
            action = "generateContent"
        else:
            raise ProviderError(
                ProviderErrorCode.CONFIGURATION_ERROR,
                f"Unsupported synthetic fixture operation: {operation!r}.",
                provider_name="gemini",
                retryable=False,
            )

        endpoint = build_gemini_endpoint_url(
            endpoint_base_url=settings.endpoint_base_url,
            api_version=settings.api_version,
            model_id=model_cfg.model_id,
            action=action,
        )
        return MappedGeminiWireRequest(
            operation=operation,
            model_id=model_cfg.model_id,
            endpoint_url=endpoint,
            wire_body_json=canonical_dumps(wire_obj),
            schema_mapping_report=schema_report,
        )

    @staticmethod
    def _assert_thinking_supported(
        thinking_config: ThinkingConfigSpec,
        *,
        capability: Optional[ModelCapabilityRecord],
        model_id: str,
    ) -> None:
        if not thinking_config.enabled:
            return
        if capability is not None:
            if capability.supports_thinking is not True:
                raise ProviderError(
                    ProviderErrorCode.MODEL_INCOMPATIBLE,
                    f"Model {model_id!r} does not support thinkingConfig.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("THINKING_NOT_SUPPORTED",),
                )
            if thinking_config.level not in capability.supported_thinking_levels:
                raise ProviderError(
                    ProviderErrorCode.CONFIGURATION_ERROR,
                    f"Thinking level {thinking_config.level!r} is unsupported for model {model_id!r}.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("UNSUPPORTED_THINKING_LEVEL",),
                )

    @staticmethod
    def _build_generation_config(
        *,
        model_cfg: ModelConfig,
        mapped_schema: Dict[str, Any],
        thinking_config: ThinkingConfigSpec,
        capability: Optional[ModelCapabilityRecord],
    ) -> Dict[str, Any]:
        max_out = model_cfg.max_output_tokens
        if capability is not None and capability.output_token_limit is not None:
            if max_out > capability.output_token_limit:
                raise ProviderError(
                    ProviderErrorCode.CONFIGURATION_ERROR,
                    f"Requested max_output_tokens ({max_out}) exceeds model limit ({capability.output_token_limit}).",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("MAX_OUTPUT_TOKENS_EXCEEDS_MODEL_LIMIT",),
                )
        gen_cfg: Dict[str, Any] = {
            "temperature": model_cfg.temperature,
            "topP": model_cfg.top_p,
            "maxOutputTokens": max_out,
            "responseMimeType": "application/json",
            "responseJsonSchema": mapped_schema,
        }
        if thinking_config.enabled and thinking_config.level is not None:
            gen_cfg["thinkingConfig"] = {"thinkingLevel": thinking_config.level}
        return gen_cfg
