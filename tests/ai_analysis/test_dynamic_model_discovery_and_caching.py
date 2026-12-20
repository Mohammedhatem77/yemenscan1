"""
Targeted offline tests for centralized dynamic Gemini model discovery, TTL caching,
compatibility verification, and specific error reporting (ZERO live network calls).
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta, timezone
from typing import List

from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.privacy import (
    FinalPrivacyPolicyGate,
    PrivacyAttestationService,
    PrivacyPolicyConfig,
    PrivacyPolicyEngine,
)
from core.ai_analysis.providers.capabilities import (
    ModelCapabilitiesRegistry,
    validate_gemini_model_id_format,
)
from core.ai_analysis.providers.config import ProviderRuntimeSettings, ThinkingConfigSpec
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.providers.gemini.adapter import GeminiProviderAdapter
from core.ai_analysis.providers.gemini.transport import HttpResponseData, TransportProtocol


class _DiscoveryTransport(TransportProtocol):
    def __init__(self, responses_by_suffix: dict[str, HttpResponseData]) -> None:
        self._map = responses_by_suffix
        self.urls_called: List[str] = []

    def send(self, *, method, url, headers, body_bytes=None, connect_timeout_sec=15.0, read_timeout_sec=60.0, max_response_bytes=2_097_152) -> HttpResponseData:
        self.urls_called.append(f"{method} {url}")
        for suffix, resp in self._map.items():
            if url.endswith(suffix):
                return resp
        return HttpResponseData(status_code=404, headers={}, body_bytes=b'{"error":{"code":404,"status":"NOT_FOUND"}}')

    def close(self) -> None:
        return None


def _make_adapter(model_id: str, registry: ModelCapabilitiesRegistry, transport: _DiscoveryTransport, *, thinking_level=None):
    pol = PrivacyPolicyConfig(allow_external_ai=True, allowed_providers=("gemini",), allowed_models=(model_id,))
    att = PrivacyAttestationService(signing_key=b"M" * 48)
    gate = FinalPrivacyPolicyGate(policy_engine=PrivacyPolicyEngine(policy=pol), attestation_service=att)
    settings = ProviderRuntimeSettings(
        provider_name="gemini",
        model_id=model_id,
        ai_enabled=True,
        execution_mode="production",
        account_tier="free_tier",
        model_config_params=ModelConfig(model_id=model_id, max_output_tokens=16_384),
        thinking_config=(
            ThinkingConfigSpec(enabled=True, level=thinking_level)
            if thinking_level is not None
            else ThinkingConfigSpec(enabled=False, level=None)
        ),
    )
    return GeminiProviderAdapter(
        settings=settings,
        privacy_gate=gate,
        attestation_service=att,
        capabilities_registry=registry,
        transport=transport,
        environ={"GEMINI_API_KEY": "AIzaSyOfflineDynamicModelTestKey0000000000000"},
        allow_live_runtime=True,
    )


class TestDynamicModelDiscoveryAndCaching(unittest.TestCase):
    def test_01_model_id_format_validation(self) -> None:
        self.assertEqual(validate_gemini_model_id_format("gemini-3.6-flash"), "gemini-3.6-flash")
        self.assertEqual(validate_gemini_model_id_format("models/gemini-3.6-flash"), "gemini-3.6-flash")
        for bad in ("", "   ", "gemini/../secret", "gemini-3?key=x", "bad model name"):
            with self.assertRaises(ProviderError) as ctx:
                validate_gemini_model_id_format(bad)
            self.assertEqual(ctx.exception.provider_error_code, ProviderErrorCode.INVALID_MODEL_ID)
            self.assertIn("MALFORMED_MODEL_ID", ctx.exception.reason_codes)

    def test_02_dynamic_discovery_caches_any_new_compatible_gemini_model_with_ttl(self) -> None:
        reg = ModelCapabilitiesRegistry.with_documented_defaults(default_ttl_seconds=3600)
        self.assertIsNone(reg.get("gemini", "gemini-3.6-flash"), "New model must NOT require hardcoding!")

        meta_body = json.dumps(
            {
                "name": "models/gemini-3.6-flash",
                "version": "3.6-flash-001",
                "inputTokenLimit": 1_048_576,
                "outputTokenLimit": 65_536,
                "supportedGenerationMethods": ["generateContent", "countTokens"],
                "thinking": True,
            }
        ).encode("utf-8")
        transport = _DiscoveryTransport({"/models/gemini-3.6-flash": HttpResponseData(status_code=200, headers={}, body_bytes=meta_body)})
        adapter = _make_adapter("gemini-3.6-flash", reg, transport)

        rec = adapter.get_model_capabilities("gemini-3.6-flash")
        self.assertEqual(rec.model_id, "gemini-3.6-flash")
        self.assertEqual(rec.verification_status, "live_verified")
        self.assertEqual(rec.input_token_limit, 1_048_576)
        self.assertEqual(rec.output_token_limit, 65_536)
        self.assertTrue(rec.supports_structured_outputs)
        self.assertTrue(rec.supports_thinking)
        self.assertEqual(len(transport.urls_called), 1)

        # Fresh cache hit within TTL -> returns cached record immediately
        self.assertIsNotNone(reg.get_fresh_live("gemini", "gemini-3.6-flash"))
        comp = reg.check_compatibility("gemini", "gemini-3.6-flash", require_live_verification=True, schema_compatible=True)
        self.assertTrue(comp.is_compatible)
        self.assertEqual(comp.blocking_reasons, ())

        # After TTL expires -> get_fresh_live returns None so caller re-verifies!
        future = datetime.now(timezone.utc) + timedelta(seconds=3700)
        self.assertIsNone(reg.get_fresh_live("gemini", "gemini-3.6-flash", now=future))

    def test_03_incompatible_and_missing_models_rejected_with_specific_reasons_zero_fallback(self) -> None:
        reg = ModelCapabilitiesRegistry.with_documented_defaults()
        embed_body = json.dumps(
            {
                "name": "models/text-embedding-004",
                "version": "004",
                "inputTokenLimit": 2048,
                "outputTokenLimit": 1,
                "supportedGenerationMethods": ["embedContent"],
            }
        ).encode("utf-8")
        no_think_body = json.dumps(
            {
                "name": "models/gemini-2.5-flash-lite",
                "version": "001",
                "inputTokenLimit": 1_048_576,
                "outputTokenLimit": 65_536,
                "supportedGenerationMethods": ["generateContent", "countTokens"],
                "thinking": False,
            }
        ).encode("utf-8")
        transport = _DiscoveryTransport(
            {
                "/models/text-embedding-004": HttpResponseData(status_code=200, headers={}, body_bytes=embed_body),
                "/models/gemini-2.5-flash-lite": HttpResponseData(status_code=200, headers={}, body_bytes=no_think_body),
            }
        )

        # A. Embedding model -> rejected for missing generateContent & structured outputs (NO fallback!)
        ad_emb = _make_adapter("text-embedding-004", reg, transport)
        ad_emb.get_model_capabilities("text-embedding-004")
        comp_emb = reg.check_compatibility("gemini", "text-embedding-004", require_live_verification=True)
        self.assertFalse(comp_emb.is_compatible)
        self.assertFalse(comp_emb.silent_fallback_applied)
        self.assertIn("GENERATE_CONTENT_NOT_SUPPORTED", comp_emb.blocking_reasons)
        self.assertIn("STRUCTURED_OUTPUTS_NOT_SUPPORTED", comp_emb.blocking_reasons)

        # B. Model without thinking when thinking_level='MEDIUM' requested -> explicit THINKING_CONFIG_NOT_SUPPORTED
        ad_nt = _make_adapter("gemini-2.5-flash-lite", reg, transport, thinking_level="MEDIUM")
        ad_nt.get_model_capabilities("gemini-2.5-flash-lite")
        comp_nt = reg.check_compatibility(
            "gemini", "gemini-2.5-flash-lite", require_live_verification=True, requested_thinking_level="MEDIUM"
        )
        self.assertFalse(comp_nt.is_compatible)
        self.assertIn("THINKING_CONFIG_NOT_SUPPORTED", comp_nt.blocking_reasons)

        # C. Unknown / non-existent model (HTTP 404) -> INVALID_MODEL_ID
        ad_404 = _make_adapter("gemini-nonexistent-99", reg, transport)
        with self.assertRaises(ProviderError) as ctx_404:
            ad_404.get_model_capabilities("gemini-nonexistent-99")
        self.assertEqual(ctx_404.exception.provider_error_code, ProviderErrorCode.INVALID_MODEL_ID)
        self.assertIn("HTTP_404_MODEL_OR_ENDPOINT_NOT_FOUND", ctx_404.exception.reason_codes)


if __name__ == "__main__":
    unittest.main()
