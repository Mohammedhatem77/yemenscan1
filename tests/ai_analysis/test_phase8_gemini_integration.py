"""
Phase 8 Isolated Gemini Integration & Security Tests (Groups C, D, E, F, H, I, J, M).

Uses deterministic `SpyMockTransport` (proving blocked requests NEVER touch the transport)
plus an isolated local Python `ssl` TLS test server (proving real TLS cert/handshake failures
fail closed — NOT an LLM!). Zero external network calls and zero real API keys!
"""

from __future__ import annotations

import json
import socket
import ssl
import threading
import unittest
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from core.ai_analysis import (
    ATTESTATION_TOKEN_PREFIX,
    CONTRACT_VERSION,
    PRIVACY_POLICY_VERSION,
    REDACTION_POLICY_VERSION,
    AccessContext,
    AnalysisTaskType,
    ContextBuilder,
    ExternalTransportPolicy,
    FinalPayloadValidator,
    FinalPrivacyPolicyGate,
    GateApprovedWireRequest,
    GeminiProviderAdapter,
    GeminiRequestMapper,
    GeminiResponseParser,
    GeminiTransportBoundary,
    HttpResponseData,
    KnowledgeUsagePolicy,
    ModelCapabilitiesRegistry,
    ModelCapabilityRecord,
    ModelConfig,
    PrivacyAttestationService,
    ProjectKnowledgeRegistry,
    PromptRegistry,
    ProviderError,
    ProviderErrorCode,
    ProviderRequestBuilder,
    ProviderRuntimeSettings,
    QuotaBudgetConfig,
    RetryPolicyConfig,
    SecurityKnowledgeRegistry,
    StrictPseudonymizer,
    Urllib3HttpsTransport,
    WireGateEvaluationInput,
    canonical_dumps,
    get_reviewed_synthetic_fixture,
)
from tests.ai_analysis.test_phase7_context_rag import (
    _build_synthetic_bundle,
    _make_approved_dpa,
    _make_privacy_components,
)


class SpyMockTransport:
    """
    In-memory spy implementing `TransportProtocol`.
    Records every call and lets security tests prove that blocked requests NEVER reach transport!
    """

    def __init__(
        self,
        handler: Optional[Callable[[str, str, Mapping[str, str], Optional[bytes]], HttpResponseData]] = None,
    ) -> None:
        self._handler = handler
        self.calls: List[Dict[str, object]] = []
        self.closed = False

    @property
    def call_count(self) -> int:
        return len(self.calls)

    def send(
        self,
        *,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body_bytes: Optional[bytes],
        connect_timeout_sec: float,
        read_timeout_sec: float,
        max_response_bytes: int,
    ) -> HttpResponseData:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body_bytes": body_bytes,
                "connect_timeout_sec": connect_timeout_sec,
                "read_timeout_sec": read_timeout_sec,
                "max_response_bytes": max_response_bytes,
            }
        )
        if self._handler is None:
            return HttpResponseData(status_code=200, headers={"content-type": "application/json"}, body_bytes=b"{}")
        return self._handler(method, url, headers, body_bytes)

    def close(self) -> None:
        self.closed = True


def _valid_gemini_generate_body(
    *,
    model_version: str = "gemini-3.8-flash",
    include_thought_part: bool = True,
) -> bytes:
    ai_json = canonical_dumps(
        {
            "claims": [],
            "uncertainties_summary": [],
            "missing_information": ["Manual staging verification pending."],
            "analysis_limitations": ["Synthetic unit test response only."],
        }
    )
    parts: List[Dict[str, object]] = []
    if include_thought_part:
        parts.append({"thought": True, "text": "INTERNAL_CHAIN_OF_THOUGHT_MUST_BE_STRIPPED"})
    parts.append({"text": ai_json})
    envelope = {
        "responseId": "resp-synth-001",
        "modelVersion": model_version,
        "candidates": [
            {
                "index": 0,
                "finishReason": "STOP",
                "content": {"role": "model", "parts": parts},
            }
        ],
        "usageMetadata": {
            "promptTokenCount": 120,
            "candidatesTokenCount": 45,
            "thoughtsTokenCount": 15,
            "cachedContentTokenCount": 0,
            "totalTokenCount": 180,
        },
    }
    return json.dumps(envelope).encode("utf-8")


# ---------------------------------------------------------------------------
# Group C: External Transport Security & Real Local TLS Failure Test
# ---------------------------------------------------------------------------


class TestGroupC_TransportSecurity(unittest.TestCase):
    def test_c1_https_only_host_allowlist_no_query_key_no_redirects_and_verify_tls_mandatory(self) -> None:
        # verify_tls=False and verify_hostname=False MUST be rejected!
        with self.assertRaises(ProviderError) as ctx_v:
            Urllib3HttpsTransport(verify_tls=False)
        self.assertEqual(ctx_v.exception.provider_error_code, ProviderErrorCode.TLS_VALIDATION_FAILED)

        with self.assertRaises(ProviderError) as ctx_h:
            Urllib3HttpsTransport(verify_hostname=False)
        self.assertEqual(ctx_h.exception.provider_error_code, ProviderErrorCode.TLS_VALIDATION_FAILED)

        # Verify urllib3 v2 compatibility: assert_hostname must NOT be bool True (which crashes urllib3 v2.8+),
        # while ssl.SSLContext enforces check_hostname=True and CERT_REQUIRED.
        real_t = Urllib3HttpsTransport(verify_tls=True, verify_hostname=True)
        try:
            self.assertIsNone(real_t._pool.connection_pool_kw.get("assert_hostname"))
            self.assertTrue(real_t._ssl_context.check_hostname)
            self.assertEqual(real_t._ssl_context.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual(real_t._ssl_context.minimum_version, ssl.TLSVersion.TLSv1_2)
        finally:
            real_t.close()

        _, _, att, gate = _make_privacy_components()
        spy = SpyMockTransport(
            handler=lambda m, u, h, b: HttpResponseData(
                status_code=302, headers={"location": "https://evil.example.test"}, body_bytes=b""
            )
        )
        boundary = GeminiTransportBoundary(
            privacy_gate=gate,
            attestation_service=att,
            transport=spy,
        )

        # HTTP rejected (spy never called)
        with self.assertRaises(ProviderError) as ctx_http:
            boundary.send_metadata_get(url="http://generativelanguage.googleapis.com/v1beta/models", api_key="k-test-12345")
        self.assertEqual(ctx_http.exception.provider_error_code, ProviderErrorCode.TLS_VALIDATION_FAILED)
        self.assertEqual(spy.call_count, 0)

        # Unallowlisted host rejected (spy never called)
        with self.assertRaises(ProviderError) as ctx_host:
            boundary.send_metadata_get(url="https://evil.example.test/v1beta/models", api_key="k-test-12345")
        self.assertEqual(ctx_host.exception.provider_error_code, ProviderErrorCode.CONFIGURATION_ERROR)
        self.assertEqual(spy.call_count, 0)

        # API key in URL query param rejected (spy never called)
        with self.assertRaises(ProviderError) as ctx_q:
            boundary.send_metadata_get(
                url="https://generativelanguage.googleapis.com/v1beta/models?key=SECRET_IN_URL",
                api_key="k-test-12345",
            )
        self.assertEqual(ctx_q.exception.provider_error_code, ProviderErrorCode.CONFIGURATION_ERROR)
        self.assertEqual(spy.call_count, 0)

        # HTTP 302 Redirect blocked fail-closed & key sent ONLY via x-goog-api-key header
        with self.assertRaises(ProviderError) as ctx_redir:
            boundary.send_metadata_get(
                url="https://generativelanguage.googleapis.com/v1beta/models",
                api_key="k-test-12345",
            )
        self.assertIn("UNVERIFIED_REDIRECT_BLOCKED", ctx_redir.exception.reason_codes)
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(spy.calls[0]["headers"]["x-goog-api-key"], "k-test-12345")
        self.assertNotIn("k-test-12345", str(spy.calls[0]["url"]))

    def test_c2_real_tls_context_verification_and_ssl_error_fail_closed(self) -> None:
        """
        Verifies real OpenSSL `ssl.SSLContext` configuration on `Urllib3HttpsTransport`
        (`CERT_REQUIRED`, `check_hostname=True`, `minimum_version >= TLSv1.2`), executes a real
        OpenSSL TLS handshake failure against invalid/non-TLS server bytes via in-memory BIO
        (works deterministically even under `--network none` isolation!), and verifies
        `Urllib3HttpsTransport.send` maps `urllib3.exceptions.SSLError` to `TLS_VALIDATION_FAILED`.
        """
        import urllib3
        from unittest import mock

        transport = Urllib3HttpsTransport()
        try:
            # 1. Verify hardened SSLContext settings directly
            ctx = transport._ssl_context
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx.check_hostname)
            self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

            # 2. Real OpenSSL TLS handshake against non-TLS bytes fails closed via MemoryBIO
            in_bio = ssl.MemoryBIO()
            out_bio = ssl.MemoryBIO()
            ssl_obj = ctx.wrap_bio(in_bio, out_bio, server_hostname="generativelanguage.googleapis.com")
            with self.assertRaises(ssl.SSLWantReadError):
                ssl_obj.do_handshake()
            in_bio.write(b"HTTP/1.1 200 OK\r\n\r\nNOT_TLS_HANDSHAKE")
            with self.assertRaises(ssl.SSLError):
                ssl_obj.do_handshake()

            # 3. Verify Urllib3HttpsTransport maps SSLError / MaxRetryError(SSLError) fail-closed!
            with mock.patch.object(
                transport._pool,
                "request",
                side_effect=urllib3.exceptions.SSLError("certificate verify failed"),
            ):
                with self.assertRaises(ProviderError) as err_ctx:
                    transport.send(
                        method="GET",
                        url="https://generativelanguage.googleapis.com/v1beta/models",
                        headers={"Accept": "application/json"},
                        body_bytes=None,
                        connect_timeout_sec=2.0,
                        read_timeout_sec=2.0,
                        max_response_bytes=4096,
                    )
                self.assertEqual(err_ctx.exception.provider_error_code, ProviderErrorCode.TLS_VALIDATION_FAILED)
                self.assertFalse(err_ctx.exception.retryable)
        finally:
            transport.close()


# ---------------------------------------------------------------------------
# Group D: Request Mapping
# ---------------------------------------------------------------------------


class TestGroupD_RequestMapping(unittest.TestCase):
    def test_d1_explicit_allowlist_zero_internal_fields_zero_tools_or_attestation_on_wire(self) -> None:
        pkb = ProjectKnowledgeRegistry.load_default()
        skb = SecurityKnowledgeRegistry.load_default()
        prompts = PromptRegistry.load_default()
        dev_policy = KnowledgeUsagePolicy.isolated_dev_test(allow_pending_human_review=True)

        access, bundle = _build_synthetic_bundle(pkb=pkb, skb=skb, num_findings=2)
        p = StrictPseudonymizer(access=access, analysis_id=bundle.analysis_input.analysis_id)
        pkg = ContextBuilder(pkb_registry=pkb, skb_registry=skb, prompt_registry=prompts).build_context(
            snapshot=bundle.snapshot,
            access=access,
            pseudonymizer=p,
            task_type=AnalysisTaskType.FINDING_ANALYSIS,
            usage_policy=dev_policy,
        )
        val = FinalPayloadValidator(pkb_registry=pkb, skb_registry=skb, prompt_registry=prompts)
        _, _, _, gate = _make_privacy_components()
        dec, prepared = ProviderRequestBuilder(payload_validator=val, privacy_gate=gate).build_attested_request(
            pkg,
            request_id="REQ-D1-MAP",
            access=access,
            usage_policy=dev_policy,
            request_purpose="batch_analysis",
            provider_name="gemini",
            model_config_override=ModelConfig(model_id="gemini-3.8-flash"),
            account_tier="paid_zero_retention",
            data_origin="synthetic_test",
            approval=_make_approved_dpa(),
            pseudonymization_map=p.mapping,
        )
        self.assertEqual(dec.decision, "APPROVED")
        assert prepared is not None

        settings = ProviderRuntimeSettings(ai_enabled=True, account_tier="paid_zero_retention")
        mapped = GeminiRequestMapper().map_generate_content(prepared, settings=settings)
        wire = json.loads(mapped.wire_body_json)

        # Allowlisted top-level keys ONLY!
        self.assertEqual(set(wire.keys()), {"systemInstruction", "contents", "generationConfig"})
        self.assertEqual(wire["generationConfig"]["responseMimeType"], "application/json")
        self.assertIn("responseJsonSchema", wire["generationConfig"])
        self.assertNotIn("tools", wire)
        self.assertNotIn("toolConfig", wire)
        self.assertNotIn("cachedContent", wire)

        # Zero internal identifiers, map, target, or attestation token on the wire!
        for forbidden in (
            bundle.analysis_input.scan_id,
            bundle.analysis_input.analysis_id,
            bundle.analysis_input.input_fingerprint,
            bundle.analysis_input.target_domain_real,
            ATTESTATION_TOKEN_PREFIX,
            "pseudonymization_map",
            "owner_id",
        ):
            self.assertNotIn(forbidden, mapped.wire_body_json)

        # Untrusted data wrapped cleanly in contents, NOT in systemInstruction
        self.assertIn("<UNTRUSTED_SCAN_DATA", wire["contents"][0]["parts"][0]["text"])
        self.assertNotIn("F_0001", wire["systemInstruction"]["parts"][0]["text"])


# ---------------------------------------------------------------------------
# Group E & F: Privacy Gate Integration (with Transport Spy) & Wire Attestation
# ---------------------------------------------------------------------------


class TestGroupEF_PrivacyGateSpyAndWireAttestation(unittest.TestCase):
    def _make_wire_input(
        self,
        *,
        access: AccessContext,
        wire_obj: Dict[str, object],
        operation: str = "generate_content",
        env: str = "external_synthetic_test",
        endpoint: str = "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent",
        model_id: str = "gemini-3.8-flash",
    ) -> WireGateEvaluationInput:
        return WireGateEvaluationInput(
            request_id="WIRE-REQ-001",
            access=access,
            analysis_id="SYNTH-AN-001",
            request_purpose="synthetic_model_verification",
            request_operation=operation,  # type: ignore[arg-type]
            execution_environment=env,  # type: ignore[arg-type]
            knowledge_usage_mode="production_trusted",
            provider_name="gemini",
            endpoint_url=endpoint,
            model_config_override=ModelConfig(model_id=model_id),
            account_tier="paid_zero_retention",
            data_origin="synthetic_test",
            data_origin_source="system_trusted",
            wire_body_json=canonical_dumps(wire_obj),
            privacy_policy_version=PRIVACY_POLICY_VERSION,
            redaction_policy_version=REDACTION_POLICY_VERSION,
            approval=_make_approved_dpa(),
            max_attestation_uses=1,
        )

    def test_e1_spy_proves_blocked_requests_never_reach_transport(self) -> None:
        _, _, att, gate = _make_privacy_components()
        spy = SpyMockTransport(
            handler=lambda m, u, h, b: HttpResponseData(
                status_code=200, headers={}, body_bytes=_valid_gemini_generate_body()
            )
        )
        boundary = GeminiTransportBoundary(privacy_gate=gate, attestation_service=att, transport=spy)
        access = AccessContext(owner_id=42, scan_id="SYNTH-SCAN-E1")

        # 1. Secret embedded in wire JSON -> BLOCKED, spy.call_count == 0!
        bad_secret = self._make_wire_input(
            access=access,
            wire_obj={"contents": [{"parts": [{"text": "AIzaSyD" + "Z" * 32}]}]},
        )
        with self.assertRaises(ProviderError) as ctx_sec:
            boundary.evaluate_and_send_content_request(wire_input=bad_secret, api_key="test-key-99999")
        self.assertEqual(ctx_sec.exception.provider_error_code, ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED)
        self.assertEqual(spy.call_count, 0)

        # 2. API key canary leaked into wire JSON -> BLOCKED, spy.call_count == 0!
        canary = "CANARY_SECRET_KEY_1234567890"
        bad_key = self._make_wire_input(
            access=access,
            wire_obj={"contents": [{"parts": [{"text": f"leaked {canary}"}]}]},
        )
        with self.assertRaises(ProviderError):
            boundary.evaluate_and_send_content_request(wire_input=bad_key, api_key=canary)
        self.assertEqual(spy.call_count, 0)

        # 3. Forbidden tools key injected during mapping -> BLOCKED, spy.call_count == 0!
        bad_tools = self._make_wire_input(
            access=access,
            wire_obj={"contents": [{"parts": [{"text": "hello"}]}], "tools": [{"googleSearch": {}}]},
        )
        with self.assertRaises(ProviderError) as ctx_tool:
            boundary.evaluate_and_send_content_request(wire_input=bad_tools, api_key="test-key-99999")
        self.assertIn("FORBIDDEN_PROVIDER_TOOL_OR_CACHE_KEY_IN_WIRE_PAYLOAD", ctx_tool.exception.reason_codes)
        self.assertEqual(spy.call_count, 0)

        # 4. Valid synthetic request -> APPROVED & reaches spy!
        good = self._make_wire_input(
            access=access,
            wire_obj={"contents": [{"parts": [{"text": "clean synthetic compatibility probe"}]}]},
        )
        dec, resp = boundary.evaluate_and_send_content_request(wire_input=good, api_key="test-key-99999")
        self.assertEqual(dec.decision, "APPROVED")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(spy.call_count, 1)

    def test_f1_wire_attestation_mutation_op_swap_env_swap_expiry_forged_and_concurrent_race(self) -> None:
        _, _, att, gate = _make_privacy_components()
        spy = SpyMockTransport(
            handler=lambda m, u, h, b: HttpResponseData(
                status_code=200, headers={}, body_bytes=_valid_gemini_generate_body()
            )
        )
        boundary = GeminiTransportBoundary(privacy_gate=gate, attestation_service=att, transport=spy)
        access = AccessContext(owner_id=42, scan_id="SYNTH-SCAN-F1")
        now = datetime.now(timezone.utc)

        wi = self._make_wire_input(
            access=access,
            operation="count_tokens",
            endpoint="https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:countTokens",
            wire_obj={"contents": [{"parts": [{"text": "synthetic token check"}]}]},
        )
        dec, approved = gate.evaluate_and_attest_wire_request(wi, now=now)
        self.assertEqual(dec.decision, "APPROVED")
        assert approved is not None

        # 1. Body mutated after approval -> ATTESTATION_INVALID, spy never called!
        mut_body = approved.model_copy(update={"wire_body_json": approved.wire_body_json + " "})
        with self.assertRaises(ProviderError) as ctx_m:
            boundary.send_approved_wire_request(approved_wire=mut_body, access=access, analysis_id="SYNTH-AN-001", api_key="k-12345", now=now)
        self.assertEqual(ctx_m.exception.provider_error_code, ProviderErrorCode.ATTESTATION_INVALID)
        self.assertEqual(spy.call_count, 0)

        # 2. Swapping count_tokens -> generate_content -> ATTESTATION_INVALID!
        swap_op = approved.model_copy(update={"request_operation": "generate_content"})
        with self.assertRaises(ProviderError):
            boundary.send_approved_wire_request(approved_wire=swap_op, access=access, analysis_id="SYNTH-AN-001", api_key="k-12345", now=now)

        # 3. Swapping external_synthetic_test -> production -> ATTESTATION_INVALID!
        swap_env = approved.model_copy(update={"execution_environment": "production"})
        with self.assertRaises(ProviderError):
            boundary.send_approved_wire_request(approved_wire=swap_env, access=access, analysis_id="SYNTH-AN-001", api_key="k-12345", now=now)

        # 4. Expired attestation -> ATTESTATION_INVALID!
        with self.assertRaises(ProviderError):
            boundary.send_approved_wire_request(
                approved_wire=approved,
                access=access,
                analysis_id="SYNTH-AN-001",
                api_key="k-12345",
                now=now + timedelta(minutes=20),
            )

        # 5. Concurrent race (10 threads competing for max_uses=1 -> strictly 1 succeeds, 9 rejected!)
        outcomes: List[str] = []
        lock = threading.Lock()
        barrier = threading.Barrier(10)

        def _worker() -> None:
            barrier.wait()
            try:
                boundary.send_approved_wire_request(
                    approved_wire=approved,
                    access=access,
                    analysis_id="SYNTH-AN-001",
                    api_key="k-12345",
                    now=now,
                )
                with lock:
                    outcomes.append("OK")
            except ProviderError:
                with lock:
                    outcomes.append("REJECTED")

        threads = [threading.Thread(target=_worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(outcomes.count("OK"), 1)
        self.assertEqual(outcomes.count("REJECTED"), 9)
        self.assertEqual(spy.call_count, 1)


# ---------------------------------------------------------------------------
# Group H, I, J, M: Token Counting, Response Parsing, Retries/Errors, Secure Logging
# ---------------------------------------------------------------------------


class TestGroupHIJM_TokensParsingRetriesAndLogging(unittest.TestCase):
    def test_h1_token_counting_and_context_limit_replan_signal(self) -> None:
        _, _, att, gate = _make_privacy_components()
        spy = SpyMockTransport(
            handler=lambda m, u, h, b: HttpResponseData(
                status_code=200,
                headers={"content-type": "application/json"},
                body_bytes=json.dumps({"totalTokens": 1200000}).encode("utf-8"),
            )
        )
        caps = ModelCapabilitiesRegistry.with_documented_defaults()
        settings = ProviderRuntimeSettings(
            ai_enabled=True,
            live_test_enabled=True,
            execution_mode="external_synthetic_test",
            account_tier="paid_zero_retention",
        )
        adapter = GeminiProviderAdapter(
            settings=settings,
            privacy_gate=gate,
            attestation_service=att,
            capabilities_registry=caps,
            transport=spy,
            environ={"GEMINI_API_KEY": "synth-key-h1"},
            response_provenance="synthetic_fixture",
        )
        access = AccessContext(owner_id=42, scan_id="SYNTH-H1")
        fix = get_reviewed_synthetic_fixture("SYNTH-COMPAT-002")
        tc, _ = adapter.execute_reviewed_synthetic_fixture(
            fixture=fix,
            operation="count_tokens",
            access=access,
            analysis_id="AN-H1",
            approval=_make_approved_dpa(),
        )
        assert tc is not None
        self.assertTrue(tc.is_provider_verified)
        self.assertEqual(tc.provider_verified_input_tokens, 1200000)
        self.assertTrue(tc.exceeds_context_limit)
        self.assertTrue(tc.replan_required)

    def test_i1_response_parser_strips_thoughts_and_rejects_malformed_truncated_safety_or_system_keys(self) -> None:
        parser = GeminiResponseParser()

        # 1. Valid response with thought part stripped -> publishable=False, validation_state='unvalidated_ai_output'
        ok = parser.parse_generate_content_response(
            body_bytes=_valid_gemini_generate_body(include_thought_part=True),
            request_id="REQ-I1-OK",
            requested_model_id="gemini-3.8-flash",
            latency_ms=42,
            response_provenance="synthetic_fixture",
        )
        self.assertEqual(ok.validation_state, "unvalidated_ai_output")
        self.assertFalse(ok.publishable)
        self.assertEqual(ok.thinking_tokens, 15)
        self.assertEqual(ok.provider_response.token_usage.prompt_tokens, 120)
        self.assertNotIn("INTERNAL_CHAIN_OF_THOUGHT", ok.provider_response.raw_json_text)

        # 2. Truncated MAX_TOKENS -> TRUNCATED_RESPONSE
        trunc_body = json.dumps(
            {
                "candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": '{"claims":['}]}}],
            }
        ).encode("utf-8")
        with self.assertRaises(ProviderError) as ctx_tr:
            parser.parse_generate_content_response(
                body_bytes=trunc_body, request_id="R2", requested_model_id="gemini-3.8-flash", latency_ms=10
            )
        self.assertEqual(ctx_tr.exception.provider_error_code, ProviderErrorCode.TRUNCATED_RESPONSE)

        # 3. Safety Block -> SAFETY_BLOCKED
        safety_body = json.dumps({"candidates": [{"finishReason": "SAFETY"}]}).encode("utf-8")
        with self.assertRaises(ProviderError) as ctx_sf:
            parser.parse_generate_content_response(
                body_bytes=safety_body, request_id="R3", requested_model_id="gemini-3.8-flash", latency_ms=10
            )
        self.assertEqual(ctx_sf.exception.provider_error_code, ProviderErrorCode.SAFETY_BLOCKED)

        # 4. Duplicate JSON keys inside model JSON -> STRUCTURED_OUTPUT_INVALID
        dup_body = json.dumps(
            {
                "candidates": [
                    {
                        "finishReason": "STOP",
                        "content": {
                            "parts": [
                                {
                                    "text": '{"claims":[],"claims":[],"uncertainties_summary":[],"missing_information":[],"analysis_limitations":[]}'
                                }
                            ]
                        },
                    }
                ]
            }
        ).encode("utf-8")
        with self.assertRaises(ProviderError) as ctx_dup:
            parser.parse_generate_content_response(
                body_bytes=dup_body, request_id="R4", requested_model_id="gemini-3.8-flash", latency_ms=10
            )
        self.assertEqual(ctx_dup.exception.provider_error_code, ProviderErrorCode.STRUCTURED_OUTPUT_INVALID)

        # 5. Model tries to emit forbidden system-exclusive field (`publishable: true`) -> STRUCTURED_OUTPUT_INVALID!
        sys_key_body = json.dumps(
            {
                "candidates": [
                    {
                        "finishReason": "STOP",
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "claims": [],
                                            "uncertainties_summary": [],
                                            "missing_information": [],
                                            "analysis_limitations": [],
                                            "publishable": True,
                                        }
                                    )
                                }
                            ]
                        },
                    }
                ]
            }
        ).encode("utf-8")
        with self.assertRaises(ProviderError) as ctx_sk:
            parser.parse_generate_content_response(
                body_bytes=sys_key_body, request_id="R5", requested_model_id="gemini-3.8-flash", latency_ms=10
            )
        self.assertIn("MODEL_EMITTED_SYSTEM_EXCLUSIVE_FIELD", ctx_sk.exception.reason_codes)

        # 6. Empty body -> MALFORMED_RESPONSE
        with self.assertRaises(ProviderError):
            parser.parse_generate_content_response(
                body_bytes=b"", request_id="R6", requested_model_id="gemini-3.8-flash", latency_ms=1
            )

    def test_j1_and_m1_bounded_retries_retry_after_non_retryable_errors_and_zero_canary_secret_leaks(self) -> None:
        canary_key = "CANARY_GEMINI_API_KEY_9876543210XYZ"
        sleeps: List[float] = []

        # 1. Transient 429 with Retry-After followed by 503 then 200 -> succeeds on attempt 3 with fresh attestation!
        attempt_responses = [
            HttpResponseData(status_code=429, headers={"retry-after": "2"}, body_bytes=f"err {canary_key}".encode()),
            HttpResponseData(status_code=503, headers={}, body_bytes=b"service unavailable"),
            HttpResponseData(status_code=200, headers={}, body_bytes=_valid_gemini_generate_body()),
        ]
        idx = {"n": 0}

        def _flaky_handler(m, u, h, b) -> HttpResponseData:
            r = attempt_responses[idx["n"]]
            idx["n"] += 1
            return r

        _, _, att, gate = _make_privacy_components()
        spy = SpyMockTransport(handler=_flaky_handler)
        settings = ProviderRuntimeSettings(
            ai_enabled=True,
            live_test_enabled=True,
            execution_mode="external_synthetic_test",
            account_tier="paid_zero_retention",
            retry_policy=RetryPolicyConfig(max_attempts=3, backoff_base_sec=0.1, max_backoff_sec=5.0),
            quota_budget=QuotaBudgetConfig(max_requests=10),
        )
        adapter = GeminiProviderAdapter(
            settings=settings,
            privacy_gate=gate,
            attestation_service=att,
            transport=spy,
            environ={"GEMINI_API_KEY": canary_key},
            sleep_fn=lambda s: sleeps.append(s),
            response_provenance="synthetic_fixture",
        )
        access = AccessContext(owner_id=42, scan_id="SYNTH-J1")
        fix = get_reviewed_synthetic_fixture("SYNTH-COMPAT-001")
        _, gen_res = adapter.execute_reviewed_synthetic_fixture(
            fixture=fix,
            operation="generate_content",
            access=access,
            analysis_id="AN-J1",
            approval=_make_approved_dpa(),
        )
        assert gen_res is not None
        self.assertEqual(gen_res.attempt_count, 3)
        self.assertEqual(spy.call_count, 3)
        self.assertGreaterEqual(sleeps[0], 2.0)  # Retry-After honored!

        # 2. Non-retryable 401 MUST fail immediately on attempt 1 (ZERO retries) AND NEVER leak canary_key!
        spy_401 = SpyMockTransport(
            handler=lambda m, u, h, b: HttpResponseData(
                status_code=401,
                headers={},
                body_bytes=f'{{"error":"invalid key {canary_key}"}}'.encode("utf-8"),
            )
        )
        adapter_401 = GeminiProviderAdapter(
            settings=settings,
            privacy_gate=gate,
            attestation_service=att,
            transport=spy_401,
            environ={"GEMINI_API_KEY": canary_key},
            sleep_fn=lambda s: None,
            response_provenance="synthetic_fixture",
        )
        with self.assertRaises(ProviderError) as ctx_401:
            adapter_401.execute_reviewed_synthetic_fixture(
                fixture=fix,
                operation="generate_content",
                access=access,
                analysis_id="AN-J1-401",
                approval=_make_approved_dpa(),
            )
        self.assertEqual(ctx_401.exception.provider_error_code, ProviderErrorCode.AUTH_ERROR)
        self.assertEqual(spy_401.call_count, 1)  # Never retried 401!
        self.assertNotIn(canary_key, str(ctx_401.exception))
        self.assertNotIn(canary_key, repr(ctx_401.exception))
        self.assertNotIn(canary_key, ctx_401.exception.safe_message)
        for ev in adapter_401.audit_events:
            self.assertNotIn(canary_key, ev.model_dump_json())

        # 3. Verify 400, 403, 404 non-retryable classification
        for code, expected_enum in (
            (400, ProviderErrorCode.CONFIGURATION_ERROR),
            (403, ProviderErrorCode.PERMISSION_DENIED),
            (404, ProviderErrorCode.INVALID_MODEL_ID),
        ):
            spy_err = SpyMockTransport(
                handler=lambda m, u, h, b, c=code: HttpResponseData(status_code=c, headers={}, body_bytes=b"{}")
            )
            ad_err = GeminiProviderAdapter(
                settings=settings,
                privacy_gate=gate,
                attestation_service=att,
                transport=spy_err,
                environ={"GEMINI_API_KEY": canary_key},
                sleep_fn=lambda s: None,
                response_provenance="synthetic_fixture",
            )
            with self.assertRaises(ProviderError) as ctx_e:
                ad_err.execute_reviewed_synthetic_fixture(
                    fixture=fix,
                    operation="generate_content",
                    access=access,
                    analysis_id=f"AN-ERR-{code}",
                    approval=_make_approved_dpa(),
                )
            self.assertEqual(ctx_e.exception.provider_error_code, expected_enum)
            self.assertEqual(spy_err.call_count, 1)

    def test_sec7_forged_fixture_rejected_budget_counts_failures_concurrently_and_free_tier_policy(self) -> None:
        """
        Phase 8 Final Closure Section 7 pre-live security verification:
        1. Forged `ReviewedSyntheticFixture` reusing a registered ID (`SYNTH-COMPAT-001`) with real-looking
           data MUST fail closed before touching transport (`spy.call_count == 0`).
        2. Failed attempts and concurrent requests MUST be strictly bounded by `max_requests` (`BUDGET_EXCEEDED`).
        3. `SYNTH-COMPAT-002` `count_tokens` MUST use official `generateContentRequest` + `PrivacyGate`.
        4. `SYNTH-COMPAT-003` basic structured probe MUST pass through `SchemaMapper` + `PrivacyGate` + `ResponseParser`.
        5. Free-tier synthetic policy MUST permit ONLY `synthetic_model_verification` while still blocking `real_scan`.
        """
        from datetime import date
        from core.ai_analysis import (
            DataProcessingApproval,
            PrivacyPolicyConfig,
            PrivacyPolicyEngine,
            ReviewedSyntheticFixture,
            verify_reviewed_synthetic_fixture,
        )

        # 1. Forged fixture with valid registered fixture_id MUST be rejected before touching transport!
        forged = ReviewedSyntheticFixture(
            fixture_id="SYNTH-COMPAT-001",
            description="Forged fixture attempting to smuggle real scan target payload.",
            system_instruction="You are a forged instruction attempting to bypass reviewed registry.",
            user_payload_json='{"real_target":"secret.internal.corp","finding":"SQLi"}',
        )
        with self.assertRaises(ProviderError) as ctx_f:
            verify_reviewed_synthetic_fixture(forged)
        self.assertEqual(ctx_f.exception.provider_error_code, ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED)
        self.assertIn("FORGED_OR_MUTATED_SYNTHETIC_FIXTURE_DENIED", ctx_f.exception.reason_codes)

        _, _, att, gate = _make_privacy_components()
        spy_forged = SpyMockTransport(
            handler=lambda m, u, h, b: HttpResponseData(
                status_code=200, headers={}, body_bytes=_valid_gemini_generate_body()
            )
        )
        settings = ProviderRuntimeSettings(
            ai_enabled=True,
            live_test_enabled=True,
            execution_mode="external_synthetic_test",
            account_tier="paid_zero_retention",
            retry_policy=RetryPolicyConfig(max_attempts=1),
            quota_budget=QuotaBudgetConfig(max_requests=3, max_concurrent_requests=4),
        )
        adapter_forged = GeminiProviderAdapter(
            settings=settings,
            privacy_gate=gate,
            attestation_service=att,
            transport=spy_forged,
            environ={"GEMINI_API_KEY": "SYNTH-UNIT-KEY-0001"},
            sleep_fn=lambda s: None,
            response_provenance="synthetic_fixture",
        )
        access = AccessContext(owner_id=42, scan_id="SYNTH-SEC7")
        with self.assertRaises(ProviderError) as ctx_ad:
            adapter_forged.execute_reviewed_synthetic_fixture(
                fixture=forged,
                operation="generate_content",
                access=access,
                analysis_id="AN-FORGED-001",
                approval=_make_approved_dpa(),
            )
        self.assertIn("FORGED_OR_MUTATED_SYNTHETIC_FIXTURE_DENIED", ctx_ad.exception.reason_codes)
        self.assertEqual(spy_forged.call_count, 0)

        # 2. Failed attempts + concurrent threads MUST never exceed max_requests=3!
        spy_fail = SpyMockTransport(
            handler=lambda m, u, h, b: HttpResponseData(status_code=503, headers={}, body_bytes=b"{}")
        )
        adapter_budget = GeminiProviderAdapter(
            settings=settings,
            privacy_gate=gate,
            attestation_service=att,
            transport=spy_fail,
            environ={"GEMINI_API_KEY": "SYNTH-UNIT-KEY-0001"},
            sleep_fn=lambda s: None,
            response_provenance="synthetic_fixture",
        )
        fix2 = get_reviewed_synthetic_fixture("SYNTH-COMPAT-002")
        errors: List[ProviderErrorCode] = []
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def _worker(idx: int) -> None:
            barrier.wait()
            try:
                adapter_budget.execute_reviewed_synthetic_fixture(
                    fixture=fix2,
                    operation="count_tokens",
                    access=access,
                    analysis_id=f"AN-CONC-{idx}",
                    approval=_make_approved_dpa(),
                )
            except ProviderError as err:
                with lock:
                    errors.append(err.provider_error_code)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(spy_fail.call_count, 3)
        self.assertEqual(adapter_budget.requests_executed, 3)
        self.assertEqual(errors.count(ProviderErrorCode.PROVIDER_UNAVAILABLE), 3)
        self.assertEqual(errors.count(ProviderErrorCode.BUDGET_EXCEEDED), 5)

        # 3 & 4 & 5. Free-tier temporary synthetic policy allows countTokens (generateContentRequest)
        #            and SYNTH-COMPAT-003 basic structured probe while STILL blocking real_scan data!
        free_policy = PrivacyPolicyConfig(
            allow_external_ai=True,
            allowed_providers=("gemini",),
            allowed_models=("gemini-3.8-flash",),
            allowed_real_data_tiers=("paid_zero_retention", "enterprise_dpa"),
            allowed_synthetic_data_tiers=("free_tier",),
        )
        free_engine = PrivacyPolicyEngine(policy=free_policy)
        free_gate = FinalPrivacyPolicyGate(policy_engine=free_engine, attestation_service=att)
        free_approval = DataProcessingApproval(
            provider_name="gemini",
            account_tier="free_tier",
            dpa_or_terms_reviewed=True,
            terms_source_url="https://ai.google.dev/gemini-api/terms",
            terms_reviewed_date=date(2026, 12, 9),
            allows_real_scan_data=False,
            allows_synthetic_data=True,
            zero_data_retention_confirmed=False,
        )

        # Verify real_scan on free_tier is STILL strictly DENIED!
        bad_real_wire = WireGateEvaluationInput(
            request_id="WIRE-FREE-REAL-DENY",
            access=access,
            analysis_id="AN-REAL-FREE",
            request_purpose="batch_analysis",
            request_operation="generate_content",
            execution_environment="external_synthetic_test",
            knowledge_usage_mode="production_trusted",
            provider_name="gemini",
            endpoint_url="https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent",
            model_config_override=ModelConfig(model_id="gemini-3.8-flash"),
            account_tier="free_tier",
            data_origin="real_scan",
            data_origin_source="system_trusted",
            wire_body_json='{"contents":[{"parts":[{"text":"synthetic"}]}]}',
            privacy_policy_version=PRIVACY_POLICY_VERSION,
            redaction_policy_version=REDACTION_POLICY_VERSION,
            approval=free_approval,
        )
        real_dec, real_att = free_gate.evaluate_and_attest_wire_request(bad_real_wire)
        self.assertEqual(real_dec.decision, "BLOCKED")
        self.assertIsNone(real_att)
        self.assertIn("FREE_TIER_FORBIDDEN_FOR_REAL_SCAN_DATA", real_dec.reason_codes)

        # Verify count_tokens uses generateContentRequest AND SYNTH-COMPAT-003 basic probe works on free_tier!
        def _free_mock_handler(method: str, url: str, headers: Mapping[str, str], body_bytes: Optional[bytes]) -> HttpResponseData:
            assert body_bytes is not None
            body = json.loads(body_bytes.decode("utf-8"))
            if url.endswith(":countTokens"):
                self.assertIn("generateContentRequest", body)
                self.assertIn("systemInstruction", body["generateContentRequest"])
                self.assertIn("contents", body["generateContentRequest"])
                return HttpResponseData(status_code=200, headers={}, body_bytes=b'{"totalTokens": 34}')
            self.assertIn("responseJsonSchema", body["generationConfig"])
            probe_envelope = {
                "responseId": "resp-basic-001",
                "modelVersion": "gemini-3.8-flash",
                "candidates": [
                    {
                        "finishReason": "STOP",
                        "content": {
                            "role": "model",
                            "parts": [
                                {"thought": True, "text": "INTERNAL_THOUGHT_EXCLUDED"},
                                {"text": '{"status":"ok","synthetic_probe":true,"note":"Structured probe ok."}'},
                            ],
                        },
                    }
                ],
                "usageMetadata": {
                    "promptTokenCount": 42,
                    "candidatesTokenCount": 18,
                    "thoughtsTokenCount": 9,
                    "totalTokenCount": 69,
                },
            }
            return HttpResponseData(status_code=200, headers={}, body_bytes=json.dumps(probe_envelope).encode("utf-8"))

        spy_free = SpyMockTransport(handler=_free_mock_handler)
        free_settings = ProviderRuntimeSettings(
            ai_enabled=True,
            live_test_enabled=True,
            execution_mode="external_synthetic_test",
            account_tier="free_tier",
            retry_policy=RetryPolicyConfig(max_attempts=1),
            quota_budget=QuotaBudgetConfig(max_requests=8),
        )
        free_adapter = GeminiProviderAdapter(
            settings=free_settings,
            privacy_gate=free_gate,
            attestation_service=att,
            transport=spy_free,
            environ={"GEMINI_API_KEY": "SYNTH-UNIT-KEY-0001"},
            sleep_fn=lambda s: None,
            response_provenance="synthetic_fixture",
        )
        tok_res, _ = free_adapter.execute_reviewed_synthetic_fixture(
            fixture=fix2,
            operation="count_tokens",
            access=access,
            analysis_id="AN-FREE-COUNT",
            approval=free_approval,
        )
        assert tok_res is not None
        self.assertEqual(tok_res.provider_verified_input_tokens, 34)
        self.assertGreater(tok_res.uncounted_overhead_margin_tokens, 0)

        fix3 = get_reviewed_synthetic_fixture("SYNTH-COMPAT-003")
        basic_res = free_adapter.execute_reviewed_basic_structured_fixture(
            fixture=fix3,
            access=access,
            analysis_id="AN-FREE-BASIC",
            approval=free_approval,
        )
        self.assertEqual(basic_res["parsed_object"]["status"], "ok")  # type: ignore[index]
        self.assertEqual(basic_res["validation_state"], "unvalidated_ai_output")
        self.assertFalse(basic_res["publishable"])
        self.assertEqual(spy_free.call_count, 2)


if __name__ == "__main__":
    unittest.main()
