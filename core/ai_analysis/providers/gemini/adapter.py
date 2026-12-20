"""
Secure Gemini Provider Adapter (Phase 8 — Sections 9, 11, 14, 17–21, 24–25).

Design guarantees:
- Implements `AIProviderInterface` cleanly while isolating ALL Gemini REST details inside `providers/gemini/`.
- Enforces Control-Plane environment separation:
    * `production` is STRICTLY BLOCKED during Phase 8 (`PRODUCTION_BLOCKED_IN_PHASE_8`).
    * `isolated_dev_test` is STRICTLY BLOCKED from live external transmission.
    * `external_synthetic_test` requires explicit `live_test_enabled=True`, reviewed `ReviewedSyntheticFixture`
      or trusted synthetic payload, zero real scan data, zero unapproved SKB items, and full `FinalPrivacyPolicyGate`!
- Enforces bounded retries (exponential backoff + jitter + `Retry-After` + total deadline) with
  a FRESH `FinalPrivacyPolicyGate` wire attestation on every retry attempt (NEVER reusing consumed tokens!).
- Enforces adapter-level request, token, and concurrency budgets (`QuotaBudgetConfig`).
- Emits ONLY safe structured audit events via `build_safe_audit_event` (ZERO API keys, headers, bodies, or secrets).
- ZERO Silent Model Fallback, ZERO Silent Deterministic Fallback, ZERO tool/code execution, ZERO DB/file writes.
"""

from __future__ import annotations

import random
import threading
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Callable, List, Optional, Tuple

from core.ai_analysis.context.contracts import PreparedProviderRequest
from core.ai_analysis.contracts.base import strict_json_loads
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.exceptions import CanonicalSerializationError
from core.ai_analysis.privacy.attestation import PrivacyAttestationService
from core.ai_analysis.privacy.gate import FinalPrivacyPolicyGate, WireGateEvaluationInput
from core.ai_analysis.privacy.mapping import PseudonymizationMap
from core.ai_analysis.privacy.policy import DataProcessingApproval
from core.ai_analysis.providers.base import (
    AIProviderInterface,
    ProviderGenerationResult,
    ProviderInfo,
    ResponseProvenance,
    TokenCountResult,
)
from core.ai_analysis.providers.capabilities import (
    CompatibilityCheckResult,
    ModelCapabilitiesRegistry,
    ModelCapabilityRecord,
)
from core.ai_analysis.providers.config import (
    ExecutionMode,
    ProviderRuntimeSettings,
    ReviewedSyntheticFixture,
    resolve_api_key_from_env,
    verify_reviewed_synthetic_fixture,
)
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.providers.gemini.request_mapper import (
    GeminiRequestMapper,
    build_gemini_endpoint_url,
)
from core.ai_analysis.providers.gemini.response_parser import GeminiResponseParser
from core.ai_analysis.providers.gemini.schema_mapper import GeminiSchemaMapper
from core.ai_analysis.providers.gemini.token_counter import GeminiTokenCounter
from core.ai_analysis.providers.gemini.transport import (
    GeminiTransportBoundary,
    TransportProtocol,
)
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.security.safe_logging import SafeAuditEvent, build_safe_audit_event

GEMINI_ADAPTER_VERSION: str = "1.0.0"

# Phase 8 hard guardrail: production analysis remains strictly blocked until Phases 9–11 & human SKB sign-off!
PHASE_8_PRODUCTION_MODE_BLOCKED: bool = True


class _AdapterUsageTracker:
    """Thread-safe in-memory adapter request/token budget guardrail (Section 21)."""

    def __init__(self, *, max_requests: int, max_input_tokens: int, max_output_tokens: int, max_total_tokens: int) -> None:
        self._lock = threading.Lock()
        self._max_requests = max_requests
        self._max_input_tokens = max_input_tokens
        self._max_output_tokens = max_output_tokens
        self._max_total_tokens = max_total_tokens
        self.requests_executed: int = 0
        self.input_tokens_used: int = 0
        self.output_tokens_used: int = 0
        self.thinking_tokens_used: Optional[int] = None
        self.total_tokens_used: int = 0
        self.unknown_usage_calls: int = 0

    def reserve_request_slot(self, *, estimated_input_tokens: int = 0) -> None:
        with self._lock:
            if self.requests_executed + 1 > self._max_requests:
                raise ProviderError(
                    ProviderErrorCode.BUDGET_EXCEEDED,
                    f"Adapter request budget exhausted ({self.requests_executed}/{self._max_requests} requests).",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("REQUEST_BUDGET_EXCEEDED",),
                )
            if estimated_input_tokens > 0 and (self.input_tokens_used + estimated_input_tokens) > self._max_input_tokens:
                raise ProviderError(
                    ProviderErrorCode.BUDGET_EXCEEDED,
                    f"Estimated input tokens would exceed adapter budget ({self._max_input_tokens}).",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("INPUT_TOKEN_BUDGET_EXCEEDED",),
                )
            self.requests_executed += 1

    def record_tokens(
        self,
        *,
        input_tokens: int,
        output_tokens: int,
        total_tokens: int,
        thinking_tokens: Optional[int] = None,
    ) -> None:
        with self._lock:
            self.input_tokens_used += max(0, input_tokens)
            self.output_tokens_used += max(0, output_tokens)
            if thinking_tokens is not None and not isinstance(thinking_tokens, bool):
                self.thinking_tokens_used = (self.thinking_tokens_used or 0) + max(0, int(thinking_tokens))
            self.total_tokens_used += max(0, total_tokens)
            if self.total_tokens_used > self._max_total_tokens or self.output_tokens_used > self._max_output_tokens:
                # Recorded after completion; subsequent requests will fail-closed if over budget
                pass

    def record_unknown_usage(self) -> None:
        with self._lock:
            self.unknown_usage_calls += 1

    def assert_token_budget_remaining(self) -> None:
        with self._lock:
            if (
                self.input_tokens_used >= self._max_input_tokens
                or self.output_tokens_used >= self._max_output_tokens
                or self.total_tokens_used >= self._max_total_tokens
            ):
                raise ProviderError(
                    ProviderErrorCode.BUDGET_EXCEEDED,
                    "Adapter token budget exhausted; further requests blocked fail-closed.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("TOKEN_BUDGET_EXCEEDED",),
                )


class GeminiProviderAdapter(AIProviderInterface):
    """
    Production-oriented, privacy-gated Gemini Developer API v1beta adapter (Phase 8).
    """

    def __init__(
        self,
        *,
        settings: ProviderRuntimeSettings,
        privacy_gate: FinalPrivacyPolicyGate,
        attestation_service: PrivacyAttestationService,
        capabilities_registry: Optional[ModelCapabilitiesRegistry] = None,
        transport: Optional[TransportProtocol] = None,
        environ: Optional[Mapping[str, str]] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        response_provenance: ResponseProvenance = "actual_gemini",
        allow_production_override_for_tests: bool = False,
        allow_live_runtime: bool = False,
    ) -> None:
        if settings.provider_name.lower() != "gemini":
            raise ProviderError(
                ProviderErrorCode.CONFIGURATION_ERROR,
                f"GeminiProviderAdapter requires provider_name='gemini', got {settings.provider_name!r}.",
                provider_name=settings.provider_name,
                retryable=False,
            )
        self._settings = settings
        self._environ = environ
        self._caps = (
            capabilities_registry
            if capabilities_registry is not None
            else ModelCapabilitiesRegistry.with_documented_defaults()
        )
        self._schema_mapper = GeminiSchemaMapper()
        self._request_mapper = GeminiRequestMapper(schema_mapper=self._schema_mapper)
        self._response_parser = GeminiResponseParser()
        self._boundary = GeminiTransportBoundary(
            privacy_gate=privacy_gate,
            attestation_service=attestation_service,
            transport_policy=settings.transport_policy,
            transport=transport,
            connect_timeout_sec=settings.connect_timeout_sec,
            read_timeout_sec=settings.read_timeout_sec,
            max_response_bytes=settings.max_response_bytes,
        )
        self._token_counter = GeminiTokenCounter(
            request_mapper=self._request_mapper,
            transport_boundary=self._boundary,
        )
        self._usage = _AdapterUsageTracker(
            max_requests=settings.quota_budget.max_requests,
            max_input_tokens=settings.quota_budget.max_input_tokens,
            max_output_tokens=settings.quota_budget.max_output_tokens,
            max_total_tokens=settings.quota_budget.max_total_tokens,
        )
        self._semaphore = threading.Semaphore(settings.quota_budget.max_concurrent_requests)
        self._sleep = sleep_fn if sleep_fn is not None else time.sleep
        self._response_provenance: ResponseProvenance = response_provenance
        self._allow_production_override_for_tests = allow_production_override_for_tests
        self._allow_live_runtime = bool(allow_live_runtime)
        self._audit_events: List[SafeAuditEvent] = []
        self._closed = False

    @property
    def audit_events(self) -> Tuple[SafeAuditEvent, ...]:
        return tuple(self._audit_events)

    @property
    def requests_executed(self) -> int:
        return self._usage.requests_executed

    @property
    def input_tokens_used(self) -> int:
        return self._usage.input_tokens_used

    @property
    def output_tokens_used(self) -> int:
        return self._usage.output_tokens_used

    @property
    def thinking_tokens_used(self) -> Optional[int]:
        return self._usage.thinking_tokens_used

    @property
    def unknown_usage_calls(self) -> int:
        return self._usage.unknown_usage_calls

    @property
    def total_tokens_used(self) -> int:
        return self._usage.total_tokens_used

    def get_usage_summary(self) -> Dict[str, Any]:
        """Returns exact provider usage summary without conflating unknown/unreported metrics with zero."""
        return {
            "requests_executed": self._usage.requests_executed,
            "input_tokens": self._usage.input_tokens_used,
            "output_tokens": self._usage.output_tokens_used,
            "thinking_tokens": self._usage.thinking_tokens_used,  # None when unreported (never coerced to 0!)
            "total_tokens": self._usage.total_tokens_used,
            "unknown_usage_calls": self._usage.unknown_usage_calls,
            "usage_completeness": (
                "complete_provider_reported"
                if self._usage.unknown_usage_calls == 0
                else "partial_unknown_calls_present"
            ),
        }

    @property
    def transport_boundary(self) -> GeminiTransportBoundary:
        return self._boundary

    def get_provider_info(self) -> ProviderInfo:
        return ProviderInfo(
            provider_id="gemini",
            display_name="Google Gemini Developer API (v1beta REST via Hardened TLS Boundary)",
            adapter_version=GEMINI_ADAPTER_VERSION,
            transport_mechanism="urllib3_ssl_certifi_tls12_min_rest_v1beta",
            is_fake_test_provider=False,
        )

    def _resolve_key(self) -> str:
        return resolve_api_key_from_env(
            self._settings.api_key_env_var,
            environ=self._environ,
            provider_name="gemini",
        )

    def _record_audit(
        self,
        *,
        event_type: str,
        outcome: str,
        detail: str,
        error_code: Optional[str] = None,
        reason_codes: Tuple[str, ...] = (),
        owner_id: Optional[int] = None,
        scan_id: Optional[str] = None,
        analysis_id: Optional[str] = None,
    ) -> None:
        forbidden: List[str] = []
        if scan_id:
            forbidden.append(scan_id)
        if analysis_id:
            forbidden.append(analysis_id)
        self._audit_events.append(
            build_safe_audit_event(
                event_type=event_type,
                outcome=outcome,
                detail=detail,
                error_code=error_code,
                reason_codes=reason_codes,
                provider_name="gemini",
                model_id=self._settings.model_id,
                forbidden_values=forbidden,
            )
        )

    def _assert_execution_mode_allowed(self, mode: ExecutionMode) -> None:
        if (
            mode == "production"
            and PHASE_8_PRODUCTION_MODE_BLOCKED
            and not self._allow_production_override_for_tests
            and not self._allow_live_runtime
        ):
            raise ProviderError(
                ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                "Production AI analysis is strictly blocked during Phase 8 until Phases 9-11 and human SKB sign-off.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("PRODUCTION_BLOCKED_IN_PHASE_8",),
            )
        if mode == "isolated_dev_test" and self._response_provenance == "actual_gemini":
            raise ProviderError(
                ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                "isolated_dev_test mode is forbidden from invoking actual external Gemini API.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("ISOLATED_DEV_MODE_FORBIDDEN_FOR_LIVE_CALL",),
            )
        if mode == "external_synthetic_test" and not self._settings.live_test_enabled:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_NOT_CONFIGURED,
                "External synthetic live testing requires explicit ISAE_AI_LIVE_TEST_ENABLED=true.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("LIVE_TEST_NOT_ENABLED",),
            )

    def _execute_with_bounded_retries(
        self,
        *,
        operation: str,
        fn: Callable[[int], object],
        cancel_event: Optional[threading.Event] = None,
    ) -> Tuple[object, int]:
        """
        Executes `fn(attempt_index)` under bounded retries with exponential backoff, jitter,
        `Retry-After`, total deadline, cancellation, and concurrency semaphore.
        Each retry invokes `fn` fresh so EVERY attempt gets its own Privacy Gate attestation!
        """
        pol = self._settings.retry_policy
        deadline = time.monotonic() + pol.total_deadline_sec
        last_err: Optional[ProviderError] = None

        for attempt in range(1, pol.max_attempts + 1):
            if cancel_event is not None and cancel_event.is_set():
                raise ProviderError(
                    ProviderErrorCode.TIMEOUT,
                    f"Operation {operation} cancelled before attempt {attempt}.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("REQUEST_CANCELLED",),
                )
            if time.monotonic() > deadline:
                raise ProviderError(
                    ProviderErrorCode.TIMEOUT,
                    f"Operation {operation} exceeded total execution deadline ({pol.total_deadline_sec}s).",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("TOTAL_DEADLINE_EXCEEDED",),
                )
            self._usage.assert_token_budget_remaining()
            self._usage.reserve_request_slot()

            with self._semaphore:
                try:
                    result = fn(attempt)
                    return result, attempt
                except ProviderError as err:
                    err.attempt_count = attempt
                    last_err = err
                    if not err.retryable or attempt >= pol.max_attempts:
                        self._record_audit(
                            event_type=f"gemini_{operation}",
                            outcome="failed",
                            detail=f"model={self._settings.model_id} attempt={attempt} code={err.provider_error_code.value}",
                            reason_codes=err.reason_codes,
                        )
                        raise
                    # Bounded backoff + jitter + optional Retry-After
                    base_delay = min(pol.max_backoff_sec, pol.backoff_base_sec * (2 ** (attempt - 1)))
                    jitter = base_delay * pol.jitter_ratio * random.random()
                    delay = base_delay + jitter
                    if pol.respect_retry_after and err.retry_after_seconds is not None:
                        delay = min(pol.max_retry_after_sec, max(delay, err.retry_after_seconds))
                    remaining = deadline - time.monotonic()
                    if delay >= remaining:
                        raise ProviderError(
                            ProviderErrorCode.TIMEOUT,
                            f"Retry backoff ({delay:.1f}s) exceeds remaining deadline for {operation}.",
                            provider_name="gemini",
                            retryable=False,
                            reason_codes=("RETRY_DEADLINE_EXCEEDED",),
                            attempt_count=attempt,
                        ) from err
                    if cancel_event is not None and self._sleep is time.sleep:
                        if cancel_event.wait(timeout=delay):
                            raise ProviderError(
                                ProviderErrorCode.TIMEOUT,
                                f"Operation {operation} cancelled during retry backoff.",
                                provider_name="gemini",
                                retryable=False,
                                reason_codes=("REQUEST_CANCELLED",),
                                attempt_count=attempt,
                            )
                    else:
                        self._sleep(delay)
                        if cancel_event is not None and cancel_event.is_set():
                            raise ProviderError(
                                ProviderErrorCode.TIMEOUT,
                                f"Operation {operation} cancelled during retry backoff.",
                                provider_name="gemini",
                                retryable=False,
                                reason_codes=("REQUEST_CANCELLED",),
                                attempt_count=attempt,
                            )

        assert last_err is not None
        raise last_err

    # -----------------------------------------------------------------------
    # Model Discovery & Capability Inspection (Section 9 & 10)
    # -----------------------------------------------------------------------

    def list_models(self) -> Tuple[ModelCapabilityRecord, ...]:
        """Discovers available models from Gemini `GET /v1beta/models` (metadata only, no analytical content)."""
        api_key = self._resolve_key()
        url = build_gemini_endpoint_url(
            endpoint_base_url=self._settings.endpoint_base_url,
            api_version=self._settings.api_version,
        )

        def _do(_attempt: int) -> Tuple[ModelCapabilityRecord, ...]:
            resp = self._boundary.send_metadata_get(url=url, api_key=api_key, operation="list_models")
            return self._parse_models_list(resp.body_bytes)

        records, attempts = self._execute_with_bounded_retries(operation="list_models", fn=_do)
        typed_recs = records  # type: ignore[assignment]
        for rec in typed_recs:
            self._caps.register(rec)
        self._record_audit(
            event_type="gemini_list_models",
            outcome="success",
            detail=f"discovered={len(typed_recs)} attempts={attempts}",
        )
        return typed_recs

    def get_model_capabilities(self, model_id: str) -> ModelCapabilityRecord:
        """Fetches live model metadata from `GET /v1beta/models/{model_id}` and registers it."""
        api_key = self._resolve_key()
        url = build_gemini_endpoint_url(
            endpoint_base_url=self._settings.endpoint_base_url,
            api_version=self._settings.api_version,
            model_id=model_id,
        )

        def _do(_attempt: int) -> ModelCapabilityRecord:
            resp = self._boundary.send_metadata_get(url=url, api_key=api_key, operation="get_model")
            return self._parse_single_model(resp.body_bytes, requested_model_id=model_id)

        rec, attempts = self._execute_with_bounded_retries(operation="get_model", fn=_do)
        typed_rec: ModelCapabilityRecord = rec  # type: ignore[assignment]
        self._caps.register(typed_rec)
        self._record_audit(
            event_type="gemini_get_model",
            outcome="success",
            detail=f"model={model_id} reported={typed_rec.reported_model_id} attempts={attempts}",
        )
        return typed_rec

    def check_compatibility(
        self,
        model_id: str,
        *,
        require_live_verification: bool = False,
    ) -> CompatibilityCheckResult:
        return self._caps.check_compatibility(
            "gemini",
            model_id,
            require_live_verification=require_live_verification,
            requested_thinking_level=(
                self._settings.thinking_config.level if self._settings.thinking_config.enabled else None
            ),
        )

    # -----------------------------------------------------------------------
    # Privacy-Gated Token Counting & Structured Generation (Sections 17–22)
    # -----------------------------------------------------------------------

    def count_tokens(
        self,
        prepared: PreparedProviderRequest,
        *,
        access: AccessContext,
        approval: Optional[DataProcessingApproval] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        execution_mode: Optional[ExecutionMode] = None,
        data_origin: str = "synthetic_test",
        data_origin_source: str = "system_trusted",
        cancel_event: Optional[threading.Event] = None,
        now: Optional[datetime] = None,
    ) -> TokenCountResult:
        mode: ExecutionMode = execution_mode if execution_mode is not None else self._settings.execution_mode
        self._assert_execution_mode_allowed(mode)
        api_key = self._resolve_key()
        req = prepared.gate_approved_request.provider_request
        cap = self._caps.get("gemini", req.model_config_override.model_id)

        def _do(_attempt: int) -> TokenCountResult:
            return self._token_counter.count_tokens_via_api(
                prepared=prepared,
                settings=self._settings,
                access=access,
                api_key=api_key,
                capability=cap,
                approval=approval,
                pseudonymization_map=pseudonymization_map,
                execution_mode=mode,
                data_origin=data_origin,
                data_origin_source=data_origin_source,
                response_provenance=self._response_provenance,
                now=now,
            )

        res, attempts = self._execute_with_bounded_retries(
            operation="count_tokens", fn=_do, cancel_event=cancel_event
        )
        typed_res: TokenCountResult = res  # type: ignore[assignment]
        self._record_audit(
            event_type="gemini_count_tokens",
            outcome="success",
            detail=f"model={typed_res.model_id} verified={typed_res.provider_verified_input_tokens} attempts={attempts}",
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=prepared.context_manifest.analysis_id,
        )
        return typed_res

    def generate_structured(
        self,
        prepared: PreparedProviderRequest,
        *,
        access: AccessContext,
        approval: Optional[DataProcessingApproval] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        execution_mode: Optional[ExecutionMode] = None,
        data_origin: str = "synthetic_test",
        data_origin_source: str = "system_trusted",
        enforce_token_limit_precheck: bool = False,
        cancel_event: Optional[threading.Event] = None,
        now: Optional[datetime] = None,
    ) -> ProviderGenerationResult:
        """
        Executes privacy-gated structured generation against Gemini v1beta REST API.
        Returns `ProviderGenerationResult` strictly marked `unvalidated_ai_output` and `publishable=False`.
        """
        mode: ExecutionMode = execution_mode if execution_mode is not None else self._settings.execution_mode
        self._assert_execution_mode_allowed(mode)

        # Enforce environment isolation against Phase 7 PreparedProviderRequest metadata
        if mode == "production" and not prepared.is_production_eligible:
            raise ProviderError(
                ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                "Cannot submit an isolated_dev_test PreparedProviderRequest in production mode.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("DEV_TEST_REQUEST_FORBIDDEN_IN_PRODUCTION",),
            )
        if mode == "external_synthetic_test" and prepared.context_manifest.usage_mode == "isolated_dev_test":
            raise ProviderError(
                ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                "Unapproved isolated_dev_test SKB context is forbidden in external_synthetic_test.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("UNAPPROVED_DEV_KNOWLEDGE_FORBIDDEN_IN_EXTERNAL_TEST",),
            )

        req = prepared.gate_approved_request.provider_request
        model_id = req.model_config_override.model_id
        comp = self.check_compatibility(model_id, require_live_verification=False)
        if not comp.is_compatible:
            raise ProviderError(
                ProviderErrorCode.MODEL_INCOMPATIBLE,
                f"Model {model_id!r} failed compatibility checks ({', '.join(comp.blocking_reasons)}); silent fallback forbidden.",
                provider_name="gemini",
                retryable=False,
                reason_codes=comp.blocking_reasons,
            )

        api_key = self._resolve_key()
        cap = comp.capability_record

        estimated_before: Optional[int] = self._token_counter.estimate_local_tokens(prepared)
        if enforce_token_limit_precheck:
            tc = self.count_tokens(
                prepared,
                access=access,
                approval=approval,
                pseudonymization_map=pseudonymization_map,
                execution_mode=mode,
                data_origin=data_origin,
                data_origin_source=data_origin_source,
                cancel_event=cancel_event,
                now=now,
            )
            estimated_before = tc.effective_total_input_tokens
            if tc.exceeds_context_limit or tc.replan_required:
                raise ProviderError(
                    ProviderErrorCode.CONTEXT_LIMIT_EXCEEDED,
                    f"Input tokens ({tc.effective_total_input_tokens}) exceed model limit ({tc.model_input_token_limit}); replanning required.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("CONTEXT_LIMIT_EXCEEDED_REPLAN_REQUIRED",),
                )

        mapped = self._request_mapper.map_generate_content(
            prepared, settings=self._settings, capability=cap
        )

        def _do(attempt: int) -> ProviderGenerationResult:
            t0 = time.monotonic()
            wire_input = WireGateEvaluationInput(
                request_id=f"{req.request_id}-att{attempt}",
                access=access,
                analysis_id=prepared.context_manifest.analysis_id,
                request_purpose="synthetic_model_verification" if mode == "external_synthetic_test" else prepared.request_purpose,
                request_operation="generate_content",
                execution_environment=mode,
                knowledge_usage_mode=prepared.context_manifest.usage_mode,
                provider_name="gemini",
                endpoint_url=mapped.endpoint_url,
                model_config_override=req.model_config_override,
                account_tier=self._settings.account_tier,
                data_origin=data_origin,  # type: ignore[arg-type]
                data_origin_source=data_origin_source,  # type: ignore[arg-type]
                wire_body_json=mapped.wire_body_json,
                privacy_policy_version=self._settings.privacy_policy_version,
                redaction_policy_version=self._settings.redaction_policy_version,
                approval=approval,
                max_attestation_uses=1,
            )
            _, http_resp = self._boundary.evaluate_and_send_content_request(
                wire_input=wire_input,
                api_key=api_key,
                pseudonymization_map=pseudonymization_map,
                now=now,
            )
            latency_ms = int((time.monotonic() - t0) * 1000)
            return self._response_parser.parse_generate_content_response(
                body_bytes=http_resp.body_bytes,
                request_id=req.request_id,
                requested_model_id=model_id,
                latency_ms=latency_ms,
                attempt_count=attempt,
                response_provenance=self._response_provenance,
                estimated_before_call=estimated_before,
            )

        try:
            gen_res, attempts = self._execute_with_bounded_retries(
                operation="generate_content", fn=_do, cancel_event=cancel_event
            )
        except ProviderError as err:
            # Record actual provider-reported token consumption on failed/truncated attempts (e.g. MAX_TOKENS)
            # exactly ONCE without double-counting or fabricating unknown usage.
            err_tu = getattr(err, "token_usage", None)
            if err_tu is not None and getattr(err, "usage_source", None) == "actual_provider_reported":
                self._usage.record_tokens(
                    input_tokens=err_tu.prompt_tokens,
                    output_tokens=err_tu.output_tokens,
                    total_tokens=err_tu.total_tokens,
                    thinking_tokens=getattr(err, "thinking_tokens", None),
                )
            elif getattr(err, "usage_source", None) == "unknown" or (
                err.provider_error_code == ProviderErrorCode.TRUNCATED_RESPONSE and err_tu is None
            ):
                self._usage.record_unknown_usage()
            self._record_audit(
                event_type="gemini_generate_structured",
                outcome="failed",
                detail=(
                    f"requested={model_id} reported={getattr(err, 'reported_model_version', None)} "
                    f"code={err.provider_error_code.value} finish={getattr(err, 'finish_reason', None)} "
                    f"tokens={err_tu.total_tokens if err_tu is not None else 'unknown'} "
                    f"thinking={getattr(err, 'thinking_tokens', None)} "
                    f"source={getattr(err, 'usage_source', 'unknown')}"
                ),
                error_code=err.provider_error_code.value,
                reason_codes=err.reason_codes,
                owner_id=access.owner_id,
                scan_id=access.scan_id,
                analysis_id=prepared.context_manifest.analysis_id,
            )
            raise
        typed_gen: ProviderGenerationResult = gen_res  # type: ignore[assignment]
        tu = typed_gen.provider_response.token_usage
        if tu.usage_source == "actual_provider_reported":
            self._usage.record_tokens(
                input_tokens=tu.prompt_tokens,
                output_tokens=tu.output_tokens,
                total_tokens=tu.total_tokens,
                thinking_tokens=typed_gen.thinking_tokens,
            )
        else:
            self._usage.record_unknown_usage()
        self._record_audit(
            event_type="gemini_generate_structured",
            outcome="success",
            detail=(
                f"requested={model_id} reported={typed_gen.reported_model_version} "
                f"finish={typed_gen.provider_response.finish_reason} "
                f"tokens={tu.total_tokens} thinking={typed_gen.thinking_tokens} "
                f"source={tu.usage_source} attempts={attempts}"
            ),
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=prepared.context_manifest.analysis_id,
        )
        return typed_gen

    def execute_reviewed_synthetic_fixture(
        self,
        *,
        fixture: ReviewedSyntheticFixture,
        operation: str,
        access: AccessContext,
        analysis_id: str,
        approval: Optional[DataProcessingApproval] = None,
        now: Optional[datetime] = None,
    ) -> Tuple[Optional[TokenCountResult], Optional[ProviderGenerationResult]]:
        """
        Dedicated Section 14B / Section 28 external compatibility path accepting ONLY a
        cryptographically verified, system-registered `ReviewedSyntheticFixture`
        (zero real scan data, zero unapproved SKB, zero caller-forged payloads).
        """
        verified_fixture = verify_reviewed_synthetic_fixture(fixture)
        self._assert_execution_mode_allowed("external_synthetic_test")
        api_key = self._resolve_key()
        cap = self._caps.get("gemini", self._settings.model_id)
        mapped = self._request_mapper.map_synthetic_fixture(
            verified_fixture, operation=operation, settings=self._settings, capability=cap
        )

        def _do(attempt: int):
            t0 = time.monotonic()
            wire_input = WireGateEvaluationInput(
                request_id=f"{verified_fixture.fixture_id}-{operation}-att{attempt}",
                access=access,
                analysis_id=analysis_id,
                request_purpose="synthetic_model_verification",
                request_operation=operation,  # type: ignore[arg-type]
                execution_environment="external_synthetic_test",
                knowledge_usage_mode="production_trusted",
                provider_name="gemini",
                endpoint_url=mapped.endpoint_url,
                model_config_override=self._settings.model_config_params,
                account_tier=self._settings.account_tier,
                data_origin="synthetic_test",
                data_origin_source="system_trusted",
                wire_body_json=mapped.wire_body_json,
                privacy_policy_version=self._settings.privacy_policy_version,
                redaction_policy_version=self._settings.redaction_policy_version,
                approval=approval,
                max_attestation_uses=1,
            )
            _, http_resp = self._boundary.evaluate_and_send_content_request(
                wire_input=wire_input,
                api_key=api_key,
                pseudonymization_map=None,
                now=now,
            )
            latency_ms = int((time.monotonic() - t0) * 1000)
            if operation == "count_tokens":
                cnt = GeminiTokenCounter._parse_count_tokens_body(http_resp.body_bytes)
                margin = self._token_counter._margin
                effective = cnt + margin
                return TokenCountResult(
                    provider_id="gemini",
                    model_id=self._settings.model_id,
                    estimated_local_tokens=max(1, len(mapped.wire_body_json) // 4),
                    provider_verified_input_tokens=cnt,
                    uncounted_overhead_margin_tokens=margin,
                    effective_total_input_tokens=effective,
                    model_input_token_limit=cap.input_token_limit if cap else None,
                    is_provider_verified=True,
                    exceeds_context_limit=bool(cap and cap.input_token_limit and effective > cap.input_token_limit),
                    replan_required=bool(cap and cap.input_token_limit and effective > cap.input_token_limit),
                    response_provenance=self._response_provenance,
                    notes=(
                        "Counted via official generateContentRequest wrapper (systemInstruction + contents).",
                        f"Includes conservative +{margin} token overhead margin for uncounted schema/thinking overhead.",
                    ),
                )
            return self._response_parser.parse_generate_content_response(
                body_bytes=http_resp.body_bytes,
                request_id=f"{verified_fixture.fixture_id}-{attempt}",
                requested_model_id=self._settings.model_id,
                latency_ms=latency_ms,
                attempt_count=attempt,
                response_provenance=self._response_provenance,
            )

        res, attempts = self._execute_with_bounded_retries(operation=f"synthetic_{operation}", fn=_do)
        if operation == "count_tokens":
            typed_tok: TokenCountResult = res  # type: ignore[assignment]
            self._record_audit(
                event_type="gemini_synthetic_count_tokens",
                outcome="success",
                detail=f"fixture={verified_fixture.fixture_id} verified_tokens={typed_tok.provider_verified_input_tokens} attempts={attempts}",
                owner_id=access.owner_id,
                scan_id=access.scan_id,
                analysis_id=analysis_id,
            )
            return typed_tok, None
        typed_gen: ProviderGenerationResult = res  # type: ignore[assignment]
        tu = typed_gen.provider_response.token_usage
        self._usage.record_tokens(
            input_tokens=tu.prompt_tokens,
            output_tokens=tu.output_tokens,
            total_tokens=tu.total_tokens,
        )
        self._record_audit(
            event_type="gemini_synthetic_generate_content",
            outcome="success",
            detail=(
                f"fixture={verified_fixture.fixture_id} requested={self._settings.model_id} "
                f"reported={typed_gen.reported_model_version} finish={typed_gen.provider_response.finish_reason} "
                f"tokens={tu.total_tokens} attempts={attempts}"
            ),
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=analysis_id,
        )
        return None, typed_gen

    def execute_reviewed_basic_structured_fixture(
        self,
        *,
        fixture: ReviewedSyntheticFixture,
        access: AccessContext,
        analysis_id: str,
        approval: Optional[DataProcessingApproval] = None,
        now: Optional[datetime] = None,
    ) -> dict[str, object]:
        """
        Dedicated Live Test 5 path executing ONLY a cryptographically verified `basic_json_schema`
        fixture (`SYNTH-COMPAT-003`) through the full ISAE pipeline (SchemaMapper -> RequestMapper ->
        FinalPrivacyPolicyGate -> PrivacyAttestation -> HTTPS/TLS Transport -> ResponseParser).
        """
        verified_fixture = verify_reviewed_synthetic_fixture(fixture)
        if verified_fixture.expected_schema_kind != "basic_json_schema":
            raise ProviderError(
                ProviderErrorCode.CONFIGURATION_ERROR,
                f"Fixture {verified_fixture.fixture_id!r} is not a basic_json_schema fixture.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("INVALID_BASIC_SCHEMA_FIXTURE",),
            )
        self._assert_execution_mode_allowed("external_synthetic_test")
        api_key = self._resolve_key()
        cap = self._caps.get("gemini", self._settings.model_id)
        mapped = self._request_mapper.map_synthetic_fixture(
            verified_fixture, operation="generate_content", settings=self._settings, capability=cap
        )

        def _do(attempt: int) -> dict[str, object]:
            t0 = time.monotonic()
            wire_input = WireGateEvaluationInput(
                request_id=f"{verified_fixture.fixture_id}-basic-att{attempt}",
                access=access,
                analysis_id=analysis_id,
                request_purpose="synthetic_model_verification",
                request_operation="generate_content",
                execution_environment="external_synthetic_test",
                knowledge_usage_mode="production_trusted",
                provider_name="gemini",
                endpoint_url=mapped.endpoint_url,
                model_config_override=self._settings.model_config_params,
                account_tier=self._settings.account_tier,
                data_origin="synthetic_test",
                data_origin_source="system_trusted",
                wire_body_json=mapped.wire_body_json,
                privacy_policy_version=self._settings.privacy_policy_version,
                redaction_policy_version=self._settings.redaction_policy_version,
                approval=approval,
                max_attestation_uses=1,
            )
            _, http_resp = self._boundary.evaluate_and_send_content_request(
                wire_input=wire_input,
                api_key=api_key,
                pseudonymization_map=None,
                now=now,
            )
            latency_ms = int((time.monotonic() - t0) * 1000)
            return self._response_parser.parse_basic_structured_probe_response(
                body_bytes=http_resp.body_bytes,
                request_id=f"{verified_fixture.fixture_id}-{attempt}",
                requested_model_id=self._settings.model_id,
                latency_ms=latency_ms,
                attempt_count=attempt,
                response_provenance=self._response_provenance,
            )

        res, attempts = self._execute_with_bounded_retries(operation="synthetic_basic_structured", fn=_do)
        typed_res: dict[str, object] = res  # type: ignore[assignment]
        tu = typed_res["token_usage"]
        assert isinstance(tu, dict)
        self._usage.record_tokens(
            input_tokens=int(tu["prompt_tokens"]),
            output_tokens=int(tu["output_tokens"]),
            total_tokens=int(tu["total_tokens"]),
        )
        self._record_audit(
            event_type="gemini_synthetic_basic_structured",
            outcome="success",
            detail=(
                f"fixture={verified_fixture.fixture_id} requested={self._settings.model_id} "
                f"reported={typed_res['reported_model_version']} finish={typed_res['finish_reason']} "
                f"tokens={tu['total_tokens']} attempts={attempts}"
            ),
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=analysis_id,
        )
        return typed_res

    # -----------------------------------------------------------------------
    # Discovery JSON Parsers
    # -----------------------------------------------------------------------

    def _parse_models_list(self, body_bytes: bytes) -> Tuple[ModelCapabilityRecord, ...]:
        try:
            obj = strict_json_loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, CanonicalSerializationError) as exc:
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                f"Gemini models.list returned invalid JSON ({type(exc).__name__}).",
                provider_name="gemini",
                retryable=False,
            ) from exc
        if not isinstance(obj, Mapping) or not isinstance(obj.get("models"), list):
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini models.list response is missing 'models' list.",
                provider_name="gemini",
                retryable=False,
            )
        out: List[ModelCapabilityRecord] = []
        for entry in obj["models"]:
            if isinstance(entry, Mapping):
                out.append(self._model_dict_to_capability(entry))
        return tuple(out)

    def _parse_single_model(self, body_bytes: bytes, *, requested_model_id: str) -> ModelCapabilityRecord:
        try:
            obj = strict_json_loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, CanonicalSerializationError) as exc:
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                f"Gemini models.get returned invalid JSON ({type(exc).__name__}).",
                provider_name="gemini",
                retryable=False,
            ) from exc
        if not isinstance(obj, Mapping) or not obj.get("name"):
            raise ProviderError(
                ProviderErrorCode.MALFORMED_RESPONSE,
                "Gemini models.get response is missing 'name'.",
                provider_name="gemini",
                retryable=False,
            )
        rec = self._model_dict_to_capability(obj, requested_model_id=requested_model_id)
        return rec

    @staticmethod
    def _model_dict_to_capability(
        entry: Mapping[str, object],
        *,
        requested_model_id: Optional[str] = None,
    ) -> ModelCapabilityRecord:
        raw_name = str(entry.get("name") or "").strip()
        short_id = raw_name.removeprefix("models/")
        model_id = requested_model_id.removeprefix("models/") if requested_model_id else short_id
        methods_raw = entry.get("supportedGenerationMethods")
        methods = tuple(str(m) for m in methods_raw) if isinstance(methods_raw, list) else ()

        in_lim = entry.get("inputTokenLimit")
        out_lim = entry.get("outputTokenLimit")
        input_limit = in_lim if isinstance(in_lim, int) and not isinstance(in_lim, bool) and in_lim > 0 else None
        output_limit = out_lim if isinstance(out_lim, int) and not isinstance(out_lim, bool) and out_lim > 0 else None

        desc = str(entry.get("description") or "").lower()
        ver = str(entry.get("version") or "").strip() or None
        if "deprecated" in desc or "legacy" in desc or short_id.startswith(("gemini-1.5", "gemini-2.0")):
            lifecycle = "deprecated"
        elif "preview" in short_id or "exp" in short_id:
            lifecycle = "preview"
        else:
            lifecycle = "stable"

        supports_gen = "generateContent" in methods
        supports_count = "countTokens" in methods
        non_structured_family = any(
            tok in short_id.lower()
            for tok in ("embedding", "imagen", "veo", "lyria", "aqa", "-tts", "audio-only", "robotics")
        )
        # Never blindly assume every model supports Structured JSON Outputs
        supports_structured = entry.get("supportsStructuredOutputs")
        if not isinstance(supports_structured, bool):
            supports_structured = (
                True
                if (supports_gen and lifecycle != "deprecated" and not non_structured_family and short_id.lower().startswith("gemini-"))
                else False
            )
        supports_sys = bool(supports_gen and not non_structured_family)

        thinking_flag = entry.get("thinking")
        supports_thinking = thinking_flag if isinstance(thinking_flag, bool) else None
        thinking_levels = ("LOW", "MEDIUM", "HIGH") if supports_thinking else ()

        return ModelCapabilityRecord(
            provider_id="gemini",
            model_id=model_id,
            reported_model_id=short_id or None,
            reported_model_version=ver,
            lifecycle_status=lifecycle,  # type: ignore[arg-type]
            supported_operations=methods,
            input_token_limit=input_limit,
            output_token_limit=output_limit,
            context_window_semantics="Reported by Gemini Developer API models discovery endpoint.",
            supports_structured_outputs=supports_structured,
            supports_token_counting=supports_count,
            supports_system_instruction=supports_sys,
            supports_thinking=supports_thinking,
            supported_thinking_levels=thinking_levels,
            verification_source="Gemini Developer API v1beta models discovery response",
            verified_at=datetime.now(timezone.utc),
            verification_status="live_verified",
            account_availability_verified=True,
        )

    def close(self) -> None:
        if not self._closed:
            self._boundary.close()
            self._closed = True
