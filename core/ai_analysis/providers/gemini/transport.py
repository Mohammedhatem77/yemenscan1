"""
Hardened HTTPS/TLS Transport Boundary for Gemini Developer API (Phase 8 — Sections 12, 17, 18).

Architectural Decision (Section 11 & Section 17):
- Uses official Gemini Developer API v1beta REST over `urllib3` + Python stdlib `ssl` + `certifi`
  (already present in Host Python 3.14 and Docker Python 3.11) rather than legacy deprecated
  `google-generativeai` or an opaque SDK that re-serializes payloads or runs silent internal retries.
- Guarantees exact 1:1 cryptographic binding between the final UTF-8 wire bytes approved by
  `FinalPrivacyPolicyGate` and the exact bytes transmitted on the HTTPS socket!

Security invariants (Fail-Closed):
- HTTPS ONLY (`https://`), minimum TLS 1.2 (`ssl.TLSVersion.TLSv1_2`), `ssl.CERT_REQUIRED`,
  `check_hostname = True`, trusted CA bundle (`certifi.where()` or explicit test CA for local TLS tests).
- Official endpoint host allowlist (`generativelanguage.googleapis.com` by default).
- Redirects strictly disabled (`redirect=False`) and HTTP 3xx treated as unauthorized redirect error.
- Internal library retries strictly disabled (`retries=False`) so EVERY retry goes through
  Control-Plane retry policy + fresh/authorized Privacy Attestation verification.
- API key transmitted ONLY in `x-goog-api-key` HTTP header, NEVER in URL query parameters,
  NEVER in request body, NEVER in logs or exception messages.
- Strict response byte limit (`max_response_bytes`) to prevent memory exhaustion.
- Every content-bearing request (`generate_content`, `count_tokens`) MUST pass
  `FinalPrivacyPolicyGate.evaluate_and_attest_wire_request(...)` AND atomic HMAC attestation
  verification + consumption immediately before transport invocation!
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional, Protocol, Tuple
from urllib.parse import parse_qsl, urlsplit

from core.ai_analysis.contracts.base import CONTRACT_VERSION
from core.ai_analysis.enums import ProviderErrorCode
from core.ai_analysis.exceptions import PrivacyAttestationError, PrivacyViolationError
from core.ai_analysis.privacy.attestation import (
    PrivacyAttestationService,
    compute_wire_request_digest,
)
from core.ai_analysis.privacy.gate import (
    FinalPrivacyPolicyGate,
    GateApprovedWireRequest,
    GateDecision,
    WireGateEvaluationInput,
)
from core.ai_analysis.privacy.mapping import PseudonymizationMap
from core.ai_analysis.privacy.policy import (
    ExternalTransportPolicy,
    OutboundTransportCheckRequest,
    validate_outbound_transport_policy,
)
from core.ai_analysis.providers.errors import ProviderError, classify_http_status_error
from core.ai_analysis.repositories import AccessContext


@dataclass(frozen=True)
class HttpResponseData:
    """Normalized low-level HTTP response returned by a TransportProtocol implementation."""

    status_code: int
    headers: Mapping[str, str]
    body_bytes: bytes


class TransportProtocol(Protocol):
    """Minimal transport interface enabling deterministic Spy/Mock & Local TLS server tests."""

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
        ...

    def close(self) -> None:
        ...


class Urllib3HttpsTransport:
    """
    Hardened HTTPS/TLS transport built on stdlib `ssl` + `certifi` + `urllib3.PoolManager`.
    - `verify_mode = ssl.CERT_REQUIRED`, `check_hostname = True`, `minimum_version = TLSv1_2`
    - `redirect = False`, `retries = False`
    - Ignores untrusted environment proxies (`PoolManager` directly, not `ProxyManager`).
    """

    def __init__(
        self,
        *,
        ca_bundle_path: Optional[str] = None,
        min_tls_version: str = "TLSv1.2",
        verify_tls: bool = True,
        verify_hostname: bool = True,
    ) -> None:
        if not verify_tls:
            raise ProviderError(
                ProviderErrorCode.TLS_VALIDATION_FAILED,
                "Disabling TLS certificate verification (verify_tls=False) is strictly forbidden.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("TLS_CERTIFICATE_VERIFICATION_DISABLED",),
            )
        if not verify_hostname:
            raise ProviderError(
                ProviderErrorCode.TLS_VALIDATION_FAILED,
                "Disabling TLS hostname verification (verify_hostname=False) is strictly forbidden.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("TLS_HOSTNAME_VERIFICATION_DISABLED",),
            )

        import certifi
        import urllib3

        ctx = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH,
            cafile=ca_bundle_path if ca_bundle_path is not None else certifi.where(),
        )
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = (
            ssl.TLSVersion.TLSv1_3 if min_tls_version == "TLSv1.3" else ssl.TLSVersion.TLSv1_2
        )
        self._ssl_context = ctx
        self._urllib3: Any = urllib3
        self._pool = urllib3.PoolManager(
            ssl_context=ctx,
            cert_reqs="CERT_REQUIRED",
            maxsize=8,
            block=True,
        )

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
        urllib3 = self._urllib3
        timeout = urllib3.Timeout(connect=connect_timeout_sec, read=read_timeout_sec)
        try:
            resp = self._pool.request(
                method=method.upper(),
                url=url,
                body=body_bytes,
                headers=dict(headers),
                timeout=timeout,
                retries=False,
                redirect=False,
                preload_content=False,
            )
        except urllib3.exceptions.MaxRetryError as exc:
            reason = getattr(exc, "reason", None)
            if isinstance(reason, (urllib3.exceptions.SSLError, ssl.SSLError)):
                raise ProviderError(
                    ProviderErrorCode.TLS_VALIDATION_FAILED,
                    f"TLS certificate or handshake validation failed ({type(reason).__name__}).",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("TLS_HANDSHAKE_OR_CERT_FAILED",),
                ) from exc
            # In urllib3 v2, NameResolutionError and NewConnectionError inherit from ConnectTimeoutError!
            # Classify DNS/TCP connection failures BEFORE TimeoutError so they are never mislabeled as timeouts.
            name_res_cls = getattr(urllib3.exceptions, "NameResolutionError", None)
            new_conn_cls = getattr(urllib3.exceptions, "NewConnectionError", None)
            if name_res_cls is not None and isinstance(reason, name_res_cls):
                raise ProviderError(
                    ProviderErrorCode.PROVIDER_UNAVAILABLE,
                    f"HTTPS DNS resolution failed ({type(reason).__name__}).",
                    provider_name="gemini",
                    retryable=True,
                    reason_codes=("HTTPS_CONNECTION_FAILED", "HTTPS_DNS_RESOLUTION_FAILED"),
                ) from exc
            if new_conn_cls is not None and isinstance(reason, new_conn_cls):
                raise ProviderError(
                    ProviderErrorCode.PROVIDER_UNAVAILABLE,
                    f"HTTPS transport connection error ({type(reason).__name__}).",
                    provider_name="gemini",
                    retryable=True,
                    reason_codes=("HTTPS_CONNECTION_FAILED",),
                ) from exc
            if isinstance(reason, urllib3.exceptions.TimeoutError):
                sub_code = (
                    "HTTPS_CONNECT_TIMEOUT"
                    if isinstance(reason, urllib3.exceptions.ConnectTimeoutError)
                    else ("HTTPS_READ_TIMEOUT" if isinstance(reason, urllib3.exceptions.ReadTimeoutError) else None)
                )
                rc = ("HTTPS_REQUEST_TIMEOUT", sub_code) if sub_code else ("HTTPS_REQUEST_TIMEOUT",)
                raise ProviderError(
                    ProviderErrorCode.TIMEOUT,
                    f"HTTPS request to provider timed out ({type(reason).__name__}).",
                    provider_name="gemini",
                    retryable=True,
                    reason_codes=rc,
                ) from exc
            raise ProviderError(
                ProviderErrorCode.PROVIDER_UNAVAILABLE,
                f"HTTPS transport connection error ({type(reason or exc).__name__}).",
                provider_name="gemini",
                retryable=True,
                reason_codes=("HTTPS_CONNECTION_FAILED",),
            ) from exc
        except (urllib3.exceptions.SSLError, ssl.SSLError) as exc:
            raise ProviderError(
                ProviderErrorCode.TLS_VALIDATION_FAILED,
                f"TLS certificate or handshake validation failed ({type(exc).__name__}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=("TLS_HANDSHAKE_OR_CERT_FAILED",),
            ) from exc
        except urllib3.exceptions.TimeoutError as exc:
            name_res_cls = getattr(urllib3.exceptions, "NameResolutionError", None)
            new_conn_cls = getattr(urllib3.exceptions, "NewConnectionError", None)
            if name_res_cls is not None and isinstance(exc, name_res_cls):
                raise ProviderError(
                    ProviderErrorCode.PROVIDER_UNAVAILABLE,
                    f"HTTPS DNS resolution failed ({type(exc).__name__}).",
                    provider_name="gemini",
                    retryable=True,
                    reason_codes=("HTTPS_CONNECTION_FAILED", "HTTPS_DNS_RESOLUTION_FAILED"),
                ) from exc
            if new_conn_cls is not None and isinstance(exc, new_conn_cls):
                raise ProviderError(
                    ProviderErrorCode.PROVIDER_UNAVAILABLE,
                    f"HTTPS transport connection error ({type(exc).__name__}).",
                    provider_name="gemini",
                    retryable=True,
                    reason_codes=("HTTPS_CONNECTION_FAILED",),
                ) from exc
            sub_code = (
                "HTTPS_CONNECT_TIMEOUT"
                if isinstance(exc, urllib3.exceptions.ConnectTimeoutError)
                else ("HTTPS_READ_TIMEOUT" if isinstance(exc, urllib3.exceptions.ReadTimeoutError) else None)
            )
            rc = ("HTTPS_REQUEST_TIMEOUT", sub_code) if sub_code else ("HTTPS_REQUEST_TIMEOUT",)
            raise ProviderError(
                ProviderErrorCode.TIMEOUT,
                f"HTTPS request to provider timed out ({type(exc).__name__}).",
                provider_name="gemini",
                retryable=True,
                reason_codes=rc,
            ) from exc
        except urllib3.exceptions.HTTPError as exc:
            raise ProviderError(
                ProviderErrorCode.PROVIDER_UNAVAILABLE,
                f"HTTPS transport connection error ({type(exc).__name__}).",
                provider_name="gemini",
                retryable=True,
                reason_codes=("HTTPS_CONNECTION_FAILED",),
            ) from exc

        try:
            # Read bounded response chunks (strict DoS / oversized body defense)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = resp.read(16_384)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_response_bytes:
                    raise ProviderError(
                        ProviderErrorCode.MALFORMED_RESPONSE,
                        f"Provider response exceeded max_response_bytes ({max_response_bytes}).",
                        provider_name="gemini",
                        retryable=False,
                        http_status=resp.status,
                        reason_codes=("RESPONSE_SIZE_LIMIT_EXCEEDED",),
                    )
                chunks.append(chunk)
            norm_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            return HttpResponseData(
                status_code=int(resp.status),
                headers=norm_headers,
                body_bytes=b"".join(chunks),
            )
        finally:
            resp.release_conn()

    def close(self) -> None:
        self._pool.clear()


class GeminiTransportBoundary:
    """
    Mandatory security choke-point between `GeminiProviderAdapter` and the HTTPS wire.

    Responsibilities:
    - Enforces `ExternalTransportPolicy` on ALL calls (including metadata/discovery calls).
    - Enforces `FinalPrivacyPolicyGate.evaluate_and_attest_wire_request(...)` AND atomic
      `PrivacyAttestationService.verify(..., consume_use=True)` on EVERY content-bearing call
      (`generate_content`, `count_tokens`).
    - Rejects HTTP 3xx redirects fail-closed so `x-goog-api-key` can NEVER be redirected to
      an untrusted host.
    - Guarantees zero API-key leakage into URLs, request bodies, or error messages.
    """

    def __init__(
        self,
        *,
        privacy_gate: FinalPrivacyPolicyGate,
        attestation_service: PrivacyAttestationService,
        transport_policy: Optional[ExternalTransportPolicy] = None,
        transport: Optional[TransportProtocol] = None,
        connect_timeout_sec: float = 15.0,
        read_timeout_sec: float = 300.0,
        max_response_bytes: int = 2_097_152,
    ) -> None:
        self._gate = privacy_gate
        self._attestation = attestation_service
        self._policy = transport_policy if transport_policy is not None else ExternalTransportPolicy()
        self._transport: TransportProtocol = (
            transport
            if transport is not None
            else Urllib3HttpsTransport(min_tls_version=self._policy.min_tls_version)
        )
        self._connect_timeout = connect_timeout_sec
        self._read_timeout = read_timeout_sec
        self._max_response_bytes = max_response_bytes

    def _assert_safe_url_and_no_query_key(self, url: str) -> None:
        parsed = urlsplit(url)
        if parsed.scheme.lower() != "https":
            raise ProviderError(
                ProviderErrorCode.TLS_VALIDATION_FAILED,
                "Non-HTTPS endpoint rejected fail-closed.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("INSECURE_NON_HTTPS_ENDPOINT_FORBIDDEN",),
            )
        host = (parsed.hostname or "").lower()
        allowed = {h.lower() for h in self._policy.allowed_endpoint_hosts}
        if not host or host not in allowed:
            raise ProviderError(
                ProviderErrorCode.CONFIGURATION_ERROR,
                f"Destination host {host!r} is not in authorized ExternalTransportPolicy allowlist.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("ENDPOINT_HOST_NOT_IN_ALLOWLIST",),
            )
        for k, _ in parse_qsl(parsed.query, keep_blank_values=True):
            if k.strip().lower() in {"key", "api_key", "apikey", "token", "access_token", "auth"}:
                raise ProviderError(
                    ProviderErrorCode.CONFIGURATION_ERROR,
                    "API key in URL query parameters is strictly forbidden; use x-goog-api-key header only.",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=("API_KEY_IN_URL_QUERY_FORBIDDEN",),
                )

    def send_metadata_get(
        self,
        *,
        url: str,
        api_key: str,
        operation: str = "model_discovery",
    ) -> HttpResponseData:
        """
        Control-Plane GET for non-content metadata endpoints (`models.list`, `models.get`).
        Strictly enforces HTTPS, host allowlist, zero query keys, zero redirects, and zero body.
        """
        self._assert_safe_url_and_no_query_key(url)
        headers = {
            "x-goog-api-key": api_key,
            "Accept": "application/json",
            "User-Agent": "YemScan-ISAE/1.0",
        }
        resp = self._transport.send(
            method="GET",
            url=url,
            headers=headers,
            body_bytes=None,
            connect_timeout_sec=self._connect_timeout,
            read_timeout_sec=self._read_timeout,
            max_response_bytes=self._max_response_bytes,
        )
        return self._validate_http_response(resp, operation=operation)

    def evaluate_and_send_content_request(
        self,
        *,
        wire_input: WireGateEvaluationInput,
        api_key: str,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        now: Optional[datetime] = None,
    ) -> Tuple[GateDecision, HttpResponseData]:
        """
        Full Section 17 flow:
        1. Inject `api_key` into `additional_forbidden_values` so the gate also verifies the key never leaked into wire body.
        2. Run `FinalPrivacyPolicyGate.evaluate_and_attest_wire_request(...)`.
        3. Call `send_approved_wire_request(...)` which verifies & atomically consumes the HMAC attestation
           on the exact wire bytes before transmitting over HTTPS.
        """
        enriched_forbidden = tuple(set(wire_input.additional_forbidden_values) | ({api_key} if len(api_key) >= 3 else set()))
        checked_input = wire_input.model_copy(update={"additional_forbidden_values": enriched_forbidden})
        try:
            decision, approved_wire = self._gate.evaluate_and_attest_wire_request(
                checked_input,
                transport_policy=self._policy,
                pseudonymization_map=pseudonymization_map,
                raise_on_block=False,
                now=now,
            )
        except PrivacyViolationError as exc:
            raise ProviderError(
                ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                f"FinalPrivacyPolicyGate blocked wire request ({', '.join(exc.reason_codes)}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=exc.reason_codes,
            ) from exc

        if decision.decision != "APPROVED" or approved_wire is None:
            raise ProviderError(
                ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                f"FinalPrivacyPolicyGate BLOCKED outbound wire request ({', '.join(decision.reason_codes)}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=decision.reason_codes,
            )

        resp = self.send_approved_wire_request(
            approved_wire=approved_wire,
            access=wire_input.access,
            analysis_id=wire_input.analysis_id,
            api_key=api_key,
            now=now,
        )
        return decision, resp

    def send_approved_wire_request(
        self,
        *,
        approved_wire: GateApprovedWireRequest,
        access: AccessContext,
        analysis_id: str,
        api_key: str,
        now: Optional[datetime] = None,
    ) -> HttpResponseData:
        """
        Verifies live wire-body SHA-256, `ExternalTransportPolicy`, AND atomically verifies+consumes
        the HMAC-SHA-256 `WirePrivacyAttestation` immediately before transmitting the EXACT bytes.
        Any post-approval mutation to body, endpoint, model, operation, or environment fails closed!
        """
        self._assert_safe_url_and_no_query_key(approved_wire.endpoint_url)
        live_bytes = approved_wire.wire_body_bytes
        live_sha256 = compute_wire_request_digest(live_bytes)
        api_key_leaked = bool(api_key and len(api_key) >= 4 and api_key.encode("utf-8") in live_bytes)

        # Verify HMAC attestation atomically & consume 1 use
        try:
            self._attestation.verify(
                token=approved_wire.attestation_token,
                access=access,
                analysis_id=analysis_id,
                payload_sha256=live_sha256,
                provider_name=approved_wire.provider_name,
                model_config=approved_wire.model_config_override,
                contract_version=CONTRACT_VERSION,
                privacy_policy_version=approved_wire.privacy_policy_version,
                redaction_policy_version=approved_wire.redaction_policy_version,
                request_purpose=approved_wire.request_purpose,
                consume_use=True,
                now=now if now is not None else datetime.now(timezone.utc),
                expected_wire_body_sha256=live_sha256,
                expected_request_operation=approved_wire.request_operation,
                expected_endpoint_url=approved_wire.endpoint_url,
                expected_execution_environment=approved_wire.execution_environment,
                expected_knowledge_usage_mode=approved_wire.knowledge_usage_mode,
            )
            attestation_ok = True
        except PrivacyAttestationError as exc:
            raise ProviderError(
                ProviderErrorCode.ATTESTATION_INVALID,
                f"Wire privacy attestation verification failed: {exc}",
                provider_name="gemini",
                retryable=False,
                reason_codes=("WIRE_ATTESTATION_INVALID",),
            ) from exc

        t_ok, t_reasons = validate_outbound_transport_policy(
            OutboundTransportCheckRequest(
                endpoint_url=approved_wire.endpoint_url,
                verify_tls=True,
                verify_hostname=True,
                allow_redirects=False,
                privacy_attestation_valid=attestation_ok,
                attested_payload_sha256=approved_wire.wire_body_sha256,
                actual_outbound_payload_sha256=live_sha256,
                api_key_in_body_detected=api_key_leaked,
            ),
            policy=self._policy,
        )
        if not t_ok:
            raise ProviderError(
                ProviderErrorCode.PRIVACY_GATE_BYPASS_BLOCKED,
                f"ExternalTransportPolicy rejected outbound wire transmission ({', '.join(t_reasons)}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=t_reasons,
            )

        headers: Dict[str, str] = {
            "x-goog-api-key": api_key,
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "YemScan-ISAE/1.0",
        }
        resp = self._transport.send(
            method="POST",
            url=approved_wire.endpoint_url,
            headers=headers,
            body_bytes=live_bytes,
            connect_timeout_sec=self._connect_timeout,
            read_timeout_sec=self._read_timeout,
            max_response_bytes=self._max_response_bytes,
        )
        return self._validate_http_response(resp, operation=approved_wire.request_operation)

    def _validate_http_response(self, resp: HttpResponseData, *, operation: str) -> HttpResponseData:
        if 300 <= resp.status_code < 400:
            raise ProviderError(
                ProviderErrorCode.CONFIGURATION_ERROR,
                f"Unauthorized HTTP redirect ({resp.status_code}) blocked fail-closed during {operation}.",
                provider_name="gemini",
                retryable=False,
                http_status=resp.status_code,
                reason_codes=("UNVERIFIED_REDIRECT_BLOCKED",),
            )
        if resp.status_code < 200 or resp.status_code >= 300:
            retry_after: Optional[float] = None
            ra_hdr = resp.headers.get("retry-after")
            if ra_hdr:
                try:
                    retry_after = max(0.0, float(ra_hdr.strip()))
                except ValueError:
                    retry_after = None
            # Extract minimal non-sensitive error hint without exposing raw provider body
            hint = ""
            try:
                err_text = resp.body_bytes[:512].decode("utf-8", errors="ignore")
                for kw in ("context", "token", "limit", "schema", "quota", "daily", "responseJsonSchema"):
                    if kw.lower() in err_text.lower():
                        hint += f" {kw}"
            except Exception:
                pass
            raise classify_http_status_error(
                resp.status_code,
                provider_name="gemini",
                retry_after_seconds=retry_after,
                operation=operation,
                detail_hint=hint,
            )
        return resp

    def close(self) -> None:
        self._transport.close()
