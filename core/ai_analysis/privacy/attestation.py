"""
HMAC-SHA-256 Privacy Attestation for YemScan ISAE (Phase 4 — Section 12).

Important Architectural Distinction (ADR-007):
- Privacy Attestation authenticates that a SPECIFIC outbound payload passed `FinalPrivacyPolicyGate`
  for a SPECIFIC `(owner, scan, analysis, provider, model, params, versions, purpose)` within a
  strict TTL window.
- HMAC-SHA-256 provides integrity & authenticity of the gate approval — it is **NOT** encryption
  and does NOT encrypt data at rest (internal encryption is the responsibility of the separate
  `YemScan Centralized Data Protection & Key Management` system).
- Attestation tokens NEVER contain raw `owner_id`, raw `scan_id`, raw target domains, or secrets,
  and MUST NEVER be transmitted to Gemini or embedded in prompts.
- The attestation HMAC key MUST be independent of `GEMINI_API_KEY` and independent of future
  data encryption keys (`DEK`/`KEK`), never hardcoded in source code, and never logged.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import Dict, Literal, Optional, Protocol, Tuple, runtime_checkable

from pydantic import Field

from core.ai_analysis.contracts.base import SHA256_HEX_PATTERN, StrictImmutableModel, strict_json_loads
from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.exceptions import PrivacyAttestationError
from core.ai_analysis.privacy.policy import TaskPurpose
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import (
    CANONICAL_SERIALIZATION_VERSION,
    canonical_dumps,
    sha256_canonical,
)

ATTESTATION_FORMAT_VERSION: str = "1.0.0"
ATTESTATION_TOKEN_PREFIX: str = "isae_att_v1"
MIN_ATTESTATION_KEY_BYTES: int = 32
DEFAULT_ATTESTATION_TTL_SECONDS: int = 300


class _GateApprovalProof:
    """
    Internal capability marker instantiated ONLY inside `FinalPrivacyPolicyGate` after all
    privacy checks pass. Prevents callers from minting attestations without passing the gate.
    """

    __slots__ = ("_gate_decision_id",)

    def __init__(self, gate_decision_id: str) -> None:
        self._gate_decision_id = gate_decision_id


class AttestationClaims(StrictImmutableModel):
    """Canonical attested metadata bound by HMAC-SHA-256 (contains ZERO raw secrets or target values)."""

    attestation_version: Literal["1.0.0"] = ATTESTATION_FORMAT_VERSION  # type: ignore[assignment]
    canonical_serialization_version: str = CANONICAL_SERIALIZATION_VERSION
    nonce: str = Field(..., min_length=16, max_length=64)
    payload_sha256: str = Field(..., pattern=SHA256_HEX_PATTERN)
    owner_scope_mac: str = Field(..., pattern=SHA256_HEX_PATTERN)
    scan_scope_mac: str = Field(..., pattern=SHA256_HEX_PATTERN)
    analysis_scope_mac: str = Field(..., pattern=SHA256_HEX_PATTERN)
    provider_name: str = Field(..., min_length=1, max_length=100)
    model_id: str = Field(..., min_length=1, max_length=120)
    effective_params_sha256: str = Field(..., pattern=SHA256_HEX_PATTERN)
    contract_version: str = Field(..., min_length=1, max_length=32)
    privacy_policy_version: str = Field(..., min_length=1, max_length=64)
    redaction_policy_version: str = Field(..., min_length=1, max_length=64)
    request_purpose: TaskPurpose
    issued_at: datetime
    expires_at: datetime
    max_uses: int = Field(default=1, ge=1, le=3)
    # Phase 8 optional wire-level cryptographic binding fields (backward compatible with Phase 4/7)
    wire_body_sha256: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    request_operation: Optional[Literal["generate_content", "count_tokens"]] = None
    authorized_endpoint_url: Optional[str] = Field(default=None, max_length=2048)
    execution_environment: Optional[Literal["isolated_dev_test", "external_synthetic_test", "production"]] = None
    knowledge_usage_mode: Optional[str] = Field(default=None, max_length=64)


def compute_wire_request_digest(wire_body_bytes: bytes) -> str:
    """Computes exact raw SHA-256 hex digest over the final serialized UTF-8 wire body bytes."""
    if not isinstance(wire_body_bytes, (bytes, bytearray)):
        raise PrivacyAttestationError("wire_body_bytes must be raw UTF-8 bytes.")
    return hashlib.sha256(bytes(wire_body_bytes)).hexdigest()


def compute_outbound_request_digest(
    *,
    system_instruction: str,
    delimited_user_payload_json: str,
    output_json_schema_json: str,
) -> str:
    """
    Versioned canonical SHA-256 digest over the exact outbound request content approved by
    `FinalPrivacyPolicyGate`. Any mutation to system instruction, payload JSON, or output schema
    changes this digest and invalidates the attestation immediately.
    """
    return sha256_canonical(
        {
            "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
            "system_instruction": system_instruction,
            "delimited_user_payload_json": delimited_user_payload_json,
            "output_json_schema_json": output_json_schema_json,
        }
    )


def compute_model_params_digest(model_config: ModelConfig) -> str:
    """Canonical SHA-256 over effective model parameters affecting outbound generation."""
    return sha256_canonical(
        {
            "canonical_serialization_version": CANONICAL_SERIALIZATION_VERSION,
            "model_config": model_config.model_dump(mode="python"),
        }
    )


@runtime_checkable
class AttestationNonceStore(Protocol):
    """
    Optional atomic cross-worker nonce replay guard (Phase 11 — Section 10).
    Pure Python protocol — concrete PostgreSQL/Redis implementations live in `integration/`.
    """

    def consume_nonce(self, *, nonce: str, max_uses: int, expires_at: datetime) -> int:
        """
        Atomically increments and returns the new use count for `nonce`.
        MUST raise `PrivacyAttestationError` if `max_uses` would be exceeded.
        """
        ...


class PrivacyAttestationService:
    """
    Issues and verifies HMAC-SHA-256 privacy attestations with in-memory or atomic cross-worker
    replay/use-count tracking.
    """

    def __init__(
        self,
        *,
        signing_key: bytes,
        default_ttl_seconds: int = DEFAULT_ATTESTATION_TTL_SECONDS,
        nonce_store: Optional[AttestationNonceStore] = None,
    ) -> None:
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) < MIN_ATTESTATION_KEY_BYTES:
            raise PrivacyAttestationError(
                f"Attestation signing_key must be bytes of at least {MIN_ATTESTATION_KEY_BYTES} bytes."
            )
        if isinstance(default_ttl_seconds, bool) or not isinstance(default_ttl_seconds, int) or not (1 <= default_ttl_seconds <= 900):
            raise PrivacyAttestationError("default_ttl_seconds must be an integer between 1 and 900.")
        self._key: bytes = bytes(signing_key)
        self._default_ttl_seconds: int = default_ttl_seconds
        self._nonce_store: Optional[AttestationNonceStore] = nonce_store
        self._lock: threading.Lock = threading.Lock()
        self._issued_claims: Dict[str, Tuple[AttestationClaims, bytes]] = {}
        self._nonce_uses: Dict[str, int] = {}

    def __repr__(self) -> str:
        return f"PrivacyAttestationService(version={ATTESTATION_FORMAT_VERSION!r}, ttl={self._default_ttl_seconds}s)"

    __str__ = __repr__

    @classmethod
    def create_ephemeral_for_testing(cls, *, default_ttl_seconds: int = DEFAULT_ATTESTATION_TTL_SECONDS) -> "PrivacyAttestationService":
        """Creates an instance with a fresh CSPRNG ephemeral key strictly for isolated tests."""
        return cls(signing_key=secrets.token_bytes(32), default_ttl_seconds=default_ttl_seconds)

    def _scope_mac(self, label: str, value: str) -> str:
        """Computes keyed HMAC over scope identifier so raw owner_id/scan_id/analysis_id never appear in token."""
        return hmac.new(self._key, f"scope:{label}:{value}".encode("utf-8"), hashlib.sha256).hexdigest()

    def _sign_claims_bytes(self, claims_bytes: bytes) -> str:
        return hmac.new(self._key, claims_bytes, hashlib.sha256).hexdigest()

    def issue(
        self,
        *,
        gate_proof: _GateApprovalProof,
        access: AccessContext,
        analysis_id: str,
        payload_sha256: str,
        provider_name: str,
        model_config: ModelConfig,
        contract_version: str,
        privacy_policy_version: str,
        redaction_policy_version: str,
        request_purpose: TaskPurpose,
        ttl_seconds: Optional[int] = None,
        max_uses: int = 1,
        now: Optional[datetime] = None,
        wire_body_sha256: Optional[str] = None,
        request_operation: Optional[Literal["generate_content", "count_tokens"]] = None,
        authorized_endpoint_url: Optional[str] = None,
        execution_environment: Optional[Literal["isolated_dev_test", "external_synthetic_test", "production"]] = None,
        knowledge_usage_mode: Optional[str] = None,
    ) -> Tuple[str, AttestationClaims]:
        """
        Mints a signed HMAC-SHA-256 attestation token.
        Requires `_GateApprovalProof` created exclusively by `FinalPrivacyPolicyGate`.
        """
        if not isinstance(gate_proof, _GateApprovalProof):
            raise PrivacyAttestationError(
                "Attestation issuance denied: valid FinalPrivacyPolicyGate proof is required."
            )
        ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not (1 <= ttl <= 900):
            raise PrivacyAttestationError("ttl_seconds must be between 1 and 900.")

        issued_at = now if now is not None else datetime.now(timezone.utc)
        if issued_at.tzinfo is None or issued_at.utcoffset() is None:
            raise PrivacyAttestationError("issued_at must be timezone-aware UTC.")
        expires_at = issued_at + timedelta(seconds=ttl)

        claims = AttestationClaims(
            nonce=secrets.token_hex(16),
            payload_sha256=payload_sha256,
            owner_scope_mac=self._scope_mac("owner", str(access.owner_id)),
            scan_scope_mac=self._scope_mac("scan", access.scan_id),
            analysis_scope_mac=self._scope_mac("analysis", analysis_id),
            provider_name=provider_name,
            model_id=model_config.model_id,
            effective_params_sha256=compute_model_params_digest(model_config),
            contract_version=contract_version,
            privacy_policy_version=privacy_policy_version,
            redaction_policy_version=redaction_policy_version,
            request_purpose=request_purpose,
            issued_at=issued_at,
            expires_at=expires_at,
            max_uses=max_uses,
            wire_body_sha256=wire_body_sha256,
            request_operation=request_operation,
            authorized_endpoint_url=authorized_endpoint_url,
            execution_environment=execution_environment,
            knowledge_usage_mode=knowledge_usage_mode,
        )
        claims_canonical = canonical_dumps(claims.model_dump(mode="python")).encode("utf-8")
        signature = self._sign_claims_bytes(claims_canonical)
        # Compact opaque token (109 chars <= ProviderRequest 256-char limit; leaks ZERO metadata)
        with self._lock:
            self._issued_claims[claims.nonce] = (claims, claims_canonical)
        token = f"{ATTESTATION_TOKEN_PREFIX}.{claims.nonce}.{signature}"
        return token, claims

    def verify(
        self,
        *,
        token: str,
        access: AccessContext,
        analysis_id: str,
        payload_sha256: str,
        provider_name: str,
        model_config: ModelConfig,
        contract_version: str,
        privacy_policy_version: str,
        redaction_policy_version: str,
        request_purpose: TaskPurpose,
        consume_use: bool = True,
        now: Optional[datetime] = None,
        expected_wire_body_sha256: Optional[str] = None,
        expected_request_operation: Optional[Literal["generate_content", "count_tokens"]] = None,
        expected_endpoint_url: Optional[str] = None,
        expected_execution_environment: Optional[Literal["isolated_dev_test", "external_synthetic_test", "production"]] = None,
        expected_knowledge_usage_mode: Optional[str] = None,
        claims_override: Optional[AttestationClaims] = None,
    ) -> AttestationClaims:
        """
        Verifies HMAC signature, expiration, payload digest, owner/scan/analysis scope,
        provider, model, effective params, policy versions, request purpose, and replay limits.
        Supports cross-process verification when `claims_override` is supplied alongside a shared
        operational HMAC key and atomic `AttestationNonceStore`.
        Raises `PrivacyAttestationError` on any mismatch.
        """
        if not isinstance(token, str) or not token.strip():
            raise PrivacyAttestationError("Missing privacy attestation token.")

        parts = token.split(".")
        if len(parts) != 3 or parts[0] != ATTESTATION_TOKEN_PREFIX:
            raise PrivacyAttestationError("Malformed privacy attestation token format.")

        _, nonce, provided_sig = parts
        with self._lock:
            entry = self._issued_claims.get(nonce)
        if entry is not None:
            claims, claims_bytes = entry
        elif claims_override is not None:
            if claims_override.nonce != nonce:
                raise PrivacyAttestationError("Attestation nonce mismatch between token and claims.")
            claims = claims_override
            claims_bytes = canonical_dumps(claims.model_dump(mode="python")).encode("utf-8")
        else:
            raise PrivacyAttestationError("Unknown or unissued privacy attestation nonce.")
        expected_sig = self._sign_claims_bytes(claims_bytes)
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise PrivacyAttestationError("Forged or invalid privacy attestation HMAC signature.")

        current_time = now if now is not None else datetime.now(timezone.utc)
        if current_time.tzinfo is None or current_time.utcoffset() is None:
            raise PrivacyAttestationError("Verification timestamp must be timezone-aware UTC.")
        if current_time > claims.expires_at:
            raise PrivacyAttestationError("Privacy attestation token has expired.")
        if current_time < claims.issued_at - timedelta(seconds=5):
            raise PrivacyAttestationError("Privacy attestation token is not yet valid.")

        if not hmac.compare_digest(claims.payload_sha256, payload_sha256):
            raise PrivacyAttestationError("Attestation payload digest mismatch: outbound content was modified.")

        if not hmac.compare_digest(claims.owner_scope_mac, self._scope_mac("owner", str(access.owner_id))):
            raise PrivacyAttestationError("Attestation owner scope mismatch.")
        if not hmac.compare_digest(claims.scan_scope_mac, self._scope_mac("scan", access.scan_id)):
            raise PrivacyAttestationError("Attestation scan scope mismatch.")
        if not hmac.compare_digest(claims.analysis_scope_mac, self._scope_mac("analysis", analysis_id)):
            raise PrivacyAttestationError("Attestation analysis scope mismatch.")

        if claims.provider_name != provider_name:
            raise PrivacyAttestationError("Attestation provider_name mismatch.")
        if claims.model_id != model_config.model_id:
            raise PrivacyAttestationError("Attestation model_id mismatch.")
        if not hmac.compare_digest(claims.effective_params_sha256, compute_model_params_digest(model_config)):
            raise PrivacyAttestationError("Attestation effective model parameters mismatch.")
        if claims.contract_version != contract_version:
            raise PrivacyAttestationError("Attestation contract_version mismatch.")
        if claims.privacy_policy_version != privacy_policy_version:
            raise PrivacyAttestationError("Attestation privacy_policy_version mismatch.")
        if claims.redaction_policy_version != redaction_policy_version:
            raise PrivacyAttestationError("Attestation redaction_policy_version mismatch.")
        if claims.request_purpose != request_purpose:
            raise PrivacyAttestationError("Attestation request_purpose mismatch.")

        # Phase 8 strict wire-binding enforcement whenever caller requires wire-level checks
        # OR whenever the minted token itself carries wire-binding claims!
        if expected_wire_body_sha256 is not None or claims.wire_body_sha256 is not None:
            if not claims.wire_body_sha256 or not expected_wire_body_sha256:
                raise PrivacyAttestationError("Wire body SHA-256 attestation binding missing.")
            if not hmac.compare_digest(claims.wire_body_sha256, expected_wire_body_sha256):
                raise PrivacyAttestationError("Wire request body modified after FinalPrivacyPolicyGate approval.")

        if expected_request_operation is not None or claims.request_operation is not None:
            if claims.request_operation != expected_request_operation:
                raise PrivacyAttestationError("Attestation request_operation mismatch (e.g., count_tokens vs generate_content).")

        if expected_endpoint_url is not None or claims.authorized_endpoint_url is not None:
            if claims.authorized_endpoint_url != expected_endpoint_url:
                raise PrivacyAttestationError("Attestation authorized_endpoint_url mismatch.")

        if expected_execution_environment is not None or claims.execution_environment is not None:
            if claims.execution_environment != expected_execution_environment:
                raise PrivacyAttestationError("Attestation execution_environment mismatch (cross-mode reuse forbidden).")

        if expected_knowledge_usage_mode is not None or claims.knowledge_usage_mode is not None:
            if claims.knowledge_usage_mode != expected_knowledge_usage_mode:
                raise PrivacyAttestationError("Attestation knowledge_usage_mode mismatch.")

        if self._nonce_store is not None:
            if consume_use:
                self._nonce_store.consume_nonce(
                    nonce=claims.nonce,
                    max_uses=claims.max_uses,
                    expires_at=claims.expires_at,
                )
        else:
            with self._lock:
                used_count = self._nonce_uses.get(claims.nonce, 0)
                if used_count >= claims.max_uses:
                    raise PrivacyAttestationError(
                        f"Privacy attestation replay rejected: token exceeded max_uses ({claims.max_uses})."
                    )
                if consume_use:
                    self._nonce_uses[claims.nonce] = used_count + 1

        return claims
