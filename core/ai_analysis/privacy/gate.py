"""
Final Privacy Policy Gate for YemScan ISAE (Phase 4 — Section 11, ADR-001).

Mandatory Fail-Closed checkpoint inspecting EVERY complete outbound request BEFORE any future
`AIProviderAdapter` dispatch (analysis, batches, retries, repairs, synthesis, compatibility checks):
- NEVER trusts caller flags like `redaction_applied=True` or `privacy_validated=True`.
- Independently validates all 17 checks:
  1. Strict JSON parsing & `ExternalAnalysisPayload` contract conformance (rejecting duplicate/NFC keys).
  2. Explicit allowlist key enforcement (blocking any forbidden internal keys at any nesting depth).
  3. Referential integrity across assets, findings, evidence, enrichment, and statistics.
  4. Independent residual-secret scan across payload JSON, system_instruction, knowledge_snippets,
     and output_json_schema_json.
  5. Independent zero-leak scan against EVERY original target/identifier stored in `PseudonymizationMap`
     (including Unicode/Punycode domains, subdomains, IPs, origin IPs, scan_id, asset/finding/evidence IDs).
  6. Forbidden internal file path and raw internal metadata detection.
  7. Payload byte-size and JSON nesting-depth bounds (Fail-Closed on oversized/uninspectable payloads).
  8. Privacy Policy Engine governance (Deny-by-Default, provider/model/plan/DPA approval/versions).
  9. Issues HMAC-SHA-256 `PrivacyAttestation` ONLY on `APPROVED` -> wraps in `GateApprovedRequest`.

Honest security note:
- Passing `FinalPrivacyPolicyGate` significantly reduces secret/target leakage risk, but cannot
  provide an absolute guarantee of catching every unknown unstructured secret or indirect
  re-identification fingerprint.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, Iterator, List, Literal, Optional, Sequence, Tuple

from pydantic import Field, ValidationError

from core.ai_analysis.contracts.base import CONTRACT_VERSION, SHA256_HEX_PATTERN, StrictImmutableModel, strict_json_loads
from core.ai_analysis.contracts.inputs import ExternalAnalysisPayload
from core.ai_analysis.contracts.provider import ModelConfig, ProviderRequest
from core.ai_analysis.enums import SensitivityClass
from core.ai_analysis.exceptions import (
    CanonicalSerializationError,
    CrossTenantViolationError,
    PrivacyViolationError,
    PseudonymizationError,
)
from core.ai_analysis.privacy.attestation import (
    ATTESTATION_TOKEN_PREFIX,
    PrivacyAttestationService,
    _GateApprovalProof,
    compute_outbound_request_digest,
    compute_wire_request_digest,
)
from core.ai_analysis.privacy.ip_detection import contains_raw_ip, contains_raw_ip_in_json
from core.ai_analysis.privacy.mapping import PseudonymizationMap
from core.ai_analysis.privacy.policy import (
    AccountTier,
    DataOrigin,
    DataProcessingApproval,
    ExternalTransportPolicy,
    OutboundTransportCheckRequest,
    PolicyEvaluationContext,
    PrivacyPolicyEngine,
    TaskPurpose,
    validate_outbound_transport_policy,
)
from core.ai_analysis.privacy.redaction import SensitiveDataRedactor
from core.ai_analysis.repositories import AccessContext

# Forbidden internal/restricted key names that MUST NEVER appear anywhere in an outbound payload
FORBIDDEN_OUTBOUND_KEYS: frozenset[str] = frozenset(
    {
        "owner_id",
        "scan_id",
        "analysis_id",
        "asset_id",
        "finding_id",
        "evidence_id",
        "target_domain_real",
        "real_value",
        "real_affected_url",
        "original_data_location",
        "raw_excerpt_encrypted_ref",
        "integrity_hash",
        "input_fingerprint",
        "pseudonymization_map",
        "api_key",
        "access_token",
        "refresh_token",
        "password",
        "private_key",
        "encryption_metadata",
        "wrapped_key",
        "dek",
        "kek",
    }
)

_PROVIDER_REQUEST_PURPOSE_MAP = {
    "batch_analysis": "batch_analysis",
    "synthesis": "synthesis",
    "repair": "repair",
    "retry": "batch_analysis",
    "synthetic_model_verification": "synthetic_model_verification",
}


class GateEvaluationInput(StrictImmutableModel):
    """Complete outbound request bundle submitted to `FinalPrivacyPolicyGate`."""

    request_id: str = Field(..., min_length=2, max_length=128)
    access: AccessContext
    analysis_id: str = Field(..., min_length=2, max_length=128)
    request_purpose: TaskPurpose
    provider_name: str = Field(..., min_length=1, max_length=100)
    model_config_override: ModelConfig
    account_tier: AccountTier
    data_origin: DataOrigin
    data_origin_source: Literal["system_trusted", "untrusted_caller"] = "system_trusted"
    system_instruction: str = Field(..., min_length=1)
    outbound_payload_json: str = Field(..., min_length=2)
    output_json_schema_json: str = Field(..., min_length=2)
    privacy_policy_version: str = Field(..., min_length=1, max_length=64)
    redaction_policy_version: str = Field(..., min_length=1, max_length=64)
    approval: Optional[DataProcessingApproval] = None
    max_attestation_uses: int = Field(default=1, ge=1, le=3)
    additional_forbidden_values: Tuple[str, ...] = ()

    def __repr__(self) -> str:
        return (
            f"GateEvaluationInput(request_id={self.request_id!r}, purpose={self.request_purpose!r}, "
            f"provider={self.provider_name!r}, tier={self.account_tier!r}, origin={self.data_origin!r})"
        )

    __str__ = __repr__


class GateDecision(StrictImmutableModel):
    """Explicit APPROVED / BLOCKED decision with safe structured reason codes (zero secrets)."""

    decision: Literal["APPROVED", "BLOCKED"]
    reason_codes: Tuple[str, ...]
    payload_sha256: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    evaluated_at: datetime


class GateApprovedRequest(StrictImmutableModel):
    """
    Immutable, attested request bundle issued ONLY by `FinalPrivacyPolicyGate` on APPROVED.
    Future Phase 8 `GeminiProviderAdapter` accepts ONLY verified attested requests.
    """

    provider_request: ProviderRequest
    decision: GateDecision
    payload_sha256: str = Field(..., pattern=SHA256_HEX_PATTERN)
    request_purpose: TaskPurpose
    provider_name: str
    privacy_policy_version: str
    redaction_policy_version: str

    def __repr__(self) -> str:
        return (
            f"GateApprovedRequest(request_id={self.provider_request.request_id!r}, "
            f"purpose={self.request_purpose!r}, provider={self.provider_name!r}, "
            f"payload_sha256={self.payload_sha256[:12]}...)"
        )

    __str__ = __repr__


class WireGateEvaluationInput(StrictImmutableModel):
    """
    Phase 8 (Section 17): Complete FINAL serialized provider wire request submitted to
    `FinalPrivacyPolicyGate` AFTER request mapping and schema mapping, BEFORE HTTPS dispatch.
    Applies to EVERY content-bearing provider operation (`generate_content`, `count_tokens`, retries).
    """

    request_id: str = Field(..., min_length=2, max_length=128)
    access: AccessContext
    analysis_id: str = Field(..., min_length=2, max_length=128)
    request_purpose: TaskPurpose
    request_operation: Literal["generate_content", "count_tokens"]
    execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"]
    knowledge_usage_mode: str = Field(..., min_length=1, max_length=64)
    provider_name: str = Field(..., min_length=1, max_length=100)
    endpoint_url: str = Field(..., min_length=8, max_length=2048)
    model_config_override: ModelConfig
    account_tier: AccountTier
    data_origin: DataOrigin
    data_origin_source: Literal["system_trusted", "untrusted_caller"] = "system_trusted"
    wire_body_json: str = Field(..., min_length=2)
    privacy_policy_version: str = Field(..., min_length=1, max_length=64)
    redaction_policy_version: str = Field(..., min_length=1, max_length=64)
    approval: Optional[DataProcessingApproval] = None
    max_attestation_uses: int = Field(default=1, ge=1, le=3)
    additional_forbidden_values: Tuple[str, ...] = ()

    def __repr__(self) -> str:
        return (
            f"WireGateEvaluationInput(request_id={self.request_id!r}, op={self.request_operation!r}, "
            f"env={self.execution_environment!r}, provider={self.provider_name!r}, "
            f"model={self.model_config_override.model_id!r})"
        )

    __str__ = __repr__


class GateApprovedWireRequest(StrictImmutableModel):
    """
    Immutable, HMAC-attested final provider wire request issued EXCLUSIVELY by
    `FinalPrivacyPolicyGate.evaluate_and_attest_wire_request` on APPROVED.
    `GeminiTransportBoundary` transmits ONLY the exact `wire_body_bytes` whose SHA-256
    matches `wire_body_sha256` and the verified HMAC attestation token.
    """

    request_id: str = Field(..., min_length=2, max_length=128)
    provider_name: str = Field(..., min_length=1, max_length=100)
    model_id: str = Field(..., min_length=1, max_length=120)
    request_operation: Literal["generate_content", "count_tokens"]
    request_purpose: TaskPurpose
    execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"]
    knowledge_usage_mode: str = Field(..., min_length=1, max_length=64)
    endpoint_url: str = Field(..., min_length=8, max_length=2048)
    wire_body_json: str = Field(..., min_length=2)
    wire_body_sha256: str = Field(..., pattern=SHA256_HEX_PATTERN)
    attestation_token: str = Field(..., min_length=8, max_length=256)
    decision: GateDecision
    privacy_policy_version: str = Field(..., min_length=1, max_length=64)
    redaction_policy_version: str = Field(..., min_length=1, max_length=64)
    model_config_override: ModelConfig

    @property
    def wire_body_bytes(self) -> bytes:
        return self.wire_body_json.encode("utf-8")

    def __repr__(self) -> str:
        return (
            f"GateApprovedWireRequest(request_id={self.request_id!r}, op={self.request_operation!r}, "
            f"env={self.execution_environment!r}, model={self.model_id!r}, "
            f"wire_sha256={self.wire_body_sha256[:12]}...)"
        )

    __str__ = __repr__


def _measure_json_depth(node: Any, current: int = 0, *, limit: int = 64) -> int:
    if current > limit:
        return current
    if isinstance(node, Mapping):
        if not node:
            return current + 1
        return max(_measure_json_depth(v, current + 1, limit=limit) for v in node.values())
    if isinstance(node, (list, tuple)):
        if not node:
            return current + 1
        return max(_measure_json_depth(item, current + 1, limit=limit) for item in node)
    return current


def _find_forbidden_keys(node: Any, found: List[str]) -> None:
    if isinstance(node, Mapping):
        for k, v in node.items():
            if isinstance(k, str) and k.strip().lower() in FORBIDDEN_OUTBOUND_KEYS:
                found.append(k.strip().lower())
            _find_forbidden_keys(v, found)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _find_forbidden_keys(item, found)


def _iter_json_strings(node: Any, *, max_depth: int, _depth: int = 0) -> Iterator[str]:
    if _depth > max_depth:
        return
    if isinstance(node, str):
        yield node
    elif isinstance(node, Mapping):
        for k, v in node.items():
            if isinstance(k, str):
                yield k
            yield from _iter_json_strings(v, max_depth=max_depth, _depth=_depth + 1)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _iter_json_strings(item, max_depth=max_depth, _depth=_depth + 1)


class FinalPrivacyPolicyGate:
    """
    Mandatory Fail-Closed Final Privacy Policy Gate (Phase 4 — Section 11).
    """

    def __init__(
        self,
        *,
        policy_engine: PrivacyPolicyEngine,
        attestation_service: PrivacyAttestationService,
        redactor: Optional[SensitiveDataRedactor] = None,
    ) -> None:
        self._policy_engine = policy_engine
        self._attestation_service = attestation_service
        self._redactor = redactor if redactor is not None else SensitiveDataRedactor()

    def evaluate_and_attest(
        self,
        gate_input: GateEvaluationInput,
        *,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        raise_on_block: bool = False,
        now: Optional[datetime] = None,
    ) -> Tuple[GateDecision, Optional[GateApprovedRequest]]:
        """
        Inspects the complete final outbound request (payload JSON + system instruction +
        output schema + scope + policy) and issues an HMAC-signed `GateApprovedRequest`
        STRICTLY when all checks pass.
        """
        evaluated_at = now if now is not None else datetime.now(timezone.utc)
        reasons: List[str] = []

        pol = self._policy_engine.policy
        max_bytes = pol.max_payload_bytes if pol is not None else 131_072
        max_depth = pol.max_json_depth if pol is not None else 16

        # Check 15/16: Size bounds across complete outbound bundle
        total_bytes = (
            len(gate_input.outbound_payload_json.encode("utf-8"))
            + len(gate_input.system_instruction.encode("utf-8"))
            + len(gate_input.output_json_schema_json.encode("utf-8"))
        )
        if total_bytes > max_bytes:
            reasons.append("PAYLOAD_SIZE_LIMIT_EXCEEDED")

        # Check 1 & 2 & 16 & 17: Strict JSON parsing, depth limit, allowlist keys, ExternalAnalysisPayload contract
        parsed_payload: Optional[Any] = None
        validated_payload: Optional[ExternalAnalysisPayload] = None
        try:
            parsed_payload = strict_json_loads(gate_input.outbound_payload_json)
        except CanonicalSerializationError:
            reasons.append("UNINSPECTABLE_OR_AMBIGUOUS_PAYLOAD_JSON")

        if parsed_payload is not None:
            if not isinstance(parsed_payload, Mapping):
                reasons.append("PAYLOAD_JSON_NOT_OBJECT")
            else:
                if _measure_json_depth(parsed_payload, limit=max_depth + 1) > max_depth:
                    reasons.append("PAYLOAD_DEPTH_LIMIT_EXCEEDED")

                forbidden_keys_found: List[str] = []
                _find_forbidden_keys(parsed_payload, forbidden_keys_found)
                if forbidden_keys_found:
                    reasons.append("FORBIDDEN_INTERNAL_KEY_IN_OUTBOUND_PAYLOAD")

                try:
                    validated_payload = ExternalAnalysisPayload.model_validate(parsed_payload)
                except ValidationError:
                    reasons.append("EXTERNAL_ANALYSIS_PAYLOAD_CONTRACT_VIOLATION")

        # Check output_json_schema_json is also strict valid JSON within depth bounds
        parsed_schema: Optional[Any] = None
        try:
            parsed_schema = strict_json_loads(gate_input.output_json_schema_json)
            if not isinstance(parsed_schema, Mapping):
                reasons.append("OUTPUT_SCHEMA_JSON_NOT_OBJECT")
            elif _measure_json_depth(parsed_schema, limit=max_depth + 1) > max_depth:
                reasons.append("OUTPUT_SCHEMA_DEPTH_LIMIT_EXCEEDED")
        except CanonicalSerializationError:
            reasons.append("UNINSPECTABLE_OUTPUT_SCHEMA_JSON")

        # Check 6 & 9: Independent residual-secret & internal-path scan over ENTIRE outbound request
        combined_sections = (
            ("PAYLOAD", gate_input.outbound_payload_json),
            ("SYSTEM_INSTRUCTION", gate_input.system_instruction),
            ("OUTPUT_SCHEMA", gate_input.output_json_schema_json),
        )
        secret_detected = False
        for sec_name, sec_text in combined_sections:
            has_secret, sec_reasons = self._redactor.contains_residual_secret(sec_text)
            if has_secret:
                secret_detected = True
                for r in sec_reasons:
                    reasons.append(f"{sec_name}_{r}")

        # Also inspect decoded JSON string keys & leaves across payload AND output schema so
        # JSON-escaped newlines or dynamic keys cannot hide residual secrets/headers.
        if parsed_payload is not None and isinstance(parsed_payload, Mapping):
            for leaf_str in _iter_json_strings(parsed_payload, max_depth=max_depth):
                has_secret, leaf_reasons = self._redactor.contains_residual_secret(leaf_str)
                if has_secret:
                    secret_detected = True
                    for r in leaf_reasons:
                        reasons.append(f"PAYLOAD_LEAF_{r}")

        if parsed_schema is not None and isinstance(parsed_schema, Mapping):
            for schema_str in _iter_json_strings(parsed_schema, max_depth=max_depth):
                has_secret, schema_reasons = self._redactor.contains_residual_secret(schema_str)
                if has_secret:
                    secret_detected = True
                    for r in schema_reasons:
                        reasons.append(f"OUTPUT_SCHEMA_LEAF_{r}")

        # Check 5 & 7 & 8 & 10: Independent zero-leak scan against PseudonymizationMap + explicit forbidden values
        originals_to_check: List[Tuple[str, str]] = [
            ("scan_id", gate_input.access.scan_id),
            ("analysis_id", gate_input.analysis_id),
        ]
        for extra_val in gate_input.additional_forbidden_values:
            if isinstance(extra_val, str) and len(extra_val.strip()) >= 3:
                originals_to_check.append(("explicit_forbidden", extra_val.strip()))

        map_verified = False
        if pseudonymization_map is not None:
            try:
                map_pairs = pseudonymization_map.get_forbidden_originals_for_gate(
                    access=gate_input.access,
                    analysis_id=gate_input.analysis_id,
                )
                originals_to_check.extend(map_pairs)
                map_verified = True
                if (
                    gate_input.data_origin == "synthetic_test"
                    and gate_input.account_tier == "free_tier"
                    and pseudonymization_map.entry_count > 0
                ):
                    reasons.append("REAL_SCAN_MAP_INCOMPATIBLE_WITH_FREE_TIER_SYNTHETIC")
            except (CrossTenantViolationError, PseudonymizationError):
                reasons.append("PSEUDONYMIZATION_MAP_SCOPE_OR_STATE_INVALID")
        else:
            # For real_scan and authorized_lab_scan data, a live verified PseudonymizationMap is mandatory!
            if gate_input.data_origin in ("real_scan", "authorized_lab_scan"):
                reasons.append("MISSING_PSEUDONYMIZATION_MAP_FOR_REAL_DATA")
            else:
                map_verified = True

        full_outbound_text = "\n".join(
            (
                gate_input.outbound_payload_json,
                gate_input.system_instruction,
                gate_input.output_json_schema_json,
            )
        )
        full_outbound_lower = full_outbound_text.lower()
        full_outbound_is_ascii = full_outbound_text.isascii()
        target_leak_detected = False
        for ns, orig in originals_to_check:
            if not orig or len(orig) < 3:
                continue
            if self._value_leaked_in_text(
                ns,
                orig,
                full_outbound_text,
                text_lower=full_outbound_lower,
                text_is_ascii=full_outbound_is_ascii,
            ):
                target_leak_detected = True
                reasons.append(f"LEAKED_ORIGINAL_{ns.upper()}")

        # Also check for ANY raw un-pseudonymized IPv4/IPv6 inside outbound payload, system instruction,
        # and output schema (inspecting decoded JSON leaves with exact field context, Fail-Closed!)
        raw_ip_detected = False
        if parsed_payload is not None and isinstance(parsed_payload, Mapping):
            if contains_raw_ip_in_json(parsed_payload, max_depth=max_depth):
                raw_ip_detected = True
        elif self._contains_raw_ip(gate_input.outbound_payload_json):
            raw_ip_detected = True

        if not raw_ip_detected and self._contains_raw_ip(gate_input.system_instruction):
            raw_ip_detected = True

        if not raw_ip_detected:
            if parsed_schema is not None and isinstance(parsed_schema, Mapping):
                if contains_raw_ip_in_json(parsed_schema, max_depth=max_depth):
                    raw_ip_detected = True
            elif self._contains_raw_ip(gate_input.output_json_schema_json):
                raw_ip_detected = True

        if raw_ip_detected:
            target_leak_detected = True
            reasons.append("RAW_IP_ADDRESS_DETECTED_IN_OUTBOUND_PAYLOAD")

        # Determine independently verified residual sensitivity (NEVER trusting caller declarations!)
        if secret_detected:
            residual_sensitivity = SensitivityClass.RESTRICTED_SECRET
        elif target_leak_detected:
            residual_sensitivity = SensitivityClass.SENSITIVE_TARGET
        else:
            residual_sensitivity = SensitivityClass.PSEUDONYMIZED

        # Check 11, 12, 13: Privacy Policy Engine (Deny-by-Default)
        policy_ctx = PolicyEvaluationContext(
            access=gate_input.access,
            analysis_id=gate_input.analysis_id,
            task_purpose=gate_input.request_purpose,
            provider_name=gate_input.provider_name,
            model_id=gate_input.model_config_override.model_id,
            account_tier=gate_input.account_tier,
            data_origin=gate_input.data_origin,
            data_origin_source=gate_input.data_origin_source,
            highest_residual_sensitivity=residual_sensitivity,
            redaction_verified_by_gate=(not secret_detected),
            pseudonymization_verified_by_gate=(map_verified and not target_leak_detected),
            privacy_policy_version=gate_input.privacy_policy_version,
            redaction_policy_version=gate_input.redaction_policy_version,
            approval=gate_input.approval,
        )
        policy_decision = self._policy_engine.evaluate(policy_ctx)
        if policy_decision.decision != "APPROVED":
            reasons.extend(policy_decision.reason_codes)

        # Fail-Closed on ANY blocking reason
        unique_reasons = tuple(sorted(set(reasons)))
        if unique_reasons or validated_payload is None:
            decision = GateDecision(
                decision="BLOCKED",
                reason_codes=unique_reasons or ("UNKNOWN_GATE_FAILURE",),
                payload_sha256=None,
                evaluated_at=evaluated_at,
            )
            if raise_on_block:
                raise PrivacyViolationError(
                    f"FinalPrivacyPolicyGate BLOCKED outbound request ({', '.join(decision.reason_codes)}).",
                    reason_codes=decision.reason_codes,
                )
            return decision, None

        # APPROVED: compute canonical request digest & issue HMAC-SHA-256 Privacy Attestation
        payload_sha256 = compute_outbound_request_digest(
            system_instruction=gate_input.system_instruction,
            delimited_user_payload_json=gate_input.outbound_payload_json,
            output_json_schema_json=gate_input.output_json_schema_json,
        )
        proof = _GateApprovalProof(gate_decision_id=secrets.token_hex(8))
        token, _ = self._attestation_service.issue(
            gate_proof=proof,
            access=gate_input.access,
            analysis_id=gate_input.analysis_id,
            payload_sha256=payload_sha256,
            provider_name=gate_input.provider_name,
            model_config=gate_input.model_config_override,
            contract_version=CONTRACT_VERSION,
            privacy_policy_version=gate_input.privacy_policy_version,
            redaction_policy_version=gate_input.redaction_policy_version,
            request_purpose=gate_input.request_purpose,
            max_uses=gate_input.max_attestation_uses,
            now=evaluated_at,
        )

        provider_req = ProviderRequest(
            request_id=gate_input.request_id,
            request_purpose=_PROVIDER_REQUEST_PURPOSE_MAP[gate_input.request_purpose],
            system_instruction=gate_input.system_instruction,
            delimited_user_payload_json=gate_input.outbound_payload_json,
            output_json_schema_json=gate_input.output_json_schema_json,
            model_config_override=gate_input.model_config_override,
            privacy_gate_attestation_token=token,
        )
        decision = GateDecision(
            decision="APPROVED",
            reason_codes=("PRIVACY_GATE_APPROVED",),
            payload_sha256=payload_sha256,
            evaluated_at=evaluated_at,
        )
        approved = GateApprovedRequest(
            provider_request=provider_req,
            decision=decision,
            payload_sha256=payload_sha256,
            request_purpose=gate_input.request_purpose,
            provider_name=gate_input.provider_name,
            privacy_policy_version=gate_input.privacy_policy_version,
            redaction_policy_version=gate_input.redaction_policy_version,
        )
        return decision, approved

    def evaluate_and_attest_wire_request(
        self,
        wire_input: WireGateEvaluationInput,
        *,
        transport_policy: Optional[ExternalTransportPolicy] = None,
        pseudonymization_map: Optional[PseudonymizationMap] = None,
        raise_on_block: bool = False,
        now: Optional[datetime] = None,
    ) -> Tuple[GateDecision, Optional[GateApprovedWireRequest]]:
        """
        Phase 8 (Section 17 & 18): Mandatory Fail-Closed Privacy Gate over the FINAL serialized
        provider wire JSON AFTER Gemini request/schema mapping and BEFORE HTTPS transmission.
        Covers generate_content, count_tokens, retries, repairs, and synthetic compatibility tests.
        """
        evaluated_at = now if now is not None else datetime.now(timezone.utc)
        reasons: List[str] = []

        pol = self._policy_engine.policy
        max_bytes = pol.max_payload_bytes if pol is not None else 131_072
        max_depth = pol.max_json_depth if pol is not None else 16
        t_pol = transport_policy if transport_policy is not None else ExternalTransportPolicy()

        wire_bytes = wire_input.wire_body_json.encode("utf-8")
        wire_sha256 = compute_wire_request_digest(wire_bytes)
        if len(wire_bytes) > max_bytes:
            reasons.append("WIRE_PAYLOAD_SIZE_LIMIT_EXCEEDED")

        # 1. Strict JSON parsing, depth check, forbidden keys & forbidden attestation/tool leaks
        parsed_wire: Optional[Any] = None
        try:
            parsed_wire = strict_json_loads(wire_input.wire_body_json)
        except CanonicalSerializationError:
            reasons.append("UNINSPECTABLE_OR_AMBIGUOUS_WIRE_JSON")

        if parsed_wire is not None:
            if not isinstance(parsed_wire, Mapping):
                reasons.append("WIRE_JSON_NOT_OBJECT")
            else:
                if _measure_json_depth(parsed_wire, limit=max_depth + 1) > max_depth:
                    reasons.append("WIRE_JSON_DEPTH_LIMIT_EXCEEDED")
                forbidden_keys_found: List[str] = []
                _find_forbidden_keys(parsed_wire, forbidden_keys_found)
                if forbidden_keys_found:
                    reasons.append("FORBIDDEN_INTERNAL_KEY_IN_WIRE_PAYLOAD")
                # Never allow external tool execution / grounding / caching keys in Phase 8 wire payload
                for forbidden_tool_key in ("tools", "toolConfig", "cachedContent", "functionDeclarations"):
                    if forbidden_tool_key in parsed_wire:
                        reasons.append("FORBIDDEN_PROVIDER_TOOL_OR_CACHE_KEY_IN_WIRE_PAYLOAD")

        # Never leak an internal Privacy Attestation token into the wire body!
        if ATTESTATION_TOKEN_PREFIX in wire_input.wire_body_json:
            reasons.append("ATTESTATION_TOKEN_LEAK_IN_WIRE_PAYLOAD")

        # 2. Validate HTTPS/TLS destination allowlist & zero query API key before approval
        t_ok, t_reasons = validate_outbound_transport_policy(
            OutboundTransportCheckRequest(
                endpoint_url=wire_input.endpoint_url,
                verify_tls=True,
                verify_hostname=True,
                allow_redirects=False,
                privacy_attestation_valid=True,
                attested_payload_sha256=wire_sha256,
                actual_outbound_payload_sha256=wire_sha256,
                api_key_in_body_detected=False,
            ),
            policy=t_pol,
        )
        if not t_ok:
            reasons.extend(t_reasons)

        # 3. Independent residual-secret scan over ENTIRE final wire body AND every decoded JSON leaf/key
        secret_detected = False
        has_secret, sec_reasons = self._redactor.contains_residual_secret(wire_input.wire_body_json)
        if has_secret:
            secret_detected = True
            for r in sec_reasons:
                reasons.append(f"WIRE_{r}")

        if parsed_wire is not None and isinstance(parsed_wire, Mapping):
            for leaf_str in _iter_json_strings(parsed_wire, max_depth=max_depth):
                leaf_has_secret, leaf_reasons = self._redactor.contains_residual_secret(leaf_str)
                if leaf_has_secret:
                    secret_detected = True
                    for r in leaf_reasons:
                        reasons.append(f"WIRE_LEAF_{r}")

        # 4. Zero-leak scan against PseudonymizationMap + internal IDs + additional forbidden secrets (e.g. API key canary)
        originals_to_check: List[Tuple[str, str]] = [
            ("scan_id", wire_input.access.scan_id),
            ("analysis_id", wire_input.analysis_id),
        ]
        for extra_val in wire_input.additional_forbidden_values:
            if isinstance(extra_val, str) and len(extra_val.strip()) >= 3:
                originals_to_check.append(("explicit_forbidden", extra_val.strip()))

        map_verified = False
        if pseudonymization_map is not None:
            try:
                map_pairs = pseudonymization_map.get_forbidden_originals_for_gate(
                    access=wire_input.access,
                    analysis_id=wire_input.analysis_id,
                )
                originals_to_check.extend(map_pairs)
                map_verified = True
                if (
                    wire_input.data_origin == "synthetic_test"
                    and wire_input.account_tier == "free_tier"
                    and pseudonymization_map.entry_count > 0
                ):
                    reasons.append("REAL_SCAN_MAP_INCOMPATIBLE_WITH_FREE_TIER_SYNTHETIC")
            except (CrossTenantViolationError, PseudonymizationError):
                reasons.append("PSEUDONYMIZATION_MAP_SCOPE_OR_STATE_INVALID")
        else:
            if wire_input.data_origin in ("real_scan", "authorized_lab_scan"):
                reasons.append("MISSING_PSEUDONYMIZATION_MAP_FOR_REAL_DATA")
            else:
                map_verified = True

        target_leak_detected = False
        wire_is_ascii = wire_input.wire_body_json.isascii()
        lowered_wire = wire_input.wire_body_json.lower() if wire_is_ascii else ""
        for ns, orig in originals_to_check:
            if not orig or len(orig) < 3:
                continue
            if self._value_leaked_in_text(
                ns,
                orig,
                wire_input.wire_body_json,
                text_lower=lowered_wire,
                text_is_ascii=wire_is_ascii,
            ):
                target_leak_detected = True
                reasons.append(f"LEAKED_ORIGINAL_{ns.upper()}")

        wire_raw_ip_detected = False
        if parsed_wire is not None and isinstance(parsed_wire, Mapping):
            if contains_raw_ip_in_json(parsed_wire, max_depth=max_depth):
                wire_raw_ip_detected = True
        elif self._contains_raw_ip(wire_input.wire_body_json):
            wire_raw_ip_detected = True

        if wire_raw_ip_detected:
            target_leak_detected = True
            reasons.append("RAW_IP_ADDRESS_DETECTED_IN_WIRE_PAYLOAD")

        # 5. Execution-mode isolation checks (Section 14)
        if wire_input.execution_environment == "external_synthetic_test":
            if wire_input.data_origin != "synthetic_test" or wire_input.data_origin_source != "system_trusted":
                reasons.append("EXTERNAL_SYNTHETIC_TEST_REQUIRES_TRUSTED_SYNTHETIC_FIXTURE")
            if wire_input.knowledge_usage_mode == "isolated_dev_test":
                reasons.append("UNAPPROVED_DEV_KNOWLEDGE_FORBIDDEN_IN_EXTERNAL_TEST")
        elif wire_input.execution_environment == "production":
            if wire_input.knowledge_usage_mode != "production_trusted":
                reasons.append("PRODUCTION_REQUIRES_PRODUCTION_TRUSTED_KNOWLEDGE")

        if secret_detected:
            residual_sensitivity = SensitivityClass.RESTRICTED_SECRET
        elif target_leak_detected:
            residual_sensitivity = SensitivityClass.SENSITIVE_TARGET
        else:
            residual_sensitivity = SensitivityClass.PSEUDONYMIZED

        # 6. Deny-by-Default Privacy Policy Engine evaluation
        policy_ctx = PolicyEvaluationContext(
            access=wire_input.access,
            analysis_id=wire_input.analysis_id,
            task_purpose=wire_input.request_purpose,
            provider_name=wire_input.provider_name,
            model_id=wire_input.model_config_override.model_id,
            account_tier=wire_input.account_tier,
            data_origin=wire_input.data_origin,
            data_origin_source=wire_input.data_origin_source,
            highest_residual_sensitivity=residual_sensitivity,
            redaction_verified_by_gate=(not secret_detected),
            pseudonymization_verified_by_gate=(map_verified and not target_leak_detected),
            privacy_policy_version=wire_input.privacy_policy_version,
            redaction_policy_version=wire_input.redaction_policy_version,
            approval=wire_input.approval,
        )
        policy_decision = self._policy_engine.evaluate(policy_ctx)
        if policy_decision.decision != "APPROVED":
            reasons.extend(policy_decision.reason_codes)

        unique_reasons = tuple(sorted(set(reasons)))
        if unique_reasons or parsed_wire is None:
            decision = GateDecision(
                decision="BLOCKED",
                reason_codes=unique_reasons or ("UNKNOWN_WIRE_GATE_FAILURE",),
                payload_sha256=None,
                evaluated_at=evaluated_at,
            )
            if raise_on_block:
                raise PrivacyViolationError(
                    f"FinalPrivacyPolicyGate BLOCKED outbound wire request ({', '.join(decision.reason_codes)}).",
                    reason_codes=decision.reason_codes,
                )
            return decision, None

        # APPROVED: mint HMAC-SHA-256 wire-bound attestation token
        proof = _GateApprovalProof(gate_decision_id=secrets.token_hex(8))
        token, _ = self._attestation_service.issue(
            gate_proof=proof,
            access=wire_input.access,
            analysis_id=wire_input.analysis_id,
            payload_sha256=wire_sha256,
            provider_name=wire_input.provider_name,
            model_config=wire_input.model_config_override,
            contract_version=CONTRACT_VERSION,
            privacy_policy_version=wire_input.privacy_policy_version,
            redaction_policy_version=wire_input.redaction_policy_version,
            request_purpose=wire_input.request_purpose,
            max_uses=wire_input.max_attestation_uses,
            now=evaluated_at,
            wire_body_sha256=wire_sha256,
            request_operation=wire_input.request_operation,
            authorized_endpoint_url=wire_input.endpoint_url,
            execution_environment=wire_input.execution_environment,
            knowledge_usage_mode=wire_input.knowledge_usage_mode,
        )
        decision = GateDecision(
            decision="APPROVED",
            reason_codes=("PRIVACY_GATE_WIRE_APPROVED",),
            payload_sha256=wire_sha256,
            evaluated_at=evaluated_at,
        )
        approved_wire = GateApprovedWireRequest(
            request_id=wire_input.request_id,
            provider_name=wire_input.provider_name,
            model_id=wire_input.model_config_override.model_id,
            request_operation=wire_input.request_operation,
            request_purpose=wire_input.request_purpose,
            execution_environment=wire_input.execution_environment,
            knowledge_usage_mode=wire_input.knowledge_usage_mode,
            endpoint_url=wire_input.endpoint_url,
            wire_body_json=wire_input.wire_body_json,
            wire_body_sha256=wire_sha256,
            attestation_token=token,
            decision=decision,
            privacy_policy_version=wire_input.privacy_policy_version,
            redaction_policy_version=wire_input.redaction_policy_version,
            model_config_override=wire_input.model_config_override,
        )
        return decision, approved_wire

    @staticmethod
    def _value_leaked_in_text(
        namespace: str,
        original_value: str,
        text: str,
        *,
        text_lower: Optional[str] = None,
        text_is_ascii: Optional[bool] = None,
    ) -> bool:
        """
        Checks whether an original value (or IDN/Unicode variant) leaked into outbound text.
        The lowercase substring fast-path is permitted ONLY when BOTH `text` and `cand` are
        strictly pure ASCII (where `.lower()` is mathematically bijective with `re.IGNORECASE`);
        any non-ASCII/Unicode text or candidate ALWAYS executes the full conservative regex
        (preventing Unicode casefold gaps such as U+017F 'ſ' vs 's').
        """
        candidates = [original_value]
        if namespace in ("domain", "subdomain"):
            try:
                unicode_form = original_value.encode("ascii").decode("idna")
                if unicode_form != original_value:
                    candidates.append(unicode_form)
            except Exception:
                pass
            try:
                puny_form = original_value.encode("idna").decode("ascii")
                if puny_form != original_value:
                    candidates.append(puny_form)
            except Exception:
                pass

        is_ascii_haystack = text_is_ascii if text_is_ascii is not None else text.isascii()
        lowered_haystack = (text_lower if text_lower is not None else text.lower()) if is_ascii_haystack else ""
        for cand in candidates:
            if not cand:
                continue
            if is_ascii_haystack and cand.isascii() and (cand.lower() not in lowered_haystack):
                continue
            pattern = re.compile(
                rf"(?<![A-Za-z0-9_-]){re.escape(cand)}(?![A-Za-z0-9_-])",
                re.IGNORECASE,
            )
            if pattern.search(text):
                return True
        return False

    @staticmethod
    def _contains_raw_ip(text: str) -> bool:
        return contains_raw_ip(text)
