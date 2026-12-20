"""
Privacy Policy Engine & External Transport Security Policy Contracts (Phase 4 — Sections 10 & 13).

Enforces strict Deny-by-Default external AI sharing governance:
- `ISAE_ALLOW_EXTERNAL_AI=true` ALONE is NEVER sufficient to allow outbound transmission.
- Missing policy, unknown provider plan, missing DPA/terms review, mismatched policy versions,
  unauthorized provider/model, or unverified redaction/pseudonymization ALL fail closed (`DENIED`).
- Real scan data is governed by `allowed_real_data_tiers` (Deny-by-Default: `unverified` is
  ALWAYS denied, and default `PrivacyPolicyConfig` permits only explicit paid/DPA tiers unless
  centralized runtime policy explicitly authorizes non-secret outbound transmission after
  provider terms review).
- Paid tier alone is NOT an automatic privacy guarantee: official terms/DPA review metadata
  (`terms_source_url`, `terms_reviewed_date`, `zero_data_retention_confirmed`) MUST be explicitly
  and honestly recorded without fabricating DPA or ZDR guarantees.
- External Transport Security contracts (`ExternalTransportPolicy`) codify HTTPS/TLS/certificate/
  allowlist/no-query-key/attestation requirements to be enforced by Phase 8 `GeminiProviderAdapter`
  (zero real network or TLS calls are executed in Phase 4).
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import List, Literal, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from pydantic import Field, field_validator

from core.ai_analysis.contracts.base import (
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_bool_as_int,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.enums import SensitivityClass
from core.ai_analysis.exceptions import PrivacyPolicyDeniedError
from core.ai_analysis.privacy.classification import SENSITIVITY_RANK
from core.ai_analysis.privacy.redaction import REDACTION_POLICY_VERSION
from core.ai_analysis.repositories import AccessContext

PRIVACY_POLICY_VERSION: str = "1.0.0"

TaskPurpose = Literal[
    "batch_analysis",
    "synthesis",
    "repair",
    "retry",
    "synthetic_model_verification",
]

AccountTier = Literal["paid_zero_retention", "enterprise_dpa", "paid_standard", "free_tier", "unverified"]
DataOrigin = Literal["real_scan", "authorized_lab_scan", "synthetic_test"]


class DataProcessingApproval(StrictImmutableModel):
    """
    Documented provider data-processing governance record.
    NOTE: Paid tier alone does NOT guarantee zero data retention; official provider terms
    must be reviewed and re-verified at Phase 8 integration and before production enablement.
    """

    provider_name: str = Field(..., min_length=1, max_length=100)
    account_tier: AccountTier
    dpa_or_terms_reviewed: bool
    terms_source_url: str = Field(..., min_length=8, max_length=1024)
    terms_reviewed_date: date
    allows_real_scan_data: bool
    allows_authorized_lab_data: bool = False
    allows_synthetic_data: bool
    zero_data_retention_confirmed: bool
    policy_version: str = Field(default=PRIVACY_POLICY_VERSION, min_length=1, max_length=64)

    @field_validator(
        "dpa_or_terms_reviewed",
        "allows_real_scan_data",
        "allows_authorized_lab_data",
        "allows_synthetic_data",
        "zero_data_retention_confirmed",
        mode="before",
    )
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator("provider_name", "terms_source_url", "policy_version")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "approval field")


class PrivacyPolicyConfig(StrictImmutableModel):
    """
    System-owned, immutable Privacy Policy configuration (Deny-by-Default).
    Cannot be disabled by user requests, API parameters, or model outputs.
    """

    privacy_policy_version: str = Field(default=PRIVACY_POLICY_VERSION, min_length=1, max_length=64)
    redaction_policy_version: str = Field(default=REDACTION_POLICY_VERSION, min_length=1, max_length=64)
    allow_external_ai: bool = False
    allowed_providers: Tuple[str, ...] = ()
    allowed_models: Tuple[str, ...] = ()
    allowed_real_data_tiers: Tuple[AccountTier, ...] = ("paid_zero_retention", "enterprise_dpa")
    allowed_authorized_lab_tiers: Tuple[AccountTier, ...] = ("paid_zero_retention", "enterprise_dpa", "paid_standard")
    allowed_synthetic_data_tiers: Tuple[AccountTier, ...] = ("paid_zero_retention", "enterprise_dpa")
    require_dpa_review: bool = True
    require_zero_retention_for_real_data: bool = True
    max_payload_bytes: int = Field(default=131_072, gt=1024, le=2_097_152)
    max_json_depth: int = Field(default=16, ge=4, le=64)

    @field_validator(
        "allow_external_ai",
        "require_dpa_review",
        "require_zero_retention_for_real_data",
        mode="before",
    )
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator("max_payload_bytes", "max_json_depth", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)


class PolicyEvaluationContext(StrictImmutableModel):
    """System-constructed policy evaluation context (never populated from untrusted user flags)."""

    access: AccessContext
    analysis_id: str = Field(..., min_length=2, max_length=128)
    task_purpose: TaskPurpose
    provider_name: str = Field(..., min_length=1, max_length=100)
    model_id: str = Field(..., min_length=1, max_length=120)
    account_tier: AccountTier
    data_origin: DataOrigin
    data_origin_source: Literal["system_trusted", "untrusted_caller"] = "system_trusted"
    highest_residual_sensitivity: SensitivityClass
    redaction_verified_by_gate: bool
    pseudonymization_verified_by_gate: bool
    privacy_policy_version: str = Field(..., min_length=1, max_length=64)
    redaction_policy_version: str = Field(..., min_length=1, max_length=64)
    approval: Optional[DataProcessingApproval] = None

    @field_validator("redaction_verified_by_gate", "pseudonymization_verified_by_gate", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)


class PolicyDecision(StrictImmutableModel):
    """Explicit Deny-by-Default policy decision with safe structured reason codes."""

    decision: Literal["APPROVED", "DENIED"]
    reason_codes: Tuple[str, ...]
    privacy_policy_version: str
    evaluated_at: datetime


class PrivacyPolicyEngine:
    """
    Model-independent, Deny-by-Default Privacy Policy Engine.
    """

    def __init__(self, policy: Optional[PrivacyPolicyConfig] = None) -> None:
        self._policy = policy

    @property
    def policy(self) -> Optional[PrivacyPolicyConfig]:
        return self._policy

    def evaluate(self, ctx: PolicyEvaluationContext) -> PolicyDecision:
        now = datetime.now(timezone.utc)
        reasons: List[str] = []

        if self._policy is None:
            return PolicyDecision(
                decision="DENIED",
                reason_codes=("MISSING_PRIVACY_POLICY_DENY_BY_DEFAULT",),
                privacy_policy_version="UNCONFIGURED",
                evaluated_at=now,
            )

        pol = self._policy

        if not pol.allow_external_ai:
            reasons.append("EXTERNAL_AI_DISABLED_BY_POLICY")

        if ctx.privacy_policy_version != pol.privacy_policy_version:
            reasons.append("PRIVACY_POLICY_VERSION_MISMATCH")

        if ctx.redaction_policy_version != pol.redaction_policy_version:
            reasons.append("REDACTION_POLICY_VERSION_MISMATCH")

        if ctx.provider_name not in pol.allowed_providers:
            reasons.append("PROVIDER_NOT_ALLOWED_BY_POLICY")

        if ctx.model_id not in pol.allowed_models:
            reasons.append("MODEL_NOT_ALLOWED_BY_POLICY")

        if not ctx.redaction_verified_by_gate:
            reasons.append("REDACTION_NOT_VERIFIED")

        if not ctx.pseudonymization_verified_by_gate:
            reasons.append("PSEUDONYMIZATION_NOT_VERIFIED")

        # Sensitivity must NEVER exceed PSEUDONYMIZED for outbound payloads
        if SENSITIVITY_RANK[ctx.highest_residual_sensitivity] > SENSITIVITY_RANK[SensitivityClass.PSEUDONYMIZED]:
            reasons.append("RESIDUAL_SENSITIVITY_EXCEEDS_OUTBOUND_LIMIT")

        # Account tier & Data Processing Approval governance
        if ctx.account_tier == "unverified":
            reasons.append("UNVERIFIED_PROVIDER_PLAN_DENIED")

        if ctx.data_origin == "real_scan":
            if ctx.account_tier not in pol.allowed_real_data_tiers:
                if ctx.account_tier == "free_tier":
                    reasons.append("FREE_TIER_FORBIDDEN_FOR_REAL_SCAN_DATA")
                else:
                    reasons.append("ACCOUNT_TIER_NOT_ALLOWED_FOR_REAL_DATA")
        elif ctx.data_origin == "authorized_lab_scan":
            if ctx.data_origin_source != "system_trusted":
                reasons.append("UNTRUSTED_LAB_ORIGIN_DENIED")
            if ctx.account_tier not in pol.allowed_authorized_lab_tiers:
                reasons.append("ACCOUNT_TIER_NOT_ALLOWED_FOR_AUTHORIZED_LAB_DATA")
        else:
            if ctx.data_origin_source != "system_trusted":
                reasons.append("UNTRUSTED_SYNTHETIC_ORIGIN_DENIED")
            if ctx.account_tier == "free_tier" and ctx.task_purpose != "synthetic_model_verification":
                reasons.append("FREE_TIER_RESTRICTED_TO_SYNTHETIC_MODEL_VERIFICATION")
            if ctx.account_tier not in pol.allowed_synthetic_data_tiers:
                reasons.append("ACCOUNT_TIER_NOT_ALLOWED_FOR_SYNTHETIC_DATA")

        if pol.require_dpa_review:
            if ctx.approval is None:
                reasons.append("MISSING_DATA_PROCESSING_APPROVAL")
            else:
                if not ctx.approval.dpa_or_terms_reviewed:
                    reasons.append("PROVIDER_TERMS_NOT_REVIEWED")
                if ctx.approval.provider_name != ctx.provider_name or ctx.approval.account_tier != ctx.account_tier:
                    reasons.append("APPROVAL_SCOPE_MISMATCH")
                if ctx.approval.policy_version != pol.privacy_policy_version:
                    reasons.append("APPROVAL_POLICY_VERSION_MISMATCH")
                if ctx.data_origin == "real_scan":
                    if not ctx.approval.allows_real_scan_data:
                        reasons.append("APPROVAL_FORBIDS_REAL_SCAN_DATA")
                    if pol.require_zero_retention_for_real_data and not ctx.approval.zero_data_retention_confirmed:
                        reasons.append("ZERO_DATA_RETENTION_NOT_CONFIRMED")
                elif ctx.data_origin == "authorized_lab_scan":
                    if not ctx.approval.allows_authorized_lab_data:
                        reasons.append("APPROVAL_FORBIDS_AUTHORIZED_LAB_DATA")
                else:
                    if not ctx.approval.allows_synthetic_data:
                        reasons.append("APPROVAL_FORBIDS_SYNTHETIC_DATA")

        if reasons:
            return PolicyDecision(
                decision="DENIED",
                reason_codes=tuple(sorted(set(reasons))),
                privacy_policy_version=pol.privacy_policy_version,
                evaluated_at=now,
            )

        return PolicyDecision(
            decision="APPROVED",
            reason_codes=("POLICY_APPROVED",),
            privacy_policy_version=pol.privacy_policy_version,
            evaluated_at=now,
        )

    def assert_allowed(self, ctx: PolicyEvaluationContext) -> PolicyDecision:
        decision = self.evaluate(ctx)
        if decision.decision != "APPROVED":
            raise PrivacyPolicyDeniedError(
                f"Outbound AI policy denied ({', '.join(decision.reason_codes)}).",
                reason_codes=decision.reason_codes,
            )
        return decision


# ---------------------------------------------------------------------------
# External Transport Security Policy Contracts (Section 13 — Enforced in Phase 8)
# ---------------------------------------------------------------------------

class ExternalTransportPolicy(StrictImmutableModel):
    """
    Hardened External Transport Security policy contract for Phase 8 (`GeminiProviderAdapter`).
    HTTPS/TLS protects data IN TRANSIT only; it is NEVER a substitute for Redaction,
    Pseudonymization, or Final Privacy Policy Gate.
    """

    require_https_only: Literal[True] = True
    verify_tls_certificates: Literal[True] = True
    verify_hostname: Literal[True] = True
    allow_unverified_redirects: Literal[False] = False
    forbid_api_key_in_query: Literal[True] = True
    require_valid_privacy_attestation: Literal[True] = True
    allowed_endpoint_hosts: Tuple[str, ...] = ("generativelanguage.googleapis.com",)
    min_tls_version: Literal["TLSv1.2", "TLSv1.3"] = "TLSv1.2"


class OutboundTransportCheckRequest(StrictImmutableModel):
    """Contract describing an intended outbound HTTP request checked BEFORE Phase 8 dispatch."""

    endpoint_url: str = Field(..., min_length=8, max_length=2048)
    verify_tls: bool
    verify_hostname: bool
    allow_redirects: bool
    privacy_attestation_valid: bool
    attested_payload_sha256: str = Field(..., pattern=SHA256_HEX_PATTERN)
    actual_outbound_payload_sha256: str = Field(..., pattern=SHA256_HEX_PATTERN)
    api_key_in_body_detected: bool = False

    @field_validator(
        "verify_tls",
        "verify_hostname",
        "allow_redirects",
        "privacy_attestation_valid",
        "api_key_in_body_detected",
        mode="before",
    )
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)


def validate_outbound_transport_policy(
    request: OutboundTransportCheckRequest,
    policy: Optional[ExternalTransportPolicy] = None,
) -> Tuple[bool, Tuple[str, ...]]:
    """
    Validates outbound transport compliance against Section 13 rules WITHOUT performing
    any network/TLS connection (actual HTTPS/TLS execution belongs to Phase 8).
    """
    pol = policy if policy is not None else ExternalTransportPolicy()
    reasons: List[str] = []

    parsed = urlsplit(request.endpoint_url)
    if parsed.scheme.lower() != "https":
        reasons.append("INSECURE_NON_HTTPS_ENDPOINT_FORBIDDEN")

    host = (parsed.hostname or "").lower()
    allowed_hosts = {h.lower() for h in pol.allowed_endpoint_hosts}
    if not host or host not in allowed_hosts:
        reasons.append("ENDPOINT_HOST_NOT_IN_ALLOWLIST")

    # Never permit API keys or tokens in URL query parameters
    for k, _ in parse_qsl(parsed.query, keep_blank_values=True):
        if k.strip().lower() in {"key", "api_key", "apikey", "token", "access_token", "auth"}:
            reasons.append("API_KEY_IN_URL_QUERY_FORBIDDEN")
            break

    if not request.verify_tls:
        reasons.append("TLS_CERTIFICATE_VERIFICATION_DISABLED")

    if not request.verify_hostname:
        reasons.append("TLS_HOSTNAME_VERIFICATION_DISABLED")

    if request.allow_redirects:
        reasons.append("UNVERIFIED_REDIRECTS_FORBIDDEN")

    if request.api_key_in_body_detected:
        reasons.append("API_KEY_IN_REQUEST_BODY_FORBIDDEN")

    if not request.privacy_attestation_valid:
        reasons.append("MISSING_OR_INVALID_PRIVACY_ATTESTATION")

    if request.attested_payload_sha256 != request.actual_outbound_payload_sha256:
        reasons.append("PAYLOAD_MODIFIED_AFTER_PRIVACY_ATTESTATION")

    unique = tuple(sorted(set(reasons)))
    return (len(unique) == 0), unique
