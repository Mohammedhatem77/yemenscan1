"""
External Data Privacy Core for YemScan ISAE (Phase 4 — ADR-001 & ADR-007).

Contains ZERO internal encryption-at-rest or key management code (separated to
`YemScan Centralized Data Protection & Key Management` per ADR-007).
"""

from core.ai_analysis.privacy.attestation import (
    ATTESTATION_FORMAT_VERSION,
    ATTESTATION_TOKEN_PREFIX,
    AttestationClaims,
    PrivacyAttestationService,
    compute_model_params_digest,
    compute_outbound_request_digest,
    compute_wire_request_digest,
)
from core.ai_analysis.privacy.classification import (
    DATA_TYPE_CATALOG,
    SENSITIVITY_RANK,
    TIER_POLICIES,
    ClassificationDecision,
    DataClassifier,
    SensitivityHandlingPolicy,
    assert_no_sensitivity_downgrade,
)
from core.ai_analysis.privacy.gate import (
    FORBIDDEN_OUTBOUND_KEYS,
    FinalPrivacyPolicyGate,
    GateApprovedRequest,
    GateApprovedWireRequest,
    GateDecision,
    GateEvaluationInput,
    WireGateEvaluationInput,
)
from core.ai_analysis.privacy.mapping import (
    ALLOWED_MAP_NAMESPACES,
    FORBIDDEN_SECRET_NAMESPACES,
    PseudonymizationMap,
)
from core.ai_analysis.privacy.payload_builder import ExternalPayloadBuilder, PayloadBuildResult
from core.ai_analysis.privacy.policy import (
    PRIVACY_POLICY_VERSION,
    DataProcessingApproval,
    ExternalTransportPolicy,
    OutboundTransportCheckRequest,
    PolicyDecision,
    PolicyEvaluationContext,
    PrivacyPolicyConfig,
    PrivacyPolicyEngine,
    validate_outbound_transport_policy,
)
from core.ai_analysis.privacy.pseudonymization import (
    StrictPseudonymizer,
    normalize_domain_idn,
    normalize_ip,
)
from core.ai_analysis.privacy.redaction import (
    DEFAULT_MAX_DECODE_ROUNDS,
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_ITEMS,
    DEFAULT_MAX_TEXT_BYTES,
    REDACTION_POLICY_VERSION,
    RedactionAuditEntry,
    RedactionReport,
    RedactionResult,
    SensitiveDataRedactor,
)

__all__ = [
    # Classification
    "SENSITIVITY_RANK",
    "TIER_POLICIES",
    "DATA_TYPE_CATALOG",
    "SensitivityHandlingPolicy",
    "ClassificationDecision",
    "DataClassifier",
    "assert_no_sensitivity_downgrade",
    # Redaction
    "REDACTION_POLICY_VERSION",
    "DEFAULT_MAX_TEXT_BYTES",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_ITEMS",
    "DEFAULT_MAX_DECODE_ROUNDS",
    "RedactionAuditEntry",
    "RedactionReport",
    "RedactionResult",
    "SensitiveDataRedactor",
    # Mapping & Pseudonymization
    "ALLOWED_MAP_NAMESPACES",
    "FORBIDDEN_SECRET_NAMESPACES",
    "PseudonymizationMap",
    "StrictPseudonymizer",
    "normalize_domain_idn",
    "normalize_ip",
    # External Payload Builder
    "ExternalPayloadBuilder",
    "PayloadBuildResult",
    # Policy & Transport Security Contracts
    "PRIVACY_POLICY_VERSION",
    "DataProcessingApproval",
    "PrivacyPolicyConfig",
    "PolicyEvaluationContext",
    "PolicyDecision",
    "PrivacyPolicyEngine",
    "ExternalTransportPolicy",
    "OutboundTransportCheckRequest",
    "validate_outbound_transport_policy",
    # Attestation
    "ATTESTATION_FORMAT_VERSION",
    "ATTESTATION_TOKEN_PREFIX",
    "AttestationClaims",
    "PrivacyAttestationService",
    "compute_outbound_request_digest",
    "compute_model_params_digest",
    "compute_wire_request_digest",
    # Final Privacy Policy Gate
    "FORBIDDEN_OUTBOUND_KEYS",
    "GateEvaluationInput",
    "WireGateEvaluationInput",
    "GateDecision",
    "GateApprovedRequest",
    "GateApprovedWireRequest",
    "FinalPrivacyPolicyGate",
]
