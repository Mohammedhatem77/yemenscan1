"""
Strictly separated domain Enums for YemScan ISAE (Phase 2 v2.1 Specification).

Design invariants:
- DataAvailabilityState is strictly separated from EnrichmentVerificationStatus,
  ReferenceQualityFlags, ExecutionStatus, ValidationDecision, and CoverageStatus.
- InformationTrustCategory explicitly separates authoritative observed/enriched/computed/knowledge
  facts from advisory AI inferences.
- Zero external provider, database, FastAPI, or Celery dependencies.
"""

from __future__ import annotations

from enum import Enum


class InformationTrustCategory(str, Enum):
    """The 5 Information Trust Model tiers defined in ISAE v2.1 Section 6."""

    OBSERVED_FACT = "observed_fact"
    ENRICHED_FACT = "enriched_fact"
    COMPUTED_FACT = "computed_fact"
    KNOWLEDGE_FACT = "knowledge_fact"
    AI_INFERENCE = "ai_inference"


class DataAvailabilityState(str, Enum):
    """Explicit data availability states — never conflated with verification, staleness, or conflict."""

    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_COLLECTED = "NOT_COLLECTED"


class EnrichmentVerificationStatus(str, Enum):
    """Reference security enrichment verification states matching YemScan's enrichment subsystem."""

    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    PENDING = "PENDING"
    UNMAPPED = "UNMAPPED"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    REJECTED = "REJECTED"
    ERROR = "ERROR"
    QUARANTINED_TEST = "QUARANTINED_TEST"


class SensitivityClass(str, Enum):
    """Data sensitivity classification guiding pseudonymization, redaction, and encryption."""

    PUBLIC_REF = "public_ref"
    PUBLIC_KB = "public_kb"
    INTERNAL = "internal"
    PSEUDONYMIZED = "pseudonymized"
    SENSITIVE_TARGET = "sensitive_target"
    RESTRICTED_SECRET = "restricted_secret"


class EvidenceRepresentationType(str, Enum):
    """Distinguishes original evidence, excerpts, truncated excerpts, unavailable, and insufficient evidence."""

    ORIGINAL = "original"
    EXCERPT = "excerpt"
    TRUNCATED_EXCERPT = "truncated_excerpt"
    UNAVAILABLE = "unavailable"
    INSUFFICIENT_FOR_CLAIM = "insufficient_for_claim"


class ClaimType(str, Enum):
    """The 11 Atomic Security Claim types defined in ISAE v2.1 Section 7.2."""

    EVIDENCE_INTERPRETATION = "evidence_interpretation"
    FINDING_ANALYSIS = "finding_analysis"
    POTENTIAL_IMPACT = "potential_impact"
    RISK_INTERPRETATION = "risk_interpretation"
    ASSET_ANALYSIS = "asset_analysis"
    SECURITY_OBSERVATION = "security_observation"
    CORRELATION_HYPOTHESIS = "correlation_hypothesis"
    REMEDIATION_RECOMMENDATION = "remediation_recommendation"
    REMEDIATION_PRIORITY = "remediation_priority"
    COVERAGE_OBSERVATION = "coverage_observation"
    SECURITY_POSTURE_ASSESSMENT = "security_posture_assessment"


class UncertaintyLevel(str, Enum):
    """Epistemic uncertainty level for atomic claims (no fabricated numeric confidence percentages)."""

    GROUNDED_IN_EVIDENCE = "grounded_in_evidence"
    MODERATE_UNCERTAINTY = "moderate_uncertainty"
    HIGH_UNCERTAINTY = "high_uncertainty"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


class VerificationRequirement(str, Enum):
    """Required human/analyst verification level for an atomic claim."""

    NONE = "none"
    ANALYST_REVIEW_RECOMMENDED = "analyst_review_recommended"
    MANUAL_VERIFICATION_REQUIRED = "manual_verification_required"


class ExecutionStatus(str, Enum):
    """Axis 1 of the 4-axis lifecycle model: execution progress status."""

    PENDING = "pending"
    PREPARING = "preparing"
    ANALYZING = "analyzing"
    VALIDATING = "validating"
    COMPLETED = "completed"
    REJECTED = "rejected"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ValidationDecision(str, Enum):
    """Axis 2 of the 4-axis lifecycle model: Validation Gateway decision."""

    NOT_VALIDATED = "not_validated"
    ACCEPTED = "accepted"
    ACCEPTED_WITH_WARNINGS = "accepted_with_warnings"
    REVIEW_REQUIRED = "review_required"
    REJECTED = "rejected"


class CoverageStatus(str, Enum):
    """Axis 3 of the 4-axis lifecycle model: Coverage Manifest & 4-state Zero Findings status."""

    NOT_STARTED = "not_started"
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    ZERO_FINDINGS_COMPLETED_SCAN = "zero_findings_completed_scan"
    ZERO_FINDINGS_INCOMPLETE_SCAN = "zero_findings_incomplete_scan"
    ZERO_FINDINGS_FAILED_SCAN = "zero_findings_failed_scan"
    ZERO_FINDINGS_NO_VULN_SCANNER = "zero_findings_no_vuln_scanner"


class AnalysisUnitType(str, Enum):
    """Tracked unit categories inside CoverageManifest (Section 12)."""

    FINDING_ANALYSIS = "finding_analysis"
    ASSET_ANALYSIS = "asset_analysis"
    EVIDENCE_INTERPRETATION = "evidence_interpretation"
    SCAN_COVERAGE_ANALYSIS = "scan_coverage_analysis"
    SCAN_LEVEL_SYNTHESIS = "scan_level_synthesis"


class ProviderErrorCode(str, Enum):
    """Model-independent provider error taxonomy (ISAE v2.1 Section 12.1 + Phase 8 Section 24)."""

    CONFIGURATION_ERROR = "configuration_error"
    PROVIDER_NOT_CONFIGURED = "provider_not_configured"
    API_KEY_MISSING = "api_key_missing"
    AUTH_ERROR = "auth_error"
    PERMISSION_DENIED = "permission_denied"
    INVALID_MODEL_ID = "invalid_model_id"
    MODEL_INCOMPATIBLE = "model_incompatible"
    RATE_LIMITED = "rate_limited"
    QUOTA_EXHAUSTED = "quota_exhausted"
    BUDGET_EXCEEDED = "budget_exceeded"
    TIMEOUT = "timeout"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    TLS_VALIDATION_FAILED = "tls_validation_failed"
    ATTESTATION_INVALID = "attestation_invalid"
    CONTEXT_LIMIT_EXCEEDED = "context_limit_exceeded"
    MALFORMED_RESPONSE = "malformed_response"
    STRUCTURED_OUTPUT_INVALID = "structured_output_invalid"
    TRUNCATED_RESPONSE = "truncated_response"
    SAFETY_BLOCKED = "safety_blocked"
    PRIVACY_GATE_BYPASS_BLOCKED = "privacy_gate_bypass_blocked"
