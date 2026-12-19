"""
Domain exception hierarchy for YemScan Intelligent Security Analysis Engine (ISAE).

Zero external SDK, web framework, task queue, or database dependencies.
"""

from __future__ import annotations

from typing import Optional, Tuple


class ISAEError(Exception):
    """Base exception for all ISAE domain and foundation errors."""

    def __init__(self, message: str, *, error_code: str = "ISAE_ERROR") -> None:
        super().__init__(message)
        self.error_code = error_code


class ContractViolationError(ISAEError):
    """Raised when a data contract or structural invariant is violated."""

    def __init__(self, message: str, *, error_code: str = "CONTRACT_VIOLATION") -> None:
        super().__init__(message, error_code=error_code)


class DeepImmutabilityError(ISAEError):
    """Raised when attempting to mutate or tamper with a deep immutable snapshot."""

    def __init__(self, message: str, *, error_code: str = "DEEP_IMMUTABILITY_VIOLATION") -> None:
        super().__init__(message, error_code=error_code)


class CanonicalSerializationError(ISAEError):
    """Raised when input cannot be canonically serialized (e.g., NaN, Infinity, naive datetime)."""

    def __init__(self, message: str, *, error_code: str = "CANONICAL_SERIALIZATION_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class EvidenceRegistryError(ISAEError):
    """Raised when evidence registration, relational binding, or scoped retrieval fails."""

    def __init__(self, message: str, *, error_code: str = "EVIDENCE_REGISTRY_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class CrossTenantViolationError(ISAEError):
    """Raised on any cross-owner or cross-scan boundary violation."""

    def __init__(self, message: str, *, error_code: str = "CROSS_TENANT_VIOLATION") -> None:
        super().__init__(message, error_code=error_code)


class CoverageViolationError(ISAEError):
    """Raised when CoverageManifest encounters invalid or fail-closed coverage states."""

    def __init__(self, message: str, *, error_code: str = "COVERAGE_VIOLATION") -> None:
        super().__init__(message, error_code=error_code)


class LifecycleTransitionError(ISAEError):
    """Raised when an invalid analysis lifecycle state transition or contradictory state occurs."""

    def __init__(
        self,
        message: str,
        *,
        from_status: Optional[str] = None,
        to_status: Optional[str] = None,
        error_code: str = "LIFECYCLE_TRANSITION_ERROR",
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.from_status = from_status
        self.to_status = to_status


class RepositoryAccessError(ISAEError):
    """Raised when an abstract repository operation fails or violates ownership scope."""

    def __init__(self, message: str, *, error_code: str = "REPOSITORY_ACCESS_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class PrivacyViolationError(ISAEError):
    """Raised when Final Privacy Policy Gate blocks an outbound payload (safe reason codes only; zero secret leakage)."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "PRIVACY_VIOLATION",
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.reason_codes = tuple(reason_codes)


class RedactionError(ISAEError):
    """Raised when Sensitive Data Redactor fails closed (size/depth/decode limit or unredactable secret)."""

    def __init__(self, message: str, *, error_code: str = "REDACTION_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class PseudonymizationError(ISAEError):
    """Raised on pseudonymization collision, unauthorized restoration, or unavailable/released mapping."""

    def __init__(self, message: str, *, error_code: str = "PSEUDONYMIZATION_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class PrivacyPolicyDeniedError(ISAEError):
    """Raised when Privacy Policy Engine denies outbound transmission under Deny-by-Default."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "PRIVACY_POLICY_DENIED",
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.reason_codes = tuple(reason_codes)


class PrivacyAttestationError(ISAEError):
    """Raised when HMAC Privacy Attestation is missing, forged, expired, replayed, or mismatched."""

    def __init__(self, message: str, *, error_code: str = "PRIVACY_ATTESTATION_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class UntrustedContentError(ISAEError):
    """Raised when untrusted external scan content attempts to mutate control-plane or policy state."""

    def __init__(self, message: str, *, error_code: str = "UNTRUSTED_CONTENT_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class KnowledgeError(ISAEError):
    """Base exception for ISAE Knowledge Base (PKB/SKB) operations."""

    def __init__(self, message: str, *, error_code: str = "KNOWLEDGE_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class KnowledgeLoadError(KnowledgeError):
    """Raised when loading PKB manifest or knowledge files fails (path traversal, symlink, bad JSON, etc.)."""

    def __init__(self, message: str, *, error_code: str = "KNOWLEDGE_LOAD_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class KnowledgeValidationError(KnowledgeError):
    """Raised when PKB schema, references, governance, or policy validation fails."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "KNOWLEDGE_VALIDATION_ERROR",
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.reason_codes = tuple(reason_codes)


class KnowledgeIntegrityError(KnowledgeError):
    """Raised when PKB content hash, manifest fingerprint, or version compatibility verification fails."""

    def __init__(self, message: str, *, error_code: str = "KNOWLEDGE_INTEGRITY_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class KnowledgePoisoningError(KnowledgeError):
    """Raised when knowledge content contains instruction-override/control-plane poisoning or secret leakage."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "KNOWLEDGE_POISONING_ERROR",
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.reason_codes = tuple(reason_codes)


class KnowledgeGovernanceError(KnowledgeError):
    """Raised when an unapproved, internal-only, or misclassified KB item is requested for restricted/external use."""

    def __init__(self, message: str, *, error_code: str = "KNOWLEDGE_GOVERNANCE_ERROR") -> None:
        super().__init__(message, error_code=error_code)


class ContextEngineeringError(ISAEError):
    """Base exception for Phase 7 Context Engineering, Prompt Management, and Deterministic RAG."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "CONTEXT_ENGINEERING_ERROR",
    ) -> None:
        super().__init__(message, error_code=error_code)
        self.reason_codes = tuple(reason_codes)


class PromptRegistryError(ContextEngineeringError):
    """Raised when loading, verifying, or resolving versioned ISAE prompt templates fails."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "PROMPT_REGISTRY_ERROR",
    ) -> None:
        super().__init__(message, reason_codes=reason_codes, error_code=error_code)


class RetrievalError(ContextEngineeringError):
    """Raised when deterministic PKB/SKB retrieval fails closed (e.g., mandatory knowledge unavailable)."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "RETRIEVAL_ERROR",
    ) -> None:
        super().__init__(message, reason_codes=reason_codes, error_code=error_code)


class TokenBudgetExceededError(ContextEngineeringError):
    """Raised when mandatory prompt, schema, evidence, or knowledge content exceeds the configured budget."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "TOKEN_BUDGET_EXCEEDED",
    ) -> None:
        super().__init__(message, reason_codes=reason_codes, error_code=error_code)


class BatchPlanningError(ContextEngineeringError):
    """Raised when deterministic batch planning cannot validly partition expected coverage units."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "BATCH_PLANNING_ERROR",
    ) -> None:
        super().__init__(message, reason_codes=reason_codes, error_code=error_code)


class PayloadValidationError(ContextEngineeringError):
    """Raised when deterministic Final Payload Validator rejects an outbound payload prior to Privacy Gate."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "PAYLOAD_VALIDATION_ERROR",
    ) -> None:
        super().__init__(message, reason_codes=reason_codes, error_code=error_code)


class RequestBuildError(ContextEngineeringError):
    """Raised when ProviderRequestBuilder or FakeProviderHarness rejects an invalid or unauthorized request."""

    def __init__(
        self,
        message: str,
        *,
        reason_codes: Tuple[str, ...] = (),
        error_code: str = "REQUEST_BUILD_ERROR",
    ) -> None:
        super().__init__(message, reason_codes=reason_codes, error_code=error_code)
