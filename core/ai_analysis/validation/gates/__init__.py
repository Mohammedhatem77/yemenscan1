"""Independent Validation Gates VG-01 through VG-15 for YemScan ISAE (Phase 10)."""

from __future__ import annotations

from typing import Tuple

from core.ai_analysis.validation.gates.base import (
    GATE_SUITE_VERSION,
    DraftClaimEvaluationItem,
    ValidationGateInput,
    ValidationGateOutput,
    ValidationGate,
    derive_gate_status_and_action,
)
from core.ai_analysis.validation.gates.relational_and_knowledge import (
    AssetServiceTechAttributionGate,
    EnrichmentRelationalGate,
    KnowledgeCitationScopeGate,
    StatisticalConsistencyGate,
)
from core.ai_analysis.validation.gates.semantic_and_safety import (
    ClaimTypeEvidenceMatrixGate,
    EvidenceSupportRelevanceGate,
    LogicalContradictionGate,
    OverclaimAndConfirmationGate,
    SafeOutputAndZeroLeakGate,
    TargetPropertyFabricationGate,
    UncertaintyAndLimitationsGate,
)
from core.ai_analysis.validation.gates.structural_and_scope import (
    EvidenceExistenceAndBindingGate,
    ImmutableFactBoundaryGate,
    OutputSchemaGate,
    ScopeAndTenantIsolationGate,
)


def build_default_validation_gates() -> Tuple[ValidationGate, ...]:
    """Returns all 15 independent Validation Gates in canonical execution order (`VG-01`..`VG-15`)."""
    return (
        OutputSchemaGate(),                  # VG-01
        ImmutableFactBoundaryGate(),         # VG-02
        ScopeAndTenantIsolationGate(),       # VG-03 (immediate halt on cross-tenant/scope breach)
        EvidenceExistenceAndBindingGate(),   # VG-04
        EnrichmentRelationalGate(),          # VG-05
        AssetServiceTechAttributionGate(),   # VG-06
        KnowledgeCitationScopeGate(),        # VG-07
        StatisticalConsistencyGate(),        # VG-08
        ClaimTypeEvidenceMatrixGate(),       # VG-09
        OverclaimAndConfirmationGate(),      # VG-10
        TargetPropertyFabricationGate(),     # VG-11
        LogicalContradictionGate(),          # VG-12
        EvidenceSupportRelevanceGate(),      # VG-13
        UncertaintyAndLimitationsGate(),     # VG-14
        SafeOutputAndZeroLeakGate(),         # VG-15 (immediate halt on secret/XSS/raw-target leak)
    )


__all__ = [
    "GATE_SUITE_VERSION",
    "DraftClaimEvaluationItem",
    "ValidationGateInput",
    "ValidationGateOutput",
    "ValidationGate",
    "derive_gate_status_and_action",
    "build_default_validation_gates",
    "OutputSchemaGate",
    "ImmutableFactBoundaryGate",
    "ScopeAndTenantIsolationGate",
    "EvidenceExistenceAndBindingGate",
    "EnrichmentRelationalGate",
    "AssetServiceTechAttributionGate",
    "KnowledgeCitationScopeGate",
    "StatisticalConsistencyGate",
    "ClaimTypeEvidenceMatrixGate",
    "OverclaimAndConfirmationGate",
    "TargetPropertyFabricationGate",
    "LogicalContradictionGate",
    "EvidenceSupportRelevanceGate",
    "UncertaintyAndLimitationsGate",
    "SafeOutputAndZeroLeakGate",
]
