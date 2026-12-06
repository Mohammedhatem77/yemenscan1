"""
Deprecated compatibility shim — ALL local CVSS mathematical calculations removed.

Per YemenScan Reference Security Enrichment Policy:
  - Official Reference Data First: CVSS scores and vectors MUST come exclusively
    from published official assessments (NIST NVD, MITRE CVE Program, CNA, ADP).
  - Local CVSS Base Score computation (`compute_cvss_v3_base_score`, `cvss_roundup`,
    and local recalculation overrides) has been permanently removed.

Use `core.cvss_validator` directly for official validation, FIRST qualitative
severity lookup, and deterministic reference selection.
"""

from __future__ import annotations

from typing import Optional

from core.cvss_validator import (
    CVSS_SELECTION_POLICY,
    SUPPORTED_CVSS_VERSIONS,
    deduplicate_cvss_assessments,
    normalize_cvss_version,
    normalize_scanner_severity,
    official_cvss_severity,
    select_preferred_cvss_assessment,
    validate_cvss_vector,
    validate_published_cvss_assessment,
)


def calculate_severity_from_cvss(
    score: Optional[float],
    version: Optional[str] = "3.1",
) -> Optional[str]:
    """
    Lookup-only wrapper around FIRST.org official qualitative rating scale.
    Returns lowercase rating ('critical', 'high', 'medium', 'low', 'none')
    or None when score is unavailable. Never fabricates a fallback rating.
    """
    sev = official_cvss_severity(score, version=version)
    return sev.lower() if sev else None


__all__ = [
    "CVSS_SELECTION_POLICY",
    "SUPPORTED_CVSS_VERSIONS",
    "calculate_severity_from_cvss",
    "deduplicate_cvss_assessments",
    "normalize_cvss_version",
    "normalize_scanner_severity",
    "official_cvss_severity",
    "select_preferred_cvss_assessment",
    "validate_cvss_vector",
    "validate_published_cvss_assessment",
]
