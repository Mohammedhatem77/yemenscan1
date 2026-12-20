"""
Data Classification Engine for YemScan ISAE (Phase 4 — Section 5).

Classifies all security-analysis data categories into strict `SensitivityClass` tiers:
- PUBLIC (`PUBLIC_REF`, `PUBLIC_KB`)
- `INTERNAL`
- `PSEUDONYMIZED`
- `SENSITIVE_TARGET`
- `RESTRICTED_SECRET`

Invariants:
- Deny-by-Default: unknown data categories default to `RESTRICTED_SECRET`.
- No unauthorized downgrade: caller/scanner/model declarations can NEVER lower sensitivity
  below the system-determined classification (`PrivacyPolicyDeniedError`).
- Free-text allowlisted fields are ALSO inspected by value (presence inside an allowlisted
  field never proves safety for external transmission).
"""

from __future__ import annotations

import ipaddress
import re
from types import MappingProxyType
from typing import Any, Mapping, Optional, Tuple

from pydantic import Field

from core.ai_analysis.contracts.base import StrictImmutableModel, reject_non_bool
from core.ai_analysis.enums import SensitivityClass
from core.ai_analysis.exceptions import PrivacyPolicyDeniedError
from core.ai_analysis.privacy.ip_detection import contains_raw_ip

SENSITIVITY_RANK: Mapping[SensitivityClass, int] = MappingProxyType(
    {
        SensitivityClass.PUBLIC_REF: 0,
        SensitivityClass.PUBLIC_KB: 0,
        SensitivityClass.PSEUDONYMIZED: 1,
        SensitivityClass.INTERNAL: 2,
        SensitivityClass.SENSITIVE_TARGET: 3,
        SensitivityClass.RESTRICTED_SECRET: 4,
    }
)


class SensitivityHandlingPolicy(StrictImmutableModel):
    """Defines allowed internal/external handling for a SensitivityClass tier."""

    sensitivity_class: SensitivityClass
    allow_internal_use: bool
    allow_external_transmission: bool
    requires_redaction: bool
    requires_pseudonymization: bool
    allow_logging: bool


class ClassificationDecision(StrictImmutableModel):
    """Immutable classification decision returned by `DataClassifier`."""

    data_type: str = Field(..., min_length=1, max_length=128)
    sensitivity_class: SensitivityClass
    logical_tier: str = Field(..., min_length=1, max_length=32)
    policy: SensitivityHandlingPolicy
    reason_code: str = Field(..., min_length=2, max_length=128)
    elevated_by_value_inspection: bool = False


TIER_POLICIES: Mapping[SensitivityClass, SensitivityHandlingPolicy] = MappingProxyType(
    {
        SensitivityClass.PUBLIC_REF: SensitivityHandlingPolicy(
            sensitivity_class=SensitivityClass.PUBLIC_REF,
            allow_internal_use=True,
            allow_external_transmission=True,
            requires_redaction=False,
            requires_pseudonymization=False,
            allow_logging=True,
        ),
        SensitivityClass.PUBLIC_KB: SensitivityHandlingPolicy(
            sensitivity_class=SensitivityClass.PUBLIC_KB,
            allow_internal_use=True,
            allow_external_transmission=True,
            requires_redaction=False,
            requires_pseudonymization=False,
            allow_logging=True,
        ),
        SensitivityClass.PSEUDONYMIZED: SensitivityHandlingPolicy(
            sensitivity_class=SensitivityClass.PSEUDONYMIZED,
            allow_internal_use=True,
            allow_external_transmission=True,
            requires_redaction=True,
            requires_pseudonymization=False,
            allow_logging=False,
        ),
        SensitivityClass.INTERNAL: SensitivityHandlingPolicy(
            sensitivity_class=SensitivityClass.INTERNAL,
            allow_internal_use=True,
            allow_external_transmission=False,
            requires_redaction=True,
            requires_pseudonymization=True,
            allow_logging=False,
        ),
        SensitivityClass.SENSITIVE_TARGET: SensitivityHandlingPolicy(
            sensitivity_class=SensitivityClass.SENSITIVE_TARGET,
            allow_internal_use=True,
            allow_external_transmission=False,
            requires_redaction=True,
            requires_pseudonymization=True,
            allow_logging=False,
        ),
        SensitivityClass.RESTRICTED_SECRET: SensitivityHandlingPolicy(
            sensitivity_class=SensitivityClass.RESTRICTED_SECRET,
            allow_internal_use=True,
            allow_external_transmission=False,
            requires_redaction=True,
            requires_pseudonymization=False,
            allow_logging=False,
        ),
    }
)

# Canonical classification catalog covering all 25+ ISAE data categories (Section 5)
DATA_TYPE_CATALOG: Mapping[str, SensitivityClass] = MappingProxyType(
    {
        # Public Reference & Technical Metadata
        "public_reference_data": SensitivityClass.PUBLIC_REF,
        "cve_id": SensitivityClass.PUBLIC_REF,
        "cwe_id": SensitivityClass.PUBLIC_REF,
        "cvss_metadata": SensitivityClass.PUBLIC_REF,
        "epss_metadata": SensitivityClass.PUBLIC_REF,
        "kev_metadata": SensitivityClass.PUBLIC_REF,
        "owasp_category": SensitivityClass.PUBLIC_REF,
        "knowledge_snippet": SensitivityClass.PUBLIC_KB,
        "port_service": SensitivityClass.PUBLIC_REF,
        "technology_version": SensitivityClass.PUBLIC_REF,
        "http_status_code": SensitivityClass.PUBLIC_REF,
        "security_header_name": SensitivityClass.PUBLIC_REF,
        # Internal Platform Metadata (not sent raw externally)
        "internal_id": SensitivityClass.INTERNAL,
        "scan_id": SensitivityClass.INTERNAL,
        "analysis_id": SensitivityClass.INTERNAL,
        "asset_id": SensitivityClass.INTERNAL,
        "finding_id": SensitivityClass.INTERNAL,
        "evidence_id": SensitivityClass.INTERNAL,
        "internal_file_path": SensitivityClass.INTERNAL,
        "raw_integrity_hash": SensitivityClass.INTERNAL,
        # Sensitive Target & Organization Data (MUST be pseudonymized & redacted before external view)
        "domain": SensitivityClass.SENSITIVE_TARGET,
        "subdomain": SensitivityClass.SENSITIVE_TARGET,
        "hostname": SensitivityClass.SENSITIVE_TARGET,
        "ipv4": SensitivityClass.SENSITIVE_TARGET,
        "ipv6": SensitivityClass.SENSITIVE_TARGET,
        "origin_ip": SensitivityClass.SENSITIVE_TARGET,
        "url": SensitivityClass.SENSITIVE_TARGET,
        "url_path": SensitivityClass.SENSITIVE_TARGET,
        "url_query_param": SensitivityClass.SENSITIVE_TARGET,
        "http_header": SensitivityClass.SENSITIVE_TARGET,
        "evidence_excerpt": SensitivityClass.SENSITIVE_TARGET,
        "error_message": SensitivityClass.SENSITIVE_TARGET,
        "finding_title": SensitivityClass.SENSITIVE_TARGET,
        "finding_description": SensitivityClass.SENSITIVE_TARGET,
        "user_info": SensitivityClass.SENSITIVE_TARGET,
        "organization_info": SensitivityClass.SENSITIVE_TARGET,
        "owner_id": SensitivityClass.SENSITIVE_TARGET,
        # Restricted Secrets & Credentials (MUST be redacted / NEVER transmitted / NEVER logged)
        "api_key": SensitivityClass.RESTRICTED_SECRET,
        "password": SensitivityClass.RESTRICTED_SECRET,
        "cookie": SensitivityClass.RESTRICTED_SECRET,
        "set_cookie": SensitivityClass.RESTRICTED_SECRET,
        "access_token": SensitivityClass.RESTRICTED_SECRET,
        "refresh_token": SensitivityClass.RESTRICTED_SECRET,
        "jwt": SensitivityClass.RESTRICTED_SECRET,
        "session_id": SensitivityClass.RESTRICTED_SECRET,
        "authorization_header": SensitivityClass.RESTRICTED_SECRET,
        "private_key": SensitivityClass.RESTRICTED_SECRET,
        "db_connection_string": SensitivityClass.RESTRICTED_SECRET,
        "pii": SensitivityClass.RESTRICTED_SECRET,
        "pseudonymization_map": SensitivityClass.RESTRICTED_SECRET,
        "attestation_key": SensitivityClass.RESTRICTED_SECRET,
    }
)

_SECRET_FIELD_KEYWORDS: Tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "token",
    "jwt",
    "bearer",
    "cookie",
    "session",
    "authorization",
    "private_key",
    "privkey",
    "credential",
    "dsn",
    "connection_string",
    "db_url",
    "database_url",
    "ssn",
    "credit_card",
)

_TARGET_FIELD_KEYWORDS: Tuple[str, ...] = (
    "domain",
    "subdomain",
    "hostname",
    "host",
    "origin_ip",
    "ip_address",
    "url",
    "endpoint",
    "owner_id",
    "user_email",
    "email",
    "org_",
    "organization",
    "real_value",
    "real_affected",
)

_VALUE_SECRET_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\b(?:authorization|proxy-authorization)\s*:\s*(?:bearer|basic)\s+\S+"),
    re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|mssql)://[^\s'\"<>]+"),
    re.compile(r"(?i)\b(?:set-cookie|cookie)\s*:\s*[^\r\n]+"),
    re.compile(r"(?i)(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|session[_-]?id)\s*[:=]\s*['\"]?[^\s'\",;&]{4,}"),
    re.compile(r"\b(?:AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
)

_VALUE_INTERNAL_PATH_PATTERN = re.compile(
    r"(?:[A-Za-z]:\\(?:Users|Windows|Program Files|var|opt|srv)\\[^\s'\"<>]+|/(?:home|root|etc|var|srv|opt|app/scans)/[^\s'\"<>]+|internal://[^\s'\"<>]+)"
)


def _logical_tier_name(sc: SensitivityClass) -> str:
    if sc in (SensitivityClass.PUBLIC_REF, SensitivityClass.PUBLIC_KB):
        return "PUBLIC"
    return sc.value.upper()


def assert_no_sensitivity_downgrade(
    *,
    system_classification: SensitivityClass,
    declared_classification: Optional[SensitivityClass],
    context_label: str = "field",
) -> SensitivityClass:
    """
    Forbids unauthorized lowering of sensitivity below the system-determined level.
    Raises `PrivacyPolicyDeniedError` if `declared_classification` ranks lower than `system_classification`.
    """
    if declared_classification is None:
        return system_classification
    if SENSITIVITY_RANK[declared_classification] < SENSITIVITY_RANK[system_classification]:
        raise PrivacyPolicyDeniedError(
            f"Unauthorized sensitivity downgrade rejected for {context_label}: "
            f"system={system_classification.value}, declared={declared_classification.value}.",
            reason_codes=("SENSITIVITY_DOWNGRADE_FORBIDDEN",),
        )
    return declared_classification


class DataClassifier:
    """
    Deterministic, Deny-by-Default Data Classification Engine for ISAE Phase 4.
    Never trusts user, scanner, or AI-declared lower sensitivity classifications.
    """

    def get_handling_policy(self, sensitivity_class: SensitivityClass) -> SensitivityHandlingPolicy:
        return TIER_POLICIES[sensitivity_class]

    def classify_data_type(
        self,
        data_type: str,
        *,
        declared: Optional[SensitivityClass] = None,
    ) -> ClassificationDecision:
        normalized = data_type.strip().lower() if isinstance(data_type, str) else ""
        if normalized in DATA_TYPE_CATALOG:
            system_sc = DATA_TYPE_CATALOG[normalized]
            reason = f"CATALOG_{normalized.upper()}"
        else:
            # Deny-by-Default when data type is unknown or ambiguous
            system_sc = SensitivityClass.RESTRICTED_SECRET
            reason = "UNKNOWN_DATA_TYPE_DENY_BY_DEFAULT"

        effective_sc = assert_no_sensitivity_downgrade(
            system_classification=system_sc,
            declared_classification=declared,
            context_label=normalized or "unknown",
        )
        return ClassificationDecision(
            data_type=normalized or "unknown",
            sensitivity_class=effective_sc,
            logical_tier=_logical_tier_name(effective_sc),
            policy=TIER_POLICIES[effective_sc],
            reason_code=reason,
            elevated_by_value_inspection=False,
        )

    def classify_field_and_value(
        self,
        field_name: str,
        value: Any,
        *,
        data_type: Optional[str] = None,
        declared: Optional[SensitivityClass] = None,
    ) -> ClassificationDecision:
        """
        Inspects BOTH field name/data_type AND runtime value.
        Even if a field is allowlisted (e.g., `finding_description` or `evidence_excerpt`),
        detecting secret or internal path markers in the value elevates classification immediately.
        """
        fname = field_name.strip().lower() if isinstance(field_name, str) else ""
        if data_type is not None:
            base = self.classify_data_type(data_type)
            system_sc = base.sensitivity_class
            reason = base.reason_code
        elif any(kw in fname for kw in _SECRET_FIELD_KEYWORDS):
            system_sc = SensitivityClass.RESTRICTED_SECRET
            reason = "FIELD_NAME_SECRET_INDICATOR"
        elif any(kw in fname for kw in _TARGET_FIELD_KEYWORDS):
            system_sc = SensitivityClass.SENSITIVE_TARGET
            reason = "FIELD_NAME_TARGET_INDICATOR"
        elif fname in DATA_TYPE_CATALOG:
            system_sc = DATA_TYPE_CATALOG[fname]
            reason = f"FIELD_CATALOG_{fname.upper()}"
        else:
            # Deny-by-Default for unrecognized fields
            system_sc = SensitivityClass.RESTRICTED_SECRET
            reason = "UNKNOWN_FIELD_DENY_BY_DEFAULT"

        elevated = False
        if isinstance(value, str) and value:
            if any(p.search(value) for p in _VALUE_SECRET_PATTERNS):
                if SENSITIVITY_RANK[SensitivityClass.RESTRICTED_SECRET] > SENSITIVITY_RANK[system_sc]:
                    system_sc = SensitivityClass.RESTRICTED_SECRET
                    reason = "VALUE_CONTAINS_RESTRICTED_SECRET"
                    elevated = True
            elif _VALUE_INTERNAL_PATH_PATTERN.search(value):
                if SENSITIVITY_RANK[SensitivityClass.INTERNAL] > SENSITIVITY_RANK[system_sc]:
                    system_sc = SensitivityClass.INTERNAL
                    reason = "VALUE_CONTAINS_INTERNAL_PATH"
                    elevated = True
            else:
                # Context-aware standalone or embedded IP address check (never elevates software versions)
                if contains_raw_ip(value, field_context=data_type or fname):
                    if SENSITIVITY_RANK[SensitivityClass.SENSITIVE_TARGET] > SENSITIVITY_RANK[system_sc]:
                        system_sc = SensitivityClass.SENSITIVE_TARGET
                        reason = "VALUE_IS_IP_ADDRESS"
                        elevated = True

        effective_sc = assert_no_sensitivity_downgrade(
            system_classification=system_sc,
            declared_classification=declared,
            context_label=fname or (data_type or "unknown"),
        )
        return ClassificationDecision(
            data_type=data_type or fname or "unknown",
            sensitivity_class=effective_sc,
            logical_tier=_logical_tier_name(effective_sc),
            policy=TIER_POLICIES[effective_sc],
            reason_code=reason,
            elevated_by_value_inspection=elevated,
        )
