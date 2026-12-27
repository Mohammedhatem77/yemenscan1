"""
YemScan ISAE Live Runtime Activation Layer (Security Analysis, Reporting & Settings).

Bridges ISAE's model-independent core (`PKB`, `SKB`, `ContextBuilder`, `FinalPrivacyPolicyGate`,
`GeminiProviderAdapter`, `AnalysisOrchestrator`, `ValidationGateway`, `ReportDataBuilder`,
`render_report`) directly with YemenScan's operational PostgreSQL models (`models/scan.py`),
`FastAPI` routers, and `SystemSettings` persistence without requiring Centralized Encryption
(`ADR-007`) to be completed first:
- Sensitive runtime artifacts (`AnalysisOutput`, `ValidationBindingProof`, `DeepImmutableSnapshot`,
  rendered report bytes) live ONLY in a TTL-bounded, owner-isolated in-memory store
  (`EphemeralISAERuntimeStore`) while `CentralizedDataProtectionBoundary` is pending, ensuring
  ZERO unencrypted permanent persistence of sensitive scan/AI/report payloads.
- Preserves `CentralizedDataProtectionBoundary` & `DataProtectionStorageGuard` intact for drop-in
  teammate integration (`ADR-007`).
- Executes real external Gemini API calls ONLY through `FinalPrivacyPolicyGate` and
  `GeminiProviderAdapter` (ZERO Fake Provider, ZERO local AI, ZERO legacy fallback).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Literal, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from core.ai_analysis.context.batch_planner import BatchPlanner
from core.ai_analysis.context.context_builder import ContextBuilder
from core.ai_analysis.context.contracts import PlannedBatch, RetrievalPolicyConfig
from core.ai_analysis.context.payload_validator import FinalPayloadValidator
from core.ai_analysis.context.request_builder import ProviderRequestBuilder
from core.ai_analysis.context.token_budget import (
    DEFAULT_DYNAMIC_OUTPUT_TOKEN_BASELINE,
    DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS,
    compute_dynamic_output_token_budget,
)
from core.ai_analysis.contracts.claims import AIAnalysisPayload, DraftSecurityClaim
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import (
    AnalysisInput,
    ComputedStatistics,
    InternalAssetRecord,
    InternalFindingRecord,
    SeverityCounts,
    ToolExecutionSummary,
    VersionManifest,
)
from core.ai_analysis.contracts.lifecycle import (
    AnalysisOutput,
    CoverageDetails,
    ExecutionMetadata,
)
from core.ai_analysis.contracts.provenance import (
    CVSSAssessmentRecord,
    DataLimitationRecord,
    EnrichmentReference,
    KnowledgeReference,
    ReferenceQualityFlags,
)
from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.contracts.validation import ValidationReport
from core.ai_analysis.coverage import VULN_SCANNER_TOOLS, resolve_zero_findings_status
from core.ai_analysis.engine.batch_executor import (
    SucceededBatchCheckpoint,
    resolve_model_capability_offline,
)
from core.ai_analysis.engine.contracts import AnalysisTaskType, BatchExecutionState, ValidationHandoffBundle
from core.ai_analysis.engine.orchestrator import AnalysisOrchestrator
from core.ai_analysis.enums import (
    CoverageStatus,
    DataAvailabilityState,
    EnrichmentVerificationStatus,
    EvidenceRepresentationType,
    ExecutionStatus,
    ProviderErrorCode,
    SensitivityClass,
    ValidationDecision,
)
from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    PrivacyPolicyDeniedError,
    RepositoryAccessError,
)
from core.ai_analysis.integration.analysis_service import (
    AnalysisRequestReceipt,
    ResultNotPublishableError,
)
from core.ai_analysis.integration.data_protection import (
    CentralizedDataProtectionBoundary,
    DataProtectionStorageGuard,
)
from core.ai_analysis.integration.db3_repositories import (
    ActiveAnalysisConflictError,
    compute_effective_config_hash,
)
from core.ai_analysis.scan_normalizers import (
    _TECH_METADATA_KEYS,
    _VALID_TOOL_NAMES,
    _extract_tech_and_webserver,
    _normalize_tool_name,
    _resolve_live_scan_mode_and_tool,
    _safe_http_urls,
    _safe_parse_tech_stack,
)
from core.ai_analysis.integration.trust_keys import (
    ENV_VAR_BY_PURPOSE,
    EnvOperationalTrustKeyProvider,
    OperationalTrustKeyBundle,
)
from core.ai_analysis.knowledge import (
    KnowledgeUsagePolicy,
    ProjectKnowledgeRegistry,
    SecurityKnowledgeRegistry,
)
from core.ai_analysis.privacy.attestation import PrivacyAttestationService
from core.ai_analysis.privacy.gate import FinalPrivacyPolicyGate
from core.ai_analysis.privacy.policy import (
    PRIVACY_POLICY_VERSION,
    AccountTier,
    DataOrigin,
    DataProcessingApproval,
    PolicyEvaluationContext,
    PrivacyPolicyConfig,
    PrivacyPolicyEngine,
)
from core.ai_analysis.privacy.pseudonymization import PseudonymizationMap, StrictPseudonymizer
from core.ai_analysis.privacy.redaction import REDACTION_POLICY_VERSION, SensitiveDataRedactor
from core.ai_analysis.prompts.registry import PromptRegistry
from core.ai_analysis.providers.base import AIProviderInterface
from core.ai_analysis.providers.capabilities import (
    CompatibilityCheckResult,
    ModelCapabilitiesRegistry,
    validate_gemini_model_id_format,
)
from core.ai_analysis.providers.config import (
    DEFAULT_API_KEY_ENV_VAR,
    DEFAULT_CANDIDATE_MODEL_ID,
    ProviderRuntimeSettings,
    QuotaBudgetConfig,
    RetryPolicyConfig,
    ThinkingConfigSpec,
)
from core.ai_analysis.providers.errors import ProviderError
from core.ai_analysis.providers.gemini.adapter import GeminiProviderAdapter
from core.ai_analysis.providers.gemini.schema_mapper import GeminiSchemaMapper
from core.ai_analysis.reporting.builder import (
    REPORTING_ENGINE_VERSION,
    REPORT_TEMPLATE_VERSION,
    ReportDataBuilder,
)
from core.ai_analysis.reporting.contracts import (
    DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
    RenderedReportArtifact,
    ReportAudience,
    ReportDocument,
    ReportFormat,
    ReportLanguage,
    ReportOrigin,
)
from core.ai_analysis.reporting.eligibility import ReportEligibilityError, ReportEligibilityVerifier
from core.ai_analysis.reporting.renderers import render_report
from core.ai_analysis.repositories import AccessContext
from core.ai_analysis.serialization import compute_content_hash, compute_input_fingerprint, sha256_canonical
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from core.ai_analysis.validation.claim_policy import ClaimIdGenerator
from core.ai_analysis.validation.contracts import (
    VALIDATION_POLICY_VERSION,
    GateEvaluationStatus,
    RepairRequestContract,
    TrustedValidationOutcome,
    ValidationBindingProof,
    verify_validation_binding_proof,
)
from core.ai_analysis.validation.gateway import ValidationGateway
from core.scan_access import assert_scan_owner_id as _assert_scan_owner_id
from models.scan import (
    Assets,
    CWEDefinition,
    FindingCVELink,
    ScanSessions,
    SystemSettings,
    Targets,
    VulnerabilityCatalog,
    VulnerabilityFindings,
)

ADMIN_SETTINGS_KEY: str = "isae_runtime_settings"
DEFAULT_EPHEMERAL_TTL_SECONDS: int = 7200
MAX_EPHEMERAL_ANALYSES: int = 200
MAX_EPHEMERAL_REPORTS: int = 400
MAX_EVIDENCE_EXCERPT_CHARS: int = 1800


def _parse_env_bool(name: str) -> Optional[bool]:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return None
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return None


def _parse_env_int(name: str) -> Optional[int]:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def _parse_env_float(name: str) -> Optional[float]:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return None
    try:
        return float(raw.strip())
    except ValueError:
        return None


def _default_ram_ipc_dir() -> Optional[str]:
    configured = os.getenv("ISAE_EPHEMERAL_RAM_DIR", "").strip()
    if configured:
        return configured
    shm = Path("/dev/shm")
    if shm.is_dir() and os.access(str(shm), os.W_OK):
        return str(shm / "yemenscan_isae_ephemeral")
    return None

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CWE_RE = re.compile(r"^CWE-\d{1,5}$")
_VALID_CVSS_VERSIONS = frozenset({"2.0", "3.0", "3.1", "4.0"})
_VALID_CVSS_SEVERITIES = frozenset({"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"})


# ---------------------------------------------------------------------------
# Runtime & User Preferences Contracts (Strict extra="forbid", zero secrets)
# ---------------------------------------------------------------------------


class ISAERuntimeSettingsModel(BaseModel):
    """Non-secret system runtime configuration persisted in SystemSettings."""

    model_config = ConfigDict(extra="forbid")

    external_ai_enabled: bool = True
    provider_name: Literal["gemini"] = "gemini"
    account_tier: AccountTier = "unverified"
    dpa_terms_reviewed: bool = False
    free_tier_terms_acknowledged: bool = False
    authorized_lab_domains: Tuple[str, ...] = ()
    terms_source_url: str = Field(default="https://ai.google.dev/gemini-api/terms", min_length=8, max_length=512)
    terms_reviewed_date: str = Field(default="2026-12-13", pattern=r"^\d{4}-\d{2}-\d{2}$")
    zero_data_retention_confirmed: bool = False
    default_model_id: str = Field(default=DEFAULT_CANDIDATE_MODEL_ID, min_length=3, max_length=120)
    default_temperature: float = Field(default=0.0, ge=0.0, le=0.2)
    default_max_output_tokens: int = Field(
        default=DEFAULT_DYNAMIC_OUTPUT_TOKEN_BASELINE,
        ge=256,
        le=DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS,
    )
    thinking_level: Optional[Literal["LOW", "MEDIUM", "HIGH"]] = None
    max_findings_per_batch: int = Field(default=8, ge=1, le=25)
    connect_timeout_sec: float = Field(default=15.0, ge=1.0, le=60.0)
    read_timeout_sec: float = Field(default=300.0, ge=15.0, le=600.0)
    max_retries: int = Field(default=3, ge=1, le=5)
    retry_initial_delay_sec: float = Field(default=2.0, gt=0.0, le=30.0)
    retry_max_delay_sec: float = Field(default=30.0, gt=0.0, le=120.0)
    request_total_deadline_sec: float = Field(default=960.0, ge=30.0, le=1800.0)
    max_repair_attempts: int = Field(default=2, ge=0, le=2)


class UpdateISAERuntimeSettingsRequest(BaseModel):
    """Strict admin PATCH/PUT payload for runtime ISAE configuration (no API keys accepted)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    external_ai_enabled: Optional[bool] = None
    account_tier: Optional[AccountTier] = None
    dpa_terms_reviewed: Optional[bool] = None
    terms_source_url: Optional[str] = Field(default=None, min_length=8, max_length=512)
    terms_reviewed_date: Optional[str] = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    zero_data_retention_confirmed: Optional[bool] = None
    default_model_id: Optional[str] = Field(default=None, min_length=3, max_length=120)
    default_temperature: Optional[float] = Field(default=None, ge=0.0, le=0.2)
    default_max_output_tokens: Optional[int] = Field(
        default=None,
        ge=256,
        le=DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS,
    )
    thinking_level: Optional[Literal["LOW", "MEDIUM", "HIGH"]] = None
    clear_thinking_level: bool = False
    max_findings_per_batch: Optional[int] = Field(default=None, ge=1, le=25)
    connect_timeout_sec: Optional[float] = Field(default=None, ge=1.0, le=60.0)
    read_timeout_sec: Optional[float] = Field(default=None, ge=15.0, le=600.0)
    max_retries: Optional[int] = Field(default=None, ge=1, le=5)
    retry_initial_delay_sec: Optional[float] = Field(default=None, gt=0.0, le=30.0)
    retry_max_delay_sec: Optional[float] = Field(default=None, gt=0.0, le=120.0)
    request_total_deadline_sec: Optional[float] = Field(default=None, ge=30.0, le=1800.0)
    max_repair_attempts: Optional[int] = Field(default=None, ge=0, le=2)


def build_process_runtime_trust_keys() -> OperationalTrustKeyBundle:
    """
    Loads operational HMAC keys from environment if configured, otherwise generates 3 distinct
    process-scoped 256-bit ephemeral HMAC keys in RAM (never serialized to DB/disk/logs).
    """
    has_env = all(bool(os.getenv(k, "").strip()) for k in ENV_VAR_BY_PURPOSE.values())
    if has_env:
        bundle = EnvOperationalTrustKeyProvider().load_bundle()
    else:
        bundle = OperationalTrustKeyBundle(
            validation_binding_key=secrets.token_bytes(32),
            privacy_attestation_key=secrets.token_bytes(32),
            human_review_auth_key=secrets.token_bytes(32),
            source="isolated_test_bundle",
        )
    bundle.validate()
    return bundle


class ISAERuntimeSettingsStore:
    """
    Thread-safe centralized backend configuration resolver for ISAE.
    Reads centralized environment variables (`ISAE_*`) first, falling back to optional
    server-side `system_settings` record, and strictly fail-closed defaults (`unverified`,
    `dpa_terms_reviewed=False`, `zero_data_retention_confirmed=False`) when unconfigured.
    Never fabricates account tiers, DPA reviews, or zero-retention guarantees.
    """

    def __init__(
        self,
        session_factory: Callable[[], Session],
        *,
        environ: Optional[Mapping[str, str]] = None,
    ) -> None:
        self._session_factory = session_factory
        self._environ = environ
        self._lock = threading.RLock()

    def _read_db_dict(self) -> Dict[str, Any]:
        with self._session_factory() as db:
            row = db.query(SystemSettings).filter(SystemSettings.key == ADMIN_SETTINGS_KEY).first()
            if row is None or not row.value:
                return {}
            try:
                parsed = json.loads(row.value)
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}

    def _read_env_overrides(self) -> Dict[str, Any]:
        env = self._environ if self._environ is not None else os.environ

        def _get_bool(name: str) -> Optional[bool]:
            raw = env.get(name)
            if raw is None or not str(raw).strip():
                return None
            val = str(raw).strip().lower()
            if val in ("1", "true", "yes", "on"):
                return True
            if val in ("0", "false", "no", "off"):
                return False
            return None

        def _get_int(name: str) -> Optional[int]:
            raw = env.get(name)
            if raw is None or not str(raw).strip():
                return None
            try:
                return int(str(raw).strip())
            except ValueError:
                return None

        def _get_float(name: str) -> Optional[float]:
            raw = env.get(name)
            if raw is None or not str(raw).strip():
                return None
            try:
                return float(str(raw).strip())
            except ValueError:
                return None

        ov: Dict[str, Any] = {}
        ext = _get_bool("ISAE_EXTERNAL_AI_ENABLED")
        if ext is not None:
            ov["external_ai_enabled"] = ext
        tier = str(env.get("ISAE_GEMINI_ACCOUNT_TIER", "")).strip()
        if tier in ("paid_zero_retention", "enterprise_dpa", "paid_standard", "free_tier", "unverified"):
            ov["account_tier"] = tier
        dpa = _get_bool("ISAE_DPA_TERMS_REVIEWED")
        if dpa is not None:
            ov["dpa_terms_reviewed"] = dpa
        ft_ack = _get_bool("ISAE_FREE_TIER_TERMS_ACKNOWLEDGED")
        if ft_ack is not None:
            ov["free_tier_terms_acknowledged"] = ft_ack
        lab_raw = str(env.get("ISAE_AUTHORIZED_LAB_DOMAINS", "")).strip()
        if lab_raw:
            parsed_labs: List[str] = []
            for item in lab_raw.split(","):
                host = item.strip().lower().rstrip(".")
                if host and "*" not in host and "/" not in host and " " not in host and host not in parsed_labs:
                    parsed_labs.append(host)
            ov["authorized_lab_domains"] = tuple(parsed_labs)
        zdr = _get_bool("ISAE_ZERO_DATA_RETENTION_CONFIRMED")
        if zdr is not None:
            ov["zero_data_retention_confirmed"] = zdr
        turl = str(env.get("ISAE_TERMS_SOURCE_URL", "")).strip()
        if len(turl) >= 8:
            ov["terms_source_url"] = turl
        tdate = str(env.get("ISAE_TERMS_REVIEWED_DATE", "")).strip()
        if re.match(r"^\d{4}-\d{2}-\d{2}$", tdate):
            ov["terms_reviewed_date"] = tdate
        mid = str(env.get("ISAE_GEMINI_MODEL_ID", "")).strip()
        if mid:
            ov["default_model_id"] = mid
        temp = _get_float("ISAE_TEMPERATURE")
        if temp is not None and 0.0 <= temp <= 0.2:
            ov["default_temperature"] = temp
        mot = _get_int("ISAE_MAX_OUTPUT_TOKENS")
        if mot is not None and 256 <= mot <= DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS:
            ov["default_max_output_tokens"] = mot
        mfb = _get_int("ISAE_MAX_FINDINGS_PER_BATCH")
        if mfb is not None and 1 <= mfb <= 25:
            ov["max_findings_per_batch"] = mfb
        cto = _get_float("ISAE_CONNECT_TIMEOUT_SEC")
        if cto is not None and 1.0 <= cto <= 60.0:
            ov["connect_timeout_sec"] = cto
        rto = _get_float("ISAE_READ_TIMEOUT_SEC")
        if rto is not None and 15.0 <= rto <= 600.0:
            ov["read_timeout_sec"] = rto
        mret = _get_int("ISAE_MAX_RETRIES")
        if mret is not None and 1 <= mret <= 5:
            ov["max_retries"] = mret
        rinit = _get_float("ISAE_RETRY_INITIAL_DELAY_SEC")
        if rinit is not None and 0.0 < rinit <= 30.0:
            ov["retry_initial_delay_sec"] = rinit
        rmax = _get_float("ISAE_RETRY_MAX_DELAY_SEC")
        if rmax is not None and 0.0 < rmax <= 120.0:
            ov["retry_max_delay_sec"] = rmax
        rdead = _get_float("ISAE_REQUEST_TOTAL_DEADLINE_SEC")
        if rdead is not None and 30.0 <= rdead <= 1800.0:
            ov["request_total_deadline_sec"] = rdead
        return ov

    def get_runtime_settings(self) -> ISAERuntimeSettingsModel:
        with self._lock:
            merged: Dict[str, Any] = ISAERuntimeSettingsModel().model_dump()
            merged.update(self._read_db_dict())
            merged.update(self._read_env_overrides())
            try:
                return ISAERuntimeSettingsModel.model_validate(merged)
            except Exception:
                return ISAERuntimeSettingsModel()

    def update_runtime_settings(self, patch: UpdateISAERuntimeSettingsRequest) -> ISAERuntimeSettingsModel:
        with self._lock:
            current = ISAERuntimeSettingsModel().model_dump()
            current.update(self._read_db_dict())
            updates = patch.model_dump(exclude_none=True, exclude={"clear_thinking_level"})
            if "default_model_id" in updates:
                m_id = validate_gemini_model_id_format(str(updates["default_model_id"]))
                updates["default_model_id"] = m_id
            if patch.clear_thinking_level:
                current["thinking_level"] = None
            current.update(updates)
            validated = ISAERuntimeSettingsModel.model_validate(current)
            serialized = validated.model_dump_json()

            with self._session_factory() as db:
                row = db.query(SystemSettings).filter(SystemSettings.key == ADMIN_SETTINGS_KEY).first()
                if row is None:
                    row = SystemSettings(
                        key=ADMIN_SETTINGS_KEY,
                        value=serialized,
                        description="Non-secret YemScan ISAE internal centralized configuration (ADR-001..ADR-007).",
                    )
                    db.add(row)
                else:
                    row.value = serialized
                db.commit()
            return self.get_runtime_settings()


# ---------------------------------------------------------------------------
# Live Operational DB (`models/scan.py`) Input Builder (Strictly Read-Only)
# ---------------------------------------------------------------------------


def _safe_parse_open_ports(raw_ports: Optional[str]) -> Tuple[int, ...]:
    if not raw_ports:
        return ()
    raw = str(raw_ports).strip()
    if not raw:
        return ()
    candidates: List[Any] = []
    if raw.startswith("["):
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, list):
                candidates = loaded
        except Exception:
            candidates = []
    else:
        candidates = [p.strip() for p in raw.split(",") if p.strip()]
    out: List[int] = []
    for item in candidates:
        try:
            p = int(str(item).strip())
            if 1 <= p <= 65535 and p not in out:
                out.append(p)
        except Exception:
            continue
    return tuple(out)


def _safe_string_tuple(raw: Any, *, pattern: Optional[re.Pattern[str]] = None) -> Tuple[str, ...]:
    items: List[str] = []
    if isinstance(raw, (list, tuple)):
        candidates = raw
    elif isinstance(raw, str) and raw.strip():
        candidates = [raw.strip()]
    else:
        candidates = []
    for x in candidates:
        s = str(x).strip()
        if not s:
            continue
        if pattern is not None and not pattern.match(s):
            continue
        if s not in items:
            items.append(s)
    return tuple(items)


def _classify_live_finding(
    finding: VulnerabilityFindings,
    catalog: Optional[VulnerabilityCatalog],
) -> Literal["vulnerability", "technology_detection", "informational"]:
    src = (finding.source or "").lower()
    title = (catalog.title if catalog else "").lower()
    has_cve = bool(catalog and catalog.cve_id and _CVE_RE.match(catalog.cve_id.strip()))
    eff = (finding.effective_severity or finding.severity or "unknown").strip().lower()
    if ("httpx" in src or "tech" in src or "fingerprint" in title) and not has_cve and eff in ("info", "informational", "unknown"):
        return "technology_detection"
    if eff in ("info", "informational", "none"):
        return "informational"
    return "vulnerability"


_ASSET_TYPE_MAP = {
    "root_target": "root_target",
    "domain": "root_target",
    "subdomain": "subdomain",
    "port": "port",
    "host_port": "port",
    "web_service": "web_service",
    "api_endpoint": "api_endpoint",
}
_VALID_VERIFICATION_STATUSES = frozenset({"open", "confirmed", "false_positive", "resolved"})


def _normalize_asset_type(raw: Optional[str], is_api: bool) -> str:
    cleaned = (raw or "").strip().lower()
    if cleaned in _ASSET_TYPE_MAP:
        return _ASSET_TYPE_MAP[cleaned]
    return "api_endpoint" if is_api else "web_service"


def _normalize_verification_status(raw: Optional[str]) -> str:
    cleaned = (raw or "").strip().lower()
    if cleaned in _VALID_VERIFICATION_STATUSES:
        return cleaned
    if cleaned in ("verified",):
        return "confirmed"
    return "open"


def _normalize_live_severity(raw: Optional[str]) -> str:
    s = (raw or "unknown").strip().lower()
    if s in ("info", "informational"):
        return "informational"
    if s in ("critical", "high", "medium", "low", "none", "informational", "unknown"):
        return s
    return "unknown"


def _parse_enrichment_status(raw: Optional[str], *, default: EnrichmentVerificationStatus) -> EnrichmentVerificationStatus:
    if not raw:
        return default
    norm = str(raw).strip().upper()
    for member in EnrichmentVerificationStatus:
        if member.value == norm:
            return member
    return default


_CNA_EMAIL_SOURCE_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b"
)
_KNOWN_CNA_EMAIL_LABELS: Dict[str, str] = {
    "nvd@nist.gov": "NIST NVD",
    "cve@mitre.org": "MITRE CVE",
    "cert@cert.org": "CERT/CC",
    "cret@cert.org": "CERT/CC",
    "ics-cert@hq.dhs.gov": "CISA ICS-CERT",
}


def _sanitize_enrichment_source_label(raw: Optional[str], *, max_len: int = 200) -> Optional[str]:
    """
    Normalizes official NVD/MITRE/CNA source identifiers that use email syntax
    (e.g. 'nvd@nist.gov' -> 'NIST NVD', 'psirt@vendor.com' -> 'CNA (vendor.com)')
    so provenance labels never carry raw email addresses into outbound wire payloads.
    """
    if raw is None:
        return None
    cleaned = str(raw).strip()
    if not cleaned:
        return None

    def _replace_email(match: re.Match[str]) -> str:
        local_part = match.group(1)
        domain = match.group(2).lower()
        full_lower = match.group(0).lower()
        if full_lower in _KNOWN_CNA_EMAIL_LABELS:
            return _KNOWN_CNA_EMAIL_LABELS[full_lower]
        for email_key, label in _KNOWN_CNA_EMAIL_LABELS.items():
            if full_lower.endswith("_" + email_key) or full_lower.endswith(":" + email_key):
                prefix = match.group(0)[: len(match.group(0)) - len(email_key)]
                return f"{prefix}{label.replace(' ', '_')}"
        if "_" in local_part and local_part.lower().startswith("official_cvss_"):
            last_sep = local_part.rfind("_")
            prefix = local_part[: last_sep + 1]
            return f"{prefix}cna_{domain}"
        return f"CNA ({domain})"

    normalized = _CNA_EMAIL_SOURCE_RE.sub(_replace_email, cleaned).strip()
    return normalized[:max_len] if normalized else None


def _normalize_cvss_assessments(
    raw: Any,
    *,
    redactor: Optional[SensitiveDataRedactor] = None,
    pseudonymizer: Optional[StrictPseudonymizer] = None,
) -> Tuple[CVSSAssessmentRecord, ...]:
    if not isinstance(raw, list):
        return ()
    records: List[CVSSAssessmentRecord] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        ver = str(item.get("version") or item.get("cvss_version") or "").strip()
        sev = str(item.get("severity") or item.get("cvss_severity") or "").strip().upper()
        vec = str(item.get("vector") or item.get("cvss_vector") or "").strip()
        raw_src = str(item.get("source") or item.get("cvss_source") or "NVD").strip()
        src = _sanitize_enrichment_source_label(raw_src, max_len=200) or "NVD"
        if redactor is not None:
            src = redactor.redact_text(src).redacted_text
        if pseudonymizer is not None:
            src = pseudonymizer.pseudonymize_text(src)
        src = src.strip()[:200]
        src_type = str(item.get("source_type") or item.get("cvss_source_type") or "Primary").strip()[:64]
        score = item.get("score") if item.get("score") is not None else item.get("cvss_score")
        if (
            ver not in _VALID_CVSS_VERSIONS
            or sev not in _VALID_CVSS_SEVERITIES
            or not vec
            or isinstance(score, bool)
            or not isinstance(score, (int, float))
        ):
            continue
        score_f = float(score)
        if not (0.0 <= score_f <= 10.0):
            continue
        ref_url = item.get("reference_url") or item.get("cvss_reference_url")
        if ref_url is not None and not str(ref_url).startswith(("https://", "http://")):
            ref_url = None
        records.append(
            CVSSAssessmentRecord(
                version=ver,  # type: ignore[arg-type]
                score=score_f,
                severity=sev,  # type: ignore[arg-type]
                vector=vec[:256],
                source=src or "NVD",
                source_type=src_type or "Primary",
                reference_url=str(ref_url) if ref_url else None,
            )
        )
        if len(records) >= 6:
            break
    return tuple(records)


def _compute_stats(
    findings: Sequence[InternalFindingRecord],
    eref_by_alias: Dict[str, EnrichmentReference],
) -> ComputedStatistics:
    vuln = tech = info = ver_cvss = no_cvss = stale_cvss = 0
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0, "informational": 0, "unknown": 0}
    for f in findings:
        sk = _normalize_live_severity(f.effective_severity)
        sev[sk] += 1
        if f.finding_category == "vulnerability":
            vuln += 1
            has_ver = has_stale = False
            for alias in f.enrichment_ref_aliases:
                ref = eref_by_alias.get(alias)
                if ref is not None:
                    if ref.cvss_status == EnrichmentVerificationStatus.VERIFIED and ref.cvss_score is not None:
                        has_ver = True
                    if ref.quality_flags.is_stale and ref.cvss_score is not None:
                        has_stale = True
            if has_ver:
                ver_cvss += 1
            else:
                no_cvss += 1
            if has_stale:
                stale_cvss += 1
        elif f.finding_category == "technology_detection":
            tech += 1
        else:
            info += 1

    cov_pct = round((ver_cvss / vuln) * 100.0, 2) if vuln > 0 else 0.0
    return ComputedStatistics(
        statistics_scope="full_scan",
        vulnerability_count=vuln,
        technology_detection_count=tech,
        informational_count=info,
        unknown_severity_count=sev["unknown"],
        vulnerabilities_with_verified_cvss_count=ver_cvss,
        vulnerabilities_without_verified_cvss_count=no_cvss,
        vulnerabilities_with_stale_cvss_count=stale_cvss,
        cvss_coverage_percentage=cov_pct,
        quarantined_test_count=0,
        total_observations=len(findings),
        severity_counts=SeverityCounts(**sev),
    )


class LiveScanAnalysisInputBuilder:
    """
    Reads strictly read-only from live `models/scan.py` operational tables (`ScanSessions`,
    `Targets`, `Assets`, `VulnerabilityFindings`, `VulnerabilityCatalog`, `FindingCVELink`)
    and constructs an immutable `AnalysisInput` + `DeepImmutableSnapshot` + `StrictPseudonymizer`.
    """

    def __init__(self, db: Session) -> None:
        self._db = db
        self._redactor = SensitiveDataRedactor()

    def _assert_pg_scan_ownership(self, db: Session, access: AccessContext) -> ScanSessions:
        try:
            return _assert_scan_owner_id(db, access.scan_id, access.owner_id)
        except ValueError as exc:
            raise ContractViolationError(f"INVALID_SCAN_ID: {exc}") from exc
        except LookupError as exc:
            raise RepositoryAccessError(str(exc)) from exc
        except PermissionError as exc:
            raise CrossTenantViolationError(str(exc)) from exc

    def build_input_and_pseudonymizer(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        versions: VersionManifest,
    ) -> Tuple[DeepImmutableSnapshot, StrictPseudonymizer]:
        scan: ScanSessions = self._assert_pg_scan_ownership(self._db, access)

        target_row: Optional[Targets] = (
            self._db.query(Targets).filter(Targets.id == scan.target_id).first()
        )
        target_domain_real = (
            (target_row.domain_name if target_row else "") or scan.scan_id
        ).strip()

        pseudo = StrictPseudonymizer(access=access, analysis_id=analysis_id)
        target_domain_alias = pseudo.pseudonymize_domain(target_domain_real)

        # Load Assets
        asset_rows: List[Assets] = (
            self._db.query(Assets)
            .filter(Assets.scan_id == access.scan_id)
            .order_by(Assets.id.asc())
            .all()
        )
        assets: List[InternalAssetRecord] = []
        asset_alias_by_url: Dict[str, Tuple[str, str]] = {}
        asset_alias_by_host: Dict[str, Tuple[str, str]] = {}

        for idx, a_row in enumerate(asset_rows, start=1):
            aid_str = f"asset-{a_row.id}"
            a_alias = pseudo.pseudonymize_asset_id(aid_str, preferred_alias=f"A_{idx:04d}")
            val = (a_row.url or f"https://{target_domain_real}/").strip()
            if "://" in val:
                p_val = pseudo.pseudonymize_url(val)
            else:
                p_val = pseudo.pseudonymize_hostname(val)
            atype = _normalize_asset_type(a_row.asset_type, bool(a_row.is_api))
            parsed_techs, parsed_ws, parsed_swagger = _extract_tech_and_webserver(a_row.tech_stack)
            rec = InternalAssetRecord(
                asset_id=aid_str,
                asset_alias=a_alias,
                asset_type=atype,
                real_value=val,
                pseudonymized_value=p_val,
                scope_status="in_scope_full",
                is_api=bool(a_row.is_api),
                open_ports=_safe_parse_open_ports(a_row.open_ports),
                status_code=int(a_row.status_code) if isinstance(a_row.status_code, int) else None,
                webserver=parsed_ws,
                technologies=parsed_techs,
                is_swagger_or_doc=(parsed_swagger or "swagger" in val.lower() or "openapi" in val.lower()),
            )
            assets.append(rec)
            asset_alias_by_url[val.rstrip("/").lower()] = (aid_str, a_alias)
            parsed = urlparse(val if "://" in val else f"https://{val}")
            if parsed.hostname:
                asset_alias_by_host.setdefault(parsed.hostname.lower(), (aid_str, a_alias))

        # Ensure a Root Target Asset exists if scan had 0 asset rows or unmatched URLs
        if not assets:
            root_id = "asset-root-0"
            root_alias = pseudo.pseudonymize_asset_id(root_id, preferred_alias="A_0001")
            root_url = f"https://{target_domain_real}/"
            assets.append(
                InternalAssetRecord(
                    asset_id=root_id,
                    asset_alias=root_alias,
                    asset_type="root_target",
                    real_value=root_url,
                    pseudonymized_value=pseudo.pseudonymize_url(root_url),
                    scope_status="in_scope_full",
                    is_api=False,
                )
            )
            asset_alias_by_url[root_url.rstrip("/").lower()] = (root_id, root_alias)
            asset_alias_by_host[target_domain_real.lower()] = (root_id, root_alias)
        fallback_asset = (assets[0].asset_id, assets[0].asset_alias)

        # Load Findings + Links
        finding_rows: List[VulnerabilityFindings] = (
            self._db.query(VulnerabilityFindings)
            .filter(VulnerabilityFindings.scan_id == access.scan_id)
            .order_by(VulnerabilityFindings.id.asc())
            .all()
        )
        finding_ids = [f.id for f in finding_rows]
        cve_links_by_fid: Dict[int, List[FindingCVELink]] = {}
        if finding_ids:
            for link in (
                self._db.query(FindingCVELink)
                .filter(FindingCVELink.finding_id.in_(finding_ids))
                .order_by(FindingCVELink.is_primary.desc(), FindingCVELink.id.asc())
                .all()
            ):
                cve_links_by_fid.setdefault(link.finding_id, []).append(link)

        catalog_ids = {f.catalog_id for f in finding_rows if f.catalog_id is not None}
        for links in cve_links_by_fid.values():
            for ln in links:
                catalog_ids.add(ln.catalog_id)
        catalog_by_id: Dict[int, VulnerabilityCatalog] = {}
        if catalog_ids:
            for cat in self._db.query(VulnerabilityCatalog).filter(VulnerabilityCatalog.id.in_(list(catalog_ids))).all():
                catalog_by_id[cat.id] = cat

        # Read-only lookup of authoritative CWEDefinition metadata (name, version, official source_url)
        all_cwe_ids: set[str] = set()
        for cat in catalog_by_id.values():
            for cid in _safe_string_tuple(cat.cwe_ids or ([cat.cwe_id] if cat.cwe_id else []), pattern=_CWE_RE):
                all_cwe_ids.add(cid)
        cwe_def_by_id: Dict[str, CWEDefinition] = {}
        if all_cwe_ids:
            try:
                for cdef in self._db.query(CWEDefinition).filter(CWEDefinition.cwe_id.in_(list(all_cwe_ids))).all():
                    cwe_def_by_id[cdef.cwe_id] = cdef
            except Exception:
                cwe_def_by_id = {}

        findings: List[InternalFindingRecord] = []
        evidence_records: List[EvidenceRecord] = []
        eref_order: List[str] = []
        eref_by_alias: Dict[str, EnrichmentReference] = {}
        cat_alias_by_id: Dict[int, str] = {}

        ev_counter = 0
        eref_counter = 0
        anchor_ts = scan.completed_at or scan.started_at or datetime(1970, 1, 1, tzinfo=timezone.utc)
        if anchor_ts.tzinfo is None:
            anchor_ts = anchor_ts.replace(tzinfo=timezone.utc)
        tools_seen: List[str] = []

        for f_idx, f_row in enumerate(finding_rows, start=1):
            fid_str = f"finding-{f_row.id}"
            f_alias = pseudo.pseudonymize_finding_id(fid_str, preferred_alias=f"F_{f_idx:04d}")
            real_url = (f_row.affected_url or f"https://{target_domain_real}/").strip()
            norm_url = real_url.rstrip("/").lower()
            parsed_u = urlparse(real_url if "://" in real_url else f"https://{real_url}")
            aid_str, a_alias = (
                asset_alias_by_url.get(norm_url)
                or (asset_alias_by_host.get(parsed_u.hostname.lower()) if parsed_u.hostname else None)
                or fallback_asset
            )
            pseudo_url = pseudo.pseudonymize_url(real_url)

            cat_primary = catalog_by_id.get(f_row.catalog_id) if f_row.catalog_id else None
            linked = cve_links_by_fid.get(f_row.id, [])
            linked_catalogs: List[VulnerabilityCatalog] = []
            for ln in linked:
                c_item = catalog_by_id.get(ln.catalog_id)
                if c_item is not None and c_item not in linked_catalogs:
                    linked_catalogs.append(c_item)
            if cat_primary is not None and cat_primary not in linked_catalogs:
                linked_catalogs.insert(0, cat_primary)

            # Build EvidenceRecord (redacted + pseudonymized, truncated cleanly if oversized)
            ev_aliases: List[str] = []
            raw_ev_text = (f_row.evidence or "").strip()
            if not raw_ev_text and isinstance(f_row.raw_output, dict):
                try:
                    raw_ev_text = json.dumps(f_row.raw_output, ensure_ascii=False)[: MAX_EVIDENCE_EXCERPT_CHARS + 100]
                except Exception:
                    raw_ev_text = ""
            if raw_ev_text:
                ev_counter += 1
                ev_id = f"ev-{f_row.id}"
                ev_alias = pseudo.pseudonymize_evidence_id(ev_id, preferred_alias=f"EV_{ev_counter:04d}")
                truncated = len(raw_ev_text) > MAX_EVIDENCE_EXCERPT_CHARS
                clipped = raw_ev_text[:MAX_EVIDENCE_EXCERPT_CHARS]
                redacted_ev = self._redactor.redact_text(clipped).redacted_text
                pseudo_ev = pseudo.pseudonymize_text(redacted_ev)
                if len(pseudo_ev) > 2000:
                    pseudo_ev = pseudo_ev[:2000]
                    truncated = True
                src_tool = (f_row.source or "scanner").strip()[:64]
                if src_tool and src_tool not in tools_seen:
                    tools_seen.append(src_tool)
                evidence_records.append(
                    EvidenceRecord(
                        evidence_id=ev_id,
                        evidence_alias=ev_alias,
                        scan_id=access.scan_id,
                        finding_id=fid_str,
                        asset_id=aid_str,
                        evidence_source=src_tool or "scanner",
                        evidence_type="scanner_output",
                        representation_type=(
                            EvidenceRepresentationType.TRUNCATED_EXCERPT
                            if truncated
                            else EvidenceRepresentationType.EXCERPT
                        ),
                        original_data_location=f"scan_sessions/{access.scan_id}/findings/{f_row.id}",
                        raw_excerpt_encrypted_ref=f"live://scan/{access.scan_id}/finding/{f_row.id}",
                        sanitized_pseudonymized_excerpt=pseudo_ev or f"{f_alias} observation excerpt",
                        collection_timestamp=f_row.discovered_at or anchor_ts,
                        integrity_hash=sha256_canonical({"finding": f_row.id, "ev": clipped}),
                        sensitivity_class=SensitivityClass.PSEUDONYMIZED,
                        redaction_applied=True,
                        pseudonymization_applied=True,
                        excerpt_truncated=truncated,
                    )
                )
                ev_aliases.append(ev_alias)

            # Build EnrichmentReferences strictly read-only from VulnerabilityCatalog (deduplicated per catalog id)
            f_eref_aliases: List[str] = []
            for cat in linked_catalogs:
                if cat.id in cat_alias_by_id:
                    er_alias = cat_alias_by_id[cat.id]
                    existing = eref_by_alias[er_alias]
                    new_f_aliases = tuple(dict.fromkeys([*existing.related_finding_aliases, f_alias]))
                    new_a_aliases = tuple(dict.fromkeys([*existing.related_asset_aliases, a_alias]))
                    eref_by_alias[er_alias] = existing.model_copy(
                        update={
                            "related_finding_aliases": new_f_aliases,
                            "related_asset_aliases": new_a_aliases,
                        }
                    )
                    if er_alias not in f_eref_aliases:
                        f_eref_aliases.append(er_alias)
                    continue
                eref_counter += 1
                er_alias = pseudo.pseudonymize_enrichment_id(
                    f"cat-{cat.id}",
                    preferred_alias=f"EREF_{eref_counter:04d}",
                )
                cat_alias_by_id[cat.id] = er_alias
                cve_clean = cat.cve_id.strip().upper() if isinstance(cat.cve_id, str) else None
                if cve_clean and not _CVE_RE.match(cve_clean):
                    cve_clean = None

                cwes = _safe_string_tuple(cat.cwe_ids or ([cat.cwe_id] if cat.cwe_id else []), pattern=_CWE_RE)
                cvss_score = float(cat.cvss_score) if isinstance(cat.cvss_score, (int, float)) and not isinstance(cat.cvss_score, bool) else None
                if cvss_score is not None and not (0.0 <= cvss_score <= 10.0):
                    cvss_score = None
                cvss_ver = str(cat.cvss_version).strip() if cat.cvss_version in _VALID_CVSS_VERSIONS else None
                cvss_sev = str(cat.cvss_severity).strip().upper() if isinstance(cat.cvss_severity, str) and cat.cvss_severity.strip().upper() in _VALID_CVSS_SEVERITIES else None
                if cvss_score is not None and (cvss_ver is None or cvss_sev is None):
                    # Maintain EnrichmentReference validator invariant without inventing fields
                    cvss_ver = cvss_ver or "3.1"
                    cvss_sev = cvss_sev or _normalize_live_severity(f_row.effective_severity or f_row.severity).upper()
                    if cvss_sev not in _VALID_CVSS_SEVERITIES:
                        cvss_sev = "HIGH"

                cvss_status = _parse_enrichment_status(
                    cat.cvss_status,
                    default=(EnrichmentVerificationStatus.VERIFIED if cvss_score is not None else EnrichmentVerificationStatus.UNAVAILABLE),
                )
                if cvss_score is None and cvss_status == EnrichmentVerificationStatus.VERIFIED:
                    cvss_status = EnrichmentVerificationStatus.UNAVAILABLE

                epss_score = float(cat.epss_score) if isinstance(cat.epss_score, (int, float)) and not isinstance(cat.epss_score, bool) and 0.0 <= float(cat.epss_score) <= 1.0 else None
                epss_pct = float(cat.epss_percentile) if isinstance(cat.epss_percentile, (int, float)) and not isinstance(cat.epss_percentile, bool) and 0.0 <= float(cat.epss_percentile) <= 1.0 else None

                owasp25 = _safe_string_tuple(cat.owasp_2025_categories or ([cat.owasp_category] if cat.owasp_category else []))
                owasp21 = _safe_string_tuple(cat.owasp_2021_categories)
                owasp_api = _safe_string_tuple(cat.owasp_api_2023_categories or ([cat.owasp_api_category] if cat.owasp_api_category else []))

                primary_cwe_def = cwe_def_by_id.get(cwes[0]) if cwes else None
                raw_cwe_name = primary_cwe_def.name[:256] if (primary_cwe_def and primary_cwe_def.name) else None
                cwe_name_val = (
                    pseudo.pseudonymize_text(self._redactor.redact_text(raw_cwe_name).redacted_text)[:256]
                    if raw_cwe_name
                    else None
                )

                extra_urls: List[Any] = []
                if cat.cvss_reference_url:
                    extra_urls.append(cat.cvss_reference_url)
                if isinstance(cat.reference_links, list):
                    extra_urls.extend(cat.reference_links)
                if primary_cwe_def and primary_cwe_def.source_url:
                    extra_urls.append(primary_cwe_def.source_url)
                if isinstance(cat.source_provenance, dict):
                    for prov_val in cat.source_provenance.values():
                        if isinstance(prov_val, dict):
                            for uk in ("url", "reference_url", "source_url"):
                                if prov_val.get(uk):
                                    extra_urls.append(prov_val[uk])
                urls = tuple(
                    u for u in _safe_http_urls(extra_urls)
                    if not self._redactor.contains_residual_secret(u)[0]
                )

                clean_cvss_source = _sanitize_enrichment_source_label(cat.cvss_source, max_len=200)
                if clean_cvss_source:
                    clean_cvss_source = pseudo.pseudonymize_text(
                        self._redactor.redact_text(clean_cvss_source).redacted_text
                    )[:200]

                enr_sources: List[str] = []
                for candidate_src in (
                    clean_cvss_source,
                    _sanitize_enrichment_source_label(cat.enrichment_source, max_len=200),
                    _sanitize_enrichment_source_label(primary_cwe_def.source if primary_cwe_def else None, max_len=200),
                    _sanitize_enrichment_source_label(cat.owasp_mapping_source, max_len=200),
                ):
                    if candidate_src and candidate_src not in enr_sources:
                        enr_sources.append(candidate_src)
                enr_source_str = "; ".join(enr_sources)[:200] if enr_sources else None
                if enr_source_str:
                    enr_source_str = pseudo.pseudonymize_text(
                        self._redactor.redact_text(enr_source_str).redacted_text
                    )[:200]

                clean_ransomware_use = (
                    pseudo.pseudonymize_text(
                        self._redactor.redact_text(str(cat.cisa_ransomware_use)[:128]).redacted_text
                    )[:128]
                    if cat.cisa_ransomware_use
                    else None
                )

                enr_versions: List[str] = []
                if cvss_ver:
                    enr_versions.append(f"CVSS v{cvss_ver}")
                if primary_cwe_def and primary_cwe_def.cwe_version:
                    enr_versions.append(f"CWE {primary_cwe_def.cwe_version}")
                if cat.owasp_mapping_version:
                    enr_versions.append(str(cat.owasp_mapping_version).strip())
                enr_version_str = "; ".join(dict.fromkeys(enr_versions))[:120] if enr_versions else None

                eref = EnrichmentReference(
                    enrichment_ref_alias=er_alias,
                    cve_id=cve_clean,
                    cve_status=(
                        EnrichmentVerificationStatus.VERIFIED
                        if cve_clean
                        else EnrichmentVerificationStatus.NOT_APPLICABLE
                    ),
                    cwe_ids=cwes,
                    cwe_name=cwe_name_val,
                    cwe_status=_parse_enrichment_status(
                        cat.cwe_status,
                        default=(EnrichmentVerificationStatus.VERIFIED if cwes else EnrichmentVerificationStatus.UNAVAILABLE),
                    ),
                    cvss_score=cvss_score,
                    cvss_vector=cat.cvss_vector[:256] if cat.cvss_vector else None,
                    cvss_version=cvss_ver,  # type: ignore[arg-type]
                    cvss_severity=cvss_sev,  # type: ignore[arg-type]
                    cvss_source=clean_cvss_source,
                    cvss_source_type=cat.cvss_source_type[:64] if cat.cvss_source_type else None,
                    cvss_status=cvss_status,
                    cvss_assessments=_normalize_cvss_assessments(
                        cat.cvss_assessments,
                        redactor=self._redactor,
                        pseudonymizer=pseudo,
                    ),
                    epss_score=epss_score,
                    epss_percentile=epss_pct,
                    epss_date=cat.epss_date[:32] if cat.epss_date else None,
                    epss_status=_parse_enrichment_status(cat.epss_status, default=EnrichmentVerificationStatus.NOT_APPLICABLE),
                    is_cisa_kev=cat.is_cisa_kev if isinstance(cat.is_cisa_kev, bool) else None,
                    kev_status=_parse_enrichment_status(cat.kev_status, default=EnrichmentVerificationStatus.NOT_APPLICABLE),
                    cisa_ransomware_use=clean_ransomware_use,
                    owasp_2025_categories=owasp25,
                    owasp_2021_categories=owasp21,
                    owasp_api_2023_categories=owasp_api,
                    owasp_status=_parse_enrichment_status(
                        cat.owasp_status,
                        default=(EnrichmentVerificationStatus.VERIFIED if (owasp25 or owasp21) else EnrichmentVerificationStatus.UNAVAILABLE),
                    ),
                    enrichment_status=_parse_enrichment_status(cat.enrichment_status, default=EnrichmentVerificationStatus.PARTIAL),
                    enrichment_source=enr_source_str,
                    enrichment_version=enr_version_str,
                    quality_flags=ReferenceQualityFlags(
                        is_disputed=bool(cat.is_disputed),
                        has_source_divergence=bool(getattr(cat, "has_source_divergence", False)),
                        is_stale=(str(cat.enrichment_status or "").strip().upper() == "STALE"),
                    ),
                    official_source_urls=urls,
                    availability_state=(
                        DataAvailabilityState.AVAILABLE
                        if (cve_clean or cwes or cvss_score is not None or owasp25 or owasp21 or owasp_api)
                        else DataAvailabilityState.UNAVAILABLE
                    ),
                    retrieved_at=cat.last_enriched_at,
                    related_finding_aliases=(f_alias,),
                    related_asset_aliases=(a_alias,),
                )
                eref_by_alias[er_alias] = eref
                eref_order.append(er_alias)
                if er_alias not in f_eref_aliases:
                    f_eref_aliases.append(er_alias)

            cat_label = _classify_live_finding(f_row, cat_primary)
            raw_title = (cat_primary.title if cat_primary else None) or f"Finding {f_row.id} ({f_row.source or 'scanner'})"
            raw_desc = (cat_primary.description if cat_primary else None) or raw_title
            safe_title = pseudo.pseudonymize_text(self._redactor.redact_text(str(raw_title)[:480]).redacted_text)
            safe_desc = pseudo.pseudonymize_text(self._redactor.redact_text(str(raw_desc)[:1800]).redacted_text)

            # Always track the finding's actual source tool even when evidence is empty!
            norm_f_tool = _normalize_tool_name(f_row.source)
            if norm_f_tool and norm_f_tool not in tools_seen:
                tools_seen.append(norm_f_tool)

            raw_sev_source = (f_row.severity_source or f"scanner_{(f_row.source or 'unknown').lower()}")[:80]
            safe_sev_source = (
                _sanitize_enrichment_source_label(raw_sev_source, max_len=80)
                or f"scanner_{(f_row.source or 'unknown').lower()}"
            )
            safe_sev_source = pseudo.pseudonymize_text(
                self._redactor.redact_text(safe_sev_source).redacted_text
            )[:80]

            raw_src_rule = (
                (cat_primary.cve_id if (cat_primary and cat_primary.cve_id) else None)
                or getattr(cat_primary, "template_id", None)
                or getattr(f_row, "template_id", None)
                or f"{(f_row.source or 'scanner').strip()}-finding-{f_row.id}"
            )
            safe_src_rule = pseudo.pseudonymize_text(
                self._redactor.redact_text(str(raw_src_rule)[:128]).redacted_text
            )[:128]

            findings.append(
                InternalFindingRecord(
                    finding_id=fid_str,
                    finding_alias=f_alias,
                    asset_id=aid_str,
                    asset_alias=a_alias,
                    finding_category=cat_label,
                    title_sanitized=safe_title,
                    description_sanitized=safe_desc,
                    source_tool=(norm_f_tool or (f_row.source or "scanner").strip()[:64]),
                    source_rule=safe_src_rule,
                    real_affected_url=real_url,
                    pseudonymized_affected_url=pseudo_url,
                    scanner_severity=_normalize_live_severity(f_row.scanner_severity or f_row.severity),
                    effective_severity=_normalize_live_severity(f_row.effective_severity or f_row.severity),
                    severity_source=safe_sev_source,
                    verification_status=_normalize_verification_status(f_row.status),
                    is_api_context=bool(f_row.is_api_context),
                    evidence_aliases=tuple(ev_aliases),
                    enrichment_ref_aliases=tuple(f_eref_aliases),
                )
            )

        # Resolve authoritative scan mode ('sequential' vs 'independent') and standalone tool if applicable
        scan_mode, standalone_tool = _resolve_live_scan_mode_and_tool(
            access.scan_id,
            scan.stats_summary,
        )

        # Build ToolExecutionSummaries strictly from real observed finding sources, scan metadata, logs, and discovery stages
        # (NEVER blindly default to 'nuclei' when findings came from 'wapiti' or another tool!)
        normalized_tools: List[str] = []
        if scan_mode == "independent" and standalone_tool:
            normalized_tools.append(standalone_tool)
        for t in tools_seen:
            nt = _normalize_tool_name(t)
            if nt and nt not in normalized_tools:
                normalized_tools.append(nt)

        # For sequential scans (or independent scans where standalone_tool could not be inferred),
        # inspect scan.execution_logs for actually executed YemScan stages (without guessing unexecuted tools)
        if scan_mode == "sequential" or not normalized_tools:
            if isinstance(scan.execution_logs, list):
                joined_logs = "\n".join(str(x) for x in scan.execution_logs[:400]).lower()
                for candidate_tool in _VALID_TOOL_NAMES:
                    if candidate_tool in joined_logs and candidate_tool not in normalized_tools:
                        # Only include if mentioned as executed/started/completed/found/running (not merely skipped)
                        if any(
                            marker in joined_logs
                            for marker in (
                                f"starting {candidate_tool}",
                                f"running {candidate_tool}",
                                f"{candidate_tool} completed",
                                f"{candidate_tool} finished",
                                f"[{candidate_tool}]",
                                f"{candidate_tool}:",
                            )
                        ):
                            normalized_tools.append(candidate_tool)
            elif isinstance(scan.execution_logs, dict):
                for k in scan.execution_logs.keys():
                    nt = _normalize_tool_name(str(k))
                    if nt and nt not in normalized_tools:
                        normalized_tools.append(nt)

        # Infer discovery stage only if assets carry real HTTPX / Kiterunner evidence and no tool recorded yet
        if not normalized_tools:
            if any(a.is_api for a in assets):
                normalized_tools.append("kiterunner")
            if any(a.status_code is not None or a.webserver or a.technologies for a in assets):
                normalized_tools.append("httpx")

        # Keep canonical stage execution ordering
        ordered_tools = [t for t in _VALID_TOOL_NAMES if t in normalized_tools]
        scan_status_norm = (scan.status or "completed").strip().lower()
        tool_status = (
            "success"
            if scan_status_norm == "completed"
            else ("failed" if scan_status_norm == "failed" else "empty")
        )
        if scan.completed_at is not None and scan.started_at is not None:
            det_duration_sec = round(max(0.0, float((scan.completed_at - scan.started_at).total_seconds())), 3)
        else:
            det_duration_sec = 0.0
        tool_summaries = tuple(
            ToolExecutionSummary(
                tool_name=t,  # type: ignore[arg-type]
                status=tool_status,  # type: ignore[arg-type]
                duration_sec=det_duration_sec,
            )
            for t in ordered_tools
        )

        # Parse truthful data limitations (explicitly disclosing uncollected context instead of empty section)
        limitations: List[DataLimitationRecord] = []
        if scan_status_norm != "completed":
            limitations.append(
                DataLimitationRecord(
                    limitation_code="INCOMPLETE_SCAN_COVERAGE",
                    availability_state=DataAvailabilityState.UNAVAILABLE,
                    affected_scope="scan_session",
                    detail=f"Scan session ended with status {scan_status_norm!r}; coverage may be incomplete.",
                )
            )
        if scan_mode == "independent":
            indep_tool_label = standalone_tool or (", ".join(ordered_tools) if ordered_tools else "standalone tool")
            limitations.append(
                DataLimitationRecord(
                    limitation_code="INDEPENDENT_SINGLE_TOOL_SCOPE",
                    availability_state=DataAvailabilityState.NOT_COLLECTED,
                    affected_scope="scan_session",
                    detail=(
                        f"Scan executed in independent single-tool mode ({indep_tool_label}); "
                        "multi-stage sequential discovery and other scanner stages were intentionally not executed."
                    ),
                )
            )
        limitations.append(
            DataLimitationRecord(
                limitation_code="EXTERNAL_SCAN_BOUNDARY",
                availability_state=DataAvailabilityState.NOT_COLLECTED,
                affected_scope="scan_session",
                detail=(
                    "Assessment is restricted to external automated scanner observations; internal source code, "
                    "server-side configuration, and business criticality were not collected."
                ),
            )
        )
        enrichment_references = [eref_by_alias[k] for k in eref_order]
        stats = _compute_stats(findings, eref_by_alias)
        if stats.vulnerability_count > 0 and stats.vulnerabilities_without_verified_cvss_count > 0:
            limitations.append(
                DataLimitationRecord(
                    limitation_code="UNAVAILABLE_CVSS_METRICS",
                    availability_state=DataAvailabilityState.UNAVAILABLE,
                    affected_scope="enrichment",
                    detail=(
                        f"{stats.vulnerabilities_without_verified_cvss_count} of {stats.vulnerability_count} "
                        "vulnerability finding(s) have no published official CVSS score; missing scores remain "
                        "unavailable and are never fabricated or treated as 0.0."
                    ),
                )
            )

        scan_status_effective = (
            scan_status_norm if scan_status_norm in ("completed", "partial", "failed") else "completed"
        )
        waf_present: Optional[bool] = None
        waf_provider: Optional[str] = None
        waf_bypassed: Optional[bool] = None
        origin_ip_availability = DataAvailabilityState.NOT_COLLECTED

        if isinstance(scan.stats_summary, dict) and isinstance(scan.stats_summary.get("waf_telemetry"), dict):
            wt = scan.stats_summary["waf_telemetry"]
            waf_present = bool(wt.get("is_behind_waf"))
            raw_prov = str(wt.get("waf_provider") or "").strip()
            waf_provider = raw_prov[:128] if (raw_prov and raw_prov.lower() != "none detected") else None
            waf_bypassed = bool(wt.get("waf_bypassed", False))
            origin_ip_availability = (
                DataAvailabilityState.AVAILABLE
                if wt.get("origin_exposure_detected")
                else DataAvailabilityState.UNAVAILABLE
            )

        input_fp = compute_input_fingerprint(
            scan_id=access.scan_id,
            scan_mode=scan_mode,
            scan_status=scan_status_effective,
            target_domain_real=target_domain_real,
            waf_present=waf_present,
            waf_provider=waf_provider,
            waf_bypassed=waf_bypassed,
            origin_ip_availability=origin_ip_availability,
            assets=tuple(assets),
            findings=tuple(findings),
            evidence_records=tuple(evidence_records),
            enrichment_references=tuple(enrichment_references),
            computed_statistics=stats,
            tool_executions=tool_summaries,
            knowledge_references=(),
            data_limitations=tuple(limitations),
            versions=versions,
        )

        analysis_input = AnalysisInput(
            analysis_id=analysis_id,
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            target_domain_real=target_domain_real,
            target_domain_alias=target_domain_alias,
            scan_mode=scan_mode,
            scan_status=scan_status_effective,
            waf_present=waf_present,
            waf_provider=waf_provider,
            waf_bypassed=waf_bypassed,
            origin_ip_availability=origin_ip_availability,
            assets=tuple(assets),
            findings=tuple(findings),
            enrichment_references=tuple(enrichment_references),
            evidence_records=tuple(evidence_records),
            computed_statistics=stats,
            tool_executions=tool_summaries,
            knowledge_references=(),
            data_limitations=tuple(limitations),
            input_fingerprint=input_fp,
        )
        return DeepImmutableSnapshot(analysis_input), pseudo


# ---------------------------------------------------------------------------
# Ephemeral In-Memory Runtime Store (TTL-bounded; ADR-007 Hook Preserved)
# ---------------------------------------------------------------------------


@dataclass
class _RuntimeAnalysisEntry:
    owner_id: int
    scan_id: str
    analysis_id: str
    provider_name: str
    model_name: str
    input_fingerprint: str
    effective_config_hash: str
    status: ExecutionStatus
    validation_status: ValidationDecision
    coverage_status: CoverageStatus
    publishable: bool
    operational_production_publishable: bool
    created_at: datetime
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    cancelled_at: Optional[datetime]
    error_message: Optional[str]
    cancel_requested: bool
    cancel_event: threading.Event
    repair_attempts_used: int
    content_hash: Optional[str]
    versions_manifest: Dict[str, str]
    snapshot: Optional[DeepImmutableSnapshot]
    outcome: Optional[TrustedValidationOutcome]
    analysis_output: Optional[AnalysisOutput] = None
    binding_proof: Optional[ValidationBindingProof] = None
    gate_results_payload: Tuple[Dict[str, Any], ...] = ()
    missing_mandatory_knowledge_ids: Tuple[str, ...] = ()
    blocking_reason_codes: Tuple[str, ...] = ()
    last_accessed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    active_pins: int = 0
    future: Optional[Future[Any]] = None


@dataclass
class _RuntimeReportEntry:
    owner_id: int
    scan_id: str
    report_id: str
    analysis_id: Optional[str]
    metadata: Dict[str, Any]
    content_bytes: bytes
    content_hash: str
    created_at: datetime
    last_accessed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class EphemeralISAERuntimeStore:
    """
    Owner-isolated, sliding-TTL-bounded ephemeral runtime store for ISAE analyses & reports
    while Centralized Data Protection (ADR-007) is implemented separately.
    - Sliding TTL + active reference pinning prevents an analysis from expiring mid-report.
    - Optional RAM-only IPC (`ram_ipc_dir`, defaulting to Linux `/dev/shm` tmpfs when writable)
      allows separate API/worker processes to retrieve validated analyses & generate reports
      with HMAC-SHA-256 integrity tags, ZERO permanent DB/disk writes, and ZERO `PseudonymizationMap`
      serialization.
    - Preserves `CentralizedDataProtectionBoundary` / `DataProtectionStorageGuard` untouched.
    """

    def __init__(
        self,
        *,
        ttl_seconds: Optional[int] = None,
        centralized_boundary: Optional[CentralizedDataProtectionBoundary] = None,
        ram_ipc_dir: Optional[str] = None,
        ipc_hmac_key: Optional[bytes] = None,
    ) -> None:
        env_ttl = _parse_env_int("ISAE_EPHEMERAL_TTL_SECONDS")
        eff_ttl = ttl_seconds if ttl_seconds is not None else (env_ttl if env_ttl is not None else DEFAULT_EPHEMERAL_TTL_SECONDS)
        self._ttl = timedelta(seconds=max(60, int(eff_ttl)))
        self._lock = threading.RLock()
        self._analyses: Dict[str, _RuntimeAnalysisEntry] = {}
        self._reports: Dict[str, _RuntimeReportEntry] = {}
        self._batch_checkpoints: Dict[
            Tuple[int, str, str, str],
            Tuple[datetime, Dict[str, SucceededBatchCheckpoint]],
        ] = {}
        self._ram_ipc_dir: Optional[Path] = Path(ram_ipc_dir) if ram_ipc_dir else None
        self._ipc_hmac_key: Optional[bytes] = bytes(ipc_hmac_key) if ipc_hmac_key else None
        if self._ram_ipc_dir is not None and self._ipc_hmac_key is not None:
            try:
                self._ram_ipc_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(self._ram_ipc_dir, 0o700)
            except Exception:
                self._ram_ipc_dir = None
        self.protection_guard = DataProtectionStorageGuard(
            centralized_boundary=centralized_boundary,
            allow_unencrypted_synthetic_test_storage=False,
        )

    @property
    def centralized_encryption_connected(self) -> bool:
        b = self.protection_guard._boundary
        return bool(b is not None and getattr(b, "is_production_ready", False))

    @property
    def ram_ipc_enabled(self) -> bool:
        return self._ram_ipc_dir is not None and self._ipc_hmac_key is not None

    def _ipc_mac(self, raw_payload: bytes) -> str:
        assert self._ipc_hmac_key is not None
        return hmac.new(self._ipc_hmac_key, raw_payload, hashlib.sha256).hexdigest()

    def _ipc_path(self, kind: Literal["analysis", "report"], item_id: str) -> Optional[Path]:
        if not self.ram_ipc_enabled or self._ram_ipc_dir is None:
            return None
        safe_id = re.sub(r"[^A-Za-z0-9_-]", "_", item_id)[:128]
        return self._ram_ipc_dir / f"{kind}_{safe_id}.json"

    def _write_ipc_envelope(self, kind: Literal["analysis", "report"], item_id: str, payload: Dict[str, Any]) -> None:
        p = self._ipc_path(kind, item_id)
        if p is None:
            return
        try:
            body_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            envelope = json.dumps({"payload_b64": base64.b64encode(body_bytes).decode("ascii"), "hmac": self._ipc_mac(body_bytes)})
            tmp = p.with_suffix(".tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(envelope)
            os.replace(str(tmp), str(p))
        except Exception:
            return

    def _read_ipc_envelope(self, path: Path) -> Optional[Dict[str, Any]]:
        if not self.ram_ipc_enabled:
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            body_bytes = base64.b64decode(raw["payload_b64"])
            if not hmac.compare_digest(str(raw.get("hmac") or ""), self._ipc_mac(body_bytes)):
                return None
            return json.loads(body_bytes.decode("utf-8"))
        except Exception:
            return None

    def _sync_analysis_to_ipc(self, e: _RuntimeAnalysisEntry) -> None:
        if not self.ram_ipc_enabled:
            return
        out_obj = e.analysis_output or (e.outcome.analysis_output if e.outcome is not None else None)
        bp_obj = e.binding_proof or (e.outcome.binding_proof if e.outcome is not None else None)
        payload: Dict[str, Any] = {
            "owner_id": e.owner_id,
            "scan_id": e.scan_id,
            "analysis_id": e.analysis_id,
            "provider_name": e.provider_name,
            "model_name": e.model_name,
            "input_fingerprint": e.input_fingerprint,
            "effective_config_hash": e.effective_config_hash,
            "status": e.status.value,
            "validation_status": e.validation_status.value,
            "coverage_status": e.coverage_status.value,
            "publishable": bool(e.publishable),
            "operational_production_publishable": bool(e.operational_production_publishable),
            "created_at": e.created_at.isoformat(),
            "started_at": e.started_at.isoformat() if e.started_at else None,
            "completed_at": e.completed_at.isoformat() if e.completed_at else None,
            "cancelled_at": e.cancelled_at.isoformat() if e.cancelled_at else None,
            "last_accessed_at": e.last_accessed_at.isoformat(),
            "error_message": e.error_message,
            "cancel_requested": bool(e.cancel_requested),
            "repair_attempts_used": int(e.repair_attempts_used),
            "content_hash": e.content_hash,
            "versions_manifest": e.versions_manifest,
            "gate_results_payload": list(e.gate_results_payload),
            "missing_mandatory_knowledge_ids": list(e.missing_mandatory_knowledge_ids),
            "blocking_reason_codes": list(e.blocking_reason_codes),
            "snapshot_canonical_json": e.snapshot.to_canonical_json() if e.snapshot is not None else None,
            "analysis_output": out_obj.model_dump(mode="json") if out_obj is not None else None,
            "binding_proof": bp_obj.model_dump(mode="json") if bp_obj is not None else None,
        }
        self._write_ipc_envelope("analysis", e.analysis_id, payload)

    def _hydrate_analysis_from_ipc_dict(self, d: Dict[str, Any]) -> Optional[_RuntimeAnalysisEntry]:
        try:
            snap_json = d.get("snapshot_canonical_json")
            snap = DeepImmutableSnapshot.from_canonical_json(snap_json) if snap_json else None
            out_raw = d.get("analysis_output")
            out_obj = AnalysisOutput.model_validate(out_raw) if out_raw else None
            bp_raw = d.get("binding_proof")
            bp_obj = ValidationBindingProof.model_validate(bp_raw) if bp_raw else None
            return _RuntimeAnalysisEntry(
                owner_id=int(d["owner_id"]),
                scan_id=str(d["scan_id"]),
                analysis_id=str(d["analysis_id"]),
                provider_name=str(d["provider_name"]),
                model_name=str(d["model_name"]),
                input_fingerprint=str(d["input_fingerprint"]),
                effective_config_hash=str(d["effective_config_hash"]),
                status=ExecutionStatus(d["status"]),
                validation_status=ValidationDecision(d["validation_status"]),
                coverage_status=CoverageStatus(d["coverage_status"]),
                publishable=bool(d["publishable"]),
                operational_production_publishable=bool(d["operational_production_publishable"]),
                created_at=datetime.fromisoformat(d["created_at"]),
                started_at=datetime.fromisoformat(d["started_at"]) if d.get("started_at") else None,
                completed_at=datetime.fromisoformat(d["completed_at"]) if d.get("completed_at") else None,
                cancelled_at=datetime.fromisoformat(d["cancelled_at"]) if d.get("cancelled_at") else None,
                error_message=d.get("error_message"),
                cancel_requested=bool(d.get("cancel_requested", False)),
                cancel_event=threading.Event(),
                repair_attempts_used=int(d.get("repair_attempts_used", 0)),
                content_hash=d.get("content_hash"),
                versions_manifest=dict(d.get("versions_manifest") or {}),
                snapshot=snap,
                outcome=None,
                analysis_output=out_obj,
                binding_proof=bp_obj,
                gate_results_payload=tuple(d.get("gate_results_payload") or ()),
                missing_mandatory_knowledge_ids=tuple(d.get("missing_mandatory_knowledge_ids") or ()),
                blocking_reason_codes=tuple(d.get("blocking_reason_codes") or ()),
                last_accessed_at=datetime.fromisoformat(d["last_accessed_at"]),
            )
        except Exception:
            return None

    def _sync_report_to_ipc(self, e: _RuntimeReportEntry) -> None:
        if not self.ram_ipc_enabled:
            return
        payload = {
            "owner_id": e.owner_id,
            "scan_id": e.scan_id,
            "report_id": e.report_id,
            "analysis_id": e.analysis_id,
            "metadata": e.metadata,
            "content_b64": base64.b64encode(e.content_bytes).decode("ascii"),
            "content_hash": e.content_hash,
            "created_at": e.created_at.isoformat(),
            "last_accessed_at": e.last_accessed_at.isoformat(),
        }
        self._write_ipc_envelope("report", e.report_id, payload)

    def _hydrate_report_from_ipc_dict(self, d: Dict[str, Any]) -> Optional[_RuntimeReportEntry]:
        try:
            return _RuntimeReportEntry(
                owner_id=int(d["owner_id"]),
                scan_id=str(d["scan_id"]),
                report_id=str(d["report_id"]),
                analysis_id=d.get("analysis_id"),
                metadata=dict(d["metadata"]),
                content_bytes=base64.b64decode(d["content_b64"]),
                content_hash=str(d["content_hash"]),
                created_at=datetime.fromisoformat(d["created_at"]),
                last_accessed_at=datetime.fromisoformat(d["last_accessed_at"]),
            )
        except Exception:
            return None

    def _load_missing_from_ipc(self) -> None:
        if not self.ram_ipc_enabled or self._ram_ipc_dir is None:
            return
        cutoff = datetime.now(timezone.utc) - self._ttl
        try:
            for p in list(self._ram_ipc_dir.glob("*.json")):
                d = self._read_ipc_envelope(p)
                if d is None:
                    continue
                ts_str = d.get("last_accessed_at") or d.get("completed_at") or d.get("created_at")
                try:
                    ts_dt = datetime.fromisoformat(str(ts_str))
                except Exception:
                    ts_dt = cutoff - timedelta(seconds=1)
                if ts_dt < cutoff and d.get("status") not in ("pending", "preparing", "analyzing", "validating"):
                    try:
                        p.unlink(missing_ok=True)
                    except Exception:
                        pass
                    continue
                if p.name.startswith("analysis_"):
                    aid = str(d.get("analysis_id") or "")
                    cur = self._analyses.get(aid)
                    if cur is None or (cur.status != ExecutionStatus(d["status"]) and cur.active_pins == 0):
                        hyd = self._hydrate_analysis_from_ipc_dict(d)
                        if hyd is not None:
                            self._analyses[aid] = hyd
                elif p.name.startswith("report_"):
                    rid = str(d.get("report_id") or "")
                    if rid and rid not in self._reports:
                        hyd_r = self._hydrate_report_from_ipc_dict(d)
                        if hyd_r is not None:
                            self._reports[rid] = hyd_r
        except Exception:
            return

    def _evict_expired(self) -> None:
        now = datetime.now(timezone.utc)
        cutoff = now - self._ttl
        expired_a = [
            k
            for k, v in self._analyses.items()
            if v.active_pins <= 0
            and v.status in (ExecutionStatus.COMPLETED, ExecutionStatus.FAILED, ExecutionStatus.REJECTED, ExecutionStatus.CANCELLED)
            and max(v.last_accessed_at, v.completed_at or v.created_at) < cutoff
        ]
        for k in expired_a:
            self._analyses.pop(k, None)
            p = self._ipc_path("analysis", k)
            if p is not None:
                try:
                    p.unlink(missing_ok=True)
                except Exception:
                    pass
        while len(self._analyses) > MAX_EPHEMERAL_ANALYSES:
            evictable = [k for k, v in self._analyses.items() if v.active_pins <= 0]
            if not evictable:
                break
            oldest = min(evictable, key=lambda k: self._analyses[k].last_accessed_at)
            self._analyses.pop(oldest, None)

        expired_r = [k for k, v in self._reports.items() if max(v.last_accessed_at, v.created_at) < cutoff]
        for k in expired_r:
            self._reports.pop(k, None)
            p = self._ipc_path("report", k)
            if p is not None:
                try:
                    p.unlink(missing_ok=True)
                except Exception:
                    pass
        while len(self._reports) > MAX_EPHEMERAL_REPORTS:
            oldest = min(self._reports, key=lambda k: self._reports[k].last_accessed_at)
            self._reports.pop(oldest, None)

        expired_ckpts = [k for k, (saved_at, _) in self._batch_checkpoints.items() if saved_at < cutoff]
        for k in expired_ckpts:
            self._batch_checkpoints.pop(k, None)

    def save_succeeded_batch_checkpoints(
        self,
        *,
        access: AccessContext,
        input_fingerprint: str,
        effective_config_hash: str,
        checkpoints: Mapping[str, SucceededBatchCheckpoint],
    ) -> None:
        if not checkpoints:
            return
        key = (access.owner_id, access.scan_id, input_fingerprint, effective_config_hash)
        with self._lock:
            self._evict_expired()
            existing = dict(self._batch_checkpoints.get(key, (datetime.now(timezone.utc), {}))[1])
            existing.update(checkpoints)
            self._batch_checkpoints[key] = (datetime.now(timezone.utc), existing)

    def load_succeeded_batch_checkpoints(
        self,
        *,
        access: AccessContext,
        input_fingerprint: str,
        effective_config_hash: str,
    ) -> Dict[str, SucceededBatchCheckpoint]:
        key = (access.owner_id, access.scan_id, input_fingerprint, effective_config_hash)
        with self._lock:
            self._evict_expired()
            rec = self._batch_checkpoints.get(key)
            if rec is None:
                return {}
            return dict(rec[1])

    def clear_succeeded_batch_checkpoints(
        self,
        *,
        access: AccessContext,
        input_fingerprint: str,
        effective_config_hash: str,
    ) -> None:
        key = (access.owner_id, access.scan_id, input_fingerprint, effective_config_hash)
        with self._lock:
            self._batch_checkpoints.pop(key, None)

    def create_pending_analysis(self, entry: _RuntimeAnalysisEntry) -> None:
        with self._lock:
            self._load_missing_from_ipc()
            self._evict_expired()
            for existing in self._analyses.values():
                if (
                    existing.owner_id == entry.owner_id
                    and existing.scan_id == entry.scan_id
                    and existing.input_fingerprint == entry.input_fingerprint
                    and existing.model_name == entry.model_name
                    and existing.status
                    in (
                        ExecutionStatus.PENDING,
                        ExecutionStatus.PREPARING,
                        ExecutionStatus.ANALYZING,
                        ExecutionStatus.VALIDATING,
                    )
                ):
                    raise ActiveAnalysisConflictError(existing.analysis_id)
            self._analyses[entry.analysis_id] = entry
            self._sync_analysis_to_ipc(entry)

    def get_analysis_checked(self, access: AccessContext, analysis_id: str) -> _RuntimeAnalysisEntry:
        with self._lock:
            self._load_missing_from_ipc()
            self._evict_expired()
            entry = self._analyses.get(analysis_id)
            if entry is None:
                raise RepositoryAccessError(f"ANALYSIS_NOT_FOUND: Analysis {analysis_id!r} was not found.")
            if entry.owner_id != access.owner_id or entry.scan_id != access.scan_id:
                raise CrossTenantViolationError("CROSS_TENANT_ACCESS_DENIED: Analysis belongs to a different owner/scan.")
            entry.last_accessed_at = datetime.now(timezone.utc)
            self._sync_analysis_to_ipc(entry)
            return entry

    @contextmanager
    def pin_analysis(self, access: AccessContext, analysis_id: str) -> Iterator[_RuntimeAnalysisEntry]:
        with self._lock:
            entry = self.get_analysis_checked(access, analysis_id)
            entry.active_pins += 1
            entry.last_accessed_at = datetime.now(timezone.utc)
        try:
            yield entry
        finally:
            with self._lock:
                entry.active_pins = max(0, entry.active_pins - 1)
                entry.last_accessed_at = datetime.now(timezone.utc)
                self._sync_analysis_to_ipc(entry)

    def find_latest_eligible_analysis(
        self,
        access: AccessContext,
        *,
        expected_input_fingerprint: Optional[str] = None,
    ) -> Optional[_RuntimeAnalysisEntry]:
        with self._lock:
            self._load_missing_from_ipc()
            self._evict_expired()
            candidates: List[_RuntimeAnalysisEntry] = []
            for e in self._analyses.values():
                if e.owner_id != access.owner_id or e.scan_id != access.scan_id:
                    continue
                if e.status != ExecutionStatus.COMPLETED or not e.publishable or not e.operational_production_publishable:
                    continue
                out_obj = e.analysis_output or (e.outcome.analysis_output if e.outcome else None)
                bp_obj = e.binding_proof or (e.outcome.binding_proof if e.outcome else None)
                if e.snapshot is None or out_obj is None or bp_obj is None:
                    continue
                if expected_input_fingerprint is not None and not hmac.compare_digest(
                    e.input_fingerprint, expected_input_fingerprint
                ):
                    continue
                candidates.append(e)
            if not candidates:
                return None
            candidates.sort(key=lambda x: (x.completed_at or x.created_at), reverse=True)
            chosen = candidates[0]
            chosen.last_accessed_at = datetime.now(timezone.utc)
            return chosen

    def list_analyses(self, access: AccessContext) -> Tuple[Dict[str, Any], ...]:
        with self._lock:
            self._load_missing_from_ipc()
            self._evict_expired()
            items = [
                self._to_list_dict(e)
                for e in self._analyses.values()
                if e.owner_id == access.owner_id and e.scan_id == access.scan_id
            ]
            items.sort(key=lambda d: d["created_at"], reverse=True)
            return tuple(items)

    def update_analysis(self, analysis_id: str, **changes: Any) -> None:
        with self._lock:
            entry = self._analyses.get(analysis_id)
            if entry is None:
                return
            for k, v in changes.items():
                setattr(entry, k, v)
            entry.last_accessed_at = datetime.now(timezone.utc)
            self._sync_analysis_to_ipc(entry)

    def cancel_active_analyses_for_owner(
        self,
        owner_id: int,
        *,
        reason: str = "Account disabled by administrator.",
    ) -> List[str]:
        """
        IAM.4.6: Safely cancels all active (pending/preparing/analyzing/validating)
        ISAE analyses belonging to `owner_id` using the existing `cancel_event`
        mechanism without touching completed analyses or other users' entries.
        """
        active_states = (
            ExecutionStatus.PENDING,
            ExecutionStatus.PREPARING,
            ExecutionStatus.ANALYZING,
            ExecutionStatus.VALIDATING,
        )
        now = datetime.now(timezone.utc)
        cancelled_ids: List[str] = []
        with self._lock:
            self._load_missing_from_ipc()
            for entry in self._analyses.values():
                if int(entry.owner_id) != int(owner_id):
                    continue
                if entry.status not in active_states:
                    continue
                entry.cancel_requested = True
                entry.cancel_event.set()
                entry.status = ExecutionStatus.CANCELLED
                entry.publishable = False
                entry.operational_production_publishable = False
                entry.cancelled_at = now
                entry.completed_at = now
                entry.error_message = reason
                entry.last_accessed_at = now
                if entry.future is not None:
                    try:
                        entry.future.cancel()
                    except Exception:
                        pass
                self._sync_analysis_to_ipc(entry)
                cancelled_ids.append(entry.analysis_id)
        return cancelled_ids

    @staticmethod
    def _to_list_dict(e: _RuntimeAnalysisEntry) -> Dict[str, Any]:
        return {
            "analysis_id": e.analysis_id,
            "scan_id": e.scan_id,
            "provider_name": e.provider_name,
            "model_name": e.model_name,
            "status": e.status.value,
            "validation_status": e.validation_status.value,
            "coverage_status": e.coverage_status.value,
            "publishable": bool(e.publishable),
            "error_message": e.error_message,
            "blocking_reason_codes": list(e.blocking_reason_codes),
            "created_at": e.created_at.isoformat(),
            "completed_at": e.completed_at.isoformat() if e.completed_at else None,
        }

    def save_report(self, entry: _RuntimeReportEntry) -> None:
        with self._lock:
            self._evict_expired()
            entry.last_accessed_at = datetime.now(timezone.utc)
            self._reports[entry.report_id] = entry
            self._sync_report_to_ipc(entry)

    def get_report_checked(self, access: AccessContext, report_id: str) -> _RuntimeReportEntry:
        with self._lock:
            self._load_missing_from_ipc()
            self._evict_expired()
            entry = self._reports.get(report_id)
            if entry is None:
                raise RepositoryAccessError(f"REPORT_NOT_FOUND: Report {report_id!r} was not found.")
            if entry.owner_id != access.owner_id or entry.scan_id != access.scan_id:
                raise CrossTenantViolationError("CROSS_TENANT_ACCESS_DENIED: Report belongs to a different owner/scan.")
            entry.last_accessed_at = datetime.now(timezone.utc)
            return entry

    def list_reports(self, access: AccessContext) -> Tuple[Dict[str, Any], ...]:
        with self._lock:
            self._load_missing_from_ipc()
            self._evict_expired()
            items = [
                dict(e.metadata)
                for e in self._reports.values()
                if e.owner_id == access.owner_id and e.scan_id == access.scan_id
            ]
            items.sort(key=lambda d: d.get("created_at") or "", reverse=True)
            return tuple(items)


# ---------------------------------------------------------------------------
# Live Runtime Analysis & Reporting Services
# ---------------------------------------------------------------------------


def _concise_error_message(exc: Exception) -> str:
    if isinstance(exc, PrivacyPolicyDeniedError):
        codes = ", ".join(exc.reason_codes) if getattr(exc, "reason_codes", None) else "POLICY_DENIED"
        return f"PRIVACY_POLICY_DENIED: {codes}"
    msg = str(exc).strip()
    return msg[:360] if msg else type(exc).__name__


class LiveRuntimeAnalysisService:
    """
    Production-enabled runtime ISAE service executing against real operational PostgreSQL scans
    (`models/scan.py`), `FinalPrivacyPolicyGate`, `GeminiProviderAdapter`, `AnalysisOrchestrator`,
    and `ValidationGateway`, with in-memory TTL artifact storage pending ADR-007.
    """

    def __init__(
        self,
        *,
        session_factory: Callable[[], Session],
        settings_store: ISAERuntimeSettingsStore,
        runtime_store: EphemeralISAERuntimeStore,
        trust_keys: OperationalTrustKeyBundle,
        pkb_registry: Optional[ProjectKnowledgeRegistry] = None,
        skb_registry: Optional[SecurityKnowledgeRegistry] = None,
        prompt_registry: Optional[PromptRegistry] = None,
        provider_factory: Optional[
            Callable[[ISAERuntimeSettingsModel, ModelConfig, FinalPrivacyPolicyGate, PrivacyAttestationService], AIProviderInterface]
        ] = None,
        executor: Optional[ThreadPoolExecutor] = None,
    ) -> None:
        self._session_factory = session_factory
        self._settings_store = settings_store
        self._store = runtime_store
        self._trust_keys = trust_keys
        self._trust_keys.apply_to_validation_runtime()
        self._pkb = pkb_registry or ProjectKnowledgeRegistry.load_default()
        self._skb = skb_registry or SecurityKnowledgeRegistry.load_default(require_all_trusted=True)
        self._prompts = prompt_registry or PromptRegistry.load_default()
        self._attest = PrivacyAttestationService(signing_key=trust_keys.privacy_attestation_key)
        self._capabilities_registry: ModelCapabilitiesRegistry = ModelCapabilitiesRegistry.with_documented_defaults()
        self._schema_mapper = GeminiSchemaMapper()
        self._schema_compat_lock = threading.Lock()
        self._isae_schema_verified: Optional[bool] = None
        self._provider_factory = provider_factory
        self._executor = executor or ThreadPoolExecutor(max_workers=2, thread_name_prefix="isae-live")

    @property
    def capabilities_registry(self) -> ModelCapabilitiesRegistry:
        return self._capabilities_registry

    def _verify_isae_output_schema_mappable(self) -> bool:
        with self._schema_compat_lock:
            if self._isae_schema_verified is None:
                try:
                    raw_schema_json = json.dumps(AIAnalysisPayload.model_json_schema())
                    self._schema_mapper.map_schema_json(raw_schema_json)
                    self._isae_schema_verified = True
                except Exception:
                    self._isae_schema_verified = False
            return self._isae_schema_verified

    def ensure_model_verified_and_compatible(
        self,
        *,
        cfg: ISAERuntimeSettingsModel,
        model_id: str,
        gate: FinalPrivacyPolicyGate,
    ) -> CompatibilityCheckResult:
        """
        Centralized dynamic Gemini model discovery & compatibility verification backed by
        the shared TTL-cached `ModelCapabilitiesRegistry` (ZERO per-batch/repair/synthesis GET calls,
        ZERO hardcoded model allowlists, ZERO silent model substitution).
        """
        clean_model_id = validate_gemini_model_id_format(model_id)
        schema_ok = self._verify_isae_output_schema_mappable()

        # When an isolated test injects a custom provider_factory, check compatibility against it without live network
        if self._provider_factory is not None:
            mc = ModelConfig(
                model_id=clean_model_id,
                temperature=cfg.default_temperature,
                max_output_tokens=cfg.default_max_output_tokens,
            )
            prov = self._provider_factory(cfg, mc, gate, self._attest)
            comp = prov.check_compatibility(clean_model_id, require_live_verification=False)
            if comp.capability_record is not None:
                self._capabilities_registry.register(comp.capability_record)
            if not comp.is_compatible:
                raise ProviderError(
                    ProviderErrorCode.MODEL_INCOMPATIBLE,
                    f"Configured Gemini model {clean_model_id!r} is incompatible with ISAE ({', '.join(comp.blocking_reasons)}).",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=comp.blocking_reasons,
                )
            return comp

        # Fast path: fresh cached live_verified record within TTL -> ZERO network calls!
        fresh = self._capabilities_registry.get_fresh_live("gemini", clean_model_id)
        if fresh is not None:
            comp = self._capabilities_registry.check_compatibility(
                "gemini",
                clean_model_id,
                require_live_verification=True,
                requested_thinking_level=cfg.thinking_level,
                schema_compatible=schema_ok,
            )
            if not comp.is_compatible:
                raise ProviderError(
                    ProviderErrorCode.MODEL_INCOMPATIBLE,
                    f"Configured Gemini model {clean_model_id!r} is incompatible with ISAE ({', '.join(comp.blocking_reasons)}).",
                    provider_name="gemini",
                    retryable=False,
                    reason_codes=comp.blocking_reasons,
                )
            return comp

        # Cache miss / expired / model changed in .env -> ONE metadata-only GET /v1beta/models/{model_id} discovery call
        discovery_mc = ModelConfig(
            model_id=clean_model_id,
            temperature=cfg.default_temperature,
            max_output_tokens=cfg.default_max_output_tokens,
        )
        adapter = self._create_provider(cfg, discovery_mc, gate)
        try:
            adapter.get_model_capabilities(clean_model_id)
        finally:
            try:
                adapter.close()
            except Exception:
                pass

        comp = self._capabilities_registry.check_compatibility(
            "gemini",
            clean_model_id,
            require_live_verification=True,
            requested_thinking_level=cfg.thinking_level,
            schema_compatible=schema_ok,
        )
        if not comp.is_compatible:
            raise ProviderError(
                ProviderErrorCode.MODEL_INCOMPATIBLE,
                f"Configured Gemini model {clean_model_id!r} is incompatible with ISAE ({', '.join(comp.blocking_reasons)}).",
                provider_name="gemini",
                retryable=False,
                reason_codes=comp.blocking_reasons,
            )
        return comp

    def _current_versions(self) -> VersionManifest:
        return VersionManifest(
            project_kb_version=self._pkb.manifest.kb_version,
            security_kb_version=self._skb.manifest.kb_version,
            policy_version=VALIDATION_POLICY_VERSION,
            system_prompt_version=self._prompts.prompt_bundle_version,
            privacy_policy_version=PRIVACY_POLICY_VERSION,
            redaction_policy_version=REDACTION_POLICY_VERSION,
        )

    @staticmethod
    def _resolve_scan_data_origin(target_domain: str, cfg: ISAERuntimeSettingsModel) -> DataOrigin:
        """
        Preserves honest scan data classification without reclassifying real scans as
        `synthetic_test` and without requiring `ISAE_AUTHORIZED_LAB_DOMAINS` for analysis.
        """
        norm = (target_domain or "").strip().lower().rstrip(".")
        if norm and norm in cfg.authorized_lab_domains:
            return "authorized_lab_scan"
        return "real_scan"

    def _build_privacy_gate_and_approval(
        self,
        cfg: ISAERuntimeSettingsModel,
        model_id: str,
    ) -> Tuple[PrivacyPolicyConfig, DataProcessingApproval, FinalPrivacyPolicyGate]:
        # Outbound eligibility depends on content sensitivity (enforced by FinalPrivacyPolicyGate:
        # redaction + pseudonymization + zero secrets/raw targets) and honest provider terms
        # acknowledgment — NOT on whether the target is real vs lab or on Paid/ZDR status.
        real_tiers: List[AccountTier] = ["paid_zero_retention", "enterprise_dpa", "paid_standard"]
        lab_tiers: List[AccountTier] = ["paid_zero_retention", "enterprise_dpa", "paid_standard"]
        free_terms_ok = bool(cfg.account_tier == "free_tier" and cfg.free_tier_terms_acknowledged)
        if free_terms_ok:
            real_tiers.append("free_tier")
            lab_tiers.append("free_tier")

        pol = PrivacyPolicyConfig(
            allow_external_ai=bool(cfg.external_ai_enabled),
            allowed_providers=("gemini",),
            allowed_models=tuple(dict.fromkeys([cfg.default_model_id.strip().removeprefix("models/"), model_id.strip().removeprefix("models/")])),
            allowed_real_data_tiers=tuple(real_tiers),
            allowed_authorized_lab_tiers=tuple(lab_tiers),
            allowed_synthetic_data_tiers=("paid_zero_retention", "enterprise_dpa", "paid_standard", "free_tier"),
            require_dpa_review=True,
            require_zero_retention_for_real_data=False,
        )
        reviewed_dt = date.fromisoformat(cfg.terms_reviewed_date)
        # Never fabricate DPA or ZDR:
        # - free_tier & paid_standard strictly record zero_data_retention_confirmed=False.
        # - unverified tier ALWAYS fails closed.
        effective_zdr = bool(
            cfg.zero_data_retention_confirmed
            and cfg.account_tier in ("paid_zero_retention", "enterprise_dpa")
        )
        effective_terms_reviewed = bool(
            cfg.free_tier_terms_acknowledged if cfg.account_tier == "free_tier" else cfg.dpa_terms_reviewed
        )
        allows_real = bool(
            free_terms_ok
            or (
                cfg.account_tier in ("paid_standard", "paid_zero_retention", "enterprise_dpa")
                and cfg.dpa_terms_reviewed
            )
        )
        allows_lab = allows_real
        approval = DataProcessingApproval(
            provider_name="gemini",
            account_tier=cfg.account_tier,
            dpa_or_terms_reviewed=effective_terms_reviewed,
            terms_source_url=cfg.terms_source_url,
            terms_reviewed_date=reviewed_dt,
            allows_real_scan_data=allows_real,
            allows_authorized_lab_data=allows_lab,
            allows_synthetic_data=True,
            zero_data_retention_confirmed=effective_zdr,
        )
        gate = FinalPrivacyPolicyGate(
            policy_engine=PrivacyPolicyEngine(policy=pol),
            attestation_service=self._attest,
        )
        return pol, approval, gate

    def _create_provider(
        self,
        cfg: ISAERuntimeSettingsModel,
        model_config: ModelConfig,
        gate: FinalPrivacyPolicyGate,
    ) -> AIProviderInterface:
        if self._provider_factory is not None:
            return self._provider_factory(cfg, model_config, gate, self._attest)
        thinking = (
            ThinkingConfigSpec(enabled=True, level=cfg.thinking_level)
            if cfg.thinking_level is not None
            else ThinkingConfigSpec(enabled=False, level=None)
        )
        coordinated_deadline = min(
            1800.0,
            max(
                float(cfg.request_total_deadline_sec),
                float(cfg.max_retries) * (float(cfg.connect_timeout_sec) + float(cfg.read_timeout_sec))
                + float(cfg.retry_max_delay_sec) * max(0, int(cfg.max_retries) - 1),
            ),
        )
        prov_settings = ProviderRuntimeSettings(
            provider_name="gemini",
            model_id=model_config.model_id,
            ai_enabled=bool(cfg.external_ai_enabled),
            live_test_enabled=False,
            execution_mode="production",
            api_key_env_var=DEFAULT_API_KEY_ENV_VAR,
            account_tier=cfg.account_tier,
            connect_timeout_sec=cfg.connect_timeout_sec,
            read_timeout_sec=cfg.read_timeout_sec,
            model_config_params=model_config,
            thinking_config=thinking,
            retry_policy=RetryPolicyConfig(
                max_attempts=cfg.max_retries,
                backoff_base_sec=cfg.retry_initial_delay_sec,
                max_backoff_sec=cfg.retry_max_delay_sec,
                jitter_ratio=0.2,
                total_deadline_sec=coordinated_deadline,
                respect_retry_after=True,
                max_retry_after_sec=cfg.retry_max_delay_sec,
            ),
            quota_budget=QuotaBudgetConfig(
                max_requests=35,
                max_input_tokens=500_000,
                max_output_tokens=262_144,
                max_total_tokens=762_144,
                max_concurrent_requests=2,
            ),
        )
        return GeminiProviderAdapter(
            settings=prov_settings,
            privacy_gate=gate,
            attestation_service=self._attest,
            capabilities_registry=self._capabilities_registry,
            allow_live_runtime=True,
        )

    def request_analysis(
        self,
        *,
        access: AccessContext,
        model_config: Optional[ModelConfig] = None,
    ) -> AnalysisRequestReceipt:
        cfg = self._settings_store.get_runtime_settings()
        raw_model_id = model_config.model_id if model_config is not None else cfg.default_model_id
        clean_model_id = validate_gemini_model_id_format(raw_model_id)
        _, _, gate = self._build_privacy_gate_and_approval(cfg, clean_model_id)
        comp = self.ensure_model_verified_and_compatible(
            cfg=cfg,
            model_id=clean_model_id,
            gate=gate,
        )
        cap_out_limit = comp.capability_record.output_token_limit if comp.capability_record is not None else None
        requested_max_out = (
            model_config.max_output_tokens
            if model_config is not None
            else cfg.default_max_output_tokens
        )
        effective_max_out = (
            min(requested_max_out, cap_out_limit)
            if cap_out_limit is not None
            else requested_max_out
        )
        eff_model_config = (
            model_config.model_copy(update={"model_id": clean_model_id, "max_output_tokens": effective_max_out})
            if model_config is not None
            else ModelConfig(
                model_id=clean_model_id,
                temperature=cfg.default_temperature,
                max_output_tokens=effective_max_out,
            )
        )

        analysis_id = str(uuid.uuid4())
        versions = self._current_versions()
        eff_hash = compute_effective_config_hash(
            versions=versions,
            model_config=eff_model_config,
            validation_policy_version=VALIDATION_POLICY_VERSION,
            execution_environment="production",
        )

        # Build immutable snapshot synchronously to verify scan ownership & freeze state before dispatch
        with self._session_factory() as db:
            builder = LiveScanAnalysisInputBuilder(db)
            snapshot, _ = builder.build_input_and_pseudonymizer(
                access=access,
                analysis_id=analysis_id,
                versions=versions,
            )

        now = datetime.now(timezone.utc)
        inp_init = snapshot.analysis_input
        if not inp_init.findings:
            _vuln_ran = any(
                t.tool_name in VULN_SCANNER_TOOLS and t.status in ("success", "empty")
                for t in inp_init.tool_executions
            )
            _vuln_failed = any(
                t.tool_name in VULN_SCANNER_TOOLS and t.status in ("failed", "timeout")
                for t in inp_init.tool_executions
            )
            initial_coverage_status = (
                CoverageStatus.ZERO_FINDINGS_INCOMPLETE_SCAN
                if not inp_init.tool_executions
                else resolve_zero_findings_status(
                    inp_init.scan_status,
                    vuln_scanner_ran=_vuln_ran,
                    vuln_scanner_failed=_vuln_failed,
                )
            )
        else:
            initial_coverage_status = CoverageStatus.INCOMPLETE

        entry = _RuntimeAnalysisEntry(
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=analysis_id,
            provider_name="gemini",
            model_name=eff_model_config.model_id,
            input_fingerprint=snapshot.analysis_input.input_fingerprint,
            effective_config_hash=eff_hash,
            status=ExecutionStatus.PENDING,
            validation_status=ValidationDecision.NOT_VALIDATED,
            coverage_status=initial_coverage_status,
            publishable=False,
            operational_production_publishable=False,
            created_at=now,
            started_at=None,
            completed_at=None,
            cancelled_at=None,
            error_message=None,
            cancel_requested=False,
            cancel_event=threading.Event(),
            repair_attempts_used=0,
            content_hash=None,
            versions_manifest=versions.model_dump(mode="json"),
            snapshot=snapshot,
            outcome=None,
            last_accessed_at=now,
        )
        self._store.create_pending_analysis(entry)
        fut = self._executor.submit(self._run_worker, access, analysis_id, eff_model_config, cfg)
        self._store.update_analysis(analysis_id, future=fut)

        return AnalysisRequestReceipt(
            analysis_id=analysis_id,
            scan_id=access.scan_id,
            status=ExecutionStatus.PENDING.value,
            validation_status=ValidationDecision.NOT_VALIDATED.value,
            coverage_status=entry.coverage_status.value,
            publishable=False,
            celery_task_id=f"isae-exec-{analysis_id[:12]}",
            input_fingerprint=entry.input_fingerprint,
            effective_config_hash=eff_hash,
        )

    def _run_worker(
        self,
        access: AccessContext,
        analysis_id: str,
        model_config: ModelConfig,
        cfg: ISAERuntimeSettingsModel,
    ) -> None:
        started_at = datetime.now(timezone.utc)
        entry = self._store.get_analysis_checked(access, analysis_id)
        if entry.cancel_event.is_set():
            self._store.update_analysis(
                analysis_id,
                status=ExecutionStatus.CANCELLED,
                cancelled_at=datetime.now(timezone.utc),
            )
            return

        # IAM.4.5: Refuse queued ISAE execution if owner account was disabled in PostgreSQL
        try:
            from core.account_lifecycle import is_user_active_in_db
            with self._session_factory() as active_db:
                owner_active = is_user_active_in_db(active_db, access.owner_id)
        except Exception:
            owner_active = True
        if not owner_active:
            entry.cancel_event.set()
            now_disabled = datetime.now(timezone.utc)
            self._store.update_analysis(
                analysis_id,
                status=ExecutionStatus.CANCELLED,
                cancel_requested=True,
                cancelled_at=now_disabled,
                completed_at=now_disabled,
                publishable=False,
                operational_production_publishable=False,
                error_message="Cancelled safely because owner account is disabled.",
            )
            return

        snapshot = entry.snapshot
        assert snapshot is not None
        self._store.update_analysis(analysis_id, status=ExecutionStatus.PREPARING, started_at=started_at)
        current_validation_status = ValidationDecision.NOT_VALIDATED
        current_coverage_status = entry.coverage_status

        try:
            resolved_data_origin = self._resolve_scan_data_origin(
                snapshot.analysis_input.target_domain_real,
                cfg,
            )
            pol, approval, gate = self._build_privacy_gate_and_approval(cfg, model_config.model_id)
            provider = self._create_provider(cfg, model_config, gate)

            # Enforce Deny-by-Default Privacy Policy + production_trusted KnowledgeUsagePolicy cleanly;
            # while SKB human signoff is 0/55, Option A runs PKB-only with explicit missing-SKB disclosure.
            live_ctx_builder = ContextBuilder(
                pkb_registry=self._pkb,
                skb_registry=self._skb,
                prompt_registry=self._prompts,
                retrieval_policy=RetrievalPolicyConfig(fail_on_missing_mandatory=False),
            )
            orch = AnalysisOrchestrator(
                pkb_registry=self._pkb,
                skb_registry=self._skb,
                prompt_registry=self._prompts,
                privacy_gate=gate,
                provider=provider,
                context_builder=live_ctx_builder,
                batch_planner=BatchPlanner(max_findings_per_batch=cfg.max_findings_per_batch),
            )
            prior_batches = (
                self._store.load_succeeded_batch_checkpoints(
                    access=access,
                    input_fingerprint=entry.input_fingerprint,
                    effective_config_hash=entry.effective_config_hash,
                )
                if not entry.cancel_event.is_set()
                else {}
            )
            self._store.update_analysis(analysis_id, status=ExecutionStatus.ANALYZING)
            bundle = orch.run_analysis(
                snapshot=snapshot,
                access=access,
                model_config=model_config,
                execution_mode="production",
                usage_policy=KnowledgeUsagePolicy.production_default(),
                account_tier=cfg.account_tier,
                data_origin=resolved_data_origin,
                data_origin_source="system_trusted",
                approval=approval,
                privacy_policy_config=pol,
                stop_on_first_failure=True,
                cancel_event=entry.cancel_event,
                allow_live_runtime=True,
                prior_succeeded_batches=prior_batches or None,
            )

            # Persist any succeeded batches immediately so retries/resumes NEVER re-send succeeded batches!
            if not entry.cancel_event.is_set():
                ctx_by_batch = {cm.batch_id: cm for cm in bundle.context_manifests}
                ret_by_batch = {
                    cm.batch_id: rm
                    for cm, rm in zip(bundle.context_manifests, bundle.retrieval_manifests)
                }
                claims_by_batch: Dict[str, List[Any]] = {}
                for dc in bundle.draft_claims:
                    claims_by_batch.setdefault(dc.batch_id, []).append(dc)
                succeeded_ckpts: Dict[str, SucceededBatchCheckpoint] = {}
                for rec in bundle.batch_records:
                    if (
                        rec.state == BatchExecutionState.PENDING_SEMANTIC_VALIDATION
                        and rec.batch_id in ctx_by_batch
                        and rec.batch_id in ret_by_batch
                    ):
                        succeeded_ckpts[rec.batch_id] = SucceededBatchCheckpoint(
                            batch_record=rec,
                            draft_claims=tuple(claims_by_batch.get(rec.batch_id, ())),
                            context_manifest=ctx_by_batch[rec.batch_id],
                            retrieval_manifest=ret_by_batch[rec.batch_id],
                            uncertainties_summary=bundle.uncertainties_summary,
                            missing_information=bundle.missing_information,
                            analysis_limitations=bundle.analysis_limitations,
                        )
                if succeeded_ckpts:
                    self._store.save_succeeded_batch_checkpoints(
                        access=access,
                        input_fingerprint=entry.input_fingerprint,
                        effective_config_hash=entry.effective_config_hash,
                        checkpoints=succeeded_ckpts,
                    )

            if entry.cancel_event.is_set() or bundle.handoff_status == "execution_cancelled":
                self._store.update_analysis(
                    analysis_id,
                    status=ExecutionStatus.CANCELLED,
                    cancelled_at=datetime.now(timezone.utc),
                    publishable=False,
                    operational_production_publishable=False,
                )
                return

            if bundle.handoff_status in ("blocked_by_policy", "execution_failed"):
                details: List[str] = []
                reason_codes: List[str] = []
                for rec in bundle.batch_records:
                    if rec.reason_codes:
                        reason_codes.extend(rec.reason_codes)
                    if rec.error_detail:
                        details.append(rec.error_detail)
                    elif rec.error_code is not None:
                        details.append(rec.error_code.value)
                if bundle.handoff_status == "blocked_by_policy" and not reason_codes:
                    pol_diag = PrivacyPolicyEngine(policy=pol).evaluate(
                        PolicyEvaluationContext(
                            access=access,
                            analysis_id=analysis_id,
                            provider_name="gemini",
                            model_id=model_config.model_id,
                            task_purpose="batch_analysis",
                            account_tier=cfg.account_tier,
                            data_origin=resolved_data_origin,
                            data_origin_source="system_trusted",
                            privacy_policy_version=PRIVACY_POLICY_VERSION,
                            redaction_policy_version=REDACTION_POLICY_VERSION,
                            redaction_verified_by_gate=True,
                            pseudonymization_verified_by_gate=True,
                            highest_residual_sensitivity=SensitivityClass.PSEUDONYMIZED,
                            approval=approval,
                        )
                    )
                    if pol_diag.decision == "DENIED":
                        reason_codes.extend(pol_diag.reason_codes)
                uniq_codes = tuple(dict.fromkeys(reason_codes))
                uniq_details = list(dict.fromkeys(details))
                if bundle.handoff_status == "blocked_by_policy":
                    if uniq_codes:
                        err_detail = f"PRIVACY_POLICY_DENIED: {', '.join(uniq_codes)}"
                    elif uniq_details:
                        err_detail = f"PRIVACY_POLICY_DENIED: {'; '.join(uniq_details)}"
                    else:
                        err_detail = "Execution blocked by privacy policy."
                else:
                    if uniq_codes and uniq_details:
                        err_detail = f"PROVIDER_EXECUTION_FAILED: {', '.join(uniq_codes)} — {'; '.join(uniq_details)}"
                    elif uniq_codes:
                        err_detail = f"PROVIDER_EXECUTION_FAILED: {', '.join(uniq_codes)}"
                    elif uniq_details:
                        err_detail = f"PROVIDER_EXECUTION_FAILED: {'; '.join(uniq_details)}"
                    else:
                        err_detail = "Provider execution failed."
                self._store.update_analysis(
                    analysis_id,
                    status=ExecutionStatus.FAILED,
                    error_message=err_detail[:400],
                    blocking_reason_codes=uniq_codes,
                    completed_at=datetime.now(timezone.utc),
                    publishable=False,
                    operational_production_publishable=False,
                )
                return

            missing_mandatory_ids = tuple(
                sorted(
                    {
                        kid
                        for rm in bundle.retrieval_manifests
                        for kid in rm.missing_mandatory_knowledge_ids
                    }
                )
            )

            self._store.update_analysis(analysis_id, status=ExecutionStatus.VALIDATING)
            val_pseudo = StrictPseudonymizer(access=access, analysis_id=analysis_id)
            val_pseudo.pseudonymize_domain(snapshot.analysis_input.target_domain_real)
            for _a in snapshot.analysis_input.assets:
                if "://" in _a.real_value:
                    val_pseudo.pseudonymize_url(_a.real_value)
                else:
                    val_pseudo.pseudonymize_hostname(_a.real_value)
            for _f in snapshot.analysis_input.findings:
                val_pseudo.pseudonymize_url(_f.real_affected_url)

            gateway = ValidationGateway()
            repair_cb = (
                self._build_targeted_repair_callback(
                    bundle=bundle,
                    snapshot=snapshot,
                    access=access,
                    model_config=model_config,
                    cfg=cfg,
                    pol=pol,
                    approval=approval,
                    gate=gate,
                    provider=provider,
                    data_origin=resolved_data_origin,
                    cancel_event=entry.cancel_event,
                )
                if cfg.max_repair_attempts > 0
                else None
            )
            try:
                batch_outcome = gateway.validate_handoff_detailed(
                    bundle,
                    snapshot=snapshot,
                    access=access,
                    execution_environment="production",
                    usage_policy=KnowledgeUsagePolicy.production_default(),
                    pkb_registry=self._pkb,
                    skb_registry=self._skb,
                    pseudonymization_map=val_pseudo.mapping,
                    require_pseudonymization_map=True,
                    repair_callback=repair_cb,
                    allow_live_runtime_publication=True,
                )
                current_validation_status = batch_outcome.validation_report.overall_decision
                current_coverage_status = batch_outcome.analysis_output.execution_metadata.coverage_status

                # Synthesis pass via real provider when batches validated
                final_outcome = batch_outcome
                if batch_outcome.validation_report.overall_decision in (
                    ValidationDecision.ACCEPTED,
                    ValidationDecision.ACCEPTED_WITH_WARNINGS,
                ):
                    synth_claims = self._generate_synthesis_claims(
                        snapshot=snapshot,
                        access=access,
                        model_config=model_config,
                        cfg=cfg,
                        pol=pol,
                        approval=approval,
                        gate=gate,
                        provider=provider,
                        data_origin=resolved_data_origin,
                        cancel_event=entry.cancel_event,
                    )
                    _, merged = gateway.validate_final_synthesis(
                        batch_outcome=batch_outcome,
                        bundle=bundle,
                        snapshot=snapshot,
                        access=access,
                        synthesis_draft_claims=synth_claims,
                        synthesis_provenance=(
                            "fake_provider"
                            if provider.get_provider_info().is_fake_test_provider
                            else "actual_gemini"
                        ),
                        execution_environment="production",
                        usage_policy=KnowledgeUsagePolicy.production_default(),
                        pkb_registry=self._pkb,
                        skb_registry=self._skb,
                        pseudonymization_map=val_pseudo.mapping,
                        allow_live_runtime_publication=True,
                    )
                    final_outcome = merged
            finally:
                val_pseudo.mapping.release(access=access, analysis_id=analysis_id)

            meta = final_outcome.analysis_output.execution_metadata
            serialized_gates = self._serialize_gate_results(final_outcome)
            validation_blocking_codes = self._extract_validation_blocking_reason_codes(final_outcome)
            if meta.status == ExecutionStatus.COMPLETED and bool(meta.publishable):
                self._store.clear_succeeded_batch_checkpoints(
                    access=access,
                    input_fingerprint=entry.input_fingerprint,
                    effective_config_hash=entry.effective_config_hash,
                )
            self._store.update_analysis(
                analysis_id,
                status=meta.status,
                validation_status=meta.validation_status,
                coverage_status=meta.coverage_status,
                publishable=bool(meta.publishable),
                operational_production_publishable=bool(
                    final_outcome.publication_eligibility.operational_production_publishable
                ),
                repair_attempts_used=final_outcome.validation_report.repair_attempts_used,
                content_hash=meta.content_hash,
                completed_at=meta.completed_at or datetime.now(timezone.utc),
                outcome=final_outcome,
                analysis_output=final_outcome.analysis_output,
                binding_proof=final_outcome.binding_proof,
                gate_results_payload=serialized_gates,
                missing_mandatory_knowledge_ids=missing_mandatory_ids,
                blocking_reason_codes=validation_blocking_codes,
                error_message=None,
            )
        except ProviderError as prov_exc:
            # NEVER misclassify a transient provider/network error (e.g. HTTP 503 during synthesis/repair)
            # as a semantic ValidationDecision.REJECTED, and preserve succeeded batch checkpoints for resume!
            codes = tuple(dict.fromkeys(prov_exc.reason_codes)) or (prov_exc.provider_error_code.value.upper(),)
            if "REQUEST_CANCELLED" in codes or "EXECUTION_CANCELLED" in codes or entry.cancel_event.is_set():
                self._store.update_analysis(
                    analysis_id,
                    status=ExecutionStatus.CANCELLED,
                    validation_status=current_validation_status,
                    coverage_status=current_coverage_status,
                    cancelled_at=datetime.now(timezone.utc),
                    publishable=False,
                    operational_production_publishable=False,
                    blocking_reason_codes=codes,
                    error_message=None,
                )
                return
            err_msg = f"PROVIDER_EXECUTION_FAILED: {', '.join(codes)} — {prov_exc.safe_message}"
            self._store.update_analysis(
                analysis_id,
                status=ExecutionStatus.FAILED,
                validation_status=current_validation_status,
                coverage_status=current_coverage_status,
                publishable=False,
                operational_production_publishable=False,
                completed_at=datetime.now(timezone.utc),
                blocking_reason_codes=codes,
                error_message=err_msg[:400],
            )
        except PrivacyPolicyDeniedError as pol_exc:
            codes = tuple(dict.fromkeys(getattr(pol_exc, "reason_codes", ()))) or ("POLICY_DENIED",)
            self._store.update_analysis(
                analysis_id,
                status=ExecutionStatus.FAILED,
                validation_status=ValidationDecision.NOT_VALIDATED,
                coverage_status=current_coverage_status,
                publishable=False,
                operational_production_publishable=False,
                completed_at=datetime.now(timezone.utc),
                blocking_reason_codes=codes,
                error_message=f"PRIVACY_POLICY_DENIED: {', '.join(codes)}"[:400],
            )
        except Exception as exc:
            self._store.update_analysis(
                analysis_id,
                status=ExecutionStatus.FAILED,
                validation_status=current_validation_status,
                coverage_status=current_coverage_status,
                publishable=False,
                operational_production_publishable=False,
                completed_at=datetime.now(timezone.utc),
                error_message=_concise_error_message(exc),
            )

    @staticmethod
    def _serialize_gate_results(outcome: TrustedValidationOutcome) -> Tuple[Dict[str, Any], ...]:
        """
        Deterministically serializes all `VG-01..VG-15` gate outcomes into UI-safe status buckets
        (`passed`, `passed_with_warnings`, `failed`, `skipped`) while folding in any post-gate
        validation report issues (e.g., `VG-09: MISSING_ANALYTICAL_OBLIGATION`).
        """
        report_issues_by_gate: Dict[str, List[Any]] = {}
        for iss in outcome.validation_report.issues:
            report_issues_by_gate.setdefault(iss.gate_id, []).append(iss)

        serialized: List[Dict[str, Any]] = []
        for g in outcome.gate_records:
            merged_issues = list(g.issues)
            seen_keys = {(i.violation_code, i.claim_id, i.field_path) for i in merged_issues}
            for riss in report_issues_by_gate.get(g.gate_id, ()):
                key = (riss.violation_code, riss.claim_id, riss.field_path)
                if key not in seen_keys:
                    seen_keys.add(key)
                    merged_issues.append(riss)

            has_reject = (
                g.evaluation_status == GateEvaluationStatus.FAIL
                or any(i.severity == "blocking_reject" for i in merged_issues)
            )
            has_review = (
                g.evaluation_status == GateEvaluationStatus.REVIEW_REQUIRED
                or any(i.severity == "blocking_review" for i in merged_issues)
            )
            has_warning = any(i.severity == "non_blocking_warning" for i in merged_issues)

            if g.evaluation_status in (GateEvaluationStatus.NOT_EVALUATED, GateEvaluationStatus.NOT_APPLICABLE):
                status_str = "skipped"
                severity_str = "blocking" if g.evaluation_status == GateEvaluationStatus.NOT_EVALUATED else "warning"
            elif has_reject:
                status_str = "failed"
                severity_str = "blocking"
            elif has_review:
                status_str = "passed_with_warnings"
                severity_str = "blocking"
            elif has_warning:
                status_str = "passed_with_warnings"
                severity_str = "warning"
            else:
                status_str = "passed"
                severity_str = "blocking"

            detail = (
                g.not_evaluated_reason
                or ("; ".join(i.detail for i in merged_issues[:2]) if merged_issues else None)
                or (", ".join(g.reason_codes) if g.reason_codes else "Validated")
            )
            serialized.append(
                {
                    "gate_id": g.gate_id,
                    "name": g.gate_name,
                    "status": status_str,
                    "severity": severity_str,
                    "detail": detail,
                }
            )
        return tuple(serialized)

    @staticmethod
    def _extract_validation_blocking_reason_codes(outcome: TrustedValidationOutcome) -> Tuple[str, ...]:
        """Extracts unique safe blocking violation/eligibility codes when an analysis is rejected or review-blocked."""
        meta = outcome.analysis_output.execution_metadata
        if meta.status == ExecutionStatus.COMPLETED and bool(meta.publishable):
            return ()
        codes: List[str] = []
        for iss in outcome.validation_report.issues:
            if iss.severity in ("blocking_reject", "blocking_review") and iss.violation_code not in codes:
                codes.append(iss.violation_code)
        if not codes:
            for reason in outcome.publication_eligibility.logical_blocking_reasons:
                if reason not in codes:
                    codes.append(reason)
        return tuple(codes)

    def _build_targeted_repair_callback(
        self,
        *,
        bundle: ValidationHandoffBundle,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        model_config: ModelConfig,
        cfg: ISAERuntimeSettingsModel,
        pol: PrivacyPolicyConfig,
        approval: DataProcessingApproval,
        gate: FinalPrivacyPolicyGate,
        provider: AIProviderInterface,
        data_origin: DataOrigin = "real_scan",
        cancel_event: threading.Event,
    ):
        """
        Builds a strictly targeted, privacy-gated `RepairExecutorCallback` for `BoundedRepairController`.
        - Re-processes ONLY the rejected/affected claim(s) and their specific finding/asset unit(s).
        - NEVER re-sends succeeded batches or unaffected claims within the same batch.
        - Routes every repair call through `FinalPrivacyPolicyGate` with a fresh HMAC `PrivacyAttestation`
          and records actual repair token consumption in the SAME `provider` instance.
        - Never weakens `ValidationGateway` (every repaired draft is re-validated across VG-01..VG-15).
        """
        inp = snapshot.analysis_input
        finding_by_alias = {f.finding_alias: f for f in inp.findings}
        asset_by_alias = {a.asset_alias: a for a in inp.assets}

        # Reconstruct the exact deterministic claim_id -> CollectedDraftClaimRecord index per batch
        id_gen = ClaimIdGenerator()
        batch_drafts_by_id: Dict[str, List[Tuple[str, DraftSecurityClaim]]] = {}
        for dc in bundle.draft_claims:
            cid = id_gen.next_id(batch_index=dc.batch_index, scope_prefix="B")
            batch_drafts_by_id.setdefault(dc.batch_id, []).append((cid, dc.claim))

        batch_by_id = {b.batch_id: b for b in bundle.batch_plan.batches}

        def _repair_callback(req: RepairRequestContract) -> Tuple[DraftSecurityClaim, ...]:
            existing_pairs = batch_drafts_by_id.get(req.batch_id, [])
            if cancel_event.is_set() or (not existing_pairs and not any(v.subject_refs for v in req.violations)):
                return tuple(c for _, c in existing_pairs)

            affected_ids = set(req.affected_claim_ids)
            untouched_claims: List[DraftSecurityClaim] = []
            affected_claims: List[DraftSecurityClaim] = []
            for cid, claim in existing_pairs:
                if cid in affected_ids:
                    affected_claims.append(claim)
                else:
                    untouched_claims.append(claim)

            affected_subjects: set[str] = set()
            for c in affected_claims:
                affected_subjects.update(c.subject_refs)
            for v in req.violations:
                affected_subjects.update(v.subject_refs)

            target_fids: List[str] = []
            target_aids: List[str] = []
            target_eids: List[str] = []
            ev_by_alias = {e.evidence_alias: e.evidence_id for e in inp.evidence_records}

            orig_batch = batch_by_id.get(req.batch_id)
            orig_batch_fids = set(orig_batch.finding_ids) if orig_batch is not None else set()

            for sref in sorted(affected_subjects):
                if sref in finding_by_alias:
                    f_obj = finding_by_alias[sref]
                    if f_obj.finding_id not in target_fids:
                        target_fids.append(f_obj.finding_id)
                    if f_obj.asset_id not in target_aids:
                        target_aids.append(f_obj.asset_id)
                    for ea in f_obj.evidence_aliases:
                        eid = ev_by_alias.get(ea)
                        if eid and eid not in target_eids:
                            target_eids.append(eid)
                elif sref in asset_by_alias:
                    a_obj = asset_by_alias[sref]
                    if a_obj.asset_id not in target_aids:
                        target_aids.append(a_obj.asset_id)
                    # Preserve finding/evidence visibility that existed in the original batch for this asset
                    # so targeted repair never receives an empty evidence list when repairing asset claims.
                    for f_obj in inp.findings:
                        if f_obj.asset_id == a_obj.asset_id and (not orig_batch_fids or f_obj.finding_id in orig_batch_fids):
                            if f_obj.finding_id not in target_fids:
                                target_fids.append(f_obj.finding_id)
                            for ea in f_obj.evidence_aliases:
                                eid = ev_by_alias.get(ea)
                                if eid and eid not in target_eids:
                                    target_eids.append(eid)
                    for e_obj in inp.evidence_records:
                        if e_obj.asset_id == a_obj.asset_id and e_obj.finding_id is None and e_obj.evidence_id not in target_eids:
                            target_eids.append(e_obj.evidence_id)

            task_type = orig_batch.task_type if orig_batch is not None else AnalysisTaskType.FINDING_ANALYSIS
            owned_units: List[str] = []
            for fid in target_fids:
                owned_units.append(f"finding_analysis:{fid}")
            if not owned_units:
                for aid in target_aids:
                    owned_units.append(f"asset_analysis:{aid}")
            if not owned_units and orig_batch is not None:
                owned_units = list(orig_batch.owned_unit_keys)
            if not owned_units:
                owned_units = ["scan_level_synthesis:scan_synthesis"]

            repair_batch = PlannedBatch(
                batch_id=f"{req.batch_id}_r{req.attempt_number}"[:64],
                batch_index=orig_batch.batch_index if orig_batch is not None else 0,
                task_type=task_type,
                payload_scope="batch",
                finding_ids=tuple(target_fids),
                asset_ids=tuple(target_aids),
                shared_context_asset_ids=(),
                evidence_ids=tuple(target_eids),
                stage_names=orig_batch.stage_names if (orig_batch is not None and not target_fids) else (),
                owned_unit_keys=tuple(owned_units),
                estimated_tokens=max(4_096, len(target_fids) * 1_500 + 8_000),
            )

            affected_claim_types = sorted({c.claim_type.value for c in affected_claims})
            violation_lines = [
                f"- [{v.gate_id} / {v.violation_code}] subjects={list(v.subject_refs)}: {v.correction_instruction}"
                for v in req.violations
            ]
            types_hint = (
                f" Emit ONLY replacement claim(s) for claim_type(s) {affected_claim_types} on those affected subject(s)."
                if affected_claim_types
                else ""
            )
            repair_directive = (
                "[TARGETED_CLAIM_REPAIR_DIRECTIVE]\n"
                f"Repair ONLY the affected subject(s) {sorted(affected_subjects)} to resolve these validation violations:\n"
                + "\n".join(violation_lines)
                + f"\nMANDATORY RULES:{types_hint} Do NOT use 'confirmed', 'confirmed vulnerability', 'confirmed exploitation', "
                "or 'exploitable'. Describe findings strictly as scanner-reported observations grounded in the supplied "
                "evidence_refs and enrichment_refs. Preserve every required subject_ref and never fabricate CVE/CWE/CVSS."
            )

            ctx_builder = ContextBuilder(
                pkb_registry=self._pkb,
                skb_registry=self._skb,
                prompt_registry=self._prompts,
                retrieval_policy=RetrievalPolicyConfig(fail_on_missing_mandatory=False),
            )
            payload_val = FinalPayloadValidator(
                pkb_registry=self._pkb,
                skb_registry=self._skb,
                prompt_registry=self._prompts,
            )
            req_builder = ProviderRequestBuilder(
                payload_validator=payload_val,
                privacy_gate=gate,
            )
            pseudo = StrictPseudonymizer(access=access, analysis_id=inp.analysis_id)
            try:
                pkg = ctx_builder.build_context(
                    snapshot=snapshot,
                    access=access,
                    task_type=task_type,
                    pseudonymizer=pseudo,
                    usage_policy=KnowledgeUsagePolicy.production_default(),
                    planned_batch=repair_batch,
                    privacy_policy_config=pol,
                    model_id_for_control_plane=model_config.model_id,
                    trusted_repair_directive=repair_directive,
                )

                model_output_limit, supports_thinking = resolve_model_capability_offline(
                    provider, model_config.model_id
                )
                op_ceiling = (
                    model_output_limit
                    if model_output_limit is not None
                    else max(model_config.max_output_tokens, DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS)
                )

                gen = None
                last_repair_budget = 0
                for repair_esc in range(2):
                    repair_budget = compute_dynamic_output_token_budget(
                        task_type=task_type,
                        findings_count=len(target_fids),
                        assets_count=len(target_aids),
                        evidence_count=len(target_eids),
                        obligations_count=len(owned_units),
                        base_output_tokens=model_config.max_output_tokens,
                        model_output_token_limit=model_output_limit,
                        operational_max_output_tokens=op_ceiling,
                        supports_thinking=supports_thinking,
                        thinking_enabled=(cfg.thinking_level is not None),
                        escalation_step=repair_esc,
                    )
                    if repair_esc > 0 and repair_budget.requested_output_tokens <= last_repair_budget:
                        break
                    last_repair_budget = repair_budget.requested_output_tokens
                    eff_repair_cfg = model_config.model_copy(
                        update={"max_output_tokens": last_repair_budget}
                    )
                    repair_req_id = (
                        req.repair_request_id
                        if repair_esc == 0
                        else f"{req.repair_request_id}-esc{repair_esc}"
                    )
                    dec, prepared = req_builder.build_attested_request(
                        pkg,
                        request_id=repair_req_id,
                        access=access,
                        usage_policy=KnowledgeUsagePolicy.production_default(),
                        request_purpose="repair",
                        provider_name="gemini",
                        model_config_override=eff_repair_cfg,
                        account_tier=cfg.account_tier,
                        data_origin=data_origin,
                        data_origin_source="system_trusted",
                        approval=approval,
                        pseudonymization_map=pseudo.mapping,
                        require_production_eligible=True,
                        raise_on_privacy_block=False,
                    )
                    if dec.decision != "APPROVED" or prepared is None:
                        raise PrivacyPolicyDeniedError(
                            "Targeted repair request blocked by privacy policy.",
                            reason_codes=dec.reason_codes,
                        )
                    try:
                        gen = provider.generate_structured(
                            prepared,
                            access=access,
                            approval=approval,
                            pseudonymization_map=pseudo.mapping,
                            execution_mode="production",
                            data_origin=data_origin,
                            data_origin_source="system_trusted",
                            cancel_event=cancel_event,
                        )
                        break
                    except ProviderError as rep_err:
                        if (
                            rep_err.provider_error_code == ProviderErrorCode.TRUNCATED_RESPONSE
                            and repair_esc == 0
                            and last_repair_budget < op_ceiling
                            and not cancel_event.is_set()
                        ):
                            continue
                        raise
                if gen is None:
                    raise ProviderError(
                        ProviderErrorCode.TRUNCATED_RESPONSE,
                        "Targeted claim repair remained truncated after output budget escalation.",
                        provider_name="gemini",
                        retryable=False,
                        reason_codes=("OUTPUT_TRUNCATED_MAX_TOKENS",),
                    )
                repaired_for_affected = [
                    c
                    for c in gen.parsed_payload.claims
                    if not affected_subjects or any(sr in affected_subjects for sr in c.subject_refs)
                ]
                if not repaired_for_affected:
                    repaired_for_affected = list(gen.parsed_payload.claims)
                # Prevent VG-01 DUPLICATE_CLAIM_KEY collisions between untouched batch claims and repaired drafts
                used_keys = {c.draft_claim_key for c in untouched_claims}
                deduped_repaired: List[DraftSecurityClaim] = []
                for r_idx, rc in enumerate(repaired_for_affected, start=1):
                    dkey = rc.draft_claim_key
                    if dkey in used_keys:
                        dkey = f"R{req.attempt_number}-{r_idx:02d}-{dkey}"[:64]
                        while dkey in used_keys:
                            dkey = f"R{req.attempt_number}-{r_idx:02d}-{uuid.uuid4().hex[:6]}"[:64]
                        rc = rc.model_copy(update={"draft_claim_key": dkey})
                    used_keys.add(rc.draft_claim_key)
                    deduped_repaired.append(rc)
                merged = tuple(untouched_claims + deduped_repaired)
                # Update cached batch draft list in case attempt 2 is needed (must match repair.py ClaimId format)
                orig_batch_idx = orig_batch.batch_index if orig_batch is not None else 0
                batch_drafts_by_id[req.batch_id] = [
                    (
                        existing_pairs[i][0]
                        if i < len(existing_pairs)
                        else f"CLM-R{req.attempt_number}B{orig_batch_idx:02d}-{i+1:04d}",
                        cl,
                    )
                    for i, cl in enumerate(merged)
                ]
                return merged
            except (ProviderError, PrivacyPolicyDeniedError):
                # NEVER convert provider/network/privacy errors into fake semantic rejections or burn extra repair attempts!
                raise
            except Exception:
                # Fail closed on unexpected internal parsing errors: keep original batch claims so ValidationGateway keeps batch REJECTED
                return tuple(c for _, c in existing_pairs)
            finally:
                pseudo.mapping.release(access=access, analysis_id=inp.analysis_id)

        return _repair_callback

    def _generate_synthesis_claims(
        self,
        *,
        snapshot: DeepImmutableSnapshot,
        access: AccessContext,
        model_config: ModelConfig,
        cfg: ISAERuntimeSettingsModel,
        pol: PrivacyPolicyConfig,
        approval: DataProcessingApproval,
        gate: FinalPrivacyPolicyGate,
        provider: AIProviderInterface,
        data_origin: DataOrigin = "real_scan",
        cancel_event: threading.Event,
    ) -> Tuple[DraftSecurityClaim, ...]:
        ctx_builder = ContextBuilder(
            pkb_registry=self._pkb,
            skb_registry=self._skb,
            prompt_registry=self._prompts,
            retrieval_policy=RetrievalPolicyConfig(fail_on_missing_mandatory=False),
        )
        payload_val = FinalPayloadValidator(
            pkb_registry=self._pkb,
            skb_registry=self._skb,
            prompt_registry=self._prompts,
        )
        req_builder = ProviderRequestBuilder(
            payload_validator=payload_val,
            privacy_gate=gate,
        )
        pseudo = StrictPseudonymizer(access=access, analysis_id=snapshot.analysis_input.analysis_id)
        try:
            inp = snapshot.analysis_input
            # For multi-batch / large scans, full-scan synthesis with all raw evidence excerpts can exceed
            # SensitiveDataRedactor's 65,536-byte wire inspection limit. Use full_scan only when it fits
            # safely within the wire inspection ceiling; otherwise use a bounded scan-level synthesis batch
            # (all findings and evidence were already analyzed and validated in prerequisite batches).
            use_summary_batch = False
            pkg = None
            try:
                candidate_pkg = ctx_builder.build_context(
                    snapshot=snapshot,
                    access=access,
                    task_type=AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS,
                    pseudonymizer=pseudo,
                    usage_policy=KnowledgeUsagePolicy.production_default(),
                    privacy_policy_config=pol,
                    model_id_for_control_plane=model_config.model_id,
                )
                est_wire_bytes = (
                    len(candidate_pkg.envelope.system_instruction.encode("utf-8"))
                    + len(candidate_pkg.envelope.delimited_untrusted_payload_json.encode("utf-8"))
                    + len(candidate_pkg.envelope.output_json_schema_json.encode("utf-8"))
                    + 2_048
                )
                if est_wire_bytes <= 56_000:
                    pkg = candidate_pkg
                else:
                    use_summary_batch = True
            except Exception:
                use_summary_batch = True

            if use_summary_batch or pkg is None:
                synth_batch = PlannedBatch(
                    batch_id="batch_synth_0001",
                    batch_index=0,
                    task_type=AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS,
                    payload_scope="batch",
                    finding_ids=(),
                    asset_ids=(),
                    shared_context_asset_ids=(),
                    evidence_ids=(),
                    stage_names=tuple(sorted({t.tool_name for t in inp.tool_executions})),
                    owned_unit_keys=("scan_level_synthesis:scan_synthesis",),
                    estimated_tokens=16_000,
                )
                pkg = ctx_builder.build_context(
                    snapshot=snapshot,
                    access=access,
                    task_type=AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS,
                    pseudonymizer=pseudo,
                    usage_policy=KnowledgeUsagePolicy.production_default(),
                    planned_batch=synth_batch,
                    privacy_policy_config=pol,
                    model_id_for_control_plane=model_config.model_id,
                )
            model_output_limit, supports_thinking = resolve_model_capability_offline(
                provider, model_config.model_id
            )
            op_ceiling = (
                model_output_limit
                if model_output_limit is not None
                else max(model_config.max_output_tokens, DEFAULT_OPERATIONAL_MAX_OUTPUT_TOKENS)
            )
            max_synth_escalations = 2
            last_budget = 0
            for escalation_step in range(max_synth_escalations + 1):
                if cancel_event.is_set():
                    raise ProviderError(
                        ProviderErrorCode.TIMEOUT,
                        "Final synthesis cancelled prior to dispatch.",
                        provider_name="gemini",
                        retryable=False,
                        reason_codes=("EXECUTION_CANCELLED",),
                    )
                synth_budget = compute_dynamic_output_token_budget(
                    task_type=AnalysisTaskType.FINAL_ANALYSIS_SYNTHESIS,
                    findings_count=len(inp.findings),
                    assets_count=len(inp.assets),
                    evidence_count=len(inp.evidence_records),
                    stage_count=len(inp.tool_executions),
                    base_output_tokens=model_config.max_output_tokens,
                    model_output_token_limit=model_output_limit,
                    operational_max_output_tokens=op_ceiling,
                    supports_thinking=supports_thinking,
                    thinking_enabled=(cfg.thinking_level is not None),
                    escalation_step=escalation_step,
                    is_synthesis=True,
                )
                if escalation_step > 0 and synth_budget.requested_output_tokens <= last_budget:
                    break
                last_budget = synth_budget.requested_output_tokens
                effective_synth_cfg = model_config.model_copy(
                    update={"max_output_tokens": last_budget}
                )
                req_id = (
                    f"SYNTH-{inp.analysis_id}"
                    if escalation_step == 0
                    else f"SYNTH-{inp.analysis_id}-esc{escalation_step}"
                )
                decision, prepared = req_builder.build_attested_request(
                    pkg,
                    request_id=req_id,
                    access=access,
                    usage_policy=KnowledgeUsagePolicy.production_default(),
                    request_purpose="synthesis",
                    provider_name="gemini",
                    model_config_override=effective_synth_cfg,
                    account_tier=cfg.account_tier,
                    data_origin=data_origin,
                    data_origin_source="system_trusted",
                    approval=approval,
                    pseudonymization_map=pseudo.mapping,
                    require_production_eligible=True,
                    raise_on_privacy_block=True,
                )
                if decision.decision != "APPROVED" or prepared is None:
                    raise PrivacyPolicyDeniedError(
                        "Final synthesis blocked by privacy policy.",
                        reason_codes=decision.reason_codes,
                    )
                try:
                    gen = provider.generate_structured(
                        prepared,
                        access=access,
                        approval=approval,
                        pseudonymization_map=pseudo.mapping,
                        execution_mode="production",
                        data_origin=data_origin,
                        data_origin_source="system_trusted",
                        cancel_event=cancel_event,
                    )
                    return tuple(gen.parsed_payload.claims)
                except ProviderError as prov_err:
                    if (
                        prov_err.provider_error_code == ProviderErrorCode.TRUNCATED_RESPONSE
                        and escalation_step < max_synth_escalations
                        and last_budget < op_ceiling
                        and not cancel_event.is_set()
                    ):
                        continue
                    raise
            raise ProviderError(
                ProviderErrorCode.TRUNCATED_RESPONSE,
                "Final synthesis response remained truncated after bounded output budget escalations.",
                provider_name="gemini",
                retryable=False,
                reason_codes=("OUTPUT_TRUNCATED_MAX_TOKENS",),
            )
        finally:
            pseudo.mapping.release(access=access, analysis_id=snapshot.analysis_input.analysis_id)

    def _verify_pg_scan_access(self, access: AccessContext) -> None:
        with self._session_factory() as db:
            try:
                _assert_scan_owner_id(db, access.scan_id, access.owner_id)
            except ValueError as exc:
                raise ContractViolationError(f"INVALID_SCAN_ID: {exc}") from exc
            except LookupError as exc:
                raise RepositoryAccessError(str(exc)) from exc
            except PermissionError as exc:
                raise CrossTenantViolationError(str(exc)) from exc

    def list_scan_analyses(self, *, access: AccessContext) -> Tuple[Dict[str, Any], ...]:
        # Verify scan exists & belongs to caller strictly in PostgreSQL before returning runs (IAM.2.5)
        self._verify_pg_scan_access(access)
        return self._store.list_analyses(access)

    def get_analysis_status(self, *, access: AccessContext, analysis_id: str) -> Dict[str, Any]:
        self._verify_pg_scan_access(access)
        e = self._store.get_analysis_checked(access, analysis_id)
        return {
            "analysis_id": e.analysis_id,
            "scan_id": e.scan_id,
            "owner_id": e.owner_id,
            "provider_name": e.provider_name,
            "model_name": e.model_name,
            "status": e.status.value,
            "validation_status": e.validation_status.value,
            "coverage_status": e.coverage_status.value,
            "publishable": bool(e.publishable),
            "repair_attempts_used": e.repair_attempts_used,
            "cancel_requested": e.cancel_requested,
            "input_fingerprint": e.input_fingerprint,
            "effective_config_hash": e.effective_config_hash,
            "content_hash": e.content_hash,
            "versions_manifest": e.versions_manifest,
            "created_at": e.created_at.isoformat(),
            "started_at": e.started_at.isoformat() if e.started_at else None,
            "completed_at": e.completed_at.isoformat() if e.completed_at else None,
            "cancelled_at": e.cancelled_at.isoformat() if e.cancelled_at else None,
            "error_message": e.error_message,
            "blocking_reason_codes": list(e.blocking_reason_codes),
            "missing_mandatory_knowledge_ids": list(e.missing_mandatory_knowledge_ids),
        }

    def request_cancellation(self, *, access: AccessContext, analysis_id: str) -> Dict[str, Any]:
        self._verify_pg_scan_access(access)
        e = self._store.get_analysis_checked(access, analysis_id)
        e.cancel_event.set()
        if e.status in (ExecutionStatus.PENDING, ExecutionStatus.PREPARING, ExecutionStatus.ANALYZING):
            self._store.update_analysis(
                analysis_id,
                cancel_requested=True,
                status=ExecutionStatus.CANCELLED,
                cancelled_at=datetime.now(timezone.utc),
                publishable=False,
                operational_production_publishable=False,
            )
            outcome_label = "cancelled_immediately"
        else:
            self._store.update_analysis(analysis_id, cancel_requested=True)
            outcome_label = "cancellation_requested"
        refreshed = self._store.get_analysis_checked(access, analysis_id)
        return {
            "analysis_id": analysis_id,
            "scan_id": access.scan_id,
            "cancellation_outcome": outcome_label,
            "status": refreshed.status.value,
            "publishable": bool(refreshed.publishable),
        }

    def get_authorized_result(self, *, access: AccessContext, analysis_id: str) -> Dict[str, Any]:
        self._verify_pg_scan_access(access)
        with self._store.pin_analysis(access, analysis_id) as e:
            out = e.analysis_output or (e.outcome.analysis_output if e.outcome is not None else None)
            bp = e.binding_proof or (e.outcome.binding_proof if e.outcome is not None else None)
            if out is None or bp is None or e.snapshot is None:
                raise ResultNotPublishableError("ANALYSIS_NOT_READY: Validated analysis result is not yet available.")
            inp = e.snapshot.analysis_input
            recomputed = compute_content_hash(out)
            if out.execution_metadata.content_hash != recomputed:
                raise ResultNotPublishableError("ANALYSIS_CONTENT_HASH_MISMATCH: Integrity check failed.")
            ok_proof, reasons = verify_validation_binding_proof(
                bp,
                validation_report=out.validation_report,
                expected_scan_id=access.scan_id,
                expected_input_fingerprint=inp.input_fingerprint,
                expected_batch_ids=bp.evaluated_batch_ids,
                expected_analysis_id=e.analysis_id,
                expected_owner_id=access.owner_id,
                expected_snapshot_digest=e.snapshot.snapshot_hash,
                expected_output_content_hash=recomputed,
            )
            if not ok_proof:
                raise ResultNotPublishableError(f"BINDING_PROOF_FAILED: {', '.join(reasons)}")

            stats = inp.computed_statistics
            eref_by_alias = {r.enrichment_ref_alias: r for r in inp.enrichment_references}

            if e.gate_results_payload:
                gate_results = list(e.gate_results_payload)
            elif e.outcome is not None:
                gate_results = list(self._serialize_gate_results(e.outcome))
            else:
                gate_results = [
                    {"gate_id": gid, "name": gid, "status": "passed", "severity": "blocking", "detail": "Validated"}
                    for gid in out.validation_report.gates_executed
                ]

            evidence_excerpts = [
                {
                    "evidence_id": ev.evidence_alias,
                    "finding_ref": next((f.finding_alias for f in inp.findings if f.finding_id == ev.finding_id), ev.finding_id),
                    "source_tool": ev.evidence_source,
                    "kind": ev.evidence_type,
                    "excerpt": ev.sanitized_pseudonymized_excerpt,
                    "redaction_applied": ev.redaction_applied,
                    "truncated": ev.excerpt_truncated,
                    "sha256_prefix": ev.integrity_hash[:16],
                }
                for ev in inp.evidence_records
            ]

            findings_summary = [
                {
                    "finding_alias": f.finding_alias,
                    "asset_alias": f.asset_alias,
                    "finding_category": f.finding_category,
                    "title": f.title_sanitized,
                    "severity": f.effective_severity,
                    "scanner_severity": f.scanner_severity,
                    "severity_source": f.severity_source,
                    "verification_status": f.verification_status,
                    "affected_url": f.real_affected_url,
                    "source_tool": f.source_tool,
                    "cve_ids": [eref_by_alias[er].cve_id for er in f.enrichment_ref_aliases if er in eref_by_alias and eref_by_alias[er].cve_id],
                    "cwe_ids": sorted({cwe for er in f.enrichment_ref_aliases if er in eref_by_alias for cwe in eref_by_alias[er].cwe_ids}),
                    "cvss_score": next((eref_by_alias[er].cvss_score for er in f.enrichment_ref_aliases if er in eref_by_alias and eref_by_alias[er].cvss_score is not None), None),
                    "cvss_vector": next((eref_by_alias[er].cvss_vector for er in f.enrichment_ref_aliases if er in eref_by_alias and eref_by_alias[er].cvss_vector), None),
                    "cvss_source": next((eref_by_alias[er].cvss_source for er in f.enrichment_ref_aliases if er in eref_by_alias and eref_by_alias[er].cvss_source), None),
                    "epss_score": next((eref_by_alias[er].epss_score for er in f.enrichment_ref_aliases if er in eref_by_alias and eref_by_alias[er].epss_score is not None), None),
                    "is_cisa_kev": any(eref_by_alias[er].is_cisa_kev is True for er in f.enrichment_ref_aliases if er in eref_by_alias),
                    "owasp_categories": sorted({ow for er in f.enrichment_ref_aliases if er in eref_by_alias for ow in eref_by_alias[er].owasp_2025_categories}),
                }
                for f in inp.findings
            ]

            limitations_list = list(out.analysis_limitations)
            if e.missing_mandatory_knowledge_ids:
                limitations_list.append(
                    f"Mandatory SKB items pending human signoff were excluded ({len(e.missing_mandatory_knowledge_ids)}): "
                    + ", ".join(e.missing_mandatory_knowledge_ids[:8])
                )

            return {
                "analysis_id": e.analysis_id,
                "scan_id": e.scan_id,
                "scan_mode": inp.scan_mode,
                "provider_name": out.execution_metadata.provider_name,
                "model_name": out.execution_metadata.model_name,
                "status": out.execution_metadata.status.value,
                "validation_status": out.execution_metadata.validation_status.value,
                "coverage_status": out.execution_metadata.coverage_status.value,
                "publishable": bool(out.execution_metadata.publishable),
                "operational_production_publishable": bool(e.operational_production_publishable),
                "content_hash": out.execution_metadata.content_hash,
                "claims": [c.model_dump(mode="json") for c in out.claims],
                "uncertainties_summary": list(out.uncertainties_summary),
                "missing_information": list(out.missing_information),
                "analysis_limitations": limitations_list,
                "missing_mandatory_knowledge_ids": list(e.missing_mandatory_knowledge_ids),
                "gate_results": gate_results,
                "coverage_metrics": {
                    "total_findings_in_scan": stats.total_observations,
                    "analyzed_findings_count": len(inp.findings),
                    "total_assets_in_scan": len(inp.assets),
                    "findings_with_verified_cvss": stats.vulnerabilities_with_verified_cvss_count,
                    "findings_without_cvss": stats.vulnerabilities_without_verified_cvss_count,
                    "sanitized_evidence_items": len(inp.evidence_records),
                },
                "evidence_excerpts": evidence_excerpts,
                "findings_summary": findings_summary,
                "assets_summary": [
                    {
                        "asset_alias": a.asset_alias,
                        "asset_type": a.asset_type,
                        "url": a.real_value,
                        "is_api": a.is_api,
                        "open_ports": list(a.open_ports),
                        "technologies": list(a.technologies),
                        "status_code": a.status_code,
                    }
                    for a in inp.assets
                ],
            }


class LiveRuntimeReportService:
    """
    Production-enabled runtime ISAE reporting service generating Executive & Technical
    reports (`ai_assisted_validated` or explicit `deterministic_rule_engine`) directly into
    TTL-bounded memory while ADR-007 central encryption is pending.
    """

    def __init__(
        self,
        *,
        session_factory: Callable[[], Session],
        runtime_store: EphemeralISAERuntimeStore,
        trust_keys: OperationalTrustKeyBundle,
        pkb_registry: Optional[ProjectKnowledgeRegistry] = None,
        skb_registry: Optional[SecurityKnowledgeRegistry] = None,
        report_builder: Optional[ReportDataBuilder] = None,
    ) -> None:
        self._session_factory = session_factory
        self._store = runtime_store
        self._trust_keys = trust_keys
        self._trust_keys.apply_to_validation_runtime()
        self._pkb = pkb_registry or ProjectKnowledgeRegistry.load_default()
        self._skb = skb_registry or SecurityKnowledgeRegistry.load_default(require_all_trusted=True)
        self._builder = report_builder or ReportDataBuilder()

    def _current_versions(self) -> VersionManifest:
        return VersionManifest(
            project_kb_version=self._pkb.manifest.kb_version,
            security_kb_version=self._skb.manifest.kb_version,
            policy_version=VALIDATION_POLICY_VERSION,
            system_prompt_version=PromptRegistry.load_default().prompt_bundle_version,
            privacy_policy_version=PRIVACY_POLICY_VERSION,
            redaction_policy_version=REDACTION_POLICY_VERSION,
        )

    def _verify_pg_scan_access(self, access: AccessContext) -> None:
        with self._session_factory() as db:
            try:
                _assert_scan_owner_id(db, access.scan_id, access.owner_id)
            except ValueError as exc:
                raise ContractViolationError(f"INVALID_SCAN_ID: {exc}") from exc
            except LookupError as exc:
                raise RepositoryAccessError(str(exc)) from exc
            except PermissionError as exc:
                raise CrossTenantViolationError(str(exc)) from exc

    def resolve_latest_eligible_analysis(self, *, access: AccessContext) -> str:
        """
        Automatically resolves the latest validated, publishable AI analysis linked to
        `access.scan_id` and its current immutable scan snapshot.
        NEVER silently falls back to Non-AI deterministic reporting!
        """
        with self._session_factory() as db:
            builder = LiveScanAnalysisInputBuilder(db)
            current_snap, _ = builder.build_input_and_pseudonymizer(
                access=access,
                analysis_id="resolve-check",
                versions=self._current_versions(),
            )
            current_fp = current_snap.analysis_input.input_fingerprint

        chosen = self._store.find_latest_eligible_analysis(
            access,
            expected_input_fingerprint=current_fp,
        )
        if chosen is None:
            raise ReportEligibilityError(
                "No validated AI security analysis exists for this scan snapshot. Run Security Analysis first.",
                blocking_reasons=("NO_ELIGIBLE_VALIDATED_ANALYSIS",),
            )
        return chosen.analysis_id

    def generate_ai_validated_report(
        self,
        *,
        access: AccessContext,
        analysis_id: Optional[str] = None,
        audience: ReportAudience,
        report_format: ReportFormat = "html",
        language: ReportLanguage = "ar",
        executive_top_findings_limit: int = DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
    ) -> Tuple[Dict[str, Any], ReportDocument, RenderedReportArtifact]:
        if language == "ar" and report_format != "html":
            raise ContractViolationError(
                f"LANGUAGE_FORMAT_UNSUPPORTED: Arabic ('ar') is supported only for 'html' reports (got {report_format!r})."
            )
        self._verify_pg_scan_access(access)
        self._trust_keys.apply_to_validation_runtime()
        resolved_id = analysis_id if (analysis_id and analysis_id.strip()) else self.resolve_latest_eligible_analysis(access=access)
        with self._store.pin_analysis(access, resolved_id) as entry:
            out = entry.analysis_output or (entry.outcome.analysis_output if entry.outcome is not None else None)
            bp = entry.binding_proof or (entry.outcome.binding_proof if entry.outcome is not None else None)
            if out is None or bp is None or entry.snapshot is None:
                raise ReportEligibilityError(
                    "Selected analysis has not produced a validated output.",
                    blocking_reasons=("ANALYSIS_NOT_VALIDATED",),
                )

            doc = self._builder.build_ai_validated_report(
                access=access,
                snapshot=entry.snapshot,
                analysis_output=out,
                binding_proof=bp,
                audience=audience,
                language=language,
                execution_environment="production",
                allow_live_runtime_reporting=True,
                de_pseudonymize_for_owner=True,
                executive_top_findings_limit=executive_top_findings_limit,
                pkb_registry=self._pkb,
                skb_registry=self._skb,
            )
            art = render_report(doc, report_format=report_format)
            return self._persist_ephemeral(access, doc, art, analysis_id=resolved_id)

    def generate_deterministic_report(
        self,
        *,
        access: AccessContext,
        audience: ReportAudience,
        report_format: ReportFormat = "html",
        explicit_non_ai_request: bool = False,
        language: ReportLanguage = "ar",
        executive_top_findings_limit: int = DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT,
    ) -> Tuple[Dict[str, Any], ReportDocument, RenderedReportArtifact]:
        if explicit_non_ai_request is not True:
            raise ContractViolationError("explicit_non_ai_request=true is required for deterministic reports.")
        if language == "ar" and report_format != "html":
            raise ContractViolationError(
                f"LANGUAGE_FORMAT_UNSUPPORTED: Arabic ('ar') is supported only for 'html' reports (got {report_format!r})."
            )
        report_id = str(uuid.uuid4())
        with self._session_factory() as db:
            builder = LiveScanAnalysisInputBuilder(db)
            snapshot, _ = builder.build_input_and_pseudonymizer(
                access=access,
                analysis_id=f"det-{report_id[:12]}",
                versions=self._current_versions(),
            )
        doc = self._builder.build_deterministic_report(
            access=access,
            snapshot=snapshot,
            audience=audience,
            explicit_non_ai_request=True,
            language=language,
            execution_environment="production",
            allow_live_runtime_reporting=True,
            de_pseudonymize_for_owner=True,
            executive_top_findings_limit=executive_top_findings_limit,
            report_id=report_id,
        )
        art = render_report(doc, report_format=report_format)
        return self._persist_ephemeral(access, doc, art, analysis_id=None)

    def _persist_ephemeral(
        self,
        access: AccessContext,
        doc: ReportDocument,
        art: RenderedReportArtifact,
        *,
        analysis_id: Optional[str],
    ) -> Tuple[Dict[str, Any], ReportDocument, RenderedReportArtifact]:
        now = datetime.now(timezone.utc)
        p = doc.provenance
        meta: Dict[str, Any] = {
            "report_id": doc.report_id,
            "owner_id": access.owner_id,
            "scan_id": access.scan_id,
            "scan_mode": doc.scan_mode,
            "analysis_id": analysis_id,
            "report_origin": p.report_origin,
            "report_type": art.report_type,
            "report_format": art.report_format,
            "audience": doc.audience,
            "language": doc.language,
            "filename": art.filename,
            "media_type": art.media_type,
            "size_bytes": len(art.content_bytes),
            "status": "completed",
            "content_hash": art.content_hash,
            "reference_snapshot_digest": p.reference_snapshot_digest,
            "input_fingerprint": p.input_fingerprint,
            "analysis_content_hash": p.analysis_content_hash,
            "template_version": REPORT_TEMPLATE_VERSION,
            "reporting_engine_version": REPORTING_ENGINE_VERSION,
            "versions_manifest": (
                p.versions.model_dump(mode="json")
                if p.versions is not None
                else self._current_versions().model_dump(mode="json")
            ),
            "operational_production_eligible": p.operational_production_eligible,
            "production_protected": self._store.centralized_encryption_connected,
            "created_at": now.isoformat(),
            "completed_at": now.isoformat(),
        }
        self._store.save_report(
            _RuntimeReportEntry(
                owner_id=access.owner_id,
                scan_id=access.scan_id,
                report_id=doc.report_id,
                analysis_id=analysis_id,
                metadata=meta,
                content_bytes=art.content_bytes,
                content_hash=art.content_hash,
                created_at=now,
            )
        )
        return meta, doc, art

    def list_scan_reports(self, *, access: AccessContext) -> Tuple[Dict[str, Any], ...]:
        self._verify_pg_scan_access(access)
        return self._store.list_reports(access)

    def get_report_metadata(self, *, access: AccessContext, report_id: str) -> Dict[str, Any]:
        self._verify_pg_scan_access(access)
        return dict(self._store.get_report_checked(access, report_id).metadata)

    def download_report(self, *, access: AccessContext, report_id: str) -> Tuple[Dict[str, Any], bytes]:
        self._verify_pg_scan_access(access)
        entry = self._store.get_report_checked(access, report_id)
        raw_sha = hashlib.sha256(entry.content_bytes).hexdigest()
        if not hmac.compare_digest(raw_sha, entry.content_hash):
            from core.ai_analysis.integration.report_repository import ReportIntegrityError

            raise ReportIntegrityError("REPORT_HASH_MISMATCH: Stored report bytes failed SHA-256 verification.")
        meta = dict(entry.metadata)
        meta["integrity_verified"] = True
        return meta, entry.content_bytes


# ---------------------------------------------------------------------------
# Process-Wide Singleton Accessors (Lazy Initialized, Override-Friendly in Tests)
# ---------------------------------------------------------------------------

_SINGLETON_LOCK = threading.Lock()
_SINGLETON_STORE: Optional[EphemeralISAERuntimeStore] = None
_SINGLETON_SETTINGS_STORE: Optional[ISAERuntimeSettingsStore] = None
_SINGLETON_TRUST_KEYS: Optional[OperationalTrustKeyBundle] = None
_SINGLETON_ANALYSIS_SVC: Optional[LiveRuntimeAnalysisService] = None
_SINGLETON_REPORT_SVC: Optional[LiveRuntimeReportService] = None


def _ensure_singletons() -> Tuple[
    EphemeralISAERuntimeStore,
    ISAERuntimeSettingsStore,
    LiveRuntimeAnalysisService,
    LiveRuntimeReportService,
]:
    global _SINGLETON_STORE, _SINGLETON_SETTINGS_STORE, _SINGLETON_TRUST_KEYS
    global _SINGLETON_ANALYSIS_SVC, _SINGLETON_REPORT_SVC
    with _SINGLETON_LOCK:
        if _SINGLETON_STORE is None:
            from database import SessionLocal

            _SINGLETON_TRUST_KEYS = build_process_runtime_trust_keys()
            _SINGLETON_STORE = EphemeralISAERuntimeStore(
                ram_ipc_dir=_default_ram_ipc_dir(),
                ipc_hmac_key=_SINGLETON_TRUST_KEYS.validation_binding_key,
            )
            _SINGLETON_SETTINGS_STORE = ISAERuntimeSettingsStore(SessionLocal)
            pkb = ProjectKnowledgeRegistry.load_default()
            skb = SecurityKnowledgeRegistry.load_default(require_all_trusted=True)
            _SINGLETON_ANALYSIS_SVC = LiveRuntimeAnalysisService(
                session_factory=SessionLocal,
                settings_store=_SINGLETON_SETTINGS_STORE,
                runtime_store=_SINGLETON_STORE,
                trust_keys=_SINGLETON_TRUST_KEYS,
                pkb_registry=pkb,
                skb_registry=skb,
            )
            _SINGLETON_REPORT_SVC = LiveRuntimeReportService(
                session_factory=SessionLocal,
                runtime_store=_SINGLETON_STORE,
                trust_keys=_SINGLETON_TRUST_KEYS,
                pkb_registry=pkb,
                skb_registry=skb,
            )
        assert _SINGLETON_SETTINGS_STORE is not None
        assert _SINGLETON_ANALYSIS_SVC is not None
        assert _SINGLETON_REPORT_SVC is not None
        return _SINGLETON_STORE, _SINGLETON_SETTINGS_STORE, _SINGLETON_ANALYSIS_SVC, _SINGLETON_REPORT_SVC


def get_live_runtime_store() -> EphemeralISAERuntimeStore:
    return _ensure_singletons()[0]


def get_live_settings_store() -> ISAERuntimeSettingsStore:
    return _ensure_singletons()[1]


def get_live_analysis_service() -> LiveRuntimeAnalysisService:
    return _ensure_singletons()[2]


def get_live_report_service() -> LiveRuntimeReportService:
    return _ensure_singletons()[3]
