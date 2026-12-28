"""
YemScan — Phase 7.3.1: Sequential Template Selection & Execution Planning Service.

Implements Comprehensive Eligibility-Based Template Selection and produces an
immutable, traceable Nuclei Execution Plan + Execution Manifest (`planned_only`)
for Sequential scanning, strictly reusing the approved shared components:
  - `TemplateSelectionService` (PostgreSQL catalog query, no HTTPX tech or severity narrowing)
  - `HeadlessReadinessService` (server-verified sandboxed Headless readiness)
  - `DastInputCollector` + `DastReadinessService` (HTTPX & Kiterunner DAST input matching)
  - `AuthVarsContext.for_sequential_scan` + `AuthVarsReadinessService` (safety policy + scope gates)
  - `core.nuclei_repository_service` (repository version & snapshot provenance)
  - `core.scope_classifier` (Stage 2 `scope_tag` third-party isolation)

Architectural Guarantees:
  1. Planning ONLY (`execution_state = "planned_only"`, `templates_executed_count = 0`):
     never invokes Docker scanning or alters template catalog eligibility / DB schema.
  2. Fails closed (`SequentialPlanningError`, `StagingExecutionBlockedError`, `PlanIntegrityError`):
     never falls back silently to legacy adaptive/tag-narrowed template selection.
  3. Staging protection: allows dry-run inspection/planning on `staging` versions with
     `execution_permitted = False` & `staging_blocked = True`, and strictly blocks execution
     via `validate_plan_for_execution(...)` unless `repository_status == "active"`.
  4. Preserves all Subfinder, Naabu, HTTPX, and Kiterunner asset fidelity (domains, `host:port`,
     full web URLs, API routes, query params, HTTP methods) and multi-protocol inputs without
     fabricating unavailable services/parameters or duplicating `(template_id, input)` pairs.
  5. Distinguishes unique template counts from `(template × target/input)` execution pairs.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import math
import os
import re
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

import yaml
try:
    from yaml import CSafeLoader as _FastYAMLLoader
except ImportError:
    from yaml import SafeLoader as _FastYAMLLoader

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from core.auth_vars_readiness import (
    OPERATIONAL_RESTRICTED_TAGS,
    AuthVarsContext,
    AuthVarsReadinessService,
    ProtectedSecret,
    _extract_host,
    _host_matches_scope,
    evaluate_template_auth_and_vars,
)
from core.dast_readiness import (
    DastInputCollector,
    DastInputContext,
    DastInputRecord,
    DastReadinessService,
    DastTemplateRequirements,
    _record_matches_template_part,
    evaluate_dast_template_inputs,
    record_matches_dast_key_value_filters,
)
from core.fs_utils import atomic_write_bytes, atomic_write_json
from core.headless_readiness import HeadlessReadinessService
from core.nuclei_repository_service import (
    _SNAPSHOT_CACHE_MTIME_SAFETY_NS,
    get_verified_snapshot_stat_map,
    get_version,
    scan_snapshot_live_stat_map,
    verify_snapshot_integrity,
)
from core.nuclei_shared import (
    BASE_DIR,
    NUCLEI_CACHE_DIR,
    NUCLEI_DOCKER_IMAGE,
    NUCLEI_ENGINE_DIGEST,
    NUCLEI_ENGINE_VERSION,
    normalize_matched_url,
    normalize_target_origin,
)
from core.runner import (
    check_active_lifecycle,
    report_lifecycle_progress,
)
from core.target_validator import (
    TargetValidationError,
    extract_normalized_host,
    is_host_authorized_for_session_assets,
    is_safe_host_or_ip,
    normalize_host_port_value as _shared_normalize_host_port_value,
    parse_and_normalize_target,
)
from core.template_engine_validator import VALIDATION_STATUS_VALIDATED
from core.template_selection_service import (
    EnvironmentCapabilities,
    ScanMode,
    TemplateFilter,
    TemplateRecord,
    TemplateSelectionService,
    VersionInfo,
)
from database import SessionLocal
from models.template_catalog import NucleiTemplate

logger = logging.getLogger("yemenscan.sequential_execution_planner")

EXECUTION_MANIFEST_FILENAME = "nuclei_execution_manifest.json"
PLANNING_METRICS_FILENAME = "nuclei_planning_metrics.json"
MANIFEST_SCHEMA_VERSION = "1.0.0"

_PROTO_CACHE_SCHEMA_VERSION = "1.0"
_PROTO_CACHE_MTIME_SAFETY_NS = 2_000_000_000
_PROTO_READINESS_CACHE_DIR = os.path.join(NUCLEI_CACHE_DIR, "readiness")
_GLOBAL_PROTO_CACHE_LOCK = threading.Lock()
_GLOBAL_PROTO_CACHE: Dict[str, Dict[str, Dict[str, Any]]] = {}


class _PlanningMetrics:
    """
    Low-overhead, failure-isolated planning timer.
    `phases_ms` are sequential top-level intervals (non-overlapping);
    `template_evaluation_nested_ms` are sub-intervals of `template_evaluation_ms`
    and must never be added to top-level phases. Contains aggregate counts only
    (no targets, template paths, headers, or secrets).
    A failed (exception-raising or NaN) clock read at either end of an interval
    invalidates that measurement entirely: the interval is skipped rather than
    recorded with a bogus or negative duration.
    """

    def __init__(self, clock: Optional[Callable[[], float]] = None) -> None:
        self._clock = clock or time.perf_counter
        self._t0: Optional[float] = None
        self._pipeline_t0: Optional[float] = None
        self.phases_ms: Dict[str, float] = {}
        self.nested_ms: Dict[str, float] = {}
        self.counters: Dict[str, int] = {}
        try:
            self._t0 = self._valid_reading(self._clock())
        except Exception:
            self._t0 = None

    def now(self) -> float:
        """
        Current clock reading in seconds, or NaN when the clock is unreadable.
        A NaN reading marks the measurement invalid so no duration is ever
        computed from a failed start or end read.
        """
        try:
            return float(self._clock())
        except Exception:
            return float("nan")

    @staticmethod
    def _valid_reading(value: Any) -> Optional[float]:
        try:
            reading = float(value)
        except Exception:
            return None
        if not math.isfinite(reading):
            return None
        return reading

    def add_phase(self, name: str, started_at: float) -> None:
        start = self._valid_reading(started_at)
        if start is None:
            return
        end = self._valid_reading(self.now())
        if end is None:
            return
        try:
            delta_ms = max(0.0, (end - start) * 1000.0)
            self.phases_ms[name] = round(self.phases_ms.get(name, 0.0) + delta_ms, 3)
        except Exception:
            pass

    def add_nested(self, name: str, started_at: float) -> None:
        start = self._valid_reading(started_at)
        if start is None:
            return
        end = self._valid_reading(self.now())
        if end is None:
            return
        try:
            delta_ms = max(0.0, (end - start) * 1000.0)
            self.nested_ms[name] = round(self.nested_ms.get(name, 0.0) + delta_ms, 3)
        except Exception:
            pass

    def set_counter(self, name: str, value: Any) -> None:
        try:
            self.counters[name] = max(0, int(value or 0))
        except Exception:
            pass

    def merge_phases(self, phases: Optional[Dict[str, Any]]) -> None:
        if not isinstance(phases, dict):
            return
        for name, value in phases.items():
            reading = self._valid_reading(value)
            if reading is None:
                continue
            try:
                delta_ms = max(0.0, float(reading))
                key = str(name)
                self.phases_ms[key] = round(self.phases_ms.get(key, 0.0) + delta_ms, 3)
            except Exception:
                continue

    def to_dict(
        self,
        status: str = "completed",
        error_type: Optional[str] = None,
        attempt_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        planning_total_ms = 0.0
        total_ms = 0.0
        measured = False
        try:
            end = self._valid_reading(self.now())
            measured = self._t0 is not None and end is not None
            if measured:
                planning_total_ms = round(max(0.0, (end - self._t0) * 1000.0), 3)
            if measured and self._pipeline_t0 is not None:
                total_ms = round(max(0.0, (end - self._pipeline_t0) * 1000.0), 3)
            else:
                total_ms = planning_total_ms
        except Exception:
            measured = False
        measured_stages_ms = round(sum(self.phases_ms.values()), 3)
        total_ms_source = "measured" if measured else "estimated"
        if not measured:
            total_ms = measured_stages_ms
        stages_excess_ms = round(max(0.0, measured_stages_ms - total_ms), 3)
        if stages_excess_ms > 0.0:
            logger.debug(
                "Planning timing inconsistency: measured_stages_total_ms=%.3f exceeds total_ms=%.3f by %.3f",
                measured_stages_ms,
                total_ms,
                stages_excess_ms,
            )
        return {
            "schema_version": "1.0",
            "clock": "perf_counter",
            "status": status,
            "error_type": error_type,
            "attempt_id": attempt_id,
            "total_ms": total_ms,
            "total_ms_source": total_ms_source,
            "planning_total_ms": planning_total_ms,
            "measured_stages_total_ms": measured_stages_ms,
            "timing_diagnostics": {
                "stages_exceed_total": stages_excess_ms > 0.0,
                "stages_excess_ms": stages_excess_ms,
            },
            "phases_ms": dict(self.phases_ms),
            "template_evaluation_nested_ms": dict(self.nested_ms),
            "counters": dict(self.counters),
        }


def _resolve_metrics_attempt_id(session_dir: str, attempt_id: Optional[str] = None) -> Optional[str]:
    raw = attempt_id
    if not raw:
        try:
            from core.runner import get_active_execution_context
            ctx = get_active_execution_context() or {}
            raw = ctx.get("attempt_id")
        except Exception:
            raw = None
    if not raw and session_dir:
        try:
            from core.scan_lifecycle import ExecutionManifestStore
            raw = ExecutionManifestStore.load(session_dir).get("active_attempt_id")
        except Exception:
            raw = None
    if not raw:
        return None
    try:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(raw))[:80]
        return safe or None
    except Exception:
        return None


def _write_planning_metrics_sidecar(
    session_dir: str,
    metrics_payload: Optional[Dict[str, Any]],
    attempt_id: Optional[str] = None,
) -> None:
    """Best-effort diagnostic sidecar write; never alters planning/execution outcomes."""
    if not metrics_payload or not session_dir:
        return
    try:
        if not os.path.isdir(session_dir):
            return
        aid = _resolve_metrics_attempt_id(session_dir, attempt_id or metrics_payload.get("attempt_id"))
        payload = {k: v for k, v in metrics_payload.items() if k != "attempts"}
        prior_attempts: Dict[str, Any] = {}
        sidecar_path = os.path.join(session_dir, PLANNING_METRICS_FILENAME)
        if os.path.isfile(sidecar_path):
            try:
                with open(sidecar_path, "r", encoding="utf-8") as fh:
                    existing = json.load(fh)
                if isinstance(existing, dict):
                    if isinstance(existing.get("attempts"), dict):
                        prior_attempts = {
                            str(k): v for k, v in existing["attempts"].items() if isinstance(v, dict)
                        }
                    elif any(
                        k in existing
                        for k in ("total_ms", "planning_total_ms", "phases_ms", "template_evaluation_nested_ms", "counters")
                    ):
                        legacy_entry = {k: v for k, v in existing.items() if k != "attempts"}
                        legacy_key = "__legacy__"
                        prior_attempts[legacy_key] = legacy_entry
            except Exception:
                prior_attempts = {}

        if not aid:
            sidecar_data = dict(payload)
            if prior_attempts:
                sidecar_data["attempts"] = prior_attempts
            atomic_write_json(sidecar_path, sidecar_data, ensure_ascii=False)
            return

        payload["attempt_id"] = aid
        prior_attempts[aid] = payload
        atomic_write_json(
            os.path.join(session_dir, planning_attempt_metrics_filename(aid)),
            payload,
            ensure_ascii=False,
        )
        atomic_write_json(
            sidecar_path,
            {**payload, "attempts": prior_attempts},
            ensure_ascii=False,
        )
    except Exception as exc:
        logger.debug("Could not persist planning metrics sidecar: %s", type(exc).__name__)


def planning_attempt_metrics_filename(attempt_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(attempt_id))[:80]
    return f"nuclei_planning_metrics_{safe}.json"


def record_pipeline_stage_metrics(
    session_dir: str,
    metrics_payload: Optional[Dict[str, Any]],
    additional_phases_ms: Optional[Dict[str, Any]] = None,
    status: Optional[str] = None,
    error_type: Optional[str] = None,
    attempt_id: Optional[str] = None,
    pipeline_started_at: Optional[float] = None,
    clock: Optional[Callable[[], float]] = None,
) -> None:
    """Merges post-plan / result-processing phases into an attempt's metrics sidecar."""
    if not isinstance(metrics_payload, dict) or not session_dir:
        return
    try:
        updated = {k: v for k, v in metrics_payload.items() if k != "attempts"}
        prior_phases = dict(updated.get("phases_ms") or {})
        prior_stages_ms = round(
            sum(v for v in prior_phases.values() if isinstance(v, (int, float)) and math.isfinite(v)),
            3,
        )
        phases = dict(prior_phases)
        if isinstance(additional_phases_ms, dict):
            for name, value in additional_phases_ms.items():
                reading = _PlanningMetrics._valid_reading(value)
                if reading is None:
                    continue
                phases[str(name)] = round(max(0.0, reading), 3)
        updated["phases_ms"] = phases
        measured_stages_ms = round(
            sum(v for v in phases.values() if isinstance(v, (int, float)) and math.isfinite(v)),
            3,
        )
        if _PlanningMetrics._valid_reading(updated.get("planning_total_ms")) is None:
            planning_total = _PlanningMetrics._valid_reading(updated.get("total_ms"))
            updated["planning_total_ms"] = planning_total if planning_total is not None else 0.0
        start = _PlanningMetrics._valid_reading(pipeline_started_at)
        end: Optional[float] = None
        try:
            end = _PlanningMetrics._valid_reading((clock or time.perf_counter)())
        except Exception:
            end = None
        if start is not None and end is not None:
            total_ms = round(max(0.0, (end - start) * 1000.0), 3)
            total_ms_source = "measured"
        else:
            prior_total = _PlanningMetrics._valid_reading(updated.get("total_ms"))
            estimated_base = max(prior_total or 0.0, prior_stages_ms)
            total_ms = round(estimated_base + max(0.0, measured_stages_ms - prior_stages_ms), 3)
            total_ms_source = "estimated"
        stages_excess_ms = round(max(0.0, measured_stages_ms - total_ms), 3)
        if stages_excess_ms > 0.0:
            logger.debug(
                "Pipeline timing inconsistency: measured_stages_total_ms=%.3f exceeds total_ms=%.3f by %.3f",
                measured_stages_ms,
                total_ms,
                stages_excess_ms,
            )
        updated["total_ms"] = total_ms
        updated["total_ms_source"] = total_ms_source
        updated["measured_stages_total_ms"] = measured_stages_ms
        updated["timing_diagnostics"] = {
            "stages_exceed_total": stages_excess_ms > 0.0,
            "stages_excess_ms": stages_excess_ms,
        }
        if status is not None:
            updated["status"] = str(status)
        if error_type is not None:
            updated["error_type"] = str(error_type)
        if isinstance(updated.get("counters"), dict):
            try:
                updated["counters"] = {
                    k: max(0, int(v)) for k, v in updated["counters"].items()
                }
            except Exception:
                pass
        updated["attempt_id"] = _resolve_metrics_attempt_id(session_dir, attempt_id or updated.get("attempt_id"))
        metrics_payload.clear()
        metrics_payload.update(updated)
        _write_planning_metrics_sidecar(session_dir, updated, attempt_id=updated["attempt_id"])
    except Exception as exc:
        logger.debug("Could not update pipeline stage metrics: %s", type(exc).__name__)

# Well-known TLS service ports used only for Naabu-confirmed TLS port candidacy
_TLS_SERVICE_PORTS: frozenset[int] = frozenset({443, 465, 636, 853, 989, 990, 992, 993, 994, 995, 5061, 8443})
_LOCAL_ONLY_PROTOCOLS: frozenset[str] = frozenset({"code", "file"})

# Sensitive discovery parameter / header / token patterns (ISS-04)
_SENSITIVE_PARAM_NAME_RE = re.compile(
    r"^(?:.*[_-])?(?:pass(?:word)?|pwd|secret|token|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|auth(?:[_-]?(?:token|key|code|secret))?|api[_-]?key|apikey|"
    r"session(?:[_-]?id)?|sid|jwt|bearer|client[_-]?secret|private[_-]?key|"
    r"secret[_-]?key|userkey|credential)(?:[_-].*)?$",
    re.IGNORECASE,
)
_SENSITIVE_HEADER_NAME_RE = re.compile(
    r"^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|"
    r"x-access-token|x-session-token|x-csrf-token|api-key)$",
    re.IGNORECASE,
)
_SENSITIVE_BODY_KV_RE = re.compile(
    r"""(?i)(["']?(?:password|pass|pwd|secret|api[_-]?key|apikey|token|access_token|refresh_token|auth_token|client_secret|session)["']?\s*[:=]\s*)(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s,&}\r\n]+))"""
)
_JWT_OR_BEARER_VALUE_RE = re.compile(
    r"(?:eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}|Bearer\s+[A-Za-z0-9._\-+/=]{8,})",
    re.IGNORECASE,
)
_JS_NETWORK_MODULE_RE = re.compile(
    r"""require\(\s*["']nuclei/(?:net|ssh|redis|postgres|mysql|ldap|ftp|smb|vnc|telnet|mssql|rdp|smtp|oracle|mongodb|rsync|kerberos|pop3|imap)["']\s*\)|\bisPortOpen\s*\(""",
    re.IGNORECASE,
)
_STATIC_PORT_INT_RE = re.compile(r"^\d{1,5}$")


# ---------------------------------------------------------------------------
# Fail-Closed Exceptions (No Silent Legacy Fallback)
# ---------------------------------------------------------------------------

class SequentialPlanningError(RuntimeError):
    """Base error raised when sequential template selection or planning fails."""


class RepositoryUnavailableError(SequentialPlanningError):
    """Raised when no eligible/valid template repository version or snapshot is available."""


class StagingExecutionBlockedError(SequentialPlanningError):
    """Raised when an operation attempts to execute a staging/non-active template plan."""


class PlanIntegrityError(SequentialPlanningError):
    """Raised when manifest checksum, snapshot hash, or template hashes fail verification."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_ip_literal(value: str) -> bool:
    import ipaddress
    s = (value or "").strip()
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _compute_sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _canonical_dast_record_key(
    rec: DastInputRecord,
) -> Tuple[str, str, Tuple[Tuple[str, str], ...], Tuple[Tuple[str, str], ...], str]:
    hdr_sig = tuple(sorted((k.lower().strip(), v) for k, v in (rec.headers or {}).items()))
    cookie_sig = tuple(sorted((k.strip(), v) for k, v in (rec.cookies or {}).items()))
    body_digest = hashlib.sha256((rec.body or "").encode("utf-8", errors="replace")).hexdigest()
    return (rec.method.upper(), rec.url, hdr_sig, cookie_sig, body_digest)


def _dast_input_identity_key(rec: DastInputRecord) -> str:
    """
    Deterministic, secret-free canonical identity key capturing method, URL/query,
    HTTP headers, cookies, and body digests without leaking raw values into keys (ISS-03).
    """
    method, url, hdr_sig, cookie_sig, body_digest = _canonical_dast_record_key(rec)
    url_digest = hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()
    hdr_payload = json.dumps(
        {"headers": hdr_sig, "cookies": cookie_sig},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    hdr_digest = hashlib.sha256(hdr_payload.encode("utf-8")).hexdigest()
    return f"dast|{method}|{url_digest}|{hdr_digest}|{body_digest}"


class EphemeralProtectedInputStore:
    """
    Session-scoped in-memory reference holder reusing Phase 7.2.4 `ProtectedSecret`
    obfuscation so execution-required sensitive inputs can be referenced cleanly by ID
    without persisting plaintext secrets into `nuclei_execution_manifest.json` or logs.
    Not a persistent key-management or encryption-at-rest subsystem.
    """

    def __init__(self) -> None:
        self._secrets: Dict[str, Dict[str, ProtectedSecret]] = {}

    def register(self, raw_payload: Dict[str, str]) -> str:
        digest = hashlib.sha256(
            json.dumps(raw_payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()[:16]
        ref_id = f"sec-ref-{digest}"
        if ref_id not in self._secrets:
            self._secrets[ref_id] = {
                str(k): ProtectedSecret(str(v))
                for k, v in raw_payload.items()
                if v is not None and str(v) != ""
            }
        return ref_id

    def resolve(self, ref_id: str) -> Optional[Dict[str, str]]:
        entry = self._secrets.get(ref_id)
        if not entry:
            return None
        return {k: sec.reveal() for k, sec in entry.items() if sec.is_non_empty}

    def clear(self) -> None:
        for entry in self._secrets.values():
            for sec in entry.values():
                sec.clear()
        self._secrets.clear()

    def __repr__(self) -> str:
        return f"<EphemeralProtectedInputStore refs={len(self._secrets)}>"


def _detect_and_redact_sensitive_url(raw_url: str) -> Tuple[str, bool, List[str]]:
    """
    Inspect a URL for userinfo credentials or sensitive query parameter values.
    Returns `(redacted_display_url, has_sensitive_data, found_field_markers)`.
    Normal non-sensitive query params (e.g. `?q=1&id=2`) are left completely intact.
    """
    if not raw_url:
        return "", False, []
    try:
        sp = urlsplit(raw_url)
    except Exception:
        # No part of a malformed URL is safe to display verbatim.
        return "[REDACTED_INVALID_URL]", True, ["invalid_url_redacted"]

    markers: List[str] = []
    redacted_netloc = sp.netloc
    if "@" in sp.netloc and (sp.username is not None or sp.password is not None):
        host_part = sp.netloc.rsplit("@", 1)[1]
        user_disp = "***REDACTED***" if sp.username else ""
        if sp.password is not None:
            redacted_netloc = f"{user_disp}:***REDACTED***@{host_part}"
        else:
            redacted_netloc = f"{user_disp}@{host_part}"
        markers.append("url_userinfo")

    redacted_query = sp.query
    if sp.query:
        pairs = parse_qsl(sp.query, keep_blank_values=True)
        new_pairs: List[Tuple[str, str]] = []
        changed = False
        for k, v in pairs:
            if (_SENSITIVE_PARAM_NAME_RE.match(k) or _JWT_OR_BEARER_VALUE_RE.search(v or "")) and str(v) != "":
                new_pairs.append((k, "REDACTED"))
                markers.append(f"query:{k}")
                changed = True
            else:
                new_pairs.append((k, v))
        if changed:
            redacted_query = urlencode(new_pairs, doseq=True)

    if not markers:
        return raw_url, False, []
    return urlunsplit((sp.scheme, redacted_netloc, sp.path, redacted_query, sp.fragment)), True, markers


def _detect_and_redact_dast_record(rec: DastInputRecord) -> Tuple[Dict[str, Any], bool, List[str]]:
    """
    Inspect a `DastInputRecord` (URL, query, headers, cookies, body) for sensitive data
    and produce a redacted non-secret summary + list of sensitive field markers (ISS-04).
    """
    disp_url, url_sens, url_markers = _detect_and_redact_sensitive_url(rec.url)
    markers = list(url_markers)

    redacted_hdrs: Dict[str, str] = {}
    for hk, hv in (rec.headers or {}).items():
        if (_SENSITIVE_HEADER_NAME_RE.match(hk) or _SENSITIVE_PARAM_NAME_RE.match(hk) or _JWT_OR_BEARER_VALUE_RE.search(str(hv))) and str(hv).strip():
            redacted_hdrs[hk] = "***REDACTED***"
            markers.append(f"header:{hk}")
        else:
            redacted_hdrs[hk] = str(hv)

    if rec.cookies:
        for ck, cv in rec.cookies.items():
            if str(cv).strip():
                markers.append(f"cookie:{ck}")

    redacted_body = rec.body or ""
    if redacted_body:
        if _SENSITIVE_BODY_KV_RE.search(redacted_body):
            redacted_body = _SENSITIVE_BODY_KV_RE.sub(r"\1***REDACTED***", redacted_body)
            markers.append("body:credential_field")
        if _JWT_OR_BEARER_VALUE_RE.search(redacted_body):
            redacted_body = _JWT_OR_BEARER_VALUE_RE.sub("***REDACTED***", redacted_body)
            markers.append("body:bearer_or_jwt")

    is_sens = url_sens or len(markers) > 0
    return {
        "display_url": disp_url,
        "display_headers": redacted_hdrs,
        "display_body": redacted_body,
    }, is_sens, sorted(set(markers))


def _restrict_manifest_file_permissions(file_path: str) -> None:
    """
    Best-effort OS-level file permission hardening (not cryptographic encryption):
      - POSIX: `0o600` (owner read/write only)
      - Windows: strip inherited broad permissions and grant current user R/W only via icacls
    """
    try:
        os.chmod(file_path, 0o600)
    except Exception:
        pass
    if os.name == "nt":
        try:
            user = os.environ.get("USERNAME") or ""
            domain = os.environ.get("USERDOMAIN") or ""
            principal = f"{domain}\\{user}" if domain and user else user
            if principal:
                subprocess.run(
                    ["icacls", file_path, "/inheritance:r", "/grant:r", f"{principal}:(R,W)"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5.0,
                    check=False,
                )
        except Exception:
            pass


def _normalize_host_port_value(raw_val: str) -> Optional[Tuple[str, int, str]]:
    """Parse `host:port` or `[ipv6]:port` preserving non-standard ports via central parser."""
    s = (raw_val or "").strip()
    if not s or "://" in s or "/" in s:
        return None
    canon = _shared_normalize_host_port_value(s, allow_scheme_default_port=False)
    if not canon:
        return None
    try:
        parsed = parse_and_normalize_target(s)
    except TargetValidationError:
        return None
    if parsed.explicit_port is None:
        return None
    return parsed.normalized_host, parsed.explicit_port, canon


def _derive_default_scopes(target: str) -> List[str]:
    host = _extract_host(target)
    if not host:
        return []
    if _is_ip_literal(host):
        return [host]
    return [host, f"*.{host}"]


# ---------------------------------------------------------------------------
# Asset Inventory Data Contracts (Subfinder, Naabu, HTTPX, Kiterunner)
# ---------------------------------------------------------------------------

@dataclass
class DiscoveredAsset:
    """Single normalized in-scope or tracked asset from Stage 1 / Stage 2 discovery."""
    asset_type: str       # domain | web_origin | web_url | network_endpoint | tls_endpoint | api_endpoint
    value: str
    host: str
    port: Optional[int] = None
    scheme: Optional[str] = None
    method: Optional[str] = None
    source: str = "unknown"
    in_scope: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset_type": self.asset_type,
            "value": self.value,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "method": self.method,
            "source": self.source,
            "in_scope": self.in_scope,
            "metadata": dict(self.metadata),
        }


@dataclass
class SequentialAssetInventory:
    """Typed, scope-verified asset inventory assembled strictly from Stage 1 & Stage 2 outputs."""
    primary_target: str
    target_type: str
    authorized_scopes: List[str]
    domain_targets: List[str] = field(default_factory=list)
    web_origins: List[str] = field(default_factory=list)
    https_origins: List[str] = field(default_factory=list)
    domain_web_origins: List[str] = field(default_factory=list)
    web_urls: List[str] = field(default_factory=list)
    network_endpoints: List[str] = field(default_factory=list)
    naabu_hosts: Set[str] = field(default_factory=set)
    endpoints_by_host: Dict[str, List[str]] = field(default_factory=dict)
    naabu_ports_by_host: Dict[str, Set[int]] = field(default_factory=dict)
    web_ports_by_host: Dict[str, Set[int]] = field(default_factory=dict)
    tls_endpoints: List[str] = field(default_factory=list)
    api_endpoints: List[Dict[str, Any]] = field(default_factory=list)
    discovered_assets: List[DiscoveredAsset] = field(default_factory=list)
    excluded_out_of_scope_assets: List[Dict[str, Any]] = field(default_factory=list)
    sensitive_inputs_unready: List[Dict[str, Any]] = field(default_factory=list)
    sensitive_dast_refs: Dict[str, Tuple[str, str]] = field(default_factory=dict)
    sensitive_record_refs: Dict[int, Tuple[str, str]] = field(default_factory=dict)
    observed_technologies: List[str] = field(default_factory=list)  # Informational telemetry ONLY (never narrows templates)
    dast_context: Optional[DastInputContext] = None
    tool_sources_present: Dict[str, bool] = field(default_factory=dict)
    deduplicated_mirror_origins: List[Dict[str, Any]] = field(default_factory=list)
    is_local_lab: bool = False

    @property
    def has_any_in_scope_assets(self) -> bool:
        return bool(
            self.domain_targets
            or self.web_origins
            or self.web_urls
            or self.network_endpoints
            or self.tls_endpoints
            or (self.dast_context is not None and self.dast_context.has_any_inputs)
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "primary_target": self.primary_target,
            "target_type": self.target_type,
            "authorized_scopes": list(self.authorized_scopes),
            "counts": {
                "domains": len(self.domain_targets),
                "web_origins": len(self.web_origins),
                "https_origins": len(self.https_origins),
                "web_urls": len(self.web_urls),
                "network_endpoints": len(self.network_endpoints),
                "tls_endpoints": len(self.tls_endpoints),
                "api_endpoints": len(self.api_endpoints),
                "excluded_out_of_scope": len(self.excluded_out_of_scope_assets),
                "sensitive_inputs_unready": len(self.sensitive_inputs_unready),
                "sensitive_protected_refs": len(self.sensitive_dast_refs),
                "deduplicated_mirror_origins": len(self.deduplicated_mirror_origins),
            },
            "domains": list(self.domain_targets),
            "web_origins": list(self.web_origins),
            "https_origins": list(self.https_origins),
            "domain_web_origins": list(self.domain_web_origins),
            "web_urls": list(self.web_urls),
            "network_endpoints": list(self.network_endpoints),
            "tls_endpoints": list(self.tls_endpoints),
            "api_endpoints": list(self.api_endpoints),
            "excluded_out_of_scope_assets": list(self.excluded_out_of_scope_assets),
            "sensitive_inputs_unready": list(self.sensitive_inputs_unready),
            "observed_technologies_telemetry": list(self.observed_technologies),
            "dast_input_urls": sorted(
                {_detect_and_redact_sensitive_url(r.url)[0] for r in self.dast_context.records}
            ) if self.dast_context else [],
            "dast_input_summary": self.dast_context.to_summary_dict() if self.dast_context else None,
            "deduplicated_mirror_origins": list(self.deduplicated_mirror_origins),
            "tool_sources_present": dict(self.tool_sources_present),
        }


class SequentialAssetCollector:
    """
    Collects, normalizes, and scope-validates discovered assets from Stage 1
    (Subfinder + Naabu), Stage 2 (HTTPX + Kiterunner), and Stage 3 Wapiti
    (`wapiti_discovered_inputs.json`) session files without modifying tool
    behavior or fabricating missing services/parameters.
    """

    @staticmethod
    def _is_host_authorized(
        host: str,
        authorized_scopes: Sequence[str],
        allow_loopback_for_tests: bool = False,
        *,
        target_domain: str = "",
        session_dir: Optional[str] = None,
        exec_ctx: Optional[Dict[str, Any]] = None,
        verify_lab_network: bool = True,
    ) -> Tuple[bool, Optional[str]]:
        return is_host_authorized_for_session_assets(
            host,
            target_domain=target_domain,
            authorized_scopes=authorized_scopes,
            session_dir=session_dir,
            exec_ctx=exec_ctx,
            allow_loopback_for_tests=allow_loopback_for_tests,
            verify_lab_network=verify_lab_network,
            ssrf_check_fn=is_safe_host_or_ip,
        )

    @staticmethod
    def _sanitize_dast_context(
        raw_dast_ctx: DastInputContext,
        protected_input_store: Optional[EphemeralProtectedInputStore],
        sensitive_unready: List[Dict[str, Any]],
        sensitive_dast_refs: Dict[str, Tuple[str, str]],
        sensitive_record_refs: Optional[Dict[int, Tuple[str, str]]] = None,
    ) -> DastInputContext:
        """
        Enforce ISS-04 secret hygiene on `DastInputContext`: strip/redact plaintext
        credentials from URLs, headers, cookies, and bodies, routing valid inputs to
        `protected_input_store` or blocking them into `sensitive_unready`.
        """
        clean_records: List[DastInputRecord] = []
        clean_observed_sources: Dict[int, Set[str]] = {}
        seen_unready: Set[Tuple[str, str]] = {
            (str(u.get("method") or ""), str(u.get("display_url") or ""))
            for u in sensitive_unready
            if isinstance(u, dict)
        }
        for rec in raw_dast_ctx.records:
            red_summary, is_sens, markers = _detect_and_redact_dast_record(rec)
            obs_sources = raw_dast_ctx.record_observed_sources.get(id(rec))
            if not is_sens:
                clean_records.append(rec)
                if obs_sources:
                    clean_observed_sources[id(rec)] = set(obs_sources)
                continue

            disp_u = str(red_summary["display_url"])
            if protected_input_store is None:
                ukey = (rec.method, disp_u)
                if ukey not in seen_unready:
                    seen_unready.add(ukey)
                    sensitive_unready.append({
                        "asset_type": "dast_input",
                        "method": rec.method,
                        "display_url": disp_u,
                        "sensitive_fields": markers,
                        "source": rec.source,
                        "reason": "dast_sensitive_input_unready_no_secure_storage",
                    })
                continue

            raw_ikey = _dast_input_identity_key(rec)
            ref_id = protected_input_store.register({
                "method": rec.method,
                "url": rec.url,
                "headers_json": json.dumps(rec.headers or {}, sort_keys=True, ensure_ascii=False),
                "cookies_json": json.dumps(rec.cookies or {}, sort_keys=True, ensure_ascii=False),
                "body": rec.body or "",
            })
            redacted_cookies = {
                ck: "***REDACTED***"
                for ck, cv in (rec.cookies or {}).items()
                if str(cv).strip()
            }
            sanitized_qp = parse_qs(urlsplit(disp_u).query, keep_blank_values=True)
            sanitized_rec = DastInputRecord(
                url=disp_u,
                method=rec.method,
                scheme=rec.scheme,
                host=rec.host,
                port=rec.port,
                path=rec.path,
                has_non_root_path=rec.has_non_root_path,
                query_params=sanitized_qp,
                has_query_params=rec.has_query_params,
                headers=red_summary["display_headers"],
                has_custom_headers=rec.has_custom_headers,
                body=red_summary["display_body"],
                has_body=rec.has_body,
                cookies=redacted_cookies,
                has_cookies=rec.has_cookies,
                source=rec.source,
                in_scope=rec.in_scope,
                scope_reason=rec.scope_reason,
                origin=rec.origin,
                classification=rec.classification,
                confidence=rec.confidence,
            )
            san_ikey = _dast_input_identity_key(sanitized_rec)
            sensitive_dast_refs[san_ikey] = (ref_id, raw_ikey)
            if sensitive_record_refs is not None:
                sensitive_record_refs[id(sanitized_rec)] = (ref_id, raw_ikey)
            clean_records.append(sanitized_rec)
            if obs_sources:
                clean_observed_sources[id(sanitized_rec)] = set(obs_sources)

        return DastInputContext(
            records=clean_records,
            record_observed_sources=clean_observed_sources,
            rejected_out_of_scope=[
                {**item, "url": _detect_and_redact_sensitive_url(str(item.get("url") or ""))[0]}
                for item in raw_dast_ctx.rejected_out_of_scope
            ],
            rejected_invalid=[
                {**item, "url": _detect_and_redact_sensitive_url(str(item.get("url") or ""))[0]}
                for item in raw_dast_ctx.rejected_invalid
            ],
            rejected_mutating_methods=[
                {**item, "url": _detect_and_redact_sensitive_url(str(item.get("url") or ""))[0]}
                for item in raw_dast_ctx.rejected_mutating_methods
            ],
            input_source_mode=raw_dast_ctx.input_source_mode,
        )

    @classmethod
    def from_session_dir(
        cls,
        session_dir: str,
        target: Optional[str] = None,
        authorized_scopes: Optional[Sequence[str]] = None,
        allow_loopback_for_tests: bool = False,
        protected_input_store: Optional[EphemeralProtectedInputStore] = None,
        verify_lab_network: bool = True,
    ) -> SequentialAssetInventory:
        if not session_dir or not os.path.isdir(session_dir):
            raise SequentialPlanningError(f"Scan session directory does not exist: {session_dir!r}")

        from core.session import get_session_execution_context
        session_exec_ctx: Optional[Dict[str, Any]]
        try:
            session_exec_ctx = get_session_execution_context(session_dir)
        except TargetValidationError as exc:
            session_exec_ctx = {
                "authorization_mode": "local_lab",
                "network_mode": "",
                "_ctx_error": exc.code,
            }

        resolved_target = (target or "").strip()
        parsed_target_kind = ""
        status_file = os.path.join(session_dir, "status.json")
        if os.path.isfile(status_file):
            try:
                with open(status_file, "r", encoding="utf-8", errors="replace") as sf:
                    st_obj = json.load(sf)
                    ts_parsed = (st_obj.get("target_spec") or {}).get("parsed") or {}
                    parsed_target_kind = str(ts_parsed.get("target_kind") or "").strip().lower()
                    if not resolved_target:
                        resolved_target = str(
                            st_obj.get("target_domain")
                            or ((session_exec_ctx or {}).get("effective_host") or "")
                        ).strip()
            except Exception as exc:
                logger.warning("Unable to read status.json in %s: %s", session_dir, exc)

        is_local_lab = (
            str((session_exec_ctx or {}).get("authorization_mode") or "").strip().lower() == "local_lab"
        )
        if not parsed_target_kind and resolved_target:
            try:
                from core.target_validator import parse_and_normalize_target
                parsed_target_kind = str(parse_and_normalize_target(resolved_target).target_kind or "").strip().lower()
            except Exception:
                parsed_target_kind = ""

        def _is_dns_applicable_host(candidate_host: str) -> bool:
            ch = (candidate_host or "").strip().lower().rstrip(".")
            if not ch or _is_ip_literal(ch):
                return False
            if is_local_lab or parsed_target_kind in ("lab_host", "localhost", "ipv4", "ipv6"):
                return False
            if "." not in ch:
                return False
            return True

        scopes: List[str] = [str(s).strip() for s in (authorized_scopes or []) if str(s).strip()]
        if not scopes and resolved_target:
            scopes = _derive_default_scopes(resolved_target)

        target_host = _extract_host(resolved_target) or str((session_exec_ctx or {}).get("effective_host") or "").strip()
        if not resolved_target and scopes:
            resolved_target = scopes[0].lstrip("*.")
            target_host = _extract_host(resolved_target)

        if "://" in resolved_target:
            target_type = "url"
        elif _is_ip_literal(target_host):
            target_type = "ip"
        else:
            target_type = "domain"

        domains_seen: Set[str] = set()
        domains_list: List[str] = []
        web_origins_seen: Set[str] = set()
        web_origins_list: List[str] = []
        https_origins_list: List[str] = []
        domain_web_origins_list: List[str] = []
        web_urls_seen: Set[str] = set()
        web_urls_list: List[str] = []
        net_ep_seen: Set[str] = set()
        net_ep_list: List[str] = []
        naabu_hosts: Set[str] = set()
        endpoints_by_host: Dict[str, List[str]] = {}
        naabu_ports_by_host: Dict[str, Set[int]] = {}
        web_ports_by_host: Dict[str, Set[int]] = {}
        tls_ep_seen: Set[str] = set()
        tls_ep_list: List[str] = []
        api_ep_seen: Set[Tuple[str, str]] = set()
        api_ep_list: List[Dict[str, Any]] = []
        assets: List[DiscoveredAsset] = []
        excluded: List[Dict[str, Any]] = []
        sensitive_unready: List[Dict[str, Any]] = []
        sensitive_dast_refs: Dict[str, Tuple[str, str]] = {}
        sensitive_record_refs: Dict[int, Tuple[str, str]] = {}
        observed_tech: Set[str] = set()

        def _add_domain(candidate: str, source: str) -> None:
            dom = extract_normalized_host(candidate or "")
            if not _is_dns_applicable_host(dom):
                return
            ok_h, err_h = cls._is_host_authorized(
                dom,
                scopes,
                allow_loopback_for_tests,
                target_domain=target_host,
                session_dir=session_dir,
                exec_ctx=session_exec_ctx,
                verify_lab_network=verify_lab_network,
            )
            if not ok_h:
                excluded.append({"asset_type": "domain", "value": dom, "source": source, "reason": err_h})
                return
            if dom not in domains_seen:
                domains_seen.add(dom)
                domains_list.append(dom)
                assets.append(DiscoveredAsset(asset_type="domain", value=dom, host=dom, source=source))

        def _add_tls_endpoint(host: str, port: int, source: str) -> None:
            fmt_h = f"[{host}]" if ":" in host else host
            ep = f"{fmt_h}:{port}"
            if ep not in tls_ep_seen:
                tls_ep_seen.add(ep)
                tls_ep_list.append(ep)
                assets.append(
                    DiscoveredAsset(
                        asset_type="tls_endpoint",
                        value=ep,
                        host=host,
                        port=port,
                        scheme="tls",
                        source=source,
                    )
                )

        def _add_web_origin_and_url(
            raw_url: str,
            source: str,
            method: str = "GET",
            has_tls: bool = False,
            extra_meta: Optional[Dict[str, Any]] = None,
        ) -> None:
            origin = normalize_target_origin(raw_url)
            if not origin:
                return
            p_orig = urlsplit(origin)
            host = (p_orig.hostname or "").lower().rstrip(".")
            scheme = (p_orig.scheme or "http").lower()
            port = p_orig.port or (443 if scheme == "https" else 80)

            ok_h, err_h = cls._is_host_authorized(
                host,
                scopes,
                allow_loopback_for_tests,
                target_domain=target_host,
                session_dir=session_dir,
                exec_ctx=session_exec_ctx,
                verify_lab_network=verify_lab_network,
            )
            disp_raw, raw_sens, raw_markers = _detect_and_redact_sensitive_url(raw_url)
            if not ok_h:
                excluded.append({"asset_type": "web_url", "value": disp_raw, "source": source, "reason": err_h})
                return

            full_norm = normalize_matched_url(raw_url) or origin
            disp_norm, norm_sens, norm_markers = _detect_and_redact_sensitive_url(full_norm)
            is_sens = raw_sens or norm_sens
            all_markers = sorted(set(raw_markers) | set(norm_markers))

            if origin not in web_origins_seen:
                web_origins_seen.add(origin)
                web_origins_list.append(origin)
                web_ports_by_host.setdefault(host, set()).add(port)
                if scheme == "https":
                    https_origins_list.append(origin)
                if _is_dns_applicable_host(host):
                    domain_web_origins_list.append(origin)
                assets.append(
                    DiscoveredAsset(
                        asset_type="web_origin",
                        value=origin,
                        host=host,
                        port=port,
                        scheme=scheme,
                        source=source,
                        metadata=dict(extra_meta or {}),
                    )
                )

            if is_sens:
                # Never embed plaintext sensitive URL query/userinfo inside manifest `web_urls`
                if disp_norm not in web_urls_seen:
                    web_urls_seen.add(disp_norm)
                    web_urls_list.append(disp_norm)
                if protected_input_store is None:
                    sensitive_unready.append({
                        "asset_type": "web_url",
                        "display_url": disp_norm,
                        "method": method,
                        "sensitive_fields": all_markers,
                        "source": source,
                        "reason": "sensitive_input_unready_no_secure_storage",
                    })
            elif full_norm not in web_urls_seen:
                web_urls_seen.add(full_norm)
                web_urls_list.append(full_norm)
                assets.append(
                    DiscoveredAsset(
                        asset_type="web_url",
                        value=full_norm,
                        host=host,
                        port=port,
                        scheme=scheme,
                        method=method,
                        source=source,
                        metadata=dict(extra_meta or {}),
                    )
                )

            if scheme == "https" or has_tls:
                _add_tls_endpoint(host, port, source=source)

            if not _is_ip_literal(host):
                _add_domain(host, source=source)

        # 1. Subfinder (`subdomains.txt` & optional `subfinder_raw.jsonl`)
        sub_txt = os.path.join(session_dir, "subdomains.txt")
        sub_raw = os.path.join(session_dir, "subfinder_raw.jsonl")
        has_subfinder = os.path.isfile(sub_txt) or os.path.isfile(sub_raw)
        if os.path.isfile(sub_txt):
            with open(sub_txt, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip()
                    if s:
                        _add_domain(s, source="subfinder")
        elif os.path.isfile(sub_raw):
            with open(sub_raw, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        rec = json.loads(s)
                        if isinstance(rec, dict) and rec.get("host"):
                            _add_domain(str(rec["host"]), source="subfinder")
                    except Exception:
                        pass

        # 2. Naabu (`ports.txt` & optional `naabu_raw.jsonl`)
        ports_txt = os.path.join(session_dir, "ports.txt")
        naabu_raw = os.path.join(session_dir, "naabu_raw.jsonl")
        has_naabu = os.path.isfile(ports_txt) or os.path.isfile(naabu_raw)

        def _ingest_port_entry(raw_hp: str) -> None:
            parsed_hp = _normalize_host_port_value(raw_hp)
            if not parsed_hp:
                return
            h, pt, canon = parsed_hp
            ok_h, err_h = cls._is_host_authorized(
                h,
                scopes,
                allow_loopback_for_tests,
                target_domain=target_host,
                session_dir=session_dir,
                exec_ctx=session_exec_ctx,
                verify_lab_network=verify_lab_network,
            )
            if not ok_h:
                excluded.append({"asset_type": "network_endpoint", "value": canon, "source": "naabu", "reason": err_h})
                return
            if canon not in net_ep_seen:
                net_ep_seen.add(canon)
                net_ep_list.append(canon)
                naabu_hosts.add(h)
                endpoints_by_host.setdefault(h, []).append(canon)
                naabu_ports_by_host.setdefault(h, set()).add(pt)
                assets.append(DiscoveredAsset(asset_type="network_endpoint", value=canon, host=h, port=pt, source="naabu"))
                if pt in _TLS_SERVICE_PORTS:
                    _add_tls_endpoint(h, pt, source="naabu")
            if not _is_ip_literal(h):
                _add_domain(h, source="naabu")

        if os.path.isfile(ports_txt):
            with open(ports_txt, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.strip():
                        _ingest_port_entry(line)
        elif os.path.isfile(naabu_raw):
            with open(naabu_raw, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        rec = json.loads(s)
                        if isinstance(rec, dict) and rec.get("port"):
                            h_val = str(rec.get("host") or rec.get("ip") or "").strip()
                            if h_val:
                                _ingest_port_entry(f"{h_val}:{rec['port']}")
                    except Exception:
                        pass

        # 3. HTTPX (`active_urls.json` or fallback `active_urls.txt`)
        active_json = os.path.join(session_dir, "active_urls.json")
        active_txt = os.path.join(session_dir, "active_urls.txt")
        has_httpx = os.path.isfile(active_json) or os.path.isfile(active_txt)
        httpx_raw_records: List[Dict[str, Any]] = []
        if os.path.isfile(active_json):
            with open(active_json, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        rec = json.loads(s)
                    except Exception:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    url = str(rec.get("url") or rec.get("input") or "").strip()
                    if not url:
                        continue
                    scope_tag = str(rec.get("scope_tag") or "").strip().lower()
                    if scope_tag in ("third_party_passive", "external_redirect"):
                        disp_tp_url, _, _ = _detect_and_redact_sensitive_url(url)
                        excluded.append({
                            "asset_type": "web_url",
                            "value": disp_tp_url,
                            "source": "httpx",
                            "reason": f"excluded_by_stage2_scope_tag:{scope_tag}",
                        })
                        continue
                    httpx_raw_records.append(rec)
                    for t_item in (rec.get("tech") or rec.get("technologies") or []):
                        if t_item:
                            observed_tech.add(str(t_item).strip())
                    if rec.get("webserver"):
                        observed_tech.add(str(rec["webserver"]).strip())
                    has_tls = bool(rec.get("tls")) or str(rec.get("scheme") or "").lower() == "https"
                    method = str(rec.get("method") or "GET").upper()
                    _add_web_origin_and_url(
                        url,
                        source="httpx",
                        method=method,
                        has_tls=has_tls,
                        extra_meta={"status_code": rec.get("status_code"), "scope_tag": scope_tag or "in_scope_full"},
                    )
        elif os.path.isfile(active_txt):
            with open(active_txt, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    u = line.strip()
                    if u:
                        _add_web_origin_and_url(u, source="httpx")

        # 3b. Explicit live seed URLs preserved from validated user target (`seed_urls.json`)
        seed_json = os.path.join(session_dir, "seed_urls.json")
        if os.path.isfile(seed_json):
            try:
                with open(seed_json, "r", encoding="utf-8", errors="replace") as fh:
                    seed_data = json.load(fh)
                if isinstance(seed_data, dict):
                    seed_entries = seed_data.get("seed_urls") or []
                elif isinstance(seed_data, list):
                    seed_entries = seed_data
                else:
                    seed_entries = []
                for su in seed_entries:
                    su_s = str(su or "").strip()
                    if su_s:
                        _add_web_origin_and_url(su_s, source="seed_url")
            except Exception as exc:
                logger.warning("Failed parsing seed_urls.json in %s: %s", session_dir, exc)

        # 4. Kiterunner (`api_endpoints.json` or fallback `api_endpoints.txt`)
        api_json = os.path.join(session_dir, "api_endpoints.json")
        api_txt = os.path.join(session_dir, "api_endpoints.txt")
        has_kiterunner = os.path.isfile(api_json) or os.path.isfile(api_txt)

        def _ingest_api_record(
            raw_url: str,
            method: str = "GET",
            status_code: Optional[int] = None,
            origin: Optional[str] = None,
            classification: Optional[str] = None,
            confidence: Optional[str] = None,
            classification_reason: Optional[str] = None,
            content_type: Optional[str] = None,
            discovery_source: Optional[str] = None,
        ) -> None:
            url_s = (raw_url or "").strip()
            if not url_s:
                return
            norm_full = normalize_matched_url(url_s) or url_s
            p = urlsplit(norm_full)
            host = (p.hostname or "").lower().rstrip(".")
            disp_raw, _, _ = _detect_and_redact_sensitive_url(url_s)
            ok_h, err_h = cls._is_host_authorized(
                host,
                scopes,
                allow_loopback_for_tests,
                target_domain=target_host,
                session_dir=session_dir,
                exec_ctx=session_exec_ctx,
                verify_lab_network=verify_lab_network,
            )
            if not ok_h:
                excluded.append({"asset_type": "api_endpoint", "value": disp_raw, "source": "kiterunner", "reason": err_h})
                return
            m_clean = (method or "GET").strip().upper()
            _add_web_origin_and_url(norm_full, source="kiterunner", method=m_clean, extra_meta={"status_code": status_code})
            disp_norm, _, _ = _detect_and_redact_sensitive_url(norm_full)
            disp_p = urlsplit(disp_norm)
            eff_origin = str(origin or "").strip() or normalize_target_origin(norm_full)
            api_key = (m_clean, disp_norm)
            if api_key not in api_ep_seen:
                api_ep_seen.add(api_key)
                rec_dict: Dict[str, Any] = {
                    "url": disp_norm,
                    "origin": eff_origin,
                    "method": m_clean,
                    "path": disp_p.path or "/",
                    "query": disp_p.query or "",
                    "status_code": status_code,
                    "source": discovery_source or "kiterunner",
                }
                if classification is not None:
                    rec_dict["classification"] = classification
                if confidence is not None:
                    rec_dict["confidence"] = confidence
                if classification_reason is not None:
                    rec_dict["classification_reason"] = classification_reason
                if content_type is not None:
                    rec_dict["content_type"] = content_type
                api_ep_list.append(rec_dict)

        if os.path.isfile(api_json):
            try:
                with open(api_json, "r", encoding="utf-8", errors="replace") as fh:
                    data = json.load(fh)
                if isinstance(data, list):
                    for ep in data:
                        if isinstance(ep, dict) and ep.get("url"):
                            ep_cls = ep.get("classification")
                            if str(ep_cls or "").strip() == "Rejected":
                                continue
                            _ingest_api_record(
                                str(ep["url"]),
                                method=str(ep.get("method") or "GET"),
                                status_code=ep.get("status_code"),
                                origin=ep.get("origin"),
                                classification=ep_cls,
                                confidence=ep.get("confidence"),
                                classification_reason=ep.get("classification_reason"),
                                content_type=ep.get("content_type"),
                                discovery_source=ep.get("discovery_source") or ep.get("source"),
                            )
            except Exception as exc:
                logger.warning("Failed parsing api_endpoints.json in %s: %s", session_dir, exc)
        elif os.path.isfile(api_txt):
            with open(api_txt, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.strip():
                        _ingest_api_record(line.strip())

        # Include primary domain target in domain_targets ONLY if Stage 1/2 actually found at least one live/in-scope asset for this session
        # (ensures genuinely empty or completely out-of-scope scan sessions accurately yield 0 assets).
        if (
            target_type == "domain"
            and target_host
            and (domains_list or web_origins_list or net_ep_list or tls_ep_list or api_ep_list)
        ):
            _add_domain(target_host, source="target")

        # 5. Reuse DastInputCollector for HTTPX + Kiterunner normalized DAST inputs,
        # enforcing ISS-04 secret-hygiene sanitization (zero plaintext credentials in manifests).
        raw_dast_ctx = DastInputCollector.from_sequential_session(
            session_dir=session_dir,
            authorized_scopes=scopes,
            allow_loopback_for_tests=allow_loopback_for_tests,
            target_domain=target_host,
            verify_lab_network=verify_lab_network,
        )
        dast_ctx = cls._sanitize_dast_context(
            raw_dast_ctx=raw_dast_ctx,
            protected_input_store=protected_input_store,
            sensitive_unready=sensitive_unready,
            sensitive_dast_refs=sensitive_dast_refs,
            sensitive_record_refs=sensitive_record_refs,
        )

        # Task 3.2: Conservative Mirror-Origin Unification (never merges by guessing; preserves all TLS & network endpoints)
        dedup_mirror_records: List[Dict[str, Any]] = []
        if len(web_origins_list) > 1 and httpx_raw_records:
            try:
                from core.security_scan_planner import deduplicate_mirror_origins
                mirror_res = deduplicate_mirror_origins(web_origins_list, httpx_raw_records)
                dedup_mirror_records = list(mirror_res.get("deduplicated_mirror_origins") or [])
                mirror_drop_set = set((mirror_res.get("mirror_to_canonical") or {}).keys())
                if mirror_drop_set:
                    web_origins_list = [o for o in web_origins_list if o not in mirror_drop_set]
                    https_origins_list = [o for o in https_origins_list if o not in mirror_drop_set]
                    domain_web_origins_list = [o for o in domain_web_origins_list if o not in mirror_drop_set]
            except Exception as mirror_err:
                logger.warning("Conservative mirror-origin unification skipped in %s: %s", session_dir, mirror_err)

        has_wapiti = os.path.isfile(os.path.join(session_dir, "wapiti_discovered_inputs.json"))
        openapi_dir = os.path.join(session_dir, "discovered_openapi_specs")
        has_openapi_spec = (
            os.path.isdir(openapi_dir)
            and any(fn.startswith("wapiti_swagger_") and fn.endswith(".json") for fn in os.listdir(openapi_dir))
        )

        return SequentialAssetInventory(
            primary_target=resolved_target,
            target_type=target_type,
            authorized_scopes=scopes,
            domain_targets=domains_list,
            web_origins=web_origins_list,
            https_origins=https_origins_list,
            domain_web_origins=domain_web_origins_list,
            web_urls=web_urls_list,
            network_endpoints=net_ep_list,
            naabu_hosts=naabu_hosts,
            endpoints_by_host=endpoints_by_host,
            naabu_ports_by_host=naabu_ports_by_host,
            web_ports_by_host=web_ports_by_host,
            tls_endpoints=tls_ep_list,
            api_endpoints=api_ep_list,
            discovered_assets=assets,
            excluded_out_of_scope_assets=excluded,
            sensitive_inputs_unready=sensitive_unready,
            sensitive_dast_refs=sensitive_dast_refs,
            sensitive_record_refs=sensitive_record_refs,
            observed_technologies=sorted(observed_tech),
            dast_context=dast_ctx,
            # File-presence flags (an empty output file still counts as present);
            # accepted deduplicated contributions are reported in dast_context.to_summary_dict().
            tool_sources_present={
                "subfinder": has_subfinder,
                "naabu": has_naabu,
                "httpx": has_httpx,
                "kiterunner": has_kiterunner,
                "wapiti": has_wapiti,
                "openapi_spec": has_openapi_spec,
            },
            deduplicated_mirror_origins=dedup_mirror_records,
            is_local_lab=is_local_lab,
        )


# ---------------------------------------------------------------------------
# Execution Plan & Manifest Contracts
# ---------------------------------------------------------------------------

@dataclass
class TemplateExecutionEntry:
    """Traceable template descriptor included in a planned execution group."""
    template_id: str
    relative_path: str
    content_hash: str
    protocols: List[str]
    severity: str
    tags: List[str]
    policy_version: str
    engine_validation_status: Optional[str]
    is_dast: bool
    requires_headless: bool
    requires_interactsh: bool
    requires_authentication: bool
    requires_variables: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "relative_path": self.relative_path,
            "content_hash": self.content_hash,
            "protocols": list(self.protocols),
            "severity": self.severity,
            "tags": list(self.tags),
            "policy_version": self.policy_version,
            "engine_validation_status": self.engine_validation_status,
            "is_dast": self.is_dast,
            "requires_headless": self.requires_headless,
            "requires_interactsh": self.requires_interactsh,
            "requires_authentication": self.requires_authentication,
            "requires_variables": list(self.requires_variables),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "TemplateExecutionEntry":
        return cls(
            template_id=str(d["template_id"]),
            relative_path=str(d["relative_path"]),
            content_hash=str(d["content_hash"]),
            protocols=list(d.get("protocols") or []),
            severity=str(d.get("severity") or "unknown"),
            tags=list(d.get("tags") or []),
            policy_version=str(d.get("policy_version") or "unknown"),
            engine_validation_status=d.get("engine_validation_status"),
            is_dast=bool(d.get("is_dast", False)),
            requires_headless=bool(d.get("requires_headless", False)),
            requires_interactsh=bool(d.get("requires_interactsh", False)),
            requires_authentication=bool(d.get("requires_authentication", False)),
            requires_variables=list(d.get("requires_variables") or []),
        )


@dataclass
class BlockedTemplateEntry:
    """Eligible/catalog template prevented from running in this plan with exact reasons."""
    template_id: str
    relative_path: str
    content_hash: str
    protocols: List[str]
    severity: str
    blocking_reasons: List[str]
    primary_blocking_category: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "relative_path": self.relative_path,
            "content_hash": self.content_hash,
            "protocols": list(self.protocols),
            "severity": self.severity,
            "blocking_reasons": list(self.blocking_reasons),
            "primary_blocking_category": self.primary_blocking_category,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "BlockedTemplateEntry":
        return cls(
            template_id=str(d["template_id"]),
            relative_path=str(d.get("relative_path") or ""),
            content_hash=str(d.get("content_hash") or ""),
            protocols=list(d.get("protocols") or []),
            severity=str(d.get("severity") or "unknown"),
            blocking_reasons=list(d.get("blocking_reasons") or []),
            primary_blocking_category=str(d.get("primary_blocking_category") or "unknown"),
        )


@dataclass
class PlannedExecutionGroup:
    """
    Execution batch grouping templates sharing exact protocol set, input format,
    readiness dependencies, and compatible target/input set without duplicates.
    """
    group_id: str
    protocols: List[str]
    input_type: str
    nuclei_input_mode: str     # "list" | "jsonl"
    is_dast: bool
    requires_headless: bool
    requires_auth_context: bool
    template_ids: List[str]
    template_hashes: Dict[str, str]
    template_paths: Dict[str, str]
    target_inputs: List[Dict[str, Any]]
    template_count: int
    target_count: int
    planned_pairs_count: int
    required_flags: List[str]
    revalidation_required: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "group_id": self.group_id,
            "protocols": list(self.protocols),
            "input_type": self.input_type,
            "nuclei_input_mode": self.nuclei_input_mode,
            "is_dast": self.is_dast,
            "requires_headless": self.requires_headless,
            "requires_auth_context": self.requires_auth_context,
            "template_ids": list(self.template_ids),
            "template_hashes": dict(self.template_hashes),
            "template_paths": dict(self.template_paths),
            "target_inputs": copy.deepcopy(self.target_inputs),
            "template_count": self.template_count,
            "target_count": self.target_count,
            "planned_pairs_count": self.planned_pairs_count,
            "required_flags": list(self.required_flags),
            "revalidation_required": self.revalidation_required,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "PlannedExecutionGroup":
        return cls(
            group_id=str(d["group_id"]),
            protocols=list(d.get("protocols") or []),
            input_type=str(d.get("input_type") or "web_origin_list"),
            nuclei_input_mode=str(d.get("nuclei_input_mode") or "list"),
            is_dast=bool(d.get("is_dast", False)),
            requires_headless=bool(d.get("requires_headless", False)),
            requires_auth_context=bool(d.get("requires_auth_context", False)),
            template_ids=list(d.get("template_ids") or []),
            template_hashes=dict(d.get("template_hashes") or {}),
            template_paths=dict(d.get("template_paths") or {}),
            target_inputs=list(d.get("target_inputs") or []),
            template_count=int(d.get("template_count", 0)),
            target_count=int(d.get("target_count", 0)),
            planned_pairs_count=int(d.get("planned_pairs_count", 0)),
            required_flags=list(d.get("required_flags") or []),
            revalidation_required=bool(d.get("revalidation_required", True)),
        )


@dataclass
class SequentialExecutionPlan:
    """
    Shared Phase 7.3.1 / 7.3.2 Sequential Nuclei Execution Plan Contract & Manifest.
    """
    scan_job_id: str
    repository_version_id: str
    upstream_templates_version: str
    upstream_templates_commit: str
    repository_status: str
    repository_snapshot_hash: str
    snapshot_verified: bool
    classification_policy_version: str
    nuclei_engine_version: str
    nuclei_image_digest: str
    nuclei_docker_image: str
    authorized_target_scope: Dict[str, Any]
    planned_templates: List[TemplateExecutionEntry]
    compatible_targets_and_inputs: Dict[str, Any]
    planned_execution_groups: List[PlannedExecutionGroup]
    execution_requirements: Dict[str, Any]
    blocked_templates: List[BlockedTemplateEntry]
    coverage_statistics: Dict[str, Any]
    execution_permitted: bool
    staging_blocked: bool
    staging_block_reason: Optional[str] = None
    # Diagnostic timings/counters only — intentionally excluded from `_payload_for_hash()`.
    planning_metrics: Optional[Dict[str, Any]] = None
    manifest_schema_version: str = MANIFEST_SCHEMA_VERSION
    scan_mode: str = ScanMode.SEQUENTIAL.value
    selection_strategy: str = "comprehensive_eligibility_based"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    execution_state: str = "planned_only"
    templates_executed_count: int = 0
    revalidation_contract: Dict[str, Any] = field(default_factory=lambda: {
        "require_active_repository_status": True,
        "require_manifest_hash_integrity": True,
        "require_snapshot_and_template_hash_verification": True,
        "require_live_scope_and_ssrf_recheck": True,
        "require_live_safety_policy_enforcement": True,
        "require_live_headless_verification_if_used": True,
    })
    manifest_hash: str = ""

    def _payload_for_hash(self) -> Dict[str, Any]:
        return {
            "manifest_schema_version": self.manifest_schema_version,
            "scan_job_id": self.scan_job_id,
            "scan_mode": self.scan_mode,
            "selection_strategy": self.selection_strategy,
            "created_at": self.created_at,
            "execution_state": self.execution_state,
            "templates_executed_count": self.templates_executed_count,
            "repository_version_id": self.repository_version_id,
            "upstream_templates_version": self.upstream_templates_version,
            "upstream_templates_commit": self.upstream_templates_commit,
            "repository_status": self.repository_status,
            "repository_snapshot_hash": self.repository_snapshot_hash,
            "snapshot_verified": self.snapshot_verified,
            "classification_policy_version": self.classification_policy_version,
            "nuclei_engine_version": self.nuclei_engine_version,
            "nuclei_image_digest": self.nuclei_image_digest,
            "nuclei_docker_image": self.nuclei_docker_image,
            "authorized_target_scope": self.authorized_target_scope,
            "execution_permitted": self.execution_permitted,
            "staging_blocked": self.staging_blocked,
            "staging_block_reason": self.staging_block_reason,
            "revalidation_contract": self.revalidation_contract,
            "template_ids_and_hashes": [t.to_dict() for t in self.planned_templates],
            "compatible_targets_and_inputs": self.compatible_targets_and_inputs,
            "planned_execution_groups": [g.to_dict() for g in self.planned_execution_groups],
            "execution_requirements": self.execution_requirements,
            "blocked_templates": [b.to_dict() for b in self.blocked_templates],
            "coverage_statistics": self.coverage_statistics,
        }

    def compute_manifest_hash(self) -> str:
        raw = json.dumps(
            self._payload_for_hash(),
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def finalize(self) -> "SequentialExecutionPlan":
        self.manifest_hash = self.compute_manifest_hash()
        return self

    def to_manifest_dict(self) -> Dict[str, Any]:
        payload = self._payload_for_hash()
        payload["manifest_hash"] = self.manifest_hash or self.compute_manifest_hash()
        return payload

    def save_manifest(
        self,
        session_dir: str,
        filename: str = EXECUTION_MANIFEST_FILENAME,
    ) -> Tuple[str, str]:
        """Atomically persist the Execution Manifest JSON to `session_dir` and return `(path, sha256)`."""
        os.makedirs(session_dir, exist_ok=True)
        out_path = os.path.abspath(os.path.join(session_dir, os.path.basename(filename)))
        if not self.manifest_hash:
            self.finalize()
        manifest_obj = self.to_manifest_dict()
        raw_bytes = json.dumps(manifest_obj, ensure_ascii=False, indent=2).encode("utf-8")

        atomic_write_bytes(
            out_path,
            raw_bytes,
            prefix=".nuc_exec_manifest_",
            suffix=".tmp",
            fsync=True,
        )
        _restrict_manifest_file_permissions(out_path)
        return out_path, self.manifest_hash

    @classmethod
    def from_manifest_dict(cls, data: Dict[str, Any]) -> "SequentialExecutionPlan":
        if not isinstance(data, dict):
            raise PlanIntegrityError("Execution manifest payload must be a JSON object")
        plan = cls(
            scan_job_id=str(data["scan_job_id"]),
            repository_version_id=str(data["repository_version_id"]),
            upstream_templates_version=str(data.get("upstream_templates_version") or ""),
            upstream_templates_commit=str(data.get("upstream_templates_commit") or ""),
            repository_status=str(data.get("repository_status") or ""),
            repository_snapshot_hash=str(data.get("repository_snapshot_hash") or ""),
            snapshot_verified=bool(data.get("snapshot_verified", False)),
            classification_policy_version=str(data.get("classification_policy_version") or ""),
            nuclei_engine_version=str(data.get("nuclei_engine_version") or ""),
            nuclei_image_digest=str(data.get("nuclei_image_digest") or ""),
            nuclei_docker_image=str(data.get("nuclei_docker_image") or ""),
            authorized_target_scope=dict(data.get("authorized_target_scope") or {}),
            planned_templates=[
                TemplateExecutionEntry.from_dict(x)
                for x in (data.get("template_ids_and_hashes") or [])
            ],
            compatible_targets_and_inputs=dict(data.get("compatible_targets_and_inputs") or {}),
            planned_execution_groups=[
                PlannedExecutionGroup.from_dict(g)
                for g in (data.get("planned_execution_groups") or [])
            ],
            execution_requirements=dict(data.get("execution_requirements") or {}),
            blocked_templates=[
                BlockedTemplateEntry.from_dict(b)
                for b in (data.get("blocked_templates") or [])
            ],
            coverage_statistics=dict(data.get("coverage_statistics") or {}),
            execution_permitted=bool(data.get("execution_permitted", False)),
            staging_blocked=bool(data.get("staging_blocked", True)),
            staging_block_reason=data.get("staging_block_reason"),
            manifest_schema_version=str(data.get("manifest_schema_version") or MANIFEST_SCHEMA_VERSION),
            scan_mode=str(data.get("scan_mode") or ScanMode.SEQUENTIAL.value),
            selection_strategy=str(data.get("selection_strategy") or "comprehensive_eligibility_based"),
            created_at=str(data.get("created_at") or ""),
            execution_state=str(data.get("execution_state") or "planned_only"),
            templates_executed_count=int(data.get("templates_executed_count", 0)),
            revalidation_contract=dict(data.get("revalidation_contract") or {}),
            manifest_hash=str(data.get("manifest_hash") or ""),
        )
        expected = plan.compute_manifest_hash()
        if not plan.manifest_hash or plan.manifest_hash != expected:
            raise PlanIntegrityError(
                f"Execution manifest integrity mismatch: expected={expected}, actual={plan.manifest_hash!r}"
            )
        return plan

    @classmethod
    def load_manifest(cls, manifest_path: str) -> "SequentialExecutionPlan":
        with open(manifest_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return cls.from_manifest_dict(data)


# ---------------------------------------------------------------------------
# Phase 7.3.1 Sequential Selection & Execution Planner
# ---------------------------------------------------------------------------

class SequentialExecutionPlanner:
    """
    Orchestrates comprehensive eligibility-based Sequential template selection and
    execution planning by delegating all catalog, Headless, DAST, and Auth/Vars
    checks to YemScan's existing shared services.
    """

    def __init__(
        self,
        db: Optional[Session] = None,
        headless_readiness_service: Optional[HeadlessReadinessService] = None,
        dast_readiness_service: Optional[DastReadinessService] = None,
        auth_vars_readiness_service: Optional[AuthVarsReadinessService] = None,
    ) -> None:
        self._ext_db = db
        self._headless_service = headless_readiness_service or HeadlessReadinessService()
        self._dast_service = dast_readiness_service
        self._auth_vars_service = auth_vars_readiness_service
        self._proto_compat_cache: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._proto_disk_dirty_keys: Set[str] = set()

    @staticmethod
    def _load_proto_shared_bucket(snap_dir: str) -> Tuple[str, Dict[str, Dict[str, Any]]]:
        snap_key = hashlib.sha256(os.path.realpath(snap_dir).encode("utf-8")).hexdigest()[:24]
        with _GLOBAL_PROTO_CACHE_LOCK:
            existing = _GLOBAL_PROTO_CACHE.get(snap_key)
            if existing is not None:
                return snap_key, existing
            cache_file = os.path.join(_PROTO_READINESS_CACHE_DIR, f"proto_compat_{snap_key}.json")
            bucket: Dict[str, Dict[str, Any]] = {}
            if os.path.isfile(cache_file):
                try:
                    with open(cache_file, "r", encoding="utf-8") as fh:
                        loaded = json.load(fh)
                    if (
                        isinstance(loaded, dict)
                        and loaded.get("schema_version") == _PROTO_CACHE_SCHEMA_VERSION
                        and isinstance(loaded.get("entries"), dict)
                    ):
                        bucket = loaded["entries"]
                except Exception:
                    bucket = {}
            _GLOBAL_PROTO_CACHE[snap_key] = bucket
            return snap_key, bucket

    def _flush_proto_disk_cache(self) -> None:
        if not self._proto_disk_dirty_keys:
            return
        try:
            os.makedirs(_PROTO_READINESS_CACHE_DIR, exist_ok=True)
            for snap_key in list(self._proto_disk_dirty_keys):
                with _GLOBAL_PROTO_CACHE_LOCK:
                    bucket_copy = dict(_GLOBAL_PROTO_CACHE.get(snap_key) or {})
                cache_file = os.path.join(_PROTO_READINESS_CACHE_DIR, f"proto_compat_{snap_key}.json")
                atomic_write_json(
                    cache_file,
                    {"schema_version": _PROTO_CACHE_SCHEMA_VERSION, "entries": bucket_copy},
                    ensure_ascii=False,
                )
                self._proto_disk_dirty_keys.discard(snap_key)
        except Exception as exc:
            logger.debug("Could not persist protocol compat cache: %s", type(exc).__name__)

    def _get_session(self) -> Tuple[Session, bool]:
        if self._ext_db is not None:
            return self._ext_db, False
        return SessionLocal(), True

    @staticmethod
    def _build_synthetic_policy_details(t: TemplateRecord) -> Dict[str, Any]:
        return {
            "policy_version": t.policy_version,
            "headless_requirement": t.requires_headless,
            "oast_requirement": t.requires_interactsh,
            "authentication_requirements": t.requires_authentication,
            "required_variables": list(t.requires_variables or []),
            "execution_requirements": {
                "headless": t.requires_headless,
                "interactsh": t.requires_interactsh,
                "authentication": t.requires_authentication,
                "required_variables": list(t.requires_variables or []),
            },
        }

    @staticmethod
    def _matching_dast_records(
        dast_req: DastTemplateRequirements,
        dast_ctx: DastInputContext,
        sensitive_record_refs: Optional[Dict[int, Tuple[str, str]]] = None,
    ) -> List[DastInputRecord]:
        matched: List[DastInputRecord] = []
        seen_keys: Set[str] = set()
        for rec in dast_ctx.records:
            if not rec.in_scope:
                continue
            if dast_req.accepted_methods and rec.method not in dast_req.accepted_methods:
                continue
            headless_only_dast = bool(dast_req.requires_headless and dast_req.is_dast and "http" not in {str(p).lower() for p in (dast_req.protocols or [])})
            if (dast_req.checks_non_empty_query or headless_only_dast) and not rec.has_query_params:
                continue
            if not any(_record_matches_template_part(rec, part) for part in dast_req.required_fuzz_parts):
                continue
            if sensitive_record_refs and id(rec) in sensitive_record_refs:
                ikey = sensitive_record_refs[id(rec)][1]
            else:
                ikey = _dast_input_identity_key(rec)
            if ikey not in seen_keys:
                if dast_req.all_fuzz_blocks_key_or_value_filtered and not record_matches_dast_key_value_filters(rec, dast_req):
                    continue
                seen_keys.add(ikey)
                matched.append(rec)
        return matched

    def _inspect_protocol_compatibility(
        self,
        snap_dir: str,
        t: TemplateRecord,
        precomputed_stat_map: Optional[Dict[str, Tuple[int, int]]] = None,
    ) -> Dict[str, Any]:
        """
        Inspect template YAML for exact protocol/port/network-socket compatibility
        requirements (ISS-05). Only parses YAML files for templates declaring `network`
        or `javascript` protocols; results are cached per `(snap_dir, relative_path)`.
        """
        protos = {str(p).lower() for p in (t.protocols or []) if str(p).strip()}
        if not (protos & {"network", "javascript"}):
            return {
                "js_requires_network": False,
                "port_mode": "not_applicable",
                "required_ports": set(),
            }

        rel_norm = (t.relative_path or "").replace("\\", "/")
        cache_key = (os.path.realpath(snap_dir), rel_norm)
        cached = self._proto_compat_cache.get(cache_key)
        if cached is not None:
            return cached

        snap_key, shared_proto_bucket = self._load_proto_shared_bucket(snap_dir)
        st_size: Optional[int] = None
        st_mtime_ns: Optional[int] = None
        is_mtime_safe = False
        proto_sig = ",".join(sorted(protos))
        if (
            precomputed_stat_map is not None
            and rel_norm
            and not os.path.isabs(rel_norm)
            and ".." not in rel_norm.split("/")
            and rel_norm in precomputed_stat_map
        ):
            st_size, st_mtime_ns = precomputed_stat_map[rel_norm]
            is_mtime_safe = (time.time_ns() - st_mtime_ns) > _PROTO_CACHE_MTIME_SAFETY_NS
            if is_mtime_safe:
                ent = shared_proto_bucket.get(rel_norm)
                if (
                    isinstance(ent, dict)
                    and ent.get("size") == st_size
                    and ent.get("mtime_ns") == st_mtime_ns
                    and ent.get("sig") == proto_sig
                    and isinstance(ent.get("data"), dict)
                ):
                    d_cached = ent["data"]
                    res_cached = {
                        "js_requires_network": bool(d_cached.get("js_requires_network", False)),
                        "port_mode": str(d_cached.get("port_mode") or "unresolved_port_or_service"),
                        "required_ports": {int(p) for p in (d_cached.get("required_ports") or [])},
                    }
                    self._proto_compat_cache[cache_key] = res_cached
                    return res_cached

        full_path = os.path.realpath(os.path.join(snap_dir, t.relative_path))
        snap_real = os.path.realpath(snap_dir)
        if not full_path.startswith(snap_real + os.sep) or not os.path.isfile(full_path):
            res_missing: Dict[str, Any] = {
                "js_requires_network": ("javascript" in protos),
                "port_mode": "unresolved_port_or_service",
                "required_ports": set(),
            }
            self._proto_compat_cache[cache_key] = res_missing
            return res_missing

        try:
            if st_size is None or st_mtime_ns is None:
                st = os.stat(full_path)
                st_size = int(st.st_size)
                st_mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))
                is_mtime_safe = (time.time_ns() - st_mtime_ns) > _PROTO_CACHE_MTIME_SAFETY_NS
            if is_mtime_safe:
                ent = shared_proto_bucket.get(rel_norm)
                if (
                    isinstance(ent, dict)
                    and ent.get("size") == st_size
                    and ent.get("mtime_ns") == st_mtime_ns
                    and ent.get("sig") == proto_sig
                    and isinstance(ent.get("data"), dict)
                ):
                    d_cached = ent["data"]
                    res_cached = {
                        "js_requires_network": bool(d_cached.get("js_requires_network", False)),
                        "port_mode": str(d_cached.get("port_mode") or "unresolved_port_or_service"),
                        "required_ports": {int(p) for p in (d_cached.get("required_ports") or [])},
                    }
                    self._proto_compat_cache[cache_key] = res_cached
                    return res_cached
        except OSError:
            pass

        try:
            with open(full_path, "r", encoding="utf-8", errors="replace") as fh:
                doc = yaml.load(fh, Loader=_FastYAMLLoader) or {}
        except Exception:
            doc = {}
        if not isinstance(doc, dict):
            doc = {}

        explicit_ports: Set[int] = set()
        uses_dynamic_port = False
        saw_tcp_without_port = False

        # 1. Inspect `tcp` / `network` blocks
        net_blocks: List[Any] = []
        for k in ("tcp", "network"):
            v = doc.get(k)
            if isinstance(v, list):
                net_blocks.extend(v)
        for blk in net_blocks:
            if not isinstance(blk, dict):
                continue
            blk_has_port_spec = False
            port_val = blk.get("port")
            if isinstance(port_val, int) and 1 <= port_val <= 65535:
                explicit_ports.add(port_val)
                blk_has_port_spec = True
            elif isinstance(port_val, str) and port_val.strip():
                if "{{Port" in port_val or "{{port" in port_val:
                    uses_dynamic_port = True
                    blk_has_port_spec = True
                else:
                    for tok in re.split(r"[,\s]+", port_val.strip()):
                        if _STATIC_PORT_INT_RE.match(tok):
                            pv = int(tok)
                            if 1 <= pv <= 65535:
                                explicit_ports.add(pv)
                                blk_has_port_spec = True

            hosts_val = blk.get("host") or []
            if isinstance(hosts_val, str):
                hosts_val = [hosts_val]
            if isinstance(hosts_val, list):
                for h_item in hosts_val:
                    h_s = str(h_item or "")
                    if "{{Port}}" in h_s or "{{port}}" in h_s:
                        uses_dynamic_port = True
                        blk_has_port_spec = True
                    else:
                        m_hp = re.search(r":(\d{1,5})(?:\b|$)", h_s)
                        if m_hp:
                            pv = int(m_hp.group(1))
                            if 1 <= pv <= 65535:
                                explicit_ports.add(pv)
                                blk_has_port_spec = True

            if not blk_has_port_spec:
                saw_tcp_without_port = True

        # 2. Inspect `javascript` blocks to distinguish local helpers from network-socket probes
        js_requires_net = False
        js_blocks = doc.get("javascript")
        if isinstance(js_blocks, list):
            for jblk in js_blocks:
                if not isinstance(jblk, dict):
                    continue
                code_str = str(jblk.get("code") or "")
                pre_str = str(jblk.get("pre-condition") or "")
                args_raw = jblk.get("args")
                args_dict = args_raw if isinstance(args_raw, dict) else {}

                if _JS_NETWORK_MODULE_RE.search(code_str) or _JS_NETWORK_MODULE_RE.search(pre_str):
                    js_requires_net = True
                if any(k in args_dict for k in ("Host", "Port", "thost", "tport", "TargetPort", "target_host", "target_port")):
                    js_requires_net = True
                if "args.Port" in code_str or "args.tport" in code_str:
                    js_requires_net = True

                for ak, av in args_dict.items():
                    if str(ak).lower() in ("port", "tport", "targetport", "target_port"):
                        pv_raw = str(av or "").strip()
                        if "{{Port" in pv_raw or "{{port" in pv_raw:
                            uses_dynamic_port = True
                        else:
                            for tok in re.split(r"[,\s]+", pv_raw):
                                if _STATIC_PORT_INT_RE.match(tok):
                                    pv = int(tok)
                                    if 1 <= pv <= 65535:
                                        explicit_ports.add(pv)

                for m_js_p in re.finditer(r"""(?:Port|port)\s*(?:\|\||\?[^:\n]+:)\s*["']?(\d{1,5})["']?""", code_str):
                    pv = int(m_js_p.group(1))
                    if 1 <= pv <= 65535:
                        explicit_ports.add(pv)
                for m_js_tern in re.finditer(r"""\bport\b\s*=\s*[^;\n?]*\?[^;\n:]*:\s*["']?(\d{1,5})["']?""", code_str):
                    pv = int(m_js_tern.group(1))
                    if 1 <= pv <= 65535:
                        explicit_ports.add(pv)
                for m_js_addr in re.finditer(r"""\+\s*["']:(\d{1,5})["']""", code_str):
                    pv = int(m_js_addr.group(1))
                    if 1 <= pv <= 65535:
                        explicit_ports.add(pv)

        if "network" in protos or js_requires_net:
            if explicit_ports:
                port_mode = "explicit_ports"
            elif uses_dynamic_port:
                port_mode = "dynamic_port"
            elif saw_tcp_without_port or js_requires_net:
                port_mode = "unresolved_port_or_service"
            else:
                port_mode = "unresolved_port_or_service"
        else:
            port_mode = "not_applicable"

        result = {
            "js_requires_network": js_requires_net,
            "port_mode": port_mode,
            "required_ports": explicit_ports,
        }
        self._proto_compat_cache[cache_key] = result
        if is_mtime_safe and st_size is not None and st_mtime_ns is not None:
            with _GLOBAL_PROTO_CACHE_LOCK:
                shared_proto_bucket[rel_norm] = {
                    "size": st_size,
                    "mtime_ns": st_mtime_ns,
                    "sig": proto_sig,
                    "data": {
                        "js_requires_network": bool(js_requires_net),
                        "port_mode": port_mode,
                        "required_ports": sorted(explicit_ports),
                    },
                }
            self._proto_disk_dirty_keys.add(snap_key)
        return result

    @staticmethod
    def _resolve_non_dast_targets(
        protos: Set[str],
        inventory: SequentialAssetInventory,
        proto_compat: Optional[Dict[str, Any]] = None,
        http_explicit_only_ports: Sequence[int] = (),
        external_egress_isolation_active: bool = False,
    ) -> Tuple[Optional[str], List[Dict[str, Any]], Optional[str]]:
        """
        Map a template's exact protocol set + YAML port/socket compatibility (ISS-05)
        onto matching normalized targets without blindly spraying network ports or
        forcing local JavaScript helpers through Naabu port gates.
        """
        if not protos:
            return None, [], "incompatible_protocol:empty"

        if protos & _LOCAL_ONLY_PROTOCOLS:
            return None, [], f"incompatible_protocol:{','.join(sorted(protos & _LOCAL_ONLY_PROTOCOLS))}"

        if protos == {"http"}:
            if not inventory.web_origins:
                return None, [], "incompatible_protocol_no_matching_assets:http"
            if http_explicit_only_ports:
                open_ports: Set[int] = set()
                for ep in (inventory.network_endpoints or []):
                    parsed_ep = _normalize_host_port_value(ep)
                    if parsed_ep and parsed_ep[1] > 0:
                        open_ports.add(int(parsed_ep[1]))
                for orig in (inventory.web_origins or []):
                    sp = urlsplit(str(orig))
                    if sp.port:
                        open_ports.add(int(sp.port))
                    elif sp.scheme == "https":
                        open_ports.add(443)
                    elif sp.scheme == "http":
                        open_ports.add(80)
                for ep in (inventory.tls_endpoints or []):
                    parsed_ep = _normalize_host_port_value(ep)
                    if parsed_ep and parsed_ep[1] > 0:
                        open_ports.add(int(parsed_ep[1]))
                req_http_ports = {int(p) for p in http_explicit_only_ports if int(p) > 0}
                if open_ports and req_http_ports and not (req_http_ports & open_ports):
                    ports_str = ",".join(str(p) for p in sorted(req_http_ports))
                    return None, [], f"incompatible_protocol_port_mismatch:http:required_ports={ports_str}"
            return "web_origin_list", [
                {"input": o, "input_key": f"origin|{o}", "url": o}
                for o in inventory.web_origins
            ], None

        if protos in ({"headless"}, {"headless", "http"}):
            if not inventory.web_origins:
                return None, [], f"incompatible_protocol_no_matching_assets:{'_'.join(sorted(protos))}"
            return "web_origin_list", [
                {"input": o, "input_key": f"origin|{o}", "url": o}
                for o in inventory.web_origins
            ], None

        if protos == {"dns"}:
            if not inventory.domain_targets:
                if inventory.is_local_lab:
                    return None, [], "incompatible_protocol_local_lab_dns_not_applicable"
                return None, [], "incompatible_protocol_no_matching_assets:dns"
            return "domain_list", [
                {"input": d, "input_key": f"domain|{d}", "domain": d}
                for d in inventory.domain_targets
            ], None

        if protos == {"dns", "http"}:
            if not inventory.domain_web_origins:
                if inventory.is_local_lab:
                    return None, [], "incompatible_protocol_local_lab_dns_http_not_applicable"
                return None, [], "incompatible_protocol_no_matching_assets:dns_http"
            return "domain_web_origin_list", [
                {
                    "input": o,
                    "input_key": f"domain_web|{o}",
                    "url": o,
                    "domain": _extract_host(o),
                }
                for o in inventory.domain_web_origins
            ], None

        if protos == {"ssl"}:
            if not inventory.tls_endpoints:
                return None, [], "incompatible_protocol_no_matching_assets:ssl"
            return "tls_endpoint_list", [
                {"input": ep, "input_key": f"tls|{ep}", "address": ep}
                for ep in inventory.tls_endpoints
            ], None

        if protos == {"http", "ssl"}:
            if not inventory.https_origins:
                return None, [], "incompatible_protocol_no_matching_assets:http_ssl"
            items = []
            for o in inventory.https_origins:
                sp = urlsplit(o)
                host = (sp.hostname or "").lower().rstrip(".")
                port = sp.port or 443
                items.append({
                    "input": o,
                    "input_key": f"https_ssl|{o}",
                    "url": o,
                    "tls_endpoint": f"{host}:{port}",
                })
            return "https_origin_list", items, None

        if protos in ({"websocket"}, {"http", "websocket"}):
            proto_slug = "_".join(sorted(protos))
            if not inventory.web_origins:
                return None, [], f"incompatible_protocol_no_matching_assets:{proto_slug}"
            return "web_origin_list", [
                {"input": o, "input_key": f"ws|{proto_slug}|{o}", "url": o}
                for o in inventory.web_origins
            ], None

        if protos == {"whois"}:
            if not inventory.domain_targets:
                if inventory.is_local_lab:
                    return None, [], "incompatible_protocol_local_lab_whois_not_applicable"
                return None, [], "incompatible_protocol_no_matching_assets:whois"
            return "domain_list", [
                {"input": d, "input_key": f"domain|whois|{d}", "domain": d}
                for d in inventory.domain_targets
            ], None

        if protos == {"workflow"}:
            return None, [], "incompatible_protocol_workflow_requires_workflow_runner"

        if protos in ({"dns", "ssl"}, {"dns", "http", "ssl"}):
            proto_slug = "_".join(sorted(protos))
            https_domain_origins = [
                o for o in inventory.domain_web_origins
                if str(o).lower().startswith("https://")
            ]
            if not https_domain_origins:
                if inventory.is_local_lab:
                    return None, [], f"incompatible_protocol_local_lab_{proto_slug}_not_applicable"
                return None, [], f"incompatible_protocol_no_matching_assets:{proto_slug}"
            return "domain_web_origin_list", [
                {
                    "input": o,
                    "input_key": f"domain_ssl|{proto_slug}|{o}",
                    "url": o,
                    "domain": _extract_host(o),
                }
                for o in https_domain_origins
            ], None

        compat = proto_compat or {}
        js_needs_net = bool(compat.get("js_requires_network", "network" in protos or protos == {"javascript"}))
        port_mode = str(compat.get("port_mode") or "unresolved_port_or_service")
        req_ports: Set[int] = set(compat.get("required_ports") or set())

        if protos == {"network", "ssl"}:
            if external_egress_isolation_active and not inventory.is_local_lab:
                return None, [], "incompatible_protocol_external_egress_unsupported:network_ssl"
            if port_mode == "unresolved_port_or_service":
                return None, [], "unresolved_protocol_compatibility:network_ssl_unresolved_port_or_service"
            if not inventory.tls_endpoints:
                return None, [], "incompatible_protocol_no_matching_assets:network_ssl"
            if port_mode == "explicit_ports":
                matched_tls = [
                    ep for ep in inventory.tls_endpoints
                    if (_normalize_host_port_value(ep) or ("", -1, ""))[1] in req_ports
                ]
                if not matched_tls:
                    ports_str = ",".join(str(p) for p in sorted(req_ports))
                    return None, [], f"incompatible_protocol_port_mismatch:network_ssl:required_ports={ports_str}"
            else:
                matched_tls = list(inventory.tls_endpoints)
            return "tls_endpoint_list", [
                {"input": ep, "input_key": f"tls|net_ssl|{ep}", "address": ep}
                for ep in matched_tls
            ], None

        if protos in ({"http", "javascript"}, {"headless", "javascript"}, {"headless", "http", "javascript"}) and not js_needs_net:
            proto_slug = "_".join(sorted(protos))
            if not inventory.web_origins:
                return None, [], f"incompatible_protocol_no_matching_assets:{proto_slug}"
            return "web_origin_list", [
                {"input": o, "input_key": f"origin_js|{proto_slug}|{o}", "url": o}
                for o in inventory.web_origins
            ], None

        if protos in ({"network"}, {"javascript"}):
            proto_tag = ",".join(sorted(protos))
            proto_slug = "_".join(sorted(protos))
            if external_egress_isolation_active and not inventory.is_local_lab:
                return None, [], f"incompatible_protocol_external_egress_unsupported:{proto_slug}"
            if port_mode == "unresolved_port_or_service":
                return None, [], f"unresolved_protocol_compatibility:{proto_tag}_unresolved_port_or_service"
            if not inventory.network_endpoints:
                return None, [], f"incompatible_protocol_no_matching_assets:{proto_tag}"
            if port_mode == "explicit_ports":
                matched_eps = [
                    ep for ep in inventory.network_endpoints
                    if (_normalize_host_port_value(ep) or ("", -1, ""))[1] in req_ports
                ]
                if not matched_eps:
                    ports_str = ",".join(str(p) for p in sorted(req_ports))
                    return None, [], f"incompatible_protocol_port_mismatch:{proto_tag}:required_ports={ports_str}"
            else:
                matched_eps = list(inventory.network_endpoints)
            return "network_host_port_list", [
                {"input": ep, "input_key": f"net|{ep}", "endpoint": ep}
                for ep in matched_eps
            ], None

        if protos in (
            {"http", "network"},
            {"http", "javascript"},
            {"http", "network", "ssl"},
            {"http", "javascript", "ssl"},
            {"headless", "javascript"},
            {"headless", "http", "javascript"},
        ):
            proto_slug = "_".join(sorted(protos))
            if external_egress_isolation_active and not inventory.is_local_lab and (
                "network" in protos or ("javascript" in protos and js_needs_net)
            ):
                return None, [], f"incompatible_protocol_external_egress_unsupported:{proto_slug}"
            if port_mode == "unresolved_port_or_service":
                return None, [], f"unresolved_protocol_compatibility:{proto_slug}_unresolved_port_or_service"
            origins_pool = inventory.https_origins if "ssl" in protos else inventory.web_origins
            if not origins_pool or not inventory.network_endpoints:
                return None, [], f"incompatible_protocol_no_matching_assets:{proto_slug}"
            paired_items: List[Dict[str, Any]] = []
            for o in origins_pool:
                host = _extract_host(o)
                host_eps = inventory.endpoints_by_host.get(host, [])
                if not host_eps:
                    continue
                if port_mode == "explicit_ports":
                    matching_eps = [
                        ep for ep in host_eps
                        if (_normalize_host_port_value(ep) or ("", -1, ""))[1] in req_ports
                    ]
                else:
                    matching_eps = list(host_eps)
                if matching_eps:
                    eps_sig = ",".join(matching_eps)
                    paired_items.append({
                        "input": o,
                        "input_key": f"multi|{proto_slug}|{o}|{eps_sig}",
                        "url": o,
                        "network_endpoints": list(matching_eps),
                    })
            if not paired_items:
                if port_mode == "explicit_ports" and req_ports:
                    ports_str = ",".join(str(p) for p in sorted(req_ports))
                    return None, [], f"incompatible_protocol_port_mismatch:{proto_slug}:required_ports={ports_str}"
                return None, [], f"incompatible_protocol_no_matching_assets:{proto_slug}"
            return "multi_protocol_bundle", paired_items, None

        return None, [], f"incompatible_protocol_unsupported:{'_'.join(sorted(protos))}"

    @staticmethod
    def _categorize_blocking_reason(reasons: Sequence[str]) -> str:
        priority_checks = (
            ("engine_validation_not_validated:", "engine_not_validated"),
            ("operational_policy_", "safety_policy_restricted"),
            ("target_out_of_scope_hardcoded_host:", "out_of_scope"),
            ("target_scope_unresolved", "unresolved_scope"),
            ("interactsh_oast_unavailable", "oast_deferred"),
            ("headless_browser_unavailable", "headless_unavailable"),
            ("dast_sensitive_input_unready", "sensitive_input_unready"),
            ("dast_", "dast_inputs_missing"),
            ("auth_", "auth_missing_or_invalid"),
            ("required_variables_missing:", "external_variables_missing"),
            ("unresolved_variables:", "unresolved_variables"),
            ("unresolved_protocol_", "unresolved_compatibility"),
            ("incompatible_protocol", "protocol_or_asset_incompatible"),
        )
        for prefix, cat in priority_checks:
            if any(r.startswith(prefix) for r in reasons):
                return cat
        return "other"

    @staticmethod
    def _build_group_required_flags(
        protocols: Sequence[str],
        input_mode: str,
        is_dast: bool,
        requires_headless: bool,
        interactsh_available: bool,
    ) -> List[str]:
        flags: List[str] = [
            "-pt", ",".join(protocols),
            "-etags", ",".join(sorted(OPERATIONAL_RESTRICTED_TAGS)),
            "-duc", "-nc", "-silent",
        ]
        if not interactsh_available:
            flags.append("-ni")
        if is_dast:
            flags.append("-dast")
        if input_mode != "list":
            flags.extend(["-im", input_mode])
        if requires_headless:
            flags.extend(["-headless", "-cdpe", "<cdp_ws_url>"])
        return flags

    def _query_catalog_version_stats(
        self,
        db: Session,
        repository_version_id: str,
    ) -> Dict[str, Any]:
        total_indexed = db.execute(
            select(func.count()).select_from(NucleiTemplate).where(
                NucleiTemplate.repository_version_id == repository_version_id
            )
        ).scalar_one()
        total_seq_eligible = db.execute(
            select(func.count()).select_from(NucleiTemplate).where(
                NucleiTemplate.repository_version_id == repository_version_id,
                NucleiTemplate.sequential_eligible == True,
            )
        ).scalar_one()
        ev_rows = db.execute(
            select(
                text("COALESCE(policy_details->'engine_validation'->>'status', 'none')"),
                func.count(),
            )
            .where(
                NucleiTemplate.repository_version_id == repository_version_id,
                NucleiTemplate.sequential_eligible == True,
            )
            .group_by(text("COALESCE(policy_details->'engine_validation'->>'status', 'none')"))
        ).all()
        ev_counts = {str(status): int(cnt) for status, cnt in ev_rows}
        return {
            "total_catalog_indexed_count": int(total_indexed),
            "total_sequential_eligible_count": int(total_seq_eligible),
            "engine_validation_counts": ev_counts,
        }

    def build_execution_plan(
        self,
        session_dir: str,
        repository_version_id: Optional[str] = None,
        scan_job_id: Optional[str] = None,
        target: Optional[str] = None,
        authorized_scopes: Optional[Sequence[str]] = None,
        require_active_version: bool = False,
        verify_snapshot: bool = False,
        verify_server_headless: bool = True,
        allow_loopback_for_tests: bool = False,
        asset_inventory: Optional[SequentialAssetInventory] = None,
        protected_input_store: Optional[EphemeralProtectedInputStore] = None,
        owner_id: Optional[str] = None,
        metrics_clock: Optional[Callable[[], float]] = None,
        attempt_id: Optional[str] = None,
        pre_plan_phases_ms: Optional[Dict[str, Any]] = None,
        pipeline_started_at: Optional[float] = None,
        external_egress_isolation_active: bool = False,
    ) -> SequentialExecutionPlan:
        """
        Build a complete, non-executing `SequentialExecutionPlan` using comprehensive
        eligibility-based template selection over PostgreSQL + readiness services.

        Raises `SequentialPlanningError` / `RepositoryUnavailableError` /
        `StagingExecutionBlockedError` / `PlanIntegrityError` cleanly (never falls
        back silently to legacy selection).
        """
        metrics = _PlanningMetrics(metrics_clock)
        attempt_id = _resolve_metrics_attempt_id(session_dir, attempt_id)
        metrics._pipeline_t0 = _PlanningMetrics._valid_reading(pipeline_started_at)
        if pre_plan_phases_ms:
            metrics.merge_phases(pre_plan_phases_ms)
        _pt = metrics.now()
        try:
            db, owns = self._get_session()
        except Exception as exc:
            # Session open failed before any DB handle exists: record the failure
            # status (exception class name only — never message contents) and
            # re-raise unchanged. No session was created, so none is closed.
            _write_planning_metrics_sidecar(
                session_dir,
                metrics.to_dict(status="failed", error_type=type(exc).__name__, attempt_id=attempt_id),
                attempt_id=attempt_id,
            )
            raise
        metrics.add_phase("db_session_open_ms", _pt)
        try:
            selection_svc = TemplateSelectionService(
                session=db,
                headless_readiness_service=self._headless_service,
                auth_vars_readiness_service=self._auth_vars_service,
            )

            # 1. Resolve repository version dynamically (never hardcode catalog numbers)
            _pt = metrics.now()
            target_version_id = repository_version_id
            if not target_version_id:
                active_rec = db.execute(
                    text("SELECT id FROM template_repository_versions WHERE status = 'active' LIMIT 1")
                ).fetchone()
                if active_rec:
                    target_version_id = str(active_rec[0])
                elif not require_active_version:
                    # Explicit inspectable fallback only within version lookup if active is not yet published
                    latest_rec = db.execute(
                        text(
                            "SELECT id FROM template_repository_versions "
                            "WHERE status IN ('active', 'staging') ORDER BY created_at DESC LIMIT 1"
                        )
                    ).fetchone()
                    if latest_rec:
                        target_version_id = str(latest_rec[0])

            if not target_version_id:
                raise RepositoryUnavailableError(
                    "No repository version found in template_repository_versions."
                )

            version_info: Optional[VersionInfo] = selection_svc.get_version_info(target_version_id)
            if version_info is None:
                raise RepositoryUnavailableError(
                    f"Repository version '{target_version_id}' does not exist in catalog."
                )

            is_staging = (version_info.status != "active")
            staging_reason: Optional[str] = None
            if is_staging:
                staging_reason = (
                    f"Repository version '{version_info.upstream_version}' ({version_info.version_id}) "
                    f"is in '{version_info.status}' status and cannot be executed in live scans."
                )
                if require_active_version:
                    raise StagingExecutionBlockedError(staging_reason)
            metrics.add_phase("version_resolve_ms", _pt)

            # 2. Verify snapshot directory & cryptographic integrity
            _pt = metrics.now()
            repo_rel = version_info.repository_path
            snap_dir = os.path.join(BASE_DIR, repo_rel) if not os.path.isabs(repo_rel) else repo_rel
            if not os.path.isdir(snap_dir):
                raise PlanIntegrityError(
                    f"Immutable template snapshot directory missing on disk: {snap_dir}"
                )

            check_active_lifecycle(scan_job_id)
            snapshot_verified = False
            if verify_snapshot:
                ok_snap, snap_details = verify_snapshot_integrity(version_info.version_id, db=db)
                metrics.set_counter("snapshot_files_verified", (snap_details or {}).get("file_count"))
                if not ok_snap:
                    raise PlanIntegrityError(
                        f"Snapshot cryptographic verification failed: {snap_details}"
                    )
                snapshot_verified = True
            metrics.add_phase("snapshot_verify_ms", _pt)
            check_active_lifecycle(scan_job_id)
            report_lifecycle_progress(
                scan_job_id,
                stage="phase3_vulnerabilities",
                tool="nuclei_planning",
                work_done=0,
                work_total=1,
            )

            # 3. Query catalog stats & ALL sequential-eligible templates (no tech/severity/budget narrowing!)
            _pt = metrics.now()
            catalog_stats = self._query_catalog_version_stats(db, version_info.version_id)
            eligible_templates: List[TemplateRecord] = selection_svc.get_sequential_set(
                repository_version_id=version_info.version_id,
                filters=TemplateFilter(),
            )
            metrics.set_counter("catalog_indexed_total", catalog_stats.get("total_catalog_indexed_count"))
            metrics.set_counter("eligible_loaded_count", len(eligible_templates))
            metrics.add_phase("catalog_query_ms", _pt)
            if not eligible_templates and catalog_stats["total_sequential_eligible_count"] > 0:
                raise SequentialPlanningError(
                    "Inconsistent state: sequential_eligible count > 0 but query returned 0 rows."
                )

            # 4. Collect & normalize Stage 1 & Stage 2 assets cleanly
            _pt = metrics.now()
            if asset_inventory is not None:
                inventory = asset_inventory
                if inventory.dast_context is not None:
                    inventory.dast_context = SequentialAssetCollector._sanitize_dast_context(
                        raw_dast_ctx=inventory.dast_context,
                        protected_input_store=protected_input_store,
                        sensitive_unready=inventory.sensitive_inputs_unready,
                        sensitive_dast_refs=inventory.sensitive_dast_refs,
                        sensitive_record_refs=inventory.sensitive_record_refs,
                    )
            else:
                inventory = SequentialAssetCollector.from_session_dir(
                    session_dir=session_dir,
                    target=target,
                    authorized_scopes=authorized_scopes,
                    allow_loopback_for_tests=allow_loopback_for_tests,
                    protected_input_store=protected_input_store,
                )
            metrics.add_phase("asset_inventory_ms", _pt)

            # 5. Query server-verified Headless readiness & initialize shared readiness analyzers
            _pt = metrics.now()
            check_active_lifecycle(scan_job_id)
            headless_report = self._headless_service.check_readiness(force_refresh=False)
            check_active_lifecycle(scan_job_id)
            report_lifecycle_progress(
                scan_job_id,
                stage="phase3_vulnerabilities",
                tool="nuclei_planning",
                work_done=0,
                work_total=len(eligible_templates),
            )
            headless_available = bool(getattr(headless_report, "ready", False))
            headless_block_reasons = list(getattr(headless_report, "blocking_reasons", []) or [])

            verified_stat_map = (
                get_verified_snapshot_stat_map(version_info.version_id, version_info.snapshot_hash, snap_dir)
                if snapshot_verified
                else None
            )
            dast_svc = self._dast_service or DastReadinessService(
                snapshot_dir=snap_dir,
                precomputed_stat_map=verified_stat_map,
            )
            auth_svc = self._auth_vars_service or AuthVarsReadinessService(
                snapshot_dir=snap_dir,
                precomputed_stat_map=verified_stat_map,
            )
            if self._dast_service is not None and verified_stat_map is not None:
                try:
                    self._dast_service._precomputed_stat_map = verified_stat_map
                except Exception:
                    pass
            if self._auth_vars_service is not None and verified_stat_map is not None:
                try:
                    self._auth_vars_service._precomputed_stat_map = verified_stat_map
                except Exception:
                    pass
            interactsh_available = False  # Strictly deferred in Phase 7.3.1

            seq_auth_ctx = AuthVarsContext.for_sequential_scan(
                target=inventory.primary_target or "",
                authorized_scopes=inventory.authorized_scopes,
                owner_id=owner_id,
                allow_loopback_for_tests=allow_loopback_for_tests,
                session_dir=session_dir,
            )
            metrics.add_phase("headless_readiness_ms", _pt)

            # 6. Evaluate each eligible template independently without dropping multi-protocol/DAST needs
            _pt_eval = metrics.now()
            _auth_cache_size_before = len(getattr(auth_svc, "_cache", {}) or {})
            _proto_cache_size_before = len(self._proto_compat_cache)
            planned_templates: List[TemplateExecutionEntry] = []
            blocked_templates: List[BlockedTemplateEntry] = []
            blocking_cat_counts: Dict[str, int] = {}
            blocking_reason_counts: Dict[str, int] = {}
            seen_global_pairs: Set[Tuple[str, str]] = set()

            # Group bucket key -> mutable group aggregator
            GroupKey = Tuple[Tuple[str, ...], str, str, bool, bool, Tuple[str, ...]]
            grouped_buckets: Dict[GroupKey, Dict[str, Any]] = {}

            total_eligible_n = len(eligible_templates)
            for t_idx, t in enumerate(eligible_templates):
                if t_idx % 200 == 0:
                    check_active_lifecycle(scan_job_id)
                    report_lifecycle_progress(
                        scan_job_id,
                        stage="phase3_vulnerabilities",
                        tool="nuclei_planning",
                        work_done=t_idx + 1,
                        work_total=total_eligible_n,
                    )
                tags_low = [str(tg).lower() for tg in (t.tags or [])]
                protos_norm = sorted({str(p).lower() for p in (t.protocols or []) if str(p).strip()})
                protos_set = set(protos_norm)
                is_dast = (t.relative_path or "").replace("\\", "/").startswith("dast/") or ("dast" in tags_low)

                reasons: List[str] = []

                # Condition A: Engine validation
                if t.engine_validation_status != VALIDATION_STATUS_VALIDATED:
                    reasons.append(f"engine_validation_not_validated:{t.engine_validation_status or 'missing'}")

                # Condition B: Headless readiness
                needs_headless = bool(t.requires_headless or ("headless" in protos_set))
                if needs_headless and not headless_available:
                    reasons.append("headless_browser_unavailable")
                    for hbr in headless_block_reasons:
                        reasons.append(f"headless_isolation:{hbr}")

                # Condition C: OAST deferred
                if t.requires_interactsh and not interactsh_available:
                    reasons.append("interactsh_oast_unavailable")

                # Condition D: Auth / Variables / Operational safety policy / Hardcoded host scope
                syn_pd = self._build_synthetic_policy_details(t)
                _pt = metrics.now()
                auth_req = auth_svc.inspect_template(
                    template_id=t.template_id,
                    relative_path=t.relative_path,
                    protocols=t.protocols,
                    tags=t.tags,
                    policy_details=syn_pd,
                )
                metrics.add_nested("auth_vars_inspect_ms", _pt)
                metrics.set_counter("auth_inspect_calls", int(metrics.counters.get("auth_inspect_calls", 0)) + 1)
                _pt = metrics.now()
                ok_av, av_reasons, _ = evaluate_template_auth_and_vars(
                    req=auth_req,
                    auth_vars_context=seq_auth_ctx,
                    target=inventory.primary_target,
                    authorized_scopes=inventory.authorized_scopes,
                    allow_intrusive=False,
                )
                metrics.add_nested("auth_vars_evaluate_ms", _pt)
                if not ok_av:
                    reasons.extend(av_reasons)

                # Condition E: Target Compatibility & DAST Input Readiness
                matched_input_type: Optional[str] = None
                matched_input_mode: str = "list"
                matched_targets: List[Dict[str, Any]] = []

                if is_dast:
                    if inventory.dast_context is None or not inventory.dast_context.has_any_inputs:
                        if inventory.sensitive_inputs_unready:
                            reasons.append("dast_sensitive_input_unready_no_secure_storage")
                        else:
                            reasons.append("dast_no_in_scope_inputs")
                    else:
                        _pt = metrics.now()
                        dast_req = dast_svc.inspect_template(
                            template_id=t.template_id,
                            relative_path=t.relative_path,
                            protocols=t.protocols,
                            tags=t.tags,
                            policy_details=syn_pd,
                        )
                        metrics.add_nested("dast_inspect_ms", _pt)
                        metrics.set_counter("dast_inspect_calls", int(metrics.counters.get("dast_inspect_calls", 0)) + 1)
                        _pt = metrics.now()
                        ok_dast, dast_reasons = evaluate_dast_template_inputs(
                            dast_req,
                            inventory.dast_context,
                            enforce_key_value_filters=True,
                        )
                        if ok_dast:
                            d_recs = self._matching_dast_records(
                                dast_req,
                                inventory.dast_context,
                                sensitive_record_refs=inventory.sensitive_record_refs,
                            )
                        else:
                            d_recs = None
                        metrics.add_nested("dast_match_ms", _pt)
                        if not ok_dast:
                            if inventory.sensitive_inputs_unready and any(r.startswith("dast_") for r in dast_reasons):
                                reasons.append("dast_sensitive_input_unready_no_secure_storage")
                            reasons.extend(dast_reasons)
                        else:
                            if not d_recs:
                                if inventory.sensitive_inputs_unready:
                                    reasons.append("dast_sensitive_input_unready_no_secure_storage")
                                reasons.append("dast_no_matching_in_scope_records")
                            else:
                                uses_jsonl = any(
                                    r.method != "GET" or r.has_body or r.has_custom_headers or r.has_cookies
                                    for r in d_recs
                                )
                                matched_input_mode = "jsonl" if uses_jsonl else "list"
                                matched_input_type = "dast_jsonl" if uses_jsonl else "dast_url_list"
                                for r in d_recs:
                                    prot_pair = inventory.sensitive_record_refs.get(id(r))
                                    if prot_pair is None:
                                        prot_pair = inventory.sensitive_dast_refs.get(_dast_input_identity_key(r))
                                    ikey = prot_pair[1] if prot_pair is not None else _dast_input_identity_key(r)
                                    entry_obj: Dict[str, Any] = {
                                        "input": r.url,
                                        "input_key": ikey,
                                        "method": r.method,
                                        "url": r.url,
                                        "source": r.source,
                                    }
                                    if prot_pair is not None:
                                        entry_obj["protected_input_ref"] = prot_pair[0]
                                        entry_obj["raw_input_identity"] = prot_pair[1]
                                    if uses_jsonl:
                                        entry_obj["jsonl_record"] = r.to_nuclei_jsonl_obj()
                                    matched_targets.append(entry_obj)
                else:
                    _pt = metrics.now()
                    proto_compat = self._inspect_protocol_compatibility(
                        snap_dir,
                        t,
                        precomputed_stat_map=verified_stat_map,
                    )
                    matched_input_type, matched_targets, proto_err = self._resolve_non_dast_targets(
                        protos=protos_set,
                        inventory=inventory,
                        proto_compat=proto_compat,
                        http_explicit_only_ports=auth_req.http_explicit_only_ports,
                        external_egress_isolation_active=external_egress_isolation_active,
                    )
                    metrics.add_nested("protocol_compat_resolve_ms", _pt)
                    if proto_err:
                        reasons.append(proto_err)
                    matched_input_mode = "list"

                # Deduplicate blocking reasons cleanly
                _pt = metrics.now()
                _redact_timing_recorded = False
                unique_reasons: List[str] = []
                for r in reasons:
                    clean_r = seq_auth_ctx.redact_text(r)
                    if clean_r not in unique_reasons:
                        unique_reasons.append(clean_r)

                if unique_reasons or not matched_targets or not matched_input_type:
                    if not unique_reasons:
                        unique_reasons.append("no_compatible_in_scope_targets")
                    # Early-exit path: record the redact interval exactly once.
                    metrics.add_nested("reason_redact_and_bucket_ms", _pt)
                    _redact_timing_recorded = True
                    cat = self._categorize_blocking_reason(unique_reasons)
                    blocking_cat_counts[cat] = blocking_cat_counts.get(cat, 0) + 1
                    for ur in unique_reasons:
                        rkey = ur.split(":", 1)[0]
                        blocking_reason_counts[rkey] = blocking_reason_counts.get(rkey, 0) + 1
                    blocked_templates.append(
                        BlockedTemplateEntry(
                            template_id=t.template_id,
                            relative_path=t.relative_path,
                            content_hash=t.content_hash,
                            protocols=protos_norm,
                            severity=t.severity,
                            blocking_reasons=unique_reasons,
                            primary_blocking_category=cat,
                        )
                    )
                    continue

                # Template passed ALL gates — deduplicate `(template_id, input_key)` pairs cleanly
                deduped_targets: List[Dict[str, Any]] = []
                for mt in matched_targets:
                    pair_key = (t.template_id, mt["input_key"])
                    if pair_key not in seen_global_pairs:
                        seen_global_pairs.add(pair_key)
                        deduped_targets.append(mt)

                if not deduped_targets:
                    # Early-exit path: record the redact interval exactly once.
                    metrics.add_nested("reason_redact_and_bucket_ms", _pt)
                    continue

                planned_templates.append(
                    TemplateExecutionEntry(
                        template_id=t.template_id,
                        relative_path=t.relative_path,
                        content_hash=t.content_hash,
                        protocols=protos_norm,
                        severity=t.severity,
                        tags=list(t.tags or []),
                        policy_version=t.policy_version,
                        engine_validation_status=t.engine_validation_status,
                        is_dast=is_dast,
                        requires_headless=needs_headless,
                        requires_interactsh=bool(t.requires_interactsh),
                        requires_authentication=bool(t.requires_authentication),
                        requires_variables=list(t.requires_variables or []),
                    )
                )

                targets_sig = tuple(mt["input_key"] for mt in deduped_targets)
                gkey: GroupKey = (
                    tuple(protos_norm),
                    matched_input_mode,
                    matched_input_type,
                    is_dast,
                    needs_headless,
                    targets_sig,
                )
                bucket = grouped_buckets.get(gkey)
                if bucket is None:
                    bucket = {
                        "protocols": protos_norm,
                        "input_mode": matched_input_mode,
                        "input_type": matched_input_type,
                        "is_dast": is_dast,
                        "requires_headless": needs_headless,
                        "requires_auth_context": bool(auth_req.requires_external_auth),
                        "template_ids": [],
                        "template_hashes": {},
                        "template_paths": {},
                        "target_inputs": deduped_targets,
                    }
                    grouped_buckets[gkey] = bucket

                bucket["template_ids"].append(t.template_id)
                bucket["template_hashes"][t.template_id] = t.content_hash
                bucket["template_paths"][t.template_id] = t.relative_path
                if not _redact_timing_recorded:
                    metrics.add_nested("reason_redact_and_bucket_ms", _pt)

            metrics.add_phase("template_evaluation_ms", _pt_eval)
            # Persist newly parsed readiness caches once per planning pass (outside snapshot dir)
            if hasattr(auth_svc, "flush_disk_cache"):
                auth_svc.flush_disk_cache()
            if hasattr(dast_svc, "flush_disk_cache"):
                dast_svc.flush_disk_cache()
            self._flush_proto_disk_cache()
            metrics.set_counter("planned_templates_count", len(planned_templates))
            metrics.set_counter("blocked_templates_count", len(blocked_templates))
            metrics.set_counter("planned_pairs_count", len(seen_global_pairs))
            # Cache-growth counters: these measure the NET GROWTH of in-memory cache
            # entry counts during template evaluation (entries added, not hits), NOT
            # the number of YAML file-read operations, which is not directly observed.
            metrics.set_counter(
                "auth_yaml_cache_entries_added",
                len(getattr(auth_svc, "_cache", {}) or {}) - _auth_cache_size_before,
            )
            metrics.set_counter(
                "protocol_yaml_cache_entries_added",
                len(self._proto_compat_cache) - _proto_cache_size_before,
            )

            # 7. Assemble deterministic PlannedExecutionGroup objects (Task 3.4 priority ordering; 0 templates dropped)
            _pt = metrics.now()
            _SEVERITY_PRIORITY: Dict[str, int] = {
                "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5,
            }
            _GENERIC_PRIORITY_TAGS: frozenset[str] = frozenset({
                "http", "https", "cve", "vuln", "vulnerability", "exposure", "panel", "tech",
                "misc", "misconfig", "misconfiguration", "detect", "discovery", "unauth",
                "kev", "vkev", "edb", "packetstorm", "seclists", "huntr", "hackerone",
                "fuzz", "dast", "headless", "ssl", "tls", "dns", "network", "javascript",
                "authenticated", "default-login", "login", "auth-bypass", "passive",
                "cve2017", "cve2018", "cve2019", "cve2020", "cve2021", "cve2022",
                "cve2023", "cve2024", "cve2025", "cve2026",
            })
            _TECH_SYNONYMS: Dict[str, Tuple[str, ...]] = {
                "express": ("express", "node", "nodejs"),
                "node.js": ("node", "nodejs", "express"),
                "nodejs": ("node", "nodejs", "express"),
                "wordpress": ("wordpress", "wp", "wp-plugin", "wp-theme"),
                "microsoft iis": ("iis", "asp", "aspx", "aspnet"),
                "apache http server": ("apache", "httpd"),
                "apache tomcat": ("tomcat", "apache"),
                "google angular": ("angular", "angularjs"),
            }
            tech_tokens: Set[str] = set()
            for raw_t in (inventory.observed_technologies or []):
                rt_low = str(raw_t or "").strip().lower()
                if not rt_low:
                    continue
                base_t = rt_low.split(":", 1)[0].split("/", 1)[0].strip()
                for cand_t in (base_t, base_t.split(" ", 1)[0].strip()):
                    if cand_t and len(cand_t) >= 2 and cand_t not in _GENERIC_PRIORITY_TAGS:
                        tech_tokens.add(cand_t)
                for syn_k, syn_vals in _TECH_SYNONYMS.items():
                    if syn_k in rt_low:
                        tech_tokens.update(syn_vals)

            planned_by_id: Dict[str, TemplateExecutionEntry] = {pt.template_id: pt for pt in planned_templates}

            def _is_tech_matched(tid: str) -> bool:
                if not tech_tokens:
                    return False
                pt_obj = planned_by_id.get(tid)
                if pt_obj is None:
                    return False
                return any(
                    str(tg).strip().lower() in tech_tokens
                    and str(tg).strip().lower() not in _GENERIC_PRIORITY_TAGS
                    for tg in (pt_obj.tags or [])
                )

            def _template_priority_key(tid: str) -> Tuple[int, int, str]:
                pt_obj = planned_by_id.get(tid)
                sev_rank = _SEVERITY_PRIORITY.get(str(pt_obj.severity if pt_obj else "unknown").lower(), 5)
                return (0 if _is_tech_matched(tid) else 1, sev_rank, tid)

            def _group_priority_key(kv: Tuple[GroupKey, Dict[str, Any]]) -> Tuple[Any, ...]:
                gk, bkt = kv
                if bkt["is_dast"] and not bkt["requires_headless"]:
                    tier = 0
                elif bkt["is_dast"]:
                    tier = 1
                elif bkt["protocols"] == ["http"] and not bkt["requires_headless"]:
                    tier = 2
                elif "http" in bkt["protocols"] and not bkt["requires_headless"]:
                    tier = 3
                elif bkt["protocols"] == ["ssl"]:
                    tier = 4
                elif bkt["requires_headless"]:
                    tier = 5
                else:
                    tier = 6
                has_tech_match = 0 if any(_is_tech_matched(tid) for tid in bkt["template_ids"]) else 1
                best_sev = min(
                    (_SEVERITY_PRIORITY.get(str(planned_by_id[tid].severity or "unknown").lower(), 5)
                     for tid in bkt["template_ids"] if tid in planned_by_id),
                    default=5,
                )
                return (tier, has_tech_match, best_sev, gk[0], gk[2], gk[5])

            execution_groups: List[PlannedExecutionGroup] = []
            for idx, (gkey, b) in enumerate(sorted(grouped_buckets.items(), key=_group_priority_key), start=1):
                b["template_ids"] = sorted(b["template_ids"], key=_template_priority_key)
                proto_slug = "_".join(b["protocols"]) or "unknown"
                dast_tag = "dast_" if b["is_dast"] else ""
                gid = f"grp-{idx:03d}-{dast_tag}{proto_slug}-{b['input_mode']}"
                t_count = len(b["template_ids"])
                tgt_count = len(b["target_inputs"])
                execution_groups.append(
                    PlannedExecutionGroup(
                        group_id=gid,
                        protocols=b["protocols"],
                        input_type=b["input_type"],
                        nuclei_input_mode=b["input_mode"],
                        is_dast=b["is_dast"],
                        requires_headless=b["requires_headless"],
                        requires_auth_context=b["requires_auth_context"],
                        template_ids=b["template_ids"],
                        template_hashes=b["template_hashes"],
                        template_paths=b["template_paths"],
                        target_inputs=b["target_inputs"],
                        template_count=t_count,
                        target_count=tgt_count,
                        planned_pairs_count=t_count * tgt_count,
                        required_flags=self._build_group_required_flags(
                            protocols=b["protocols"],
                            input_mode=b["input_mode"],
                            is_dast=b["is_dast"],
                            requires_headless=b["requires_headless"],
                            interactsh_available=interactsh_available,
                        ),
                        revalidation_required=True,
                    )
                )
            metrics.add_phase("group_assembly_ms", _pt)
            metrics.set_counter("execution_groups_count", len(execution_groups))

            # 8. Coverage Statistics (strictly separates unique templates vs pairs)
            _pt = metrics.now()
            by_protocol: Dict[str, int] = {}
            by_severity: Dict[str, int] = {}
            multi_proto_planned = 0
            dast_planned = 0
            headless_planned = 0
            for pt in planned_templates:
                by_severity[pt.severity] = by_severity.get(pt.severity, 0) + 1
                if len(pt.protocols) > 1:
                    multi_proto_planned += 1
                if pt.is_dast:
                    dast_planned += 1
                if pt.requires_headless:
                    headless_planned += 1
                for pr in pt.protocols:
                    by_protocol[pr] = by_protocol.get(pr, 0) + 1

            total_planned_pairs = sum(g.planned_pairs_count for g in execution_groups)
            assert len(seen_global_pairs) == total_planned_pairs, (
                f"Invariant violation: unique pairs {len(seen_global_pairs)} != sum(groups) {total_planned_pairs}"
            )

            coverage_stats = {
                "total_catalog_indexed_count": catalog_stats["total_catalog_indexed_count"],
                "total_sequential_eligible_count": catalog_stats["total_sequential_eligible_count"],
                "engine_validation_counts": catalog_stats["engine_validation_counts"],
                "unique_planned_templates_count": len(planned_templates),
                "planned_template_target_pairs_count": total_planned_pairs,
                "unique_blocked_templates_count": len(blocked_templates),
                "execution_groups_count": len(execution_groups),
                "planned_dast_templates_count": dast_planned,
                "planned_headless_templates_count": headless_planned,
                "planned_multi_protocol_templates_count": multi_proto_planned,
                "planned_by_protocol": dict(sorted(by_protocol.items())),
                "planned_by_severity": dict(sorted(by_severity.items())),
                "blocking_by_category": dict(sorted(blocking_cat_counts.items())),
                "blocking_by_reason": dict(sorted(blocking_reason_counts.items())),
                "unresolved_compatibility_cases_count": blocking_cat_counts.get("unresolved_compatibility", 0),
                "sensitive_inputs_unready_count": len(inventory.sensitive_inputs_unready),
                "protected_sensitive_inputs_count": len(inventory.sensitive_dast_refs),
                "deduplicated_mirror_origins_count": len(inventory.deduplicated_mirror_origins),
                "batch_priority_order": "dast_first_then_tech_matched_then_severity",
                "httpx_tech_narrowing_applied": False,
                "severity_exclusion_applied": False,
                "legacy_budget_cap_applied": False,
                "wapiti_used_as_nuclei_substitute": False,
            }

            oast_blocked_cnt = int(blocking_reason_counts.get("interactsh_oast_unavailable", 0) or 0)
            exec_reqs = {
                "headless_available": headless_available,
                "headless_blocking_reasons": headless_block_reasons,
                "headless_needed_by_plan": headless_planned > 0,
                "dast_needed_by_plan": dast_planned > 0,
                "oast_available": False,
                "oast_status": "unavailable_no_self_hosted_server",
                "oast_blocked_templates_count": oast_blocked_cnt,
                "operational_excluded_tags": sorted(OPERATIONAL_RESTRICTED_TAGS),
                "allow_intrusive": False,
                "user_input_required_in_sequential": "target_only",
            }

            execution_permitted = (
                (not is_staging)
                and len(planned_templates) > 0
                and len(execution_groups) > 0
            )
            job_id = scan_job_id or f"seq-plan-{uuid.uuid4().hex[:12]}"

            plan = SequentialExecutionPlan(
                scan_job_id=job_id,
                repository_version_id=version_info.version_id,
                upstream_templates_version=version_info.upstream_version,
                upstream_templates_commit=version_info.upstream_commit,
                repository_status=version_info.status,
                repository_snapshot_hash=version_info.snapshot_hash,
                snapshot_verified=snapshot_verified,
                classification_policy_version=str(version_info.policy_version or "v1.2.0"),
                nuclei_engine_version=NUCLEI_ENGINE_VERSION,
                nuclei_image_digest=NUCLEI_ENGINE_DIGEST,
                nuclei_docker_image=NUCLEI_DOCKER_IMAGE,
                authorized_target_scope={
                    "primary_target": inventory.primary_target,
                    "target_type": inventory.target_type,
                    "authorized_scopes": list(inventory.authorized_scopes),
                    "excluded_out_of_scope_count": len(inventory.excluded_out_of_scope_assets),
                },
                planned_templates=planned_templates,
                compatible_targets_and_inputs=inventory.to_dict(),
                planned_execution_groups=execution_groups,
                execution_requirements=exec_reqs,
                blocked_templates=blocked_templates,
                coverage_statistics=coverage_stats,
                execution_permitted=execution_permitted,
                staging_blocked=is_staging,
                staging_block_reason=staging_reason,
            )
            check_active_lifecycle(scan_job_id)
            plan = plan.finalize()
            metrics.add_phase("stats_finalize_ms", _pt)
            plan.planning_metrics = metrics.to_dict(status="completed", attempt_id=attempt_id)
            return plan
        except Exception as exc:
            _write_planning_metrics_sidecar(
                session_dir,
                metrics.to_dict(status="failed", error_type=type(exc).__name__, attempt_id=attempt_id),
                attempt_id=attempt_id,
            )
            raise
        finally:
            if owns:
                db.close()


# ---------------------------------------------------------------------------
# Phase 7.3.2 Pre-Execution Guard Contract (Fail-Closed Re-Validation)
# ---------------------------------------------------------------------------

def _extract_flag_value(flags: Sequence[str], flag_name: str) -> Optional[str]:
    for idx, tok in enumerate(flags):
        if tok == flag_name and idx + 1 < len(flags):
            return str(flags[idx + 1])
    return None


def validate_plan_for_execution(
    plan: SequentialExecutionPlan,
    snapshot_dir: Optional[str] = None,
    verify_template_hashes: bool = True,
    verify_full_snapshot_tree: bool = False,
    allow_loopback_for_tests: bool = False,
    db: Optional[Session] = None,
    verify_live_headless: bool = False,
    headless_service: Optional[HeadlessReadinessService] = None,
    session_dir: Optional[str] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Mandatory pre-execution re-verification gate required before Phase 7.3.2's shared
    executor may launch any Nuclei container against this plan (ISS-01 & ISS-02):
      1. Verifies manifest tamper-detection hash (`manifest_hash`), `planned_only`, and engine provenance.
      2. ALWAYS queries trusted DB (`TemplateRepositoryVersion`) — `snapshot_dir` can never bypass
         `active` status, snapshot hash, policy version, or trusted path equality checks.
      3. Cross-checks every planned template against trusted DB `NucleiTemplate` rows
         (`sequential_eligible`, `engine_validation`, `relative_path`, `content_hash`, protocols, safety tags),
         plus zero overlap with `blocked_templates` and safe snapshot-contained YAML paths.
      4. Verifies full execution group integrity: `template_ids`/`template_paths`/`template_hashes` parity,
         counts, `-pt`/`-etags`/`-ni`/`-dast`/`-im`/`-headless`/`-cdpe` flags, target membership in
         compatible authorized inventory, no duplicate `(template_id, input_key)` pairs, live scope & SSRF,
         and optional live Headless readiness verification when required.
    """
    check_active_lifecycle(plan.scan_job_id)

    if plan.manifest_hash != plan.compute_manifest_hash():
        raise PlanIntegrityError("Plan manifest_hash failed canonical integrity verification.")

    if plan.execution_state != "planned_only":
        raise PlanIntegrityError(
            f"Refusing to execute non-planned manifest execution_state={plan.execution_state!r}"
        )

    if plan.nuclei_engine_version != NUCLEI_ENGINE_VERSION or plan.nuclei_image_digest != NUCLEI_ENGINE_DIGEST:
        raise PlanIntegrityError(
            f"Nuclei engine provenance mismatch: plan=({plan.nuclei_engine_version}, {plan.nuclei_image_digest}) "
            f"vs active=({NUCLEI_ENGINE_VERSION}, {NUCLEI_ENGINE_DIGEST})"
        )

    if not plan.planned_execution_groups or not plan.planned_templates:
        raise SequentialPlanningError("Refusing to execute an empty execution plan.")

    # ISS-01: Mandatory trusted catalog DB verification — NEVER bypassed by `snapshot_dir`
    active_db = db
    owns_db = False
    if active_db is None:
        try:
            active_db = SessionLocal()
            owns_db = True
        except Exception as exc:
            raise RepositoryUnavailableError(
                f"Failed to acquire trusted template catalog session: {exc}"
            ) from exc

    try:
        try:
            ver_rec = get_version(plan.repository_version_id, db=active_db)
        except Exception as exc:
            raise RepositoryUnavailableError(
                f"Trusted repository version lookup failed: {exc}"
            ) from exc

        if ver_rec is None:
            raise RepositoryUnavailableError(
                f"Repository version '{plan.repository_version_id}' missing from trusted catalog."
            )

        if ver_rec.status != "active":
            raise StagingExecutionBlockedError(
                f"Trusted catalog version '{ver_rec.id}' is in status '{ver_rec.status}', not 'active'."
            )

        if plan.repository_status != "active" or plan.staging_blocked or not plan.execution_permitted:
            raise StagingExecutionBlockedError(
                plan.staging_block_reason
                or f"Execution blocked: repository_status={plan.repository_status!r}, execution_permitted={plan.execution_permitted}"
            )

        if ver_rec.snapshot_hash != plan.repository_snapshot_hash:
            raise PlanIntegrityError(
                "Plan repository_snapshot_hash does not match trusted catalog version."
            )

        db_policy = str(ver_rec.policy_version or "").strip()
        plan_policy = str(plan.classification_policy_version or "").strip()
        if not db_policy or db_policy != plan_policy:
            raise PlanIntegrityError(
                f"Classification policy mismatch: plan={plan_policy!r} vs trusted={db_policy!r}"
            )

        if (
            ver_rec.upstream_version != plan.upstream_templates_version
            or ver_rec.upstream_commit != plan.upstream_templates_commit
        ):
            raise PlanIntegrityError(
                "Plan upstream repository version/commit does not match trusted catalog record."
            )

        rel_p = ver_rec.repository_path
        trusted_snap_raw = os.path.join(BASE_DIR, rel_p) if not os.path.isabs(rel_p) else rel_p
        trusted_snap = os.path.realpath(trusted_snap_raw)
        if not trusted_snap or not os.path.isdir(trusted_snap):
            raise PlanIntegrityError(f"Trusted snapshot directory unavailable: {trusted_snap!r}")

        if snapshot_dir is not None and os.path.realpath(snapshot_dir) != trusted_snap:
            raise PlanIntegrityError(
                f"Provided snapshot_dir {os.path.realpath(snapshot_dir)!r} does not match "
                f"trusted repository path {trusted_snap!r}."
            )

        if verify_full_snapshot_tree:
            ok_snap, snap_info = verify_snapshot_integrity(plan.repository_version_id, db=active_db)
            if not ok_snap:
                raise PlanIntegrityError(f"Snapshot tree integrity check failed: {snap_info}")

        # ISS-02: Trusted DB template eligibility & provenance verification
        planned_map: Dict[str, TemplateExecutionEntry] = {}
        for entry in plan.planned_templates:
            if entry.template_id in planned_map:
                raise PlanIntegrityError(f"Duplicate template_id in planned_templates: {entry.template_id}")
            if entry.requires_interactsh and not plan.execution_requirements.get("oast_available", False):
                raise PlanIntegrityError(
                    f"Planned template {entry.template_id} requires OAST while OAST is deferred."
                )
            if {str(tg).lower() for tg in (entry.tags or [])} & OPERATIONAL_RESTRICTED_TAGS:
                raise PlanIntegrityError(
                    f"Planned template {entry.template_id} contains operationally restricted tag."
                )
            planned_map[entry.template_id] = entry

        blocked_ids = {b.template_id for b in plan.blocked_templates}
        overlap_blocked = blocked_ids & set(planned_map.keys())
        if overlap_blocked:
            raise PlanIntegrityError(
                f"Execution plan integrity error: blocked templates present in planned_templates: {sorted(overlap_blocked)[:5]}"
            )

        check_active_lifecycle(plan.scan_job_id)
        try:
            db_tpl_rows = active_db.execute(
                select(NucleiTemplate).where(
                    NucleiTemplate.repository_version_id == plan.repository_version_id,
                    NucleiTemplate.template_id.in_(list(planned_map.keys())),
                )
            ).scalars().all()
        except Exception as exc:
            raise RepositoryUnavailableError(
                f"Failed querying trusted NucleiTemplate records: {exc}"
            ) from exc

        verified_stat_map = get_verified_snapshot_stat_map(
            plan.repository_version_id,
            plan.repository_snapshot_hash,
            trusted_snap,
        )
        live_stat_map: Optional[Dict[str, Tuple[int, int]]] = None
        if verify_template_hashes and verified_stat_map is not None:
            if verify_full_snapshot_tree:
                live_stat_map = verified_stat_map
            elif len(planned_map) > 64:
                live_stat_map = scan_snapshot_live_stat_map(trusted_snap)
        hash_check_candidates: List[Tuple[str, str, str]] = []
        db_tpl_map: Dict[str, NucleiTemplate] = {str(r.template_id): r for r in db_tpl_rows}
        total_planned_n = len(planned_map)
        for p_idx, (tid, entry) in enumerate(planned_map.items()):
            if p_idx % 200 == 0:
                check_active_lifecycle(plan.scan_job_id)
                report_lifecycle_progress(
                    plan.scan_job_id,
                    stage="phase3_vulnerabilities",
                    tool="nuclei_validation",
                    work_done=p_idx + 1,
                    work_total=total_planned_n,
                )
            db_row = db_tpl_map.get(tid)
            if db_row is None:
                raise PlanIntegrityError(
                    f"Planned template {tid!r} missing from trusted catalog version {plan.repository_version_id}."
                )
            if not bool(db_row.sequential_eligible):
                raise PlanIntegrityError(
                    f"Planned template {tid!r} is NOT sequential_eligible in trusted catalog."
                )
            db_ev = str(((db_row.policy_details or {}).get("engine_validation") or {}).get("status") or "")
            if db_ev != VALIDATION_STATUS_VALIDATED:
                raise PlanIntegrityError(
                    f"Planned template {tid!r} engine validation status in trusted catalog is {db_ev!r}, not 'validated'."
                )
            if db_row.relative_path != entry.relative_path or db_row.content_hash != entry.content_hash:
                raise PlanIntegrityError(
                    f"Planned template {tid!r} path/hash mismatch against trusted catalog record."
                )
            db_protos = {str(p).lower() for p in (db_row.protocols or []) if str(p).strip()}
            ent_protos = {str(p).lower() for p in (entry.protocols or []) if str(p).strip()}
            if db_protos != ent_protos:
                raise PlanIntegrityError(
                    f"Planned template {tid!r} protocol mismatch vs catalog: {sorted(ent_protos)} vs {sorted(db_protos)}"
                )
            db_tags = {str(tg).lower() for tg in (db_row.tags or []) if str(tg).strip()}
            if db_tags & OPERATIONAL_RESTRICTED_TAGS:
                raise PlanIntegrityError(
                    f"Planned template {tid!r} carries restricted operational tags in trusted catalog."
                )

            # Safe YAML path check (always enforced) + stat-verified / parallel SHA-256 verification
            rel_norm = (entry.relative_path or "").replace("\\", "/")
            if (
                not rel_norm
                or any(ch in rel_norm for ch in ("\x00", "\r", "\n"))
                or os.path.isabs(rel_norm)
                or ".." in rel_norm.split("/")
            ):
                raise PlanIntegrityError(f"Unsafe template relative_path: {entry.relative_path!r}")
            if not verify_template_hashes:
                if verified_stat_map is not None and rel_norm in verified_stat_map:
                    continue
                full_t = os.path.realpath(os.path.join(trusted_snap, entry.relative_path))
                if not full_t.startswith(trusted_snap + os.sep) or not os.path.isfile(full_t):
                    raise PlanIntegrityError(f"Missing or escaped planned template on disk: {entry.relative_path!r}")
                continue

            if live_stat_map is not None and verified_stat_map is not None:
                cur_stat = live_stat_map.get(rel_norm)
                if cur_stat is None:
                    full_t = os.path.realpath(os.path.join(trusted_snap, entry.relative_path))
                    if not full_t.startswith(trusted_snap + os.sep) or not os.path.isfile(full_t):
                        raise PlanIntegrityError(f"Missing or escaped planned template on disk: {entry.relative_path!r}")
                    hash_check_candidates.append((tid, full_t, entry.content_hash))
                    continue
                expected_stat = verified_stat_map.get(rel_norm)
                is_aged = (time.time_ns() - cur_stat[1]) > _SNAPSHOT_CACHE_MTIME_SAFETY_NS
                if expected_stat is not None and cur_stat == expected_stat and is_aged:
                    continue
                full_t = os.path.realpath(os.path.join(trusted_snap, entry.relative_path))
                if not full_t.startswith(trusted_snap + os.sep) or not os.path.isfile(full_t):
                    raise PlanIntegrityError(f"Missing or escaped planned template on disk: {entry.relative_path!r}")
                hash_check_candidates.append((tid, full_t, entry.content_hash))
            else:
                full_t = os.path.realpath(os.path.join(trusted_snap, entry.relative_path))
                if not full_t.startswith(trusted_snap + os.sep) or not os.path.isfile(full_t):
                    raise PlanIntegrityError(f"Missing or escaped planned template on disk: {entry.relative_path!r}")
                matched_verified_stat = False
                if verified_stat_map is not None:
                    expected_stat = verified_stat_map.get(rel_norm)
                    if expected_stat is not None:
                        try:
                            st = os.stat(full_t)
                            cur_mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))
                            cur_stat = (int(st.st_size), cur_mtime_ns)
                            is_aged = (time.time_ns() - cur_mtime_ns) > _SNAPSHOT_CACHE_MTIME_SAFETY_NS
                            if cur_stat == expected_stat and is_aged:
                                matched_verified_stat = True
                        except OSError:
                            matched_verified_stat = False
                if not matched_verified_stat:
                    hash_check_candidates.append((tid, full_t, entry.content_hash))

        if verify_template_hashes and hash_check_candidates:
            max_workers = min(8, os.cpu_count() or 4)
            if len(hash_check_candidates) <= 32 or max_workers <= 1:
                for tid, full_t, exp_h in hash_check_candidates:
                    actual_h = _compute_sha256_file(full_t)
                    if actual_h != exp_h:
                        raise PlanIntegrityError(
                            f"Template content hash mismatch for {tid}: expected={exp_h}, actual={actual_h}"
                        )
            else:
                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    paths_to_hash = [fp for _, fp, _ in hash_check_candidates]
                    for (tid, _, exp_h), actual_h in zip(hash_check_candidates, pool.map(_compute_sha256_file, paths_to_hash)):
                        if actual_h != exp_h:
                            raise PlanIntegrityError(
                                f"Template content hash mismatch for {tid}: expected={exp_h}, actual={actual_h}"
                            )

        # ISS-02: Execution group consistency, flags, target membership, and live SSRF recheck
        comp = plan.compatible_targets_and_inputs or {}
        allowed_web_origins = set(comp.get("web_origins") or [])
        allowed_https_origins = set(comp.get("https_origins") or [])
        allowed_domain_web_origins = set(comp.get("domain_web_origins") or [])
        allowed_web_urls = set(comp.get("web_urls") or [])
        allowed_dast_urls = set(comp.get("dast_input_urls") or [])
        allowed_domains = set(comp.get("domains") or [])
        allowed_net_eps = set(comp.get("network_endpoints") or [])
        allowed_tls_eps = set(comp.get("tls_endpoints") or [])
        unready_sensitive_urls = {
            str(item.get("display_url") or "")
            for item in (comp.get("sensitive_inputs_unready") or [])
            if isinstance(item, dict) and item.get("display_url")
        }

        scopes = list(plan.authorized_target_scope.get("authorized_scopes") or [])
        checked_hosts: Set[str] = set()
        seen_exec_pairs: Set[Tuple[str, str]] = set()
        grouped_template_ids_all: Set[str] = set()
        any_group_requires_headless = False
        oast_avail = bool(plan.execution_requirements.get("oast_available", False))

        for grp in plan.planned_execution_groups:
            check_active_lifecycle(plan.scan_job_id)
            if not grp.template_ids or len(grp.template_ids) != len(set(grp.template_ids)):
                raise PlanIntegrityError(f"Group {grp.group_id} has empty or duplicate template_ids.")

            grp_tids_set = set(grp.template_ids)
            if grp_tids_set != set(grp.template_paths.keys()) or grp_tids_set != set(grp.template_hashes.keys()):
                raise PlanIntegrityError(
                    f"Group {grp.group_id} template_ids / template_paths / template_hashes keys mismatch."
                )
            if not (grp_tids_set <= set(planned_map.keys())) or (grp_tids_set & blocked_ids):
                raise PlanIntegrityError(
                    f"Group {grp.group_id} references unauthorized or blocked template IDs."
                )

            grp_protos_set = {str(p).lower() for p in (grp.protocols or []) if str(p).strip()}
            for tid in grp.template_ids:
                pt = planned_map[tid]
                if grp.template_paths[tid] != pt.relative_path or grp.template_hashes[tid] != pt.content_hash:
                    raise PlanIntegrityError(
                        f"Group {grp.group_id} template {tid!r} path/hash differs from planned_templates."
                    )
                if {str(p).lower() for p in pt.protocols} != grp_protos_set:
                    raise PlanIntegrityError(
                        f"Group {grp.group_id} protocol mismatch on template {tid!r}."
                    )
                if bool(pt.is_dast) != bool(grp.is_dast) or bool(pt.requires_headless) != bool(grp.requires_headless):
                    raise PlanIntegrityError(
                        f"Group {grp.group_id} mode mismatch (dast/headless) on template {tid!r}."
                    )
                grouped_template_ids_all.add(tid)

            if grp.template_count != len(grp.template_ids) or not grp.target_inputs or grp.target_count != len(grp.target_inputs):
                raise PlanIntegrityError(f"Group {grp.group_id} count metadata mismatch or empty targets.")
            if grp.planned_pairs_count != grp.template_count * grp.target_count:
                raise PlanIntegrityError(f"Group {grp.group_id} planned_pairs_count inconsistency.")

            # Group CLI flag verification
            etags_val = _extract_flag_value(grp.required_flags, "-etags")
            if not etags_val:
                raise PlanIntegrityError(f"Group {grp.group_id} missing mandatory operational -etags exclusion.")
            present_etags = {tg.strip().lower() for tg in etags_val.split(",") if tg.strip()}
            if not (present_etags >= OPERATIONAL_RESTRICTED_TAGS):
                raise PlanIntegrityError(
                    f"Group {grp.group_id} missing mandatory operational safety exclusion tags: "
                    f"{sorted(OPERATIONAL_RESTRICTED_TAGS - present_etags)}"
                )

            pt_val = _extract_flag_value(grp.required_flags, "-pt")
            expected_pt = ",".join(sorted(grp_protos_set))
            if pt_val != expected_pt:
                raise PlanIntegrityError(
                    f"Group {grp.group_id} -pt flag mismatch: got {pt_val!r}, expected {expected_pt!r}."
                )

            if not oast_avail and "-ni" not in grp.required_flags:
                raise PlanIntegrityError(f"Group {grp.group_id} missing mandatory -ni while OAST is deferred.")

            if ("-dast" in grp.required_flags) != bool(grp.is_dast):
                raise PlanIntegrityError(f"Group {grp.group_id} -dast flag mismatch with is_dast={grp.is_dast}.")

            im_val = _extract_flag_value(grp.required_flags, "-im")
            if grp.nuclei_input_mode != "list":
                if im_val != grp.nuclei_input_mode:
                    raise PlanIntegrityError(
                        f"Group {grp.group_id} -im flag mismatch: got {im_val!r}, expected {grp.nuclei_input_mode!r}."
                    )
            elif im_val is not None and im_val != "list":
                raise PlanIntegrityError(f"Group {grp.group_id} unexpected -im {im_val!r} on list mode.")

            has_hl_flags = ("-headless" in grp.required_flags) and ("-cdpe" in grp.required_flags)
            if has_hl_flags != bool(grp.requires_headless):
                raise PlanIntegrityError(
                    f"Group {grp.group_id} headless flags mismatch with requires_headless={grp.requires_headless}."
                )
            if grp.requires_headless:
                any_group_requires_headless = True

            # Target membership & duplicate-pair & live scope/SSRF verification
            for ti in grp.target_inputs:
                if not isinstance(ti, dict) or not ti.get("input_key") or not ti.get("input"):
                    raise PlanIntegrityError(f"Group {grp.group_id} contains malformed target_input entry.")
                ik = str(ti["input_key"])
                for tid in grp.template_ids:
                    pair = (tid, ik)
                    if pair in seen_exec_pairs:
                        raise PlanIntegrityError(f"Duplicate execution pair detected across/within groups: {pair}")
                    seen_exec_pairs.add(pair)

                # Strict target membership check against authorized compatible inventory
                itype = grp.input_type
                if itype == "web_origin_list":
                    if ti.get("url") not in allowed_web_origins or ti.get("input") != ti.get("url"):
                        raise PlanIntegrityError(f"Unauthorized web_origin in {grp.group_id}: {ti.get('input')!r}")
                elif itype == "domain_list":
                    if ti.get("domain") not in allowed_domains or ti.get("input") != ti.get("domain"):
                        raise PlanIntegrityError(f"Unauthorized domain in {grp.group_id}: {ti.get('input')!r}")
                elif itype == "domain_web_origin_list":
                    if ti.get("url") not in allowed_domain_web_origins or ti.get("input") != ti.get("url"):
                        raise PlanIntegrityError(f"Unauthorized domain_web_origin in {grp.group_id}: {ti.get('input')!r}")
                elif itype == "tls_endpoint_list":
                    if ti.get("address") not in allowed_tls_eps or ti.get("input") != ti.get("address"):
                        raise PlanIntegrityError(f"Unauthorized tls_endpoint in {grp.group_id}: {ti.get('input')!r}")
                elif itype == "https_origin_list":
                    if ti.get("url") not in allowed_https_origins or ti.get("tls_endpoint") not in allowed_tls_eps:
                        raise PlanIntegrityError(f"Unauthorized https_origin/tls_endpoint in {grp.group_id}: {ti.get('input')!r}")
                elif itype == "network_host_port_list":
                    if ti.get("endpoint") not in allowed_net_eps or ti.get("input") != ti.get("endpoint"):
                        raise PlanIntegrityError(f"Unauthorized network_endpoint in {grp.group_id}: {ti.get('input')!r}")
                elif itype == "multi_protocol_bundle":
                    neps = ti.get("network_endpoints") or []
                    if ti.get("url") not in allowed_web_origins or not neps or not (set(neps) <= allowed_net_eps):
                        raise PlanIntegrityError(f"Unauthorized multi_protocol_bundle target in {grp.group_id}: {ti.get('input')!r}")
                elif itype in ("dast_url_list", "dast_jsonl"):
                    ti_url = str(ti.get("url") or "")
                    if ti_url not in (allowed_web_urls | allowed_dast_urls) or ti.get("input") != ti_url:
                        raise PlanIntegrityError(f"Unauthorized DAST URL in {grp.group_id}: {ti_url!r}")
                    if ti_url in unready_sensitive_urls and not ti.get("protected_input_ref"):
                        raise PlanIntegrityError(
                            f"Unready sensitive DAST input referenced without protected_input_ref in {grp.group_id}."
                        )
                    if itype == "dast_jsonl":
                        jrec = ti.get("jsonl_record")
                        if not isinstance(jrec, dict) or jrec.get("url") != ti_url:
                            raise PlanIntegrityError(f"Malformed or mismatched jsonl_record in {grp.group_id}.")
                else:
                    raise PlanIntegrityError(f"Unsupported execution group input_type: {itype!r}")

                candidates = [str(ti.get("input") or "")]
                for fk in ("url", "domain", "address", "tls_endpoint", "endpoint"):
                    if ti.get(fk):
                        candidates.append(str(ti[fk]))
                for nep in (ti.get("network_endpoints") or []):
                    candidates.append(str(nep))

                plan_session_dir = session_dir or getattr(plan, "session_dir", None)
                plan_target = str(
                    (plan.authorized_target_scope or {}).get("primary_target")
                    or getattr(plan, "target", "")
                    or ""
                ).strip()
                for raw_c in candidates:
                    host = _extract_host(raw_c)
                    if not host:
                        continue
                    if host not in checked_hosts:
                        ok_auth, auth_err = is_host_authorized_for_session_assets(
                            host,
                            target_domain=plan_target,
                            authorized_scopes=scopes,
                            session_dir=plan_session_dir if (plan_session_dir and os.path.isdir(plan_session_dir)) else None,
                            allow_loopback_for_tests=allow_loopback_for_tests,
                            ssrf_check_fn=is_safe_host_or_ip,
                        )
                        if not ok_auth:
                            raise PlanIntegrityError(f"Execution live SSRF/scope recheck blocked '{host}': {auth_err}")
                        checked_hosts.add(host)

        if grouped_template_ids_all != set(planned_map.keys()):
            raise PlanIntegrityError(
                "Execution plan inconsistency: planned_templates and planned_execution_groups template sets differ."
            )

        stats_pairs = (plan.coverage_statistics or {}).get("planned_template_target_pairs_count")
        if stats_pairs is not None and int(stats_pairs) != len(seen_exec_pairs):
            raise PlanIntegrityError(
                f"Execution plan planned_pairs_count mismatch: stats={stats_pairs}, actual={len(seen_exec_pairs)}"
            )

        if any_group_requires_headless:
            if not bool(plan.execution_requirements.get("headless_available", False)):
                raise PlanIntegrityError("Plan includes headless execution group while headless_available=False.")
            if verify_live_headless or headless_service is not None:
                check_active_lifecycle(plan.scan_job_id)
                hl_svc = headless_service or HeadlessReadinessService()
                has_fresh_hl = bool(
                    hasattr(hl_svc, "has_fresh_ready_report") and hl_svc.has_fresh_ready_report()
                )
                hl_rep = hl_svc.check_readiness(force_refresh=not has_fresh_hl)
                check_active_lifecycle(plan.scan_job_id)
                if not bool(getattr(hl_rep, "ready", False)):
                    raise PlanIntegrityError(
                        f"Headless runtime readiness failed at execution time: {getattr(hl_rep, 'blocking_reasons', [])}"
                    )

        return True, {
            "execution_validated": True,
            "repository_version_id": plan.repository_version_id,
            "manifest_hash": plan.manifest_hash,
            "trusted_snapshot_dir": trusted_snap,
            "live_verified_hosts_count": len(checked_hosts),
            "groups_validated": len(plan.planned_execution_groups),
            "templates_validated": len(plan.planned_templates),
            "validated_pairs_count": len(seen_exec_pairs),
        }
    finally:
        if owns_db and active_db is not None:
            active_db.close()


def persist_execution_manifest(
    plan: SequentialExecutionPlan,
    session_dir: str,
    scan_id: Optional[str] = None,
    filename: str = EXECUTION_MANIFEST_FILENAME,
    db: Optional[Session] = None,
) -> Dict[str, Any]:
    """
    Persist the Phase 7.3.1 Sequential Execution Manifest to `session_dir` and,
    if a matching `ScanSessions` record exists in DB, record non-bloated manifest
    provenance inside `scan_sessions.stats_summary["nuclei_execution_manifest"]`
    without altering the approved database schema.
    """
    manifest_path, manifest_hash = plan.save_manifest(session_dir=session_dir, filename=filename)
    stats = plan.coverage_statistics or {}
    summary_record = {
        "manifest_schema_version": plan.manifest_schema_version,
        "manifest_path": manifest_path,
        "manifest_hash": manifest_hash,
        "scan_job_id": plan.scan_job_id,
        "repository_version_id": plan.repository_version_id,
        "upstream_templates_version": plan.upstream_templates_version,
        "repository_status": plan.repository_status,
        "repository_snapshot_hash": plan.repository_snapshot_hash,
        "classification_policy_version": plan.classification_policy_version,
        "nuclei_engine_version": plan.nuclei_engine_version,
        "nuclei_image_digest": plan.nuclei_image_digest,
        "execution_state": plan.execution_state,
        "execution_permitted": plan.execution_permitted,
        "staging_blocked": plan.staging_blocked,
        "unique_planned_templates_count": int(stats.get("unique_planned_templates_count", 0)),
        "planned_template_target_pairs_count": int(stats.get("planned_template_target_pairs_count", 0)),
        "unique_blocked_templates_count": int(stats.get("unique_blocked_templates_count", 0)),
        "execution_groups_count": int(stats.get("execution_groups_count", 0)),
        "templates_executed_count": 0,
        "created_at": plan.created_at,
    }
    if plan.planning_metrics:
        summary_record["planning_metrics"] = plan.planning_metrics
    _write_planning_metrics_sidecar(
        session_dir,
        plan.planning_metrics,
        attempt_id=(plan.planning_metrics or {}).get("attempt_id"),
    )

    db_recorded = False
    if scan_id:
        ext_db = db
        owns = False
        if ext_db is None:
            try:
                ext_db = SessionLocal()
                owns = True
            except Exception:
                ext_db = None
        if ext_db is not None:
            try:
                from models.scan import ScanSessions
                from sqlalchemy.orm.attributes import flag_modified
                row = ext_db.execute(
                    select(ScanSessions).where(ScanSessions.scan_id == scan_id)
                ).scalar_one_or_none()
                if row is not None:
                    cur_stats = dict(row.stats_summary or {}) if isinstance(row.stats_summary, dict) else {}
                    cur_stats["nuclei_execution_manifest"] = summary_record
                    row.stats_summary = cur_stats
                    flag_modified(row, "stats_summary")
                    ext_db.commit()
                    db_recorded = True
            except Exception as exc:
                try:
                    ext_db.rollback()
                except Exception:
                    pass
                logger.warning("Could not attach manifest summary to ScanSessions(%s): %s", scan_id, exc)
            finally:
                if owns:
                    ext_db.close()

    return {
        **summary_record,
        "db_summary_recorded": db_recorded,
    }

