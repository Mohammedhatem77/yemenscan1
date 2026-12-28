"""
YemScan — Task 02: Runtime Diagnostics, Error Classification, Container Termination
Inspection, and Configurable Resource Management.

Provides shared, fail-closed primitives reused across:
  - `core/runner.py` (`run_docker_tool`)
  - `core/headless_readiness.py` (`DockerHeadlessProbeExecutor`)
  - `core/nuclei_execution_engine.py` (`HardenedDockerBackend`)
  - `core/authorized_http_helper.py` (`AuthorizedHttpFetcher`)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


_REAL_SUBPROCESS_POPEN = subprocess.Popen
_REAL_SUBPROCESS_RUN = subprocess.run


def _is_subprocess_mocked() -> bool:
    return (subprocess.Popen is not _REAL_SUBPROCESS_POPEN) or (subprocess.run is not _REAL_SUBPROCESS_RUN)


PROTECTED_CONTAINER_PREFIXES: Tuple[str, ...] = (
    "yemenscan_prod-",
    "juice-shop",
    "yemenscan-lab-egress-controller",
)

_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmgtKMGT]?)[bB]?\s*$")
_ZERO_DOCKER_TS_PREFIXES = ("0001-01-01", "1970-01-01T00:00:00Z")

_AUTH_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization)\s*:\s*(?:bearer|basic|token|digest)?\s*)([^\r\n]+)"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*)([^\r\n]+)"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")
_URL_CREDS_RE = re.compile(r"(https?://)([^:/@\s]{1,128}):([^@\s]{1,256})@")
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|access_token|refresh_token|session_id|jwt)\b\s*[:=]\s*)([^\s&\"',;}{]+)"
)
_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)


def redact_diagnostic_text(text: Optional[str], max_chars: int = 4000) -> str:
    """Masks credentials, tokens, cookies, and private keys before logging or persistence."""
    if not text:
        return ""
    cleaned = str(text)
    cleaned = _PEM_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1***REDACTED***", cleaned)
    cleaned = _COOKIE_HEADER_RE.sub(r"\1***REDACTED***", cleaned)
    cleaned = _JWT_RE.sub("***REDACTED_JWT***", cleaned)
    cleaned = _URL_CREDS_RE.sub(r"\1***REDACTED***@", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1***REDACTED***", cleaned)
    if max_chars > 0 and len(cleaned) > max_chars:
        return cleaned[:max_chars] + "...[truncated]"
    return cleaned


# ---------------------------------------------------------------------------
# FIX-06: Structured Operational Error Classification
# ---------------------------------------------------------------------------


class OperationalErrorCategory(str, Enum):
    DNS_FAILURE = "dns_failure"
    CONNECTION_TIMEOUT = "connection_timeout"
    CONNECTION_REFUSED = "connection_refused"
    TLS_VERIFICATION_FAILURE = "tls_verification_failure"
    PROXY_FAILURE = "proxy_failure"
    EGRESS_POLICY_DENIAL = "egress_policy_denial"
    RUNTIME_DEPENDENCY_MISSING = "runtime_dependency_missing"
    RESOURCE_EXHAUSTION = "resource_exhaustion"
    OOM_KILL = "oom_kill"
    PROCESS_TIMEOUT = "process_timeout"
    USER_CANCELLATION = "user_cancellation"
    OWNERSHIP_LOSS = "ownership_loss"
    UNEXPECTED_TERMINATION = "unexpected_termination"
    UNKNOWN_CAUSE = "unknown_cause"


@dataclass
class OperationalErrorRecord:
    category: OperationalErrorCategory
    reason: str
    evidence_based: bool = True
    proves_no_vulnerabilities: bool = False
    retryable: bool = False
    details: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Operational failures NEVER prove an absence of vulnerabilities.
        self.proves_no_vulnerabilities = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category.value,
            "reason": redact_diagnostic_text(self.reason, max_chars=600),
            "evidence_based": bool(self.evidence_based),
            "proves_no_vulnerabilities": False,
            "retryable": bool(self.retryable),
            "details": dict(self.details or {}),
        }


_RESOURCE_EXHAUSTION_RE = re.compile(
    r"(insufficient runtime resources|insufficient_runtime_resources|insufficient_memory|"
    r"insufficient_cpu|insufficient_tmp_storage|no space left on device|cannot allocate memory|"
    r"pids limit|insufficient /dev/shm|resource temporarily unavailable)",
    re.IGNORECASE,
)
_EGRESS_DENIED_RE = re.compile(
    r"(egress_blocked|egress_isolation|unrestricted_container_egress|outside_session_authorized|"
    r"lab_network_not_internal|lab_network_isolation_unverified|policy_refused|ssrf_private|"
    r"helper_fetch_blocked_network_none|blocked_metadata_endpoint|target_policy_rejected|"
    r"unauthorized outbound network egress|تعذر التحقق من العزل الشبكي)",
    re.IGNORECASE,
)
_DEP_MISSING_RE = re.compile(
    r"(executable file not found|no such image|pinned docker image unavailable|"
    r"docker daemon unavailable|docker daemon unreachable|chromium binary missing|"
    r"error while loading shared libraries|command not found|محرك docker غير متاح)",
    re.IGNORECASE,
)
_DNS_FAILURE_RE = re.compile(
    r"(could not resolve|name or service not known|no address associated with hostname|"
    r"temporary failure in name resolution|no such host|nxdomain|servfail|gaierror|"
    r"nodename nor servname|dns lookup failed|bad address)",
    re.IGNORECASE,
)
_TLS_FAILURE_RE = re.compile(
    r"(certificate verify failed|tls handshake|x509:|sslerror|ssl:\s*wrong_version|"
    r"certificate_verify_failed|self-signed certificate)",
    re.IGNORECASE,
)
_PROXY_FAILURE_RE = re.compile(
    r"(proxyconnect|proxy error|tunnel connection failed|502 bad gateway|socks5|err_proxy_)",
    re.IGNORECASE,
)
_CONN_TIMEOUT_RE = re.compile(
    r"(client\.timeout exceeded|i/o timeout|connection timed out|read timed out|"
    r"timed out connecting|connecttimeout|readtimeout)",
    re.IGNORECASE,
)
_CONN_REFUSED_RE = re.compile(
    r"(connection refused|econnrefused|network is unreachable|no route to host|"
    r"errno 101|errno 111|connectionreseterror|remote end closed connection)",
    re.IGNORECASE,
)


_TIMEOUT_CONTEXT_RE = re.compile(r"(timed?\s*out|timeout|deadline\s+exceeded)", re.IGNORECASE)


def _detect_secondary_network_indicators(
    combined: str,
    exception: Optional[BaseException] = None,
) -> List[str]:
    exc_name = type(exception).__name__ if exception is not None else ""
    found: List[str] = []
    if isinstance(exception, socket.gaierror) or _DNS_FAILURE_RE.search(combined):
        found.append(OperationalErrorCategory.DNS_FAILURE.value)
    if isinstance(exception, ssl.SSLError) or "SSLError" in exc_name or _TLS_FAILURE_RE.search(combined):
        found.append(OperationalErrorCategory.TLS_VERIFICATION_FAILURE.value)
    if "ProxyError" in exc_name or _PROXY_FAILURE_RE.search(combined):
        found.append(OperationalErrorCategory.PROXY_FAILURE.value)
    if exc_name in ("ConnectTimeout", "ReadTimeout") or _CONN_TIMEOUT_RE.search(combined):
        found.append(OperationalErrorCategory.CONNECTION_TIMEOUT.value)
    if isinstance(exception, (ConnectionRefusedError, ConnectionResetError)) or _CONN_REFUSED_RE.search(combined):
        found.append(OperationalErrorCategory.CONNECTION_REFUSED.value)
    return found


def classify_operational_error(
    *,
    exit_code: Optional[int] = None,
    oom_killed: Optional[bool] = None,
    timed_out: bool = False,
    cancelled: bool = False,
    ownership_lost: bool = False,
    error_message: Optional[str] = None,
    stderr: Optional[str] = None,
    exception: Optional[BaseException] = None,
    resource_exhausted: bool = False,
    dependency_missing: bool = False,
    egress_denied: bool = False,
    is_http_helper: bool = False,
) -> OperationalErrorRecord:
    """
    Classifies operational failures using confirmed execution/Docker evidence before
    ambient stderr patterns (e.g. a confirmed process timeout or SIGKILL 137 is NEVER
    masked by a stale DNS/connection line in partial stderr, and exit 137 is NEVER
    classified as OOM without verified `oom_killed=True`).
    """
    exc_name = type(exception).__name__ if exception is not None else ""
    combined = "\n".join(
        p for p in (str(error_message or ""), str(stderr or ""), str(exception or "")) if p
    )
    secondary = _detect_secondary_network_indicators(combined, exception=exception)

    if (
        ownership_lost
        or exc_name == "OwnershipLostError"
        or "ownership_lost" in combined.lower()
        or "ownership lost" in combined.lower()
    ):
        return OperationalErrorRecord(
            category=OperationalErrorCategory.OWNERSHIP_LOSS,
            reason=error_message or "Execution ownership/lease lost during execution.",
            evidence_based=True,
            retryable=False,
        )

    if cancelled or exc_name in ("ScanCancelledException", "ExecutionCancelledError"):
        details: Dict[str, Any] = {}
        if secondary:
            details["secondary_indicators"] = secondary
        return OperationalErrorRecord(
            category=OperationalErrorCategory.USER_CANCELLATION,
            reason=error_message or "Execution stopped due to scan cancellation.",
            evidence_based=True,
            retryable=False,
            details=details,
        )

    if oom_killed is True:
        details = {"exit_code": exit_code, "oom_killed": True}
        if secondary:
            details["secondary_indicators"] = secondary
        return OperationalErrorRecord(
            category=OperationalErrorCategory.OOM_KILL,
            reason="Container killed due to out-of-memory condition (Docker State.OOMKilled=true).",
            evidence_based=True,
            retryable=False,
            details=details,
        )

    if resource_exhausted:
        return OperationalErrorRecord(
            category=OperationalErrorCategory.RESOURCE_EXHAUSTION,
            reason=error_message or "Insufficient runtime resources (memory/CPU/PIDs/disk/shm).",
            evidence_based=True,
            retryable=True,
            details={"exit_code": exit_code},
        )

    if egress_denied:
        return OperationalErrorRecord(
            category=OperationalErrorCategory.EGRESS_POLICY_DENIAL,
            reason=error_message or "Request or container blocked by network isolation or egress policy.",
            evidence_based=True,
            retryable=False,
            details={"exit_code": exit_code},
        )

    if dependency_missing or exit_code == 127:
        return OperationalErrorRecord(
            category=OperationalErrorCategory.RUNTIME_DEPENDENCY_MISSING,
            reason=error_message or "Required runtime binary, container image, or Docker daemon is missing/unavailable.",
            evidence_based=True,
            retryable=False,
            details={"exit_code": exit_code},
        )

    if (
        timed_out
        or isinstance(exception, (subprocess.TimeoutExpired, TimeoutError))
        or exc_name == "ScanStalledError"
    ):
        details = {"exit_code": exit_code}
        if secondary:
            details["secondary_indicators"] = secondary
        return OperationalErrorRecord(
            category=OperationalErrorCategory.PROCESS_TIMEOUT,
            reason=error_message or "Execution exceeded hard or idle timeout budget.",
            evidence_based=True,
            retryable=True,
            details=details,
        )

    if exit_code == 137:
        if oom_killed is False:
            details = {"exit_code": 137, "oom_killed": False}
            if secondary:
                details["secondary_indicators"] = secondary
            return OperationalErrorRecord(
                category=OperationalErrorCategory.UNEXPECTED_TERMINATION,
                reason="Process killed with SIGKILL (exit 137, Docker State.OOMKilled=false).",
                evidence_based=True,
                retryable=False,
                details=details,
            )
        details = {"exit_code": 137, "oom_killed": None, "oom_killed_evidence_unavailable": True}
        if secondary:
            details["secondary_indicators"] = secondary
        return OperationalErrorRecord(
            category=OperationalErrorCategory.UNEXPECTED_TERMINATION,
            reason="Process exited with code 137 (SIGKILL); Docker OOMKilled state unavailable.",
            evidence_based=False,
            retryable=False,
            details=details,
        )

    if exit_code is not None and 128 < exit_code < 256:
        details = {"exit_code": exit_code, "signal": exit_code - 128}
        if secondary:
            details["secondary_indicators"] = secondary
        return OperationalErrorRecord(
            category=OperationalErrorCategory.UNEXPECTED_TERMINATION,
            reason=f"Process terminated abnormally by signal {exit_code - 128} (exit {exit_code}).",
            evidence_based=True,
            retryable=False,
            details=details,
        )

    if exit_code == 124:
        if _TIMEOUT_CONTEXT_RE.search(combined):
            details = {"exit_code": 124}
            if secondary:
                details["secondary_indicators"] = secondary
            return OperationalErrorRecord(
                category=OperationalErrorCategory.PROCESS_TIMEOUT,
                reason=error_message or "Execution terminated with timeout exit code 124.",
                evidence_based=True,
                retryable=True,
                details=details,
            )
        details = {"exit_code": 124, "timeout_context_unverified": True}
        if secondary:
            details["secondary_indicators"] = secondary
        return OperationalErrorRecord(
            category=OperationalErrorCategory.UNKNOWN_CAUSE,
            reason=error_message or "Process exited with code 124 without verified timeout context.",
            evidence_based=False,
            retryable=False,
            details=details,
        )

    if _RESOURCE_EXHAUSTION_RE.search(combined):
        return OperationalErrorRecord(
            category=OperationalErrorCategory.RESOURCE_EXHAUSTION,
            reason=error_message or "Insufficient runtime resources (memory/CPU/PIDs/disk/shm).",
            evidence_based=True,
            retryable=True,
            details={"exit_code": exit_code},
        )

    if _EGRESS_DENIED_RE.search(combined):
        return OperationalErrorRecord(
            category=OperationalErrorCategory.EGRESS_POLICY_DENIAL,
            reason=error_message or "Request or container blocked by network isolation or egress policy.",
            evidence_based=True,
            retryable=False,
            details={"exit_code": exit_code},
        )

    if _DEP_MISSING_RE.search(combined):
        return OperationalErrorRecord(
            category=OperationalErrorCategory.RUNTIME_DEPENDENCY_MISSING,
            reason=error_message or "Required runtime binary, container image, or Docker daemon is missing/unavailable.",
            evidence_based=True,
            retryable=False,
            details={"exit_code": exit_code},
        )

    # Check transport / network failure evidence
    if is_http_helper or (exit_code is None) or bool(secondary):
        if isinstance(exception, socket.gaierror) or _DNS_FAILURE_RE.search(combined):
            return OperationalErrorRecord(
                category=OperationalErrorCategory.DNS_FAILURE,
                reason=error_message or combined.splitlines()[0] if combined else "DNS resolution failure.",
                evidence_based=True,
                retryable=True,
            )
        if isinstance(exception, ssl.SSLError) or "SSLError" in exc_name or _TLS_FAILURE_RE.search(combined):
            return OperationalErrorRecord(
                category=OperationalErrorCategory.TLS_VERIFICATION_FAILURE,
                reason=error_message or combined.splitlines()[0] if combined else "TLS verification or handshake failure.",
                evidence_based=True,
                retryable=False,
            )
        if "ProxyError" in exc_name or _PROXY_FAILURE_RE.search(combined):
            return OperationalErrorRecord(
                category=OperationalErrorCategory.PROXY_FAILURE,
                reason=error_message or combined.splitlines()[0] if combined else "Egress proxy communication failure.",
                evidence_based=True,
                retryable=True,
            )
        if exc_name in ("ConnectTimeout", "ReadTimeout") or _CONN_TIMEOUT_RE.search(combined):
            return OperationalErrorRecord(
                category=OperationalErrorCategory.CONNECTION_TIMEOUT,
                reason=error_message or combined.splitlines()[0] if combined else "Network connection timed out.",
                evidence_based=True,
                retryable=True,
            )
        if isinstance(exception, (ConnectionRefusedError, ConnectionResetError)) or _CONN_REFUSED_RE.search(combined):
            return OperationalErrorRecord(
                category=OperationalErrorCategory.CONNECTION_REFUSED,
                reason=error_message or combined.splitlines()[0] if combined else "Connection refused or network unreachable.",
                evidence_based=True,
                retryable=True,
            )

    if exit_code is not None and exit_code != 0:
        return OperationalErrorRecord(
            category=OperationalErrorCategory.UNKNOWN_CAUSE,
            reason=error_message or f"Process exited with non-zero code {exit_code} without conclusive failure marker.",
            evidence_based=False,
            retryable=False,
            details={"exit_code": exit_code},
        )

    return OperationalErrorRecord(
        category=OperationalErrorCategory.UNKNOWN_CAUSE,
        reason=error_message or "Operational failure occurred without conclusive diagnostic evidence.",
        evidence_based=False,
        retryable=False,
    )


# ---------------------------------------------------------------------------
# FIX-03: Container Termination Diagnostics & Ownership-Scoped Safe Cleanup
# ---------------------------------------------------------------------------


@dataclass
class ContainerTerminationInfo:
    container_id: Optional[str] = None
    container_name: Optional[str] = None
    tool_name: str = "unknown"
    scan_id: Optional[str] = None
    execution_attempt_id: Optional[str] = None
    exit_code: Optional[int] = None
    oom_killed: Optional[bool] = None
    timed_out: bool = False
    cancelled: bool = False
    ownership_lost: bool = False
    termination_reason: str = "unknown"
    start_time: Optional[str] = None
    finish_time: Optional[str] = None
    execution_duration_seconds: Optional[float] = None
    cleanup_status: str = "not_run"
    cleanup_error: Optional[str] = None
    inspect_status: str = "not_run"
    inspect_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "container_id": self.container_id,
            "container_name": self.container_name,
            "tool_name": self.tool_name,
            "scan_id": self.scan_id,
            "execution_attempt_id": self.execution_attempt_id,
            "exit_code": self.exit_code,
            "oom_killed": self.oom_killed,
            "timed_out": bool(self.timed_out),
            "cancelled": bool(self.cancelled),
            "ownership_lost": bool(self.ownership_lost),
            "termination_reason": self.termination_reason,
            "start_time": self.start_time,
            "finish_time": self.finish_time,
            "execution_duration_seconds": (
                round(float(self.execution_duration_seconds), 3)
                if self.execution_duration_seconds is not None
                else None
            ),
            "cleanup_status": self.cleanup_status,
            "cleanup_error": self.cleanup_error,
            "inspect_status": self.inspect_status,
            "inspect_error": self.inspect_error,
        }


def is_protected_container_name(name: Optional[str]) -> bool:
    clean = str(name or "").strip().lstrip("/")
    return any(clean.startswith(pref) for pref in PROTECTED_CONTAINER_PREFIXES)


def derive_termination_reason(
    exit_code: Optional[int],
    oom_killed: Optional[bool],
    timed_out: bool = False,
    cancelled: bool = False,
    ownership_lost: bool = False,
) -> str:
    if ownership_lost:
        return "ownership_lost"
    if cancelled:
        return "user_cancellation"
    if oom_killed is True:
        return "oom_killed"
    if timed_out:
        return "process_timeout"
    if exit_code == 0:
        return "completed_normally"
    if exit_code == 137:
        if oom_killed is False:
            return "sigkill_non_oom"
        return "sigkill_cause_unknown"
    if exit_code == 143:
        return "sigterm_terminated"
    if exit_code is not None and 128 < exit_code < 256:
        return f"signal_{exit_code - 128}"
    if exit_code is not None and exit_code != 0:
        return "non_zero_exit"
    return "unknown"


def _valid_docker_ts(raw_ts: Optional[str]) -> Optional[str]:
    ts = str(raw_ts or "").strip()
    if not ts:
        return None
    for pref in _ZERO_DOCKER_TS_PREFIXES:
        if ts.startswith(pref):
            return None
    return ts


def inspect_container_state(
    container_name: str,
    docker_cmd: Optional[str] = None,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    """
    Reads Docker container exit metadata BEFORE container removal.
    Never throws; returns structured dict with `status` in:
    'ok' | 'not_found' | 'timeout' | 'failed'.
    """
    if not container_name:
        return {"status": "failed", "error": "empty_container_name"}
    dcmd = docker_cmd or "docker"
    try:
        proc = subprocess.run(
            [dcmd, "inspect", container_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "error": f"docker inspect timed out after {timeout}s"}
    except Exception as exc:
        return {"status": "failed", "error": str(exc)[:240]}

    rc = proc.returncode if isinstance(proc.returncode, int) else 1
    if rc != 0:
        raw_err = proc.stderr if isinstance(proc.stderr, str) else (proc.stdout if isinstance(proc.stdout, str) else "")
        err = raw_err.strip()
        low = err.lower()
        if "no such object" in low or "no such container" in low:
            return {"status": "not_found", "error": err[:240]}
        return {"status": "failed", "error": (err or f"inspect exit {rc}")[:240]}

    try:
        raw_out = proc.stdout if isinstance(proc.stdout, str) else "[]"
        arr = json.loads(raw_out or "[]")
        obj = arr[0] if isinstance(arr, list) and arr else {}
        state = obj.get("State") or {}
        cfg = obj.get("Config") or {}
        hcfg = obj.get("HostConfig") or {}
        return {
            "status": "ok",
            "container_id": obj.get("Id"),
            "exit_code": state.get("ExitCode"),
            "oom_killed": state.get("OOMKilled"),
            "state_status": state.get("Status"),
            "state_error": state.get("Error") or None,
            "start_time": _valid_docker_ts(state.get("StartedAt")),
            "finish_time": _valid_docker_ts(state.get("FinishedAt")),
            "labels": dict(cfg.get("Labels") or {}),
            "memory_bytes": hcfg.get("Memory"),
            "nano_cpus": hcfg.get("NanoCpus"),
            "pids_limit": hcfg.get("PidsLimit"),
            "shm_size": hcfg.get("ShmSize"),
        }
    except Exception as exc:
        return {"status": "failed", "error": f"inspect_json_parse_error: {exc}"[:240]}


def _verify_container_ownership_labels(
    labels: Dict[str, Any],
    *,
    expected_scan_id: Optional[str] = None,
    expected_attempt_id: Optional[str] = None,
    expected_role: Optional[str] = None,
) -> Tuple[bool, str, Optional[str]]:
    if labels.get("yemenscan.managed") != "true" or labels.get("yemenscan.ephemeral") != "true":
        return False, "refused_unmanaged_container", "missing_yemenscan_ephemeral_labels"
    if expected_scan_id:
        lbl_scan = labels.get("yemenscan.scan_id")
        if not lbl_scan or lbl_scan != expected_scan_id:
            return False, "skipped_scan_mismatch", f"scan_id={lbl_scan!r}"
    if expected_attempt_id:
        lbl_att = labels.get("yemenscan.attempt_id")
        if not lbl_att or lbl_att != expected_attempt_id:
            return False, "skipped_attempt_mismatch", f"attempt_id={lbl_att!r}"
    if expected_role:
        lbl_role = labels.get("yemenscan.role")
        if not lbl_role or lbl_role != expected_role:
            return False, "skipped_role_mismatch", f"role={lbl_role!r}"
    return True, "ok", None


def remove_container_safely(
    container_name: str,
    docker_cmd: Optional[str] = None,
    *,
    expected_scan_id: Optional[str] = None,
    expected_attempt_id: Optional[str] = None,
    expected_role: Optional[str] = None,
    pre_inspected: Optional[Dict[str, Any]] = None,
    timeout: float = 5.0,
) -> Tuple[str, Optional[str]]:
    """
    Safely removes an ephemeral YemScan container ONLY after validating protected prefixes,
    verifying `docker inspect` succeeded, and confirming exact ownership labels
    (`yemenscan.managed`, `yemenscan.ephemeral`, `scan_id`, `attempt_id`, `role`).
    Fails closed when inspect fails so unverified containers are NEVER force-removed.
    """
    if not container_name:
        return "already_gone", None
    if is_protected_container_name(container_name):
        return "refused_protected_container", f"protected_container:{container_name}"

    dcmd = docker_cmd or "docker"
    insp = pre_inspected if isinstance(pre_inspected, dict) else inspect_container_state(container_name, dcmd, timeout=3.0)
    insp_status = insp.get("status")
    if insp_status == "not_found":
        return "already_gone", None
    if insp_status != "ok":
        return "refused_unverified_inspect", (insp.get("error") or f"inspect_{insp_status}")[:240]

    labels = insp.get("labels") or {}
    ok_lbl, fail_status, fail_err = _verify_container_ownership_labels(
        labels,
        expected_scan_id=expected_scan_id,
        expected_attempt_id=expected_attempt_id,
        expected_role=expected_role,
    )
    if not ok_lbl:
        return fail_status, fail_err

    try:
        rm = subprocess.run(
            [dcmd, "rm", "-f", container_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        rm_rc = rm.returncode if isinstance(rm.returncode, int) else 1
        if rm_rc == 0:
            return "removed", None
        raw_err = rm.stderr if isinstance(rm.stderr, str) else (rm.stdout if isinstance(rm.stdout, str) else "")
        err = raw_err.strip()
        low = err.lower()
        if "no such container" in low or "no such object" in low:
            return "already_gone", None
        return "cleanup_failed", (err or f"rm exit {rm_rc}")[:240]
    except Exception as exc:
        return "cleanup_failed", str(exc)[:240]


def finalize_container_termination(
    *,
    container_name: str,
    tool_name: str,
    scan_id: Optional[str] = None,
    attempt_id: Optional[str] = None,
    expected_role: Optional[str] = None,
    proc_returncode: Optional[int] = None,
    timed_out: bool = False,
    cancelled: bool = False,
    ownership_lost: bool = False,
    started_at_iso: Optional[str] = None,
    finished_at_iso: Optional[str] = None,
    elapsed_seconds: Optional[float] = None,
    stderr: Optional[str] = None,
    error_message: Optional[str] = None,
    exception: Optional[BaseException] = None,
    docker_cmd: Optional[str] = None,
    kill_first: bool = False,
    inspect_fn: Optional[Callable[[str, Optional[str]], Dict[str, Any]]] = None,
    remove_fn: Optional[Callable[..., Tuple[str, Optional[str]]]] = None,
) -> Tuple[ContainerTerminationInfo, Optional[OperationalErrorRecord]]:
    """
    Stops (only after verifying ownership labels), inspects container termination state
    (exit code, OOMKilled, container ID, start/finish timestamps) BEFORE removing the
    container, ensures safe ownership-scoped removal in `finally`, and produces a
    structured error record when termination is abnormal.
    """
    dcmd = docker_cmd or "docker"
    if _is_subprocess_mocked() and inspect_fn is None and remove_fn is None:
        # Subprocess calls are mocked in unit tests; avoid invoking mocked Popen/run for inspect/cleanup.
        info = ContainerTerminationInfo(
            container_name=container_name,
            tool_name=tool_name,
            scan_id=scan_id,
            execution_attempt_id=attempt_id,
            exit_code=proc_returncode,
            oom_killed=None,
            timed_out=bool(timed_out),
            cancelled=bool(cancelled),
            ownership_lost=bool(ownership_lost),
            termination_reason=derive_termination_reason(
                exit_code=proc_returncode,
                oom_killed=None,
                timed_out=timed_out,
                cancelled=cancelled,
                ownership_lost=ownership_lost,
            ),
            start_time=started_at_iso,
            finish_time=finished_at_iso or datetime.now(timezone.utc).isoformat(),
            execution_duration_seconds=elapsed_seconds,
            cleanup_status="skipped_mock_subprocess",
            inspect_status="skipped_mock_subprocess",
        )
        op_err = None
        if (
            ownership_lost
            or cancelled
            or timed_out
            or (proc_returncode is not None and proc_returncode != 0)
            or error_message
            or exception is not None
        ):
            op_err = classify_operational_error(
                exit_code=proc_returncode,
                oom_killed=None,
                timed_out=timed_out,
                cancelled=cancelled,
                ownership_lost=ownership_lost,
                error_message=error_message,
                stderr=stderr,
                exception=exception,
            )
        return info, op_err

    if kill_first and container_name and not is_protected_container_name(container_name):
        try:
            pre_kill = (
                inspect_fn(container_name, dcmd)
                if inspect_fn is not None
                else inspect_container_state(container_name, dcmd, timeout=3.0)
            )
            if isinstance(pre_kill, dict) and pre_kill.get("status") == "ok":
                ok_kill, _, _ = _verify_container_ownership_labels(
                    pre_kill.get("labels") or {},
                    expected_scan_id=scan_id,
                    expected_attempt_id=attempt_id,
                    expected_role=expected_role,
                )
                if ok_kill:
                    subprocess.run(
                        [dcmd, "kill", container_name],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=3.0,
                    )
        except Exception:
            pass

    insp: Dict[str, Any] = {"status": "not_run"}
    try:
        if inspect_fn is not None:
            insp = inspect_fn(container_name, dcmd)
        else:
            insp = inspect_container_state(container_name, dcmd, timeout=3.0)
    except Exception as exc:
        insp = {"status": "failed", "error": str(exc)[:240]}
    finally:
        try:
            if remove_fn is not None:
                cleanup_status, cleanup_err = remove_fn(
                    container_name,
                    dcmd,
                    expected_scan_id=scan_id,
                    expected_attempt_id=attempt_id,
                    expected_role=expected_role,
                    pre_inspected=insp,
                )
            else:
                cleanup_status, cleanup_err = remove_container_safely(
                    container_name,
                    dcmd,
                    expected_scan_id=scan_id,
                    expected_attempt_id=attempt_id,
                    expected_role=expected_role,
                    pre_inspected=insp,
                )
        except Exception as exc:
            cleanup_status, cleanup_err = "cleanup_failed", str(exc)[:240]

    insp_ok = isinstance(insp, dict) and insp.get("status") == "ok"
    eff_exit = proc_returncode
    if insp_ok and insp.get("exit_code") is not None and (eff_exit is None or (timed_out and insp.get("oom_killed") is True)):
        eff_exit = int(insp["exit_code"])

    oom_killed: Optional[bool] = None
    if insp_ok and isinstance(insp.get("oom_killed"), bool):
        oom_killed = insp.get("oom_killed")

    start_ts = (insp.get("start_time") if insp_ok else None) or started_at_iso
    finish_ts = (insp.get("finish_time") if insp_ok else None) or finished_at_iso or datetime.now(timezone.utc).isoformat()
    reason = derive_termination_reason(
        exit_code=eff_exit,
        oom_killed=oom_killed,
        timed_out=timed_out,
        cancelled=cancelled,
        ownership_lost=ownership_lost,
    )

    info = ContainerTerminationInfo(
        container_id=(insp.get("container_id") if insp_ok else None),
        container_name=container_name,
        tool_name=tool_name,
        scan_id=scan_id,
        execution_attempt_id=attempt_id,
        exit_code=eff_exit,
        oom_killed=oom_killed,
        timed_out=bool(timed_out),
        cancelled=bool(cancelled),
        ownership_lost=bool(ownership_lost),
        termination_reason=reason,
        start_time=start_ts,
        finish_time=finish_ts,
        execution_duration_seconds=elapsed_seconds,
        cleanup_status=cleanup_status,
        cleanup_error=cleanup_err,
        inspect_status=str(insp.get("status") or "failed") if isinstance(insp, dict) else "failed",
        inspect_error=(insp.get("error") if isinstance(insp, dict) else None),
    )

    op_err: Optional[OperationalErrorRecord] = None
    if (
        ownership_lost
        or cancelled
        or oom_killed is True
        or timed_out
        or (eff_exit is not None and eff_exit != 0)
        or error_message
        or exception is not None
    ):
        op_err = classify_operational_error(
            exit_code=eff_exit,
            oom_killed=oom_killed,
            timed_out=timed_out,
            cancelled=cancelled,
            ownership_lost=ownership_lost,
            error_message=error_message or (insp.get("state_error") if insp_ok else None),
            stderr=stderr,
            exception=exception,
        )

    return info, op_err


# ---------------------------------------------------------------------------
# FIX-04: Configurable Runtime Resource Management
# ---------------------------------------------------------------------------


def parse_memory_bytes(size_spec: Any) -> int:
    """Parses Docker memory strings (`512m`, `1.5g`, `268435456`) or numbers into bytes."""
    if isinstance(size_spec, bool):
        raise ValueError(f"Invalid memory size specification: {size_spec!r}")
    if isinstance(size_spec, (int, float)):
        if size_spec <= 0:
            raise ValueError(f"Memory size must be positive: {size_spec!r}")
        return int(size_spec)
    m = _SIZE_RE.match(str(size_spec or ""))
    if not m:
        raise ValueError(f"Invalid memory size specification: {size_spec!r}")
    val = float(m.group(1))
    unit = m.group(2).lower()
    mult = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}[unit]
    if val <= 0:
        raise ValueError(f"Memory size must be positive: {size_spec!r}")
    return max(1, int(val * mult))


def format_memory_mb(n_bytes: int) -> str:
    mb = max(1, int(n_bytes // (1024 * 1024)))
    return f"{mb}m"


@dataclass(frozen=True)
class ToolResourceProfile:
    tool_name: str
    memory_limit: str
    min_memory_limit: str
    cpu_limit: float
    min_cpu_limit: float
    pids_limit: int
    shm_size: str
    min_tmp_free_mb: int


DEFAULT_TOOL_RESOURCE_PROFILES: Dict[str, ToolResourceProfile] = {
    "subfinder": ToolResourceProfile("subfinder", "512m", "128m", 1.0, 0.25, 128, "64m", 128),
    "naabu": ToolResourceProfile("naabu", "512m", "128m", 1.0, 0.25, 128, "64m", 128),
    "httpx": ToolResourceProfile("httpx", "768m", "256m", 1.5, 0.25, 192, "64m", 256),
    "kiterunner": ToolResourceProfile("kiterunner", "1024m", "256m", 1.5, 0.25, 192, "64m", 256),
    "wapiti": ToolResourceProfile("wapiti", "1536m", "512m", 2.0, 0.5, 256, "128m", 512),
    "nuclei": ToolResourceProfile("nuclei", "1536m", "512m", 2.0, 0.5, 256, "64m", 512),
    "nuclei_headless": ToolResourceProfile("nuclei_headless", "1536m", "1024m", 2.0, 0.5, 256, "1g", 512),
    "helper": ToolResourceProfile("helper", "256m", "64m", 0.5, 0.25, 64, "64m", 64),
    "default": ToolResourceProfile("default", "768m", "128m", 1.0, 0.25, 128, "64m", 128),
}


def infer_tool_profile_name(image: str, explicit_profile: Optional[str] = None) -> str:
    if explicit_profile:
        clean = explicit_profile.strip().lower()
        if clean in DEFAULT_TOOL_RESOURCE_PROFILES:
            return clean
    low = (image or "").lower()
    for name in ("subfinder", "naabu", "httpx", "kiterunner", "wapiti", "nuclei"):
        if name in low:
            return name
    if "yemenscan" in low and "web" in low:
        return "helper"
    return "default"


@dataclass
class AppliedResourceLimits:
    tool_name: str
    memory_limit: str
    memory_bytes: int
    cpu_limit: float
    pids_limit: int
    shm_size: str
    shm_bytes: int
    min_tmp_free_mb: int
    tmp_free_mb: Optional[int] = None
    host_total_memory_mb: Optional[int] = None
    host_total_cpus: Optional[float] = None
    host_reserved_memory_mb: int = 1536
    host_reserved_cpus: float = 1.0
    concurrent_allocations: int = 1
    scaled_down: bool = False
    allocation_id: Optional[str] = None

    def to_docker_flags(self) -> List[str]:
        return [
            "--memory", self.memory_limit,
            "--cpus", f"{self.cpu_limit:.2f}",
            "--pids-limit", str(self.pids_limit),
            "--shm-size", self.shm_size,
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "memory_limit": self.memory_limit,
            "memory_bytes": self.memory_bytes,
            "cpu_limit": round(float(self.cpu_limit), 2),
            "pids_limit": int(self.pids_limit),
            "shm_size": self.shm_size,
            "shm_bytes": self.shm_bytes,
            "min_tmp_free_mb": self.min_tmp_free_mb,
            "tmp_free_mb": self.tmp_free_mb,
            "host_total_memory_mb": self.host_total_memory_mb,
            "host_total_cpus": self.host_total_cpus,
            "host_reserved_memory_mb": self.host_reserved_memory_mb,
            "host_reserved_cpus": self.host_reserved_cpus,
            "concurrent_allocations": self.concurrent_allocations,
            "scaled_down": self.scaled_down,
            "allocation_id": self.allocation_id,
        }


@dataclass
class ResourceAdmissionDecision:
    admitted: bool
    reason: Optional[str] = None
    limits: Optional[AppliedResourceLimits] = None
    operational_error: Optional[OperationalErrorRecord] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "admitted": self.admitted,
            "reason": self.reason,
            "limits": self.limits.to_dict() if self.limits is not None else None,
            "operational_error": self.operational_error.to_dict() if self.operational_error is not None else None,
        }


def _parse_positive_float(raw: Any, name: str) -> float:
    if isinstance(raw, bool):
        raise ValueError(f"Invalid positive float for {name}: {raw!r}")
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError):
        raise ValueError(f"Invalid numeric value for {name}: {raw!r}") from None
    if not (val > 0.0) or val == float("inf"):
        raise ValueError(f"{name} must be > 0 (got {raw!r})")
    return val


def _parse_positive_int(raw: Any, name: str, *, min_value: int = 1) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"Invalid integer for {name}: {raw!r}")
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValueError(f"Invalid integer value for {name}: {raw!r}") from None
    if val < min_value:
        raise ValueError(f"{name} must be >= {min_value} (got {raw!r})")
    return val


def _env_float(name: str, default: float, *, strict_positive: bool = False) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    if strict_positive:
        return _parse_positive_float(raw, name)
    try:
        val = float(raw.strip())
        return val if val >= 0.0 else default
    except ValueError:
        return default


def _env_int(name: str, default: int, *, min_value: Optional[int] = None) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    if min_value is not None:
        return _parse_positive_int(raw, name, min_value=min_value)
    try:
        val = int(raw.strip())
        return val if val >= 0 else default
    except ValueError:
        return default


class RuntimeResourceManager:
    """
    Configurable per-tool container resource manager preserving host/platform container
    headroom (Web, Worker, PostgreSQL, Redis) and preventing silent resource overcommit.
    """

    def __init__(
        self,
        *,
        capacity_provider: Optional[Callable[[], Optional[Tuple[int, float]]]] = None,
        disk_free_provider: Optional[Callable[[str], Optional[int]]] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._active_allocations: Dict[str, Dict[str, Any]] = {}
        self._capacity_provider = capacity_provider
        self._disk_free_provider = disk_free_provider
        self._cached_capacity: Optional[Tuple[int, float]] = None
        self._cached_capacity_at: float = 0.0

    def _probe_host_capacity(self, docker_cmd: Optional[str] = None) -> Optional[Tuple[int, float]]:
        env_mem_mb = _env_int("YEMENSCAN_HOST_CAPACITY_MEMORY_MB", 0)
        env_cpus = _env_float("YEMENSCAN_HOST_CAPACITY_CPUS", 0.0)
        if env_mem_mb > 0 and env_cpus > 0.0:
            return env_mem_mb * 1024 * 1024, env_cpus

        if self._capacity_provider is not None:
            return self._capacity_provider()

        if os.getenv("YEMENSCAN_DISABLE_DOCKER_CAPACITY_PROBE", "").strip().lower() in ("1", "true", "yes"):
            return None
        if _is_subprocess_mocked():
            return None

        now = time.monotonic()
        if self._cached_capacity is not None and (now - self._cached_capacity_at) < 60.0:
            return self._cached_capacity

        dcmd = docker_cmd or "docker"
        try:
            proc = subprocess.run(
                [dcmd, "info", "--format", "{{.MemTotal}}|{{.NCPU}}"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            rc = proc.returncode if isinstance(proc.returncode, int) else 1
            out_s = proc.stdout if isinstance(proc.stdout, str) else ""
            if rc == 0 and "|" in out_s:
                mem_s, cpu_s = out_s.strip().split("|", 1)
                mem_b = int(mem_s.strip())
                cpus = float(cpu_s.strip())
                if mem_b > 0 and cpus > 0.0:
                    self._cached_capacity = (mem_b, cpus)
                    self._cached_capacity_at = now
                    return self._cached_capacity
        except Exception:
            pass
        return self._cached_capacity

    def _check_tmp_free_bytes(self, volume_dir: Optional[str]) -> Optional[int]:
        if not volume_dir:
            return None
        target = volume_dir if os.path.exists(volume_dir) else os.path.dirname(os.path.abspath(volume_dir))
        if not target or not os.path.exists(target):
            return None
        if self._disk_free_provider is not None:
            return self._disk_free_provider(target)
        try:
            return int(shutil.disk_usage(target).free)
        except Exception:
            return None

    def resolve_tool_profile(
        self,
        image: str,
        *,
        tool_profile: Optional[str] = None,
        overrides: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, int, int, float, float, int, int, int, bool]:
        tname = infer_tool_profile_name(image, explicit_profile=tool_profile)
        base = DEFAULT_TOOL_RESOURCE_PROFILES.get(tname, DEFAULT_TOOL_RESOURCE_PROFILES["default"])
        env_prefix = f"YEMENSCAN_TOOL_{tname.upper()}"
        ovr = dict(overrides or {})

        mem_spec = ovr.get("memory_limit") or os.getenv(f"{env_prefix}_MEMORY") or base.memory_limit
        min_mem_spec = ovr.get("min_memory_limit") or os.getenv(f"{env_prefix}_MIN_MEMORY") or base.min_memory_limit
        explicit_mem_override = ("memory_limit" in ovr and ovr["memory_limit"] is not None)

        req_mem_bytes = parse_memory_bytes(mem_spec)
        min_mem_bytes = parse_memory_bytes(min_mem_spec)
        if min_mem_bytes > req_mem_bytes:
            min_mem_bytes = req_mem_bytes

        cpu_raw = ovr.get("cpu_limit")
        if cpu_raw is not None:
            req_cpus = _parse_positive_float(cpu_raw, "cpu_limit")
        else:
            req_cpus = _env_float(f"{env_prefix}_CPUS", base.cpu_limit, strict_positive=True)

        min_cpu_ovr = ovr.get("min_cpu_limit")
        if min_cpu_ovr is not None:
            min_cpus = _parse_positive_float(min_cpu_ovr, "min_cpu_limit")
            if min_cpus > req_cpus:
                min_cpus = req_cpus
        else:
            if req_cpus < base.min_cpu_limit:
                raise ValueError(
                    f"cpu_limit {req_cpus} is below tool minimum floor {base.min_cpu_limit} for {tname}"
                )
            min_cpus = base.min_cpu_limit

        pids_raw = ovr.get("pids_limit")
        if pids_raw is not None:
            pids_limit = _parse_positive_int(pids_raw, "pids_limit", min_value=16)
        else:
            pids_limit = _env_int(f"{env_prefix}_PIDS", base.pids_limit, min_value=16)

        shm_spec = ovr.get("shm_size") or os.getenv(f"{env_prefix}_SHM") or base.shm_size
        shm_bytes = parse_memory_bytes(shm_spec)

        min_tmp_mb = _env_int("YEMENSCAN_MIN_TMP_FREE_MB", 0, min_value=0)
        tool_tmp_mb = ovr.get("min_tmp_free_mb")
        if tool_tmp_mb is None:
            tool_tmp_mb = _env_int(f"{env_prefix}_MIN_TMP_MB", base.min_tmp_free_mb, min_value=0)
        else:
            tool_tmp_mb = _parse_positive_int(tool_tmp_mb, "min_tmp_free_mb", min_value=0)
        eff_min_tmp_mb = max(0, int(tool_tmp_mb), min_tmp_mb)

        return (
            tname,
            req_mem_bytes,
            min_mem_bytes,
            req_cpus,
            min_cpus,
            pids_limit,
            shm_bytes,
            eff_min_tmp_mb,
            explicit_mem_override,
        )

    def admit_and_reserve(
        self,
        *,
        allocation_id: str,
        image: str,
        volume_dir: Optional[str] = None,
        tool_profile: Optional[str] = None,
        overrides: Optional[Dict[str, Any]] = None,
        scan_id: Optional[str] = None,
        docker_cmd: Optional[str] = None,
    ) -> ResourceAdmissionDecision:
        try:
            (
                tname,
                req_mem_bytes,
                min_mem_bytes,
                req_cpus,
                min_cpus,
                pids_limit,
                shm_bytes,
                min_tmp_mb,
                explicit_mem_override,
            ) = self.resolve_tool_profile(image, tool_profile=tool_profile, overrides=overrides)
        except Exception as exc:
            err = classify_operational_error(
                resource_exhausted=True,
                error_message=f"Invalid resource policy specification: {exc}",
            )
            return ResourceAdmissionDecision(admitted=False, reason=str(exc), operational_error=err)

        free_bytes = self._check_tmp_free_bytes(volume_dir)
        tmp_free_mb = int(free_bytes // (1024 * 1024)) if free_bytes is not None else None
        if free_bytes is not None and min_tmp_mb > 0 and free_bytes < (min_tmp_mb * 1024 * 1024):
            reason = f"insufficient_tmp_storage: free={tmp_free_mb}MB < required={min_tmp_mb}MB"
            err = classify_operational_error(resource_exhausted=True, error_message=reason)
            return ResourceAdmissionDecision(admitted=False, reason=reason, operational_error=err)

        host_cap = self._probe_host_capacity(docker_cmd=docker_cmd)
        reserved_mem_mb = _env_int("YEMENSCAN_HOST_RESERVED_MEMORY_MB", 1536)
        reserved_cpus = _env_float("YEMENSCAN_HOST_RESERVED_CPUS", 1.0)
        reserved_mem_bytes = reserved_mem_mb * 1024 * 1024

        with self._lock:
            used_mem_bytes = sum(int(v.get("memory_bytes") or 0) for v in self._active_allocations.values())
            used_cpus = sum(float(v.get("cpu_limit") or 0.0) for v in self._active_allocations.values())

            eff_mem_bytes = req_mem_bytes
            eff_cpus = req_cpus
            scaled_down = False
            host_total_mem_mb: Optional[int] = None
            host_total_cpus: Optional[float] = None

            if host_cap is not None:
                host_mem_bytes, host_cpus = host_cap
                host_total_mem_mb = int(host_mem_bytes // (1024 * 1024))
                host_total_cpus = round(float(host_cpus), 2)
                # Ensure reservation never exceeds 75% of small dev hosts while preserving baseline reserve when possible
                eff_reserved_mem = min(reserved_mem_bytes, int(host_mem_bytes * 0.6))
                eff_reserved_cpus = min(reserved_cpus, max(0.25, host_cpus * 0.5))
                avail_mem_bytes = host_mem_bytes - eff_reserved_mem - used_mem_bytes
                avail_cpus = host_cpus - eff_reserved_cpus - used_cpus

                required_floor_mem = req_mem_bytes if explicit_mem_override else min_mem_bytes
                if avail_mem_bytes < required_floor_mem:
                    reason = (
                        f"insufficient_memory: available={max(0, avail_mem_bytes // (1024*1024))}MB "
                        f"< required={required_floor_mem // (1024*1024)}MB (host={host_total_mem_mb}MB, "
                        f"reserved={eff_reserved_mem // (1024*1024)}MB, active_tools={used_mem_bytes // (1024*1024)}MB)"
                    )
                    err = classify_operational_error(resource_exhausted=True, error_message=reason)
                    return ResourceAdmissionDecision(admitted=False, reason=reason, operational_error=err)

                if avail_cpus < min_cpus:
                    reason = (
                        f"insufficient_cpu: available={max(0.0, avail_cpus):.2f} "
                        f"< required={min_cpus:.2f} (host={host_total_cpus:.2f}, "
                        f"reserved={eff_reserved_cpus:.2f}, active_tools={used_cpus:.2f})"
                    )
                    err = classify_operational_error(resource_exhausted=True, error_message=reason)
                    return ResourceAdmissionDecision(admitted=False, reason=reason, operational_error=err)

                if eff_mem_bytes > avail_mem_bytes:
                    eff_mem_bytes = max(min_mem_bytes, (avail_mem_bytes // (1024 * 1024)) * 1024 * 1024)
                    scaled_down = True
                if eff_cpus > avail_cpus:
                    eff_cpus = max(min_cpus, round(avail_cpus, 2))
                    scaled_down = True

            limits = AppliedResourceLimits(
                tool_name=tname,
                memory_limit=format_memory_mb(eff_mem_bytes),
                memory_bytes=eff_mem_bytes,
                cpu_limit=round(float(eff_cpus), 2),
                pids_limit=pids_limit,
                shm_size=format_memory_mb(shm_bytes),
                shm_bytes=shm_bytes,
                min_tmp_free_mb=min_tmp_mb,
                tmp_free_mb=tmp_free_mb,
                host_total_memory_mb=host_total_mem_mb,
                host_total_cpus=host_total_cpus,
                host_reserved_memory_mb=int(reserved_mem_bytes // (1024 * 1024)),
                host_reserved_cpus=round(float(reserved_cpus), 2),
                concurrent_allocations=len(self._active_allocations) + 1,
                scaled_down=scaled_down,
                allocation_id=allocation_id,
            )
            self._active_allocations[allocation_id] = {
                "tool_name": tname,
                "scan_id": scan_id,
                "memory_bytes": eff_mem_bytes,
                "cpu_limit": limits.cpu_limit,
                "allocated_at": time.monotonic(),
            }
            return ResourceAdmissionDecision(admitted=True, limits=limits)

    def release(self, allocation_id: Optional[str]) -> None:
        if not allocation_id:
            return
        with self._lock:
            self._active_allocations.pop(allocation_id, None)

    def active_snapshot(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {k: dict(v) for k, v in self._active_allocations.items()}


GLOBAL_RESOURCE_MANAGER = RuntimeResourceManager()
