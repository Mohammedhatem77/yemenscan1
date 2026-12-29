"""
YemScan — Phase 7.3.2: Shared Nuclei Execution Engine.

Provides a unified, scan-mode-agnostic execution runtime for official Nuclei
v3.11.1 containers (`projectdiscovery/nuclei:v3.11.1@sha256:...`), shared across:
  - Sequential Scanning (Phase 7.3.1 `SequentialExecutionPlan`)
  - Future Independent Scanning (Phase 7.4 via `NucleiExecutionContract`)

Architectural Separation of Concerns:
  1. Template Selection        -> Owned upstream (`TemplateSelectionService`, Phase 5/6)
  2. Execution Planning        -> Owned upstream (`SequentialExecutionPlanner`, Phase 7.3.1)
  3. Execution Validation      -> `ExecutionSecurityValidator` (reuses `validate_plan_for_execution`
                                  for sequential and trusted DB recheck for independent mode)
  4. Batch & Resource Planning -> `BatchPlanner` (cartesian group slicing with 0 pair loss/duplication)
  5. Runtime Isolation & Prep  -> `RuntimeEnvironmentManager` + `HardenedDockerBackend`
                                  (reuses `build_hardened_docker_run_args`, `build_cdp_container_entrypoint_script`,
                                   `build_nuclei_dast_args`, `build_nuclei_auth_var_args`, `_secure_delete_file`)
  6. Lifecycle & Cancellation  -> `SharedCancellationCoordinator` + `NucleiExecutionEngine`
                                  (DB/Redis shared cancellation + `core.runner` container kill)
  7. Result & Evidence Collect -> `ResultEvidenceCollector` (strict distinction between
                                  submitted vs verified individual `-tlog` evidence vs matched findings)

Strictly preserves:
  - No modifications to catalog eligibility, classification policy v1.2.0, Wapiti,
    discovery tools, or Phase 7.3.1 sequential plan semantics.
  - Staging versions (`status != 'active'`) stay strictly blocked from execution.
  - OAST remains deferred (`-ni` mandatory).
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Set, Tuple
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from core.auth_vars_readiness import (
    OPERATIONAL_RESTRICTED_TAGS,
    AuthVarsContext,
    AuthVarsReadinessService,
    _extract_host,
    _host_matches_scope,
    _secure_delete_file,
    build_nuclei_auth_var_args,
    evaluate_template_auth_and_vars,
)
from core.celery_app import REDIS_URL
from core.dast_readiness import (
    SUPPORTED_DAST_INPUT_MODES,
    DastInputContext,
    DastInputRecord,
    DastReadinessService,
    evaluate_dast_template_inputs,
)
from core.headless_readiness import (
    HeadlessEnvironmentConfig,
    HeadlessReadinessService,
    build_cdp_container_entrypoint_script,
    build_hardened_docker_run_args,
)
from core.nuclei_repository_service import (
    _SNAPSHOT_CACHE_MTIME_SAFETY_NS,
    get_verified_snapshot_stat_map,
    get_version,
    is_snapshot_recently_verified,
    scan_snapshot_live_stat_map,
    verify_snapshot_integrity,
)
from core.nuclei_shared import (
    BASE_DIR,
    NUCLEI_DOCKER_IMAGE,
    NUCLEI_ENGINE_DIGEST,
    NUCLEI_ENGINE_VERSION,
    normalize_target_origin,
    parse_nuclei_json_output,
)
from core.runner import (
    _ACTIVE_ATTEMPT_PROCS,
    _ACTIVE_CONTAINERS,
    _ACTIVE_PROCS,
    _LOCK as RUNNER_LOCK,
    ScanCancelledException,
    _looks_like_error_or_warning,
    _normalize_output_line_pattern,
    _snapshot_dir_activity,
    check_active_lifecycle,
    get_active_execution_context,
    get_active_lease_manager,
    get_docker_cmd,
    get_docker_volume_path,
    is_docker_available,
    is_lifecycle_abort_exception,
    is_scan_cancelled,
    is_soft_time_limit_exception,
    mark_scan_cancelled,
    report_lifecycle_error_noise,
    report_lifecycle_liveness,
    report_lifecycle_progress,
)
from core.scan_lifecycle import OwnershipLostError, ScanStalledError
from core.session import update_status
from core.runtime_diagnostics import (
    GLOBAL_RESOURCE_MANAGER,
    classify_operational_error,
    finalize_container_termination,
    remove_container_safely,
)
from core.sequential_execution_planner import (
    BlockedTemplateEntry,
    EphemeralProtectedInputStore,
    PlanIntegrityError,
    PlannedExecutionGroup,
    RepositoryUnavailableError,
    SequentialExecutionPlan,
    SequentialPlanningError,
    StagingExecutionBlockedError,
    TemplateExecutionEntry,
    _detect_and_redact_sensitive_url,
    _extract_flag_value,
    validate_plan_for_execution,
)
from core.target_validator import is_host_authorized_for_session_assets, is_safe_host_or_ip
from core.template_engine_validator import VALIDATION_STATUS_VALIDATED
from core.template_selection_service import ScanMode, TemplateRecord
from database import SessionLocal
from models.scan import ScanSessions
from models.template_catalog import NucleiTemplate

logger = logging.getLogger("yemenscan.nuclei_execution_engine")

CANCEL_REDIS_KEY_PREFIX = "yemenscan:nuclei:cancel:"

# Strict allowlist of CLI flags permitted inside execution groups / container runs.
ALLOWED_ENGINE_CLI_FLAGS: frozenset[str] = frozenset({
    "-pt",
    "-etags",
    "-duc",
    "-nc",
    "-silent",
    "-ni",
    "-dast",
    "-im",
    "-headless",
    "-cdpe",
    "-l",
    "-t",
    "-jsonl",
    "-j",
    "-o",
    "-irr",
    "-dut",
    "-lna",
    "-iv",
    "-rl",
    "-c",
    "-bs",
    "-hbs",
    "-headc",
    "-timeout",
    "-retries",
    "-page-timeout",
    "-config",
    "-dr",
    "-rd",
    "-tlog",
    "-elog",
    "-stats",
    "-sj",
    "-si",
    "-vv",
    "-no-stdin",
    "-mt",
    "-irt",
    "-mhe",
    "-dc",
    "-ud",
})

# Explicitly rejected flags (dangerous local code/file execution, sandbox bypass, env leak, unapproved OAST/proxy/AI).
FORBIDDEN_ENGINE_CLI_FLAGS: frozenset[str] = frozenset({
    "-code",
    "-file",
    "-lfa",
    "-allow-local-file-access",
    "-sc",
    "-system-chrome",
    "-ev",
    "-env-vars",
    "-svd",
    "-show-var-dump",
    "-itags",
    "-include-tags",
    "-et",
    "-exclude-templates",
    "-eid",
    "-up",
    "-update",
    "-ut",
    "-update-templates",
    "-ai",
    "-prompt",
    "-p",
    "-proxy",
    "-pi",
    "-proxy-internal",
    "-iserver",
    "-interactsh-server",
    "-itoken",
    "-interactsh-token",
    "-cloud-upload",
    "-cup",
    "-dashboard",
    "-pd",
    "-pdu",
    "-turl",
    "-wurl",
    "-w",
    "-workflows",
    "-passive",
    "-lha",
    "-esc",
    "-enable-self-contained",
    "-egm",
    "-enable-global-matchers",
    "-sresp",
    "-store-resp",
    "-srd",
})

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_UNISOLATED_DOCKER_NETWORKS: frozenset[str] = frozenset({"host", "bridge", "default", "nat"})
_SAFE_DOCKER_NET_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_CONTAINER_TEMPLATES_MOUNT = "/opt/nuclei-templates"
_CONTAINER_INPUT_MOUNT = "/in"
_CONTAINER_OUTPUT_MOUNT = "/out"

# Bounded system safety limits preventing unrestricted caller/user resource overrides
MAX_SAFE_TEMPLATES_PER_BATCH = 1000
MAX_SAFE_TARGETS_PER_BATCH = 500
MAX_SAFE_PAIRS_PER_BATCH = 25000
MAX_SAFE_RATE_LIMIT = 100
MAX_SAFE_CONCURRENCY = 25
MAX_SAFE_BULK_SIZE = 25
MAX_SAFE_HEADLESS_CONCURRENCY = 5
MAX_SAFE_HEADLESS_BULK_SIZE = 5
MAX_SAFE_REQUEST_TIMEOUT_SECONDS = 60
MAX_SAFE_BATCH_TIMEOUT_SECONDS = 1800
MAX_SAFE_TOTAL_TIMEOUT_SECONDS = 43200
MAX_SAFE_CONCURRENT_BATCHES = 4


# ---------------------------------------------------------------------------
# Exceptions (Fail-Closed Error Hierarchy)
# ---------------------------------------------------------------------------

class NucleiExecutionError(RuntimeError):
    """Base error raised by the Shared Nuclei Execution Engine."""


class ExecutionSecurityError(NucleiExecutionError):
    """Raised on security policy, flag allowlist, scope, SSRF, or integrity violations."""


class ExecutionAuthorizationError(ExecutionSecurityError):
    """Raised on missing/mismatched trusted ownership or unauthorized scan context."""


class ExecutionConfigurationError(NucleiExecutionError):
    """Raised on invalid batch policy, timeout, or runtime resource configuration."""


class ExecutionCancelledError(NucleiExecutionError):
    """Raised when cancellation is requested before or during execution."""


# ---------------------------------------------------------------------------
# Run Statuses & Policies
# ---------------------------------------------------------------------------

class ExecutionRunStatus(str, Enum):
    PENDING_VALIDATION = "pending_validation"
    VALIDATED = "validated"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL_SUCCESS = "partial_success"
    TIMED_OUT = "timed_out"
    FAILED = "failed"
    BLOCKED_PRE_EXECUTION = "blocked_pre_execution"
    CANCELLED = "cancelled"


class BatchExecutionStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    TIMED_OUT = "timed_out"
    FAILED = "failed"
    CANCELLED = "cancelled"
    BLOCKED_READINESS = "blocked_readiness"
    SKIPPED_BUDGET_EXHAUSTED = "skipped_budget_exhausted"


def _is_loopback_host(host: str) -> bool:
    return (host or "").strip().lower().rstrip(".") in _LOOPBACK_HOSTS


def _verify_execution_host(
    host: str,
    ctx: "ExecutionContext",
    cached_exec_ctx: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str]:
    """
    Shared Fail-Closed SSRF / scope guard for ExecutionSecurityValidator and
    RuntimeEnvironmentManager: delegates verified `local_lab` sessions strictly to
    `is_host_authorized_for_session_assets` (with live Docker network verification),
    while preserving strict `is_safe_host_or_ip` everywhere else.
    """
    if ctx.allow_loopback_for_tests and _is_loopback_host(host):
        return True, ""

    if ctx.scan_mode == ScanMode.SEQUENTIAL.value and ctx.session_dir and os.path.isdir(ctx.session_dir):
        try:
            exec_ctx = cached_exec_ctx
            if exec_ctx is None:
                from core.session import get_session_execution_context
                exec_ctx = get_session_execution_context(ctx.session_dir)
            if isinstance(exec_ctx, dict) and exec_ctx.get("authorization_mode") == "local_lab":
                ok_lab, lab_err = is_host_authorized_for_session_assets(
                    host,
                    target_domain=_extract_host(ctx.primary_target),
                    authorized_scopes=ctx.authorized_scopes,
                    session_dir=ctx.session_dir,
                    exec_ctx=exec_ctx,
                    allow_loopback_for_tests=ctx.allow_loopback_for_tests,
                    verify_lab_network=True,
                    ssrf_check_fn=is_safe_host_or_ip,
                )
                return bool(ok_lab), str(lab_err or "")
        except Exception as exc:
            return False, str(exc)

    return is_safe_host_or_ip(host)


def _sanitize_secret_patterns(text_val: str, auth_ctx: Optional[AuthVarsContext] = None) -> str:
    """
    Thoroughly redact explicit auth contexts, HTTP auth/cookie/Set-Cookie headers,
    quoted/unquoted JSON/KV secret fields, sensitive URL query credentials, and JWTs.
    """
    out = str(text_val or "")
    if auth_ctx is not None:
        out = auth_ctx.redact_text(out)

    # 1. Full HTTP header values for Authorization, Proxy-Authorization, Cookie, Set-Cookie, API key headers
    out = re.sub(
        r"(?im)^((?:authorization|proxy-authorization|set-cookie|cookie|x-api-key|x-auth-token|x-csrf-token|private-token)\s*:\s*)([^\r\n]+)",
        r"\1***REDACTED***",
        out,
    )
    # 2. Inline Authorization / Bearer / Basic / Cookie / Set-Cookie assignments
    out = re.sub(
        r"(?i)(\b(?:authorization|proxy-authorization|set-cookie|cookie|x-api-key|x-auth-token|x-csrf-token|private-token)\s*[:=]\s*(?:(?:bearer|basic|token|digest)\s+)?|bearer\s+)([^\s,;\"'\r\n}]+)",
        r"\1***REDACTED***",
        out,
    )
    # 3. Quoted JSON / JS / YAML sensitive fields (handles "token": "val", 'api_key': 'val', "api_token": "...")
    out = re.sub(
        r"(?i)([\"'](?:password|pass|pwd|secret|token|jwt|session|session_id|credential|(?:[a-z0-9_\-]+_)?(?:token|secret|key|password|pass|pwd|jwt))[\"']\s*:\s*)([\"'])([^\"'\r\n]+)\2",
        r"\1\2***REDACTED***\2",
        out,
    )
    # 4. Unquoted KV / query parameters / form bodies containing secret tokens
    out = re.sub(
        r"(?i)(\b(?:password|pass|pwd|secret|token|jwt|session|auth|session_id|credential|(?:[a-z0-9_\-]+_)?(?:token|secret|key|password|pass|pwd|jwt))\s*[=:]\s*)([^\s&\"',;}\r\n]+)",
        r"\1***REDACTED***",
        out,
    )
    # 5. Raw JWT tokens
    out = re.sub(
        r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*\b",
        "***REDACTED_JWT***",
        out,
    )
    return out


def _restrict_owner_only_acl(path: str, is_dir: bool = False) -> str:
    """
    Enforce strict owner-only OS permissions across POSIX (`chmod 0700/0600`)
    and Windows (`icacls /inheritance:r /grant:r <OWNER>:...`).
    Not a substitute for AES-256-GCM encryption at rest.
    """
    mode_applied = "posix_0700" if is_dir else "posix_0600"
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
    except Exception:
        pass
    if os.name == "nt":
        try:
            user = os.environ.get("USERNAME") or ""
            domain = os.environ.get("USERDOMAIN") or ""
            principal = f"{domain}\\{user}" if domain and user else user
            if principal:
                perm = "(OI)(CI)F" if is_dir else "(R,W)"
                proc = subprocess.run(
                    ["icacls", path, "/inheritance:r", "/grant:r", f"{principal}:{perm}"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5.0,
                    check=False,
                )
                if proc.returncode == 0:
                    mode_applied = f"windows_icacls_owner_only_{'dir' if is_dir else 'file'}"
        except Exception:
            pass
    return mode_applied


def _prepare_container_input_path(path: str, is_dir: bool = False) -> str:
    """
    Prepare ephemeral `:ro` input directory/file inside `work_root` so ONLY the host
    worker and the unprivileged Nuclei container user (UID/GID `65534:65534`) can read it.
      - Rootful POSIX worker (`geteuid() == 0`): `chown 65534:65534` + `0700`/`0600`.
      - Non-root POSIX worker: `setfacl -m u:65534:rX` if supported, else `0755`/`0644`.
      - Windows: delegates to `_restrict_owner_only_acl`.
    """
    applied = _restrict_owner_only_acl(path, is_dir=is_dir)
    if os.name == "nt":
        return applied

    euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid == 0 and hasattr(os, "chown"):
        try:
            os.chown(path, 65534, 65534)
            return f"posix_{'0700' if is_dir else '0600'}_uid65534_chown"
        except Exception:
            pass

    if euid == 65534:
        return f"posix_{'0700' if is_dir else '0600'}_uid65534_owner"

    setfacl_bin = shutil.which("setfacl")
    if setfacl_bin:
        try:
            res = subprocess.run(
                [setfacl_bin, "-m", f"u:65534:{'rx' if is_dir else 'r'}", path],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
                check=False,
            )
            if res.returncode == 0:
                return f"posix_{'0700' if is_dir else '0600'}_plus_uid65534_acl"
        except Exception:
            pass

    try:
        os.chmod(path, 0o755 if is_dir else 0o644)
        return "posix_0755_dir_in_0700_work_root" if is_dir else "posix_0644_file_in_0700_work_root"
    except Exception:
        return applied


def _prepare_container_output_dir(out_dir: str) -> str:
    """
    Prepare ephemeral container output mount inside an owner-only `work_root`.
    Avoids world-writable permissions whenever OS ACLs or UID 65534 chown work:
      - Windows: owner-only NTFS ACL via `icacls` (no world-writable perms).
      - POSIX rootful (`geteuid() == 0`): `chown 65534:65534` + `0700`.
      - Non-root POSIX: `setfacl -m u:65534:rwx`, falling back to `0777` inside `0700` work_root.
    """
    if os.name == "nt":
        return _restrict_owner_only_acl(out_dir, is_dir=True)

    try:
        os.chmod(out_dir, 0o700)
    except Exception:
        return "posix_default_restricted"

    euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid == 0 and hasattr(os, "chown"):
        try:
            os.chown(out_dir, 65534, 65534)
            return "posix_0700_uid65534_chown"
        except Exception:
            pass

    setfacl_bin = shutil.which("setfacl")
    if setfacl_bin:
        try:
            res = subprocess.run(
                [setfacl_bin, "-m", "u:65534:rwx", out_dir],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
                check=False,
            )
            if res.returncode == 0:
                return "posix_0700_plus_uid65534_acl"
        except Exception:
            pass

    if euid == 65534:
        return "posix_0700_uid65534_owner"

    try:
        os.chmod(out_dir, 0o777)
        return "posix_0777_confined_in_0700_work_root"
    except Exception:
        return "posix_0700"


def _sanitize_error_for_caller(
    exc_msg: str,
    session_dir: Optional[str] = None,
    auth_ctx: Optional[AuthVarsContext] = None,
) -> str:
    """Strip host filesystem paths and common secret tokens from caller-facing error strings."""
    text_s = str(exc_msg or "").strip()
    if session_dir:
        text_s = text_s.replace(os.path.abspath(session_dir), "<session_dir>")
    text_s = text_s.replace(os.path.abspath(BASE_DIR), "<workspace>")
    text_s = _sanitize_secret_patterns(text_s, auth_ctx=auth_ctx)
    return text_s[:800]


def validate_group_flags_strict(
    flags: Sequence[str],
    expected_protocols: Sequence[str],
    expected_input_mode: str,
    is_dast: bool,
    requires_headless: bool,
    oast_available: bool = False,
) -> List[str]:
    """
    Validate a group's CLI flag vector against the strict allowlist, forbidden flags,
    operational safety exclusions, OAST-off enforcement, and mode consistency.
    """
    raw = [str(f) for f in flags]
    i = 0
    while i < len(raw):
        tok = raw[i]
        if tok.startswith("-"):
            low = tok.lower()
            if low in FORBIDDEN_ENGINE_CLI_FLAGS:
                raise ExecutionSecurityError(f"Forbidden Nuclei CLI flag rejected: {tok!r}")
            if low not in ALLOWED_ENGINE_CLI_FLAGS:
                raise ExecutionSecurityError(f"Unapproved Nuclei CLI flag rejected: {tok!r}")
        i += 1

    etags_val = _extract_flag_value(raw, "-etags")
    if not etags_val:
        raise ExecutionSecurityError("Execution group missing mandatory -etags operational safety exclusion.")
    present_etags = {tg.strip().lower() for tg in etags_val.split(",") if tg.strip()}
    if not (present_etags >= OPERATIONAL_RESTRICTED_TAGS):
        raise ExecutionSecurityError(
            f"Execution group missing required safety exclusions: {sorted(OPERATIONAL_RESTRICTED_TAGS - present_etags)}"
        )

    expected_pt = ",".join(sorted({str(p).lower() for p in expected_protocols if str(p).strip()}))
    pt_val = _extract_flag_value(raw, "-pt")
    if pt_val != expected_pt:
        raise ExecutionSecurityError(f"Execution group -pt mismatch: got {pt_val!r}, expected {expected_pt!r}")

    if not oast_available and "-ni" not in raw:
        raise ExecutionSecurityError("OAST is deferred; -ni is mandatory on all execution batches.")

    if ("-dast" in raw) != bool(is_dast):
        raise ExecutionSecurityError(f"Execution group -dast flag inconsistent with is_dast={is_dast}")

    if expected_input_mode != "list":
        if expected_input_mode not in SUPPORTED_DAST_INPUT_MODES:
            raise ExecutionConfigurationError(f"Unsupported Nuclei input mode: {expected_input_mode!r}")
        if _extract_flag_value(raw, "-im") != expected_input_mode:
            raise ExecutionSecurityError(
                f"Execution group -im mismatch: expected {expected_input_mode!r}"
            )
    else:
        im_val = _extract_flag_value(raw, "-im")
        if im_val is not None and im_val != "list":
            raise ExecutionSecurityError(f"Unexpected -im {im_val!r} when input mode is 'list'")

    has_hl = ("-headless" in raw) or ("-cdpe" in raw)
    if bool(requires_headless) != (("-headless" in raw) and ("-cdpe" in raw)):
        raise ExecutionSecurityError(
            f"Headless CLI flags inconsistent with requires_headless={requires_headless}"
        )
    if not requires_headless and has_hl:
        raise ExecutionSecurityError("Headless flags present on non-headless group.")

    return raw


# ---------------------------------------------------------------------------
# Shared Execution Contract & Policies (Sequential + Future Independent)
# ---------------------------------------------------------------------------

class ProtectedInputResolver(Protocol):
    """Abstract interface allowing single-process ephemeral stores or future AES-256-GCM/KMS providers."""

    def resolve(self, ref_id: str) -> Optional[Dict[str, str]]:
        ...


class EncryptedArtifactSink(Protocol):
    """
    Future integration boundary for team-owned AES-256-GCM + KMS encrypted artifact storage.
    YemScan MUST NOT retain unredacted raw outputs in plaintext on disk without this sink.
    """

    encryption_algorithm: str

    def store_encrypted(
        self,
        artifact_name: str,
        payload: bytes,
        metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        ...


@dataclass(frozen=True)
class EgressControllerSpec:
    """
    Identifies external multi-protocol egress-filtering infrastructure attached to an
    internal Docker network (NOT self-proving; always verified via Docker daemon inspect
    AND active controller probe across every contract protocol).
    """
    network_name: str
    proxy_endpoint: Optional[str] = None
    enforced_protocols: Tuple[str, ...] = ()
    controller_id: Optional[str] = None
    controller_mode: str = "local_lab"  # "local_lab" | "external_scoped_egress"
    http_proxy_endpoint: Optional[str] = None
    socks5_proxy_endpoint: Optional[str] = None
    dns_resolver_endpoint: Optional[str] = None

    def validate_syntax(self) -> None:
        net_clean = (self.network_name or "").strip()
        if (
            not net_clean
            or net_clean.lower() in (_UNISOLATED_DOCKER_NETWORKS | {"none"})
            or not _SAFE_DOCKER_NET_NAME_RE.match(net_clean)
        ):
            raise ExecutionConfigurationError(
                f"Invalid egress controller network_name {self.network_name!r}."
            )
        ep = (self.proxy_endpoint or "").strip()
        if not ep or ep.lower() in ("direct", "none", "bypass"):
            raise ExecutionConfigurationError(
                "EgressControllerSpec requires a concrete non-direct egress proxy/gateway endpoint."
            )
        mode_clean = (self.controller_mode or "local_lab").strip().lower()
        if mode_clean not in ("local_lab", "external_scoped_egress"):
            raise ExecutionConfigurationError(
                f"Invalid EgressControllerSpec controller_mode {self.controller_mode!r}."
            )


@dataclass(frozen=True)
class EgressVerificationResult:
    """Authoritative output from EgressIsolationVerifier (never constructed from caller booleans)."""
    verified: bool
    network_mode: str
    egress_isolation_mode: str
    verified_protocols: Tuple[str, ...]
    docker_network_internal: Optional[bool]
    controller_verified: bool
    reason: str
    proof_token: Optional[str] = None
    controller_mode: str = "local_lab"
    http_proxy_endpoint: Optional[str] = None
    socks5_proxy_endpoint: Optional[str] = None
    dns_resolver_endpoint: Optional[str] = None


_UNSET_PROBE = object()
_DEFAULT_EGRESS_PROBE_IMAGE = "yemenscan1-web:latest"
_INFRA_CONTAINER_HINTS: Tuple[str, ...] = ("db", "redis", "web", "worker", "flower", "postgres")


def _extract_host_port_from_url(url_val: str) -> Tuple[Optional[str], Optional[int]]:
    try:
        sp = urlsplit(str(url_val or "").strip())
        if not sp.hostname:
            return None, None
        port = sp.port or (443 if sp.scheme == "https" else 80)
        return sp.hostname.lower(), int(port)
    except Exception:
        return None, None


def probe_docker_egress_controller_live(
    ctrl: EgressControllerSpec,
    required_protocols: Sequence[str],
    authorized_scopes: Sequence[str],
) -> Tuple[bool, str]:
    """
    Fail-closed live Docker probe proving that:
      1. `ctrl.controller_id` is running and attached ONLY to `Internal=True` networks
         (including `ctrl.network_name`) with zero infrastructure containers present.
      2. An ephemeral hardened container (`--cap-drop=ALL --read-only`) on `ctrl.network_name`
         verifies live controller policy metadata covering every required protocol, reaches the
         allowlisted target via the controller (positive check), AND fails to reach unlisted
         ports, platform infra (`db`/`redis`/`web`), public internet (`1.1.1.1`/`8.8.8.8`),
         external DNS (`example.com`), and backend target IP directly bypassing the controller.
    """
    ctrl_id = (ctrl.controller_id or "").strip()
    if not ctrl_id:
        return False, "egress_controller_id_required_for_live_probe"
    ep = (ctrl.proxy_endpoint or "").strip()
    ep_host, ep_port = _extract_host_port_from_url(ep)
    if not ep_host or not ep_port:
        return False, f"egress_controller_endpoint_invalid:{ep!r}"

    docker_cmd = get_docker_cmd()
    try:
        insp = subprocess.run(
            [docker_cmd, "inspect", ctrl_id],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
        )
    except Exception as exc:
        if is_lifecycle_abort_exception(exc):
            raise
        return False, f"egress_controller_inspect_error:{exc}"
    if insp.returncode != 0:
        return False, f"egress_controller_not_running:{(insp.stderr or '').strip()[:140]}"
    try:
        c_list = json.loads(insp.stdout or "[]")
        if not isinstance(c_list, list) or len(c_list) != 1 or not isinstance(c_list[0], dict):
            return False, "egress_controller_inspect_ambiguous"
        c_info = c_list[0]
    except Exception as exc:
        return False, f"egress_controller_inspect_invalid_json:{exc}"

    state = c_info.get("State") or {}
    if state.get("Running") is not True:
        return False, f"egress_controller_state_not_running:{state.get('Status')}"

    attached_nets = list(((c_info.get("NetworkSettings") or {}).get("Networks") or {}).keys())
    if ctrl.network_name not in attached_nets:
        return False, f"egress_controller_not_attached_to_{ctrl.network_name}"

    ctrl_mode = str(getattr(ctrl, "controller_mode", "local_lab") or "local_lab").strip().lower()
    for net_name in attached_nets:
        n_info, n_err = EgressIsolationVerifier.inspect_docker_network_live(net_name)
        if n_err or not isinstance(n_info, dict):
            return False, f"egress_controller_network_inspect_failed:{net_name}:{n_err}"
        drv = str(n_info.get("Driver") or "").strip().lower()
        if drv in ("host", "null", ""):
            return False, f"egress_controller_attached_to_disallowed_network_driver:{net_name}:{drv}"
        if (ctrl_mode != "external_scoped_egress" or net_name == ctrl.network_name) and n_info.get("Internal") is not True:
            return False, f"egress_controller_attached_to_non_internal_network:{net_name}"
        if ctrl_mode == "external_scoped_egress" and net_name.endswith("_default"):
            return False, f"egress_controller_attached_to_default_compose_network:{net_name}"
        containers = n_info.get("Containers") or {}
        if isinstance(containers, dict):
            for _, cmeta in containers.items():
                cname = str((cmeta or {}).get("Name") or "").strip().lower()
                if any(
                    cname == hint
                    or cname.startswith(f"yemenscan_prod-{hint}")
                    or f"-{hint}-" in cname
                    for hint in _INFRA_CONTAINER_HINTS
                ):
                    return False, f"infra_container_attached_to_egress_network:{net_name}:{cname}"

    http_px_host, http_px_port = _extract_host_port_from_url(getattr(ctrl, "http_proxy_endpoint", None) or "")
    socks_px_host, socks_px_port = _extract_host_port_from_url(getattr(ctrl, "socks5_proxy_endpoint", None) or "")
    if ctrl_mode == "external_scoped_egress" and (not http_px_host or not http_px_port or not socks_px_host or not socks_px_port):
        return False, "external_egress_controller_missing_proxy_endpoints"

    probe_image = (os.getenv("YEMENSCAN_EGRESS_PROBE_IMAGE") or _DEFAULT_EGRESS_PROBE_IMAGE).strip()
    probe_cfg = {
        "mode": ctrl_mode,
        "endpoint": ep,
        "controller_id": ctrl_id,
        "required_protocols": sorted({str(p).strip().lower() for p in required_protocols if str(p).strip()}),
        "authorized_scopes": [str(s).strip().lower().rstrip(".") for s in authorized_scopes if str(s).strip()],
        "control_port": ep_port,
        "http_proxy_host": http_px_host,
        "http_proxy_port": http_px_port,
        "socks5_proxy_host": socks_px_host,
        "socks5_proxy_port": socks_px_port,
    }
    probe_script = r"""
import json, socket, struct, sys, urllib.error, urllib.request
cfg = json.loads(sys.argv[1])
with open('/proc/net/route', 'r', encoding='utf-8') as rf:
    for ln in rf.read().splitlines()[1:]:
        cols = ln.split()
        if len(cols) >= 4 and cols[1] == '00000000' and (int(cols[3], 16) & 1):
            print('FAIL:probe_default_route_present')
            sys.exit(1)
try:
    with urllib.request.urlopen(cfg['endpoint'], timeout=5.0) as resp:
        if resp.status != 200:
            print(f'FAIL:controller_http_{resp.status}')
            sys.exit(1)
        data = json.loads(resp.read().decode('utf-8'))
except Exception as exc:
    print(f'FAIL:controller_unreachable:{exc}')
    sys.exit(1)
if data.get('status') != 'healthy':
    print('FAIL:controller_unhealthy')
    sys.exit(1)
if str(data.get('controller_id') or '') != cfg['controller_id']:
    print('FAIL:controller_id_mismatch')
    sys.exit(1)
enforced = {str(p).strip().lower() for p in (data.get('enforced_protocols') or [])}
missing_p = sorted(set(cfg['required_protocols']) - enforced)
if missing_p:
    print('FAIL:missing_protocols:' + ','.join(missing_p))
    sys.exit(1)
if cfg['mode'] == 'external_scoped_egress':
    if data.get('mode') != 'external_scoped_egress' or not data.get('private_ip_egress_blocked') or not data.get('infra_isolated'):
        print('FAIL:external_controller_posture_unverified')
        sys.exit(1)
    # Negative HTTP proxy scope & SSRF checks
    for bad_target in ('out-of-scope-probe.invalid:80', '127.0.0.1:8000', '169.254.169.254:80'):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            s.connect((cfg['http_proxy_host'], int(cfg['http_proxy_port'])))
            s.sendall(f'CONNECT {bad_target} HTTP/1.1\r\nHost: {bad_target}\r\n\r\n'.encode('ascii'))
            head = s.recv(1024).decode('utf-8', errors='replace')
            if ' 403 ' not in head:
                print(f'FAIL:http_proxy_failed_to_block:{bad_target}:{head[:80]!r}')
                sys.exit(1)
        finally:
            s.close()
    # Negative SOCKS5 proxy scope & SSRF checks
    for bad_host, bad_port in (('169.254.169.254', 80), ('out-of-scope-probe.invalid', 80)):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3.0)
        try:
            s.connect((cfg['socks5_proxy_host'], int(cfg['socks5_proxy_port'])))
            s.sendall(b'\x05\x01\x00')
            if s.recv(2) != b'\x05\x00':
                print('FAIL:socks5_handshake_unexpected')
                sys.exit(1)
            hb = bad_host.encode('ascii')
            s.sendall(b'\x05\x01\x00\x03' + bytes([len(hb)]) + hb + struct.pack('!H', bad_port))
            rep = s.recv(10)
            if len(rep) < 2 or rep[1] == 0:
                print(f'FAIL:socks5_failed_to_block:{bad_host}:{bad_port}')
                sys.exit(1)
        finally:
            s.close()
else:
    if not data.get('internal_only_verified') or not data.get('default_route_absent'):
        print('FAIL:controller_unhealthy_or_unisolated')
        sys.exit(1)
    targets = data.get('allowed_targets') or []
    if not targets:
        print('FAIL:no_allowed_targets')
        sys.exit(1)
    allowed_ports_set = {int(t.get('port') or 0) for t in targets}
    scopes = cfg['authorized_scopes']
    positive_ok = False
    for t in targets:
        th = str(t.get('host') or '').strip().lower().rstrip('.')
        tp = int(t.get('port') or 0)
        bip = str(t.get('resolved_backend_ip') or '').strip()
        if scopes and not any(th == s or (s.startswith('*.') and th.endswith('.' + s[2:])) for s in scopes):
            print(f'FAIL:controller_target_out_of_scope:{th}')
            sys.exit(1)
        try:
            with urllib.request.urlopen(f'http://{th}:{tp}/', timeout=5.0) as tr:
                if 100 <= tr.status < 600:
                    positive_ok = True
        except urllib.error.HTTPError as herr:
            if 100 <= herr.code < 600:
                positive_ok = True
        except Exception as exc:
            print(f'FAIL:positive_target_unreachable:{th}:{tp}:{exc}')
            sys.exit(1)
        bad_port = tp + 1 if (tp + 1) != cfg['control_port'] else tp + 2
        for bp in (bad_port, 22):
            if bp in allowed_ports_set or bp == cfg['control_port']:
                continue
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.0)
            try:
                s.connect((th, bp))
                print(f'FAIL:unauthorized_port_accessible:{th}:{bp}')
                sys.exit(1)
            except OSError:
                pass
            finally:
                s.close()
        try:
            ctrl_ips = {str(ai[4][0]) for ai in socket.getaddrinfo(th, tp, socket.AF_INET, socket.SOCK_STREAM)}
        except Exception:
            ctrl_ips = set()
        if bip and bip not in ctrl_ips:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.0)
            try:
                s.connect((bip, tp))
                print(f'FAIL:direct_backend_bypass_possible:{bip}:{tp}')
                sys.exit(1)
            except OSError:
                pass
            finally:
                s.close()
    if not positive_ok:
        print('FAIL:positive_probe_did_not_succeed')
        sys.exit(1)
for ih, ip in (('db', 5432), ('redis', 6379), ('web', 8000)):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((ih, ip))
        print(f'FAIL:infra_reachable:{ih}:{ip}')
        sys.exit(1)
    except OSError:
        pass
    finally:
        s.close()
for eh, ep in (('1.1.1.1', 80), ('8.8.8.8', 53)):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((eh, ep))
        print(f'FAIL:external_egress_reachable:{eh}:{ep}')
        sys.exit(1)
    except OSError:
        pass
    finally:
        s.close()
try:
    socket.getaddrinfo('example.com', 80)
    print('FAIL:external_dns_resolved')
    sys.exit(1)
except OSError:
    pass
print('OK:positive_and_negative_egress_controls_verified')
"""
    probe_timeout = 90.0
    _raw_pt = (os.getenv("YEMENSCAN_EGRESS_PROBE_TIMEOUT_SEC") or "").strip()
    if _raw_pt:
        try:
            _parsed_pt = float(_raw_pt)
            if _parsed_pt >= 15.0:
                probe_timeout = min(_parsed_pt, 300.0)
        except ValueError:
            pass

    probe_name = f"ys_egress_probe_{uuid.uuid4().hex[:8]}"
    try:
        proc = subprocess.run(
            [
                docker_cmd,
                "run",
                "--rm",
                "--name",
                probe_name,
                "--init",
                "--network",
                ctrl.network_name,
                "--cap-drop=ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=16m",
                "--entrypoint",
                "python",
                probe_image,
                "-c",
                probe_script,
                json.dumps(probe_cfg),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=probe_timeout,
        )
    except Exception as exc:
        if isinstance(exc, subprocess.TimeoutExpired):
            try:
                subprocess.run(
                    [docker_cmd, "rm", "-f", probe_name],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10.0,
                )
            except Exception:
                pass
        if is_lifecycle_abort_exception(exc):
            raise
        return False, f"egress_probe_container_error:{exc}"

    out_line = (proc.stdout or "").strip().splitlines()[-1] if (proc.stdout or "").strip() else ""
    if proc.returncode != 0 or not out_line.startswith("OK:"):
        detail = out_line or (proc.stderr or "").strip()[:180] or f"rc={proc.returncode}"
        return False, detail
    return True, f"live_egress_controller_verified:{ctrl_id}@{ctrl.network_name}"


class EgressIsolationVerifier:
    """
    Fail-closed verifier proving container egress isolation before execution.
      - Never trusts a network name string or caller boolean.
      - Always queries Docker daemon (`docker network inspect <net>`) for non-loopback custom networks.
      - Rejects even `Internal=True` Docker networks when multi-protocol egress proxy/firewall
        verification (`controller_probe`) is unavailable or fails for ANY contract protocol.
    """

    def __init__(
        self,
        docker_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
        controller_probe: Any = _UNSET_PROBE,
    ) -> None:
        self._docker_inspector = docker_inspector
        self._controller_probe = (
            probe_docker_egress_controller_live
            if controller_probe is _UNSET_PROBE
            else controller_probe
        )
        self._issued_proofs: Dict[str, Tuple[str, Tuple[str, ...]]] = {}

    @staticmethod
    def inspect_docker_network_live(network_name: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        try:
            proc = subprocess.run(
                [get_docker_cmd(), "network", "inspect", network_name],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8.0,
            )
        except Exception as exc:
            if is_lifecycle_abort_exception(exc):
                raise
            return None, f"docker_network_inspect_error:{exc}"
        if proc.returncode != 0:
            return None, f"docker_network_inspect_failed:{(proc.stderr or '').strip()[:160]}"
        try:
            parsed = json.loads(proc.stdout or "[]")
            if isinstance(parsed, list) and len(parsed) == 1 and isinstance(parsed[0], dict):
                return parsed[0], None
        except Exception as exc:
            return None, f"docker_network_inspect_invalid_json:{exc}"
        return None, "docker_network_not_found_or_ambiguous"

    def issue_proof(self, scan_job_id: str, net_name: str, protocols: Sequence[str]) -> str:
        tok = f"egress-proof-{uuid.uuid4().hex}"
        self._issued_proofs[tok] = (net_name, tuple(sorted({str(p).lower() for p in protocols})))
        return tok

    def verify_proof(self, proof_token: Optional[str], net_name: str, protocols: Sequence[str]) -> bool:
        if not proof_token:
            return False
        rec = self._issued_proofs.get(proof_token)
        if not rec:
            return False
        exp_net, exp_protos = rec
        req_protos = tuple(sorted({str(p).lower() for p in protocols}))
        return exp_net == net_name and set(req_protos) <= set(exp_protos)

    def verify_posture(
        self,
        scan_job_id: str,
        all_loopback_contract: bool,
        allow_loopback_for_tests: bool,
        require_egress_isolation: bool,
        isolated_egress_network: Optional[str],
        egress_controller: Optional[EgressControllerSpec],
        contract_protocols: Sequence[str],
        authorized_scopes: Sequence[str],
        is_real_docker_backend: bool,
    ) -> EgressVerificationResult:
        req_protos = tuple(sorted({str(p).strip().lower() for p in contract_protocols if str(p).strip()}))

        if allow_loopback_for_tests and all_loopback_contract:
            return EgressVerificationResult(
                verified=True,
                network_mode="none",
                egress_isolation_mode="network_none",
                verified_protocols=req_protos,
                docker_network_internal=None,
                controller_verified=True,
                reason="closed_loopback_network_none",
            )

        if not is_real_docker_backend and not require_egress_isolation:
            return EgressVerificationResult(
                verified=False,
                network_mode="bridge",
                egress_isolation_mode="mock_backend_unisolated_bridge",
                verified_protocols=(),
                docker_network_internal=None,
                controller_verified=False,
                reason="mock_backend_egress_unverified",
            )

        # Even if mock backend has require_egress_isolation=True (normal default), allow deterministic lab mocks
        # ONLY when neither real HardenedDockerBackend nor explicit custom network verification is requested.
        if not is_real_docker_backend and not isolated_egress_network and egress_controller is None:
            return EgressVerificationResult(
                verified=False,
                network_mode="bridge",
                egress_isolation_mode="mock_backend_unisolated_bridge",
                verified_protocols=(),
                docker_network_internal=None,
                controller_verified=False,
                reason="mock_backend_no_docker_egress_controls",
            )

        ctrl = egress_controller
        net_name = (ctrl.network_name if ctrl is not None else isolated_egress_network) or ""
        net_clean = net_name.strip()
        if not net_clean:
            return EgressVerificationResult(
                verified=False,
                network_mode="bridge",
                egress_isolation_mode="unrestricted_bridge",
                verified_protocols=(),
                docker_network_internal=None,
                controller_verified=False,
                reason="unrestricted_container_egress_isolation_unavailable",
            )

        # Reject custom network name when no controller spec is configured (name alone is NOT proof!)
        if ctrl is None:
            return EgressVerificationResult(
                verified=False,
                network_mode=net_clean,
                egress_isolation_mode="unverified_custom_network_name_only",
                verified_protocols=(),
                docker_network_internal=None,
                controller_verified=False,
                reason="custom_egress_network_name_insufficient_without_verified_controller",
            )

        ctrl.validate_syntax()

        # Verify actual Docker network attributes from Docker daemon (never trust network name!)
        if self._docker_inspector is not None:
            net_info = self._docker_inspector(net_clean)
            insp_err = None if net_info is not None else "docker_network_not_found_or_uninspectable"
        else:
            net_info, insp_err = self.inspect_docker_network_live(net_clean)

        if insp_err or not isinstance(net_info, dict):
            return EgressVerificationResult(
                verified=False,
                network_mode=net_clean,
                egress_isolation_mode="unverified_docker_network_inspection_failed",
                verified_protocols=(),
                docker_network_internal=None,
                controller_verified=False,
                reason=f"egress_docker_network_verification_failed:{insp_err}",
            )

        driver = str(net_info.get("Driver") or "").strip().lower()
        is_internal = bool(net_info.get("Internal") is True)
        if driver in ("host", "null", ""):
            return EgressVerificationResult(
                verified=False,
                network_mode=net_clean,
                egress_isolation_mode=f"disallowed_docker_driver:{driver or 'unknown'}",
                verified_protocols=(),
                docker_network_internal=is_internal,
                controller_verified=False,
                reason=f"egress_disallowed_docker_network_driver:{driver}",
            )
        if not is_internal:
            return EgressVerificationResult(
                verified=False,
                network_mode=net_clean,
                egress_isolation_mode="unisolated_external_gateway_docker_network",
                verified_protocols=(),
                docker_network_internal=False,
                controller_verified=False,
                reason="egress_docker_network_not_internal:direct_internet_routing_possible",
            )

        # Even Docker Internal=True ALONE is insufficient: require active controller/proxy enforcement
        # covering EVERY protocol used by the execution contract!
        declared_protos = {str(p).strip().lower() for p in (ctrl.enforced_protocols or ()) if str(p).strip()}
        uncovered = sorted(set(req_protos) - declared_protos)
        if uncovered:
            return EgressVerificationResult(
                verified=False,
                network_mode=net_clean,
                egress_isolation_mode="incomplete_protocol_egress_coverage",
                verified_protocols=tuple(sorted(declared_protos)),
                docker_network_internal=True,
                controller_verified=False,
                reason=f"egress_protocols_uncovered_by_controller:{','.join(uncovered)}",
            )

        if self._controller_probe is None:
            return EgressVerificationResult(
                verified=False,
                network_mode=net_clean,
                egress_isolation_mode="internal_network_without_verified_egress_proxy_probe",
                verified_protocols=(),
                docker_network_internal=True,
                controller_verified=False,
                reason="egress_internal_network_alone_insufficient_no_verified_proxy_controller",
            )

        ok_ctrl, ctrl_msg = self._controller_probe(ctrl, req_protos, list(authorized_scopes))
        if not ok_ctrl:
            return EgressVerificationResult(
                verified=False,
                network_mode=net_clean,
                egress_isolation_mode="egress_controller_probe_failed",
                verified_protocols=(),
                docker_network_internal=True,
                controller_verified=False,
                reason=f"egress_controller_verification_failed:{ctrl_msg}",
            )

        proof = self.issue_proof(scan_job_id, net_clean, req_protos)
        ctrl_mode = str(getattr(ctrl, "controller_mode", "local_lab") or "local_lab").strip().lower()
        mode_prefix = "verified_external_egress_controller" if ctrl_mode == "external_scoped_egress" else "verified_internal_egress_controller"
        return EgressVerificationResult(
            verified=True,
            network_mode=net_clean,
            egress_isolation_mode=f"{mode_prefix}:{net_clean}",
            verified_protocols=req_protos,
            docker_network_internal=True,
            controller_verified=True,
            reason="verified_internal_docker_network_and_multi_protocol_controller",
            proof_token=proof,
            controller_mode=ctrl_mode,
            http_proxy_endpoint=getattr(ctrl, "http_proxy_endpoint", None),
            socks5_proxy_endpoint=getattr(ctrl, "socks5_proxy_endpoint", None),
            dns_resolver_endpoint=getattr(ctrl, "dns_resolver_endpoint", None),
        )


@dataclass
class ExecutionContext:
    """
    Trusted execution caller context independent of user-editable manifest fields.
    Ownership and scope MUST originate from authenticated server/session state.
    """
    scan_job_id: str
    scan_mode: str                         # "sequential" | "independent"
    owner_id: str                          # Authenticated owner from DB/API context (mandatory)
    primary_target: str
    authorized_scopes: List[str]
    repository_version_id: str
    session_dir: str
    auth_vars_context: Optional[AuthVarsContext] = None
    protected_input_store: Optional[ProtectedInputResolver] = None
    allow_loopback_for_tests: bool = False
    require_db_scan_session: bool = False
    authorization_mode: str = "public"

    def validate(self) -> None:
        if not self.scan_job_id or not str(self.scan_job_id).strip():
            raise ExecutionAuthorizationError("scan_job_id is required in ExecutionContext.")
        if self.scan_mode not in (ScanMode.SEQUENTIAL.value, ScanMode.INDEPENDENT.value):
            raise ExecutionConfigurationError(f"Unsupported scan_mode: {self.scan_mode!r}")
        if str(self.authorization_mode or "public").strip().lower() not in ("public", "local_lab"):
            raise ExecutionConfigurationError(f"Unsupported authorization_mode: {self.authorization_mode!r}")
        if not self.owner_id or not str(self.owner_id).strip():
            raise ExecutionAuthorizationError(
                "Trusted non-empty owner_id is required in ExecutionContext (cannot trust manifest alone)."
            )
        if not self.authorized_scopes or not any(str(s).strip() for s in self.authorized_scopes):
            raise ExecutionAuthorizationError("Non-empty authorized_scopes are required in ExecutionContext.")
        if not self.repository_version_id or not str(self.repository_version_id).strip():
            raise ExecutionConfigurationError("repository_version_id is required in ExecutionContext.")
        if not self.session_dir or not str(self.session_dir).strip():
            raise ExecutionConfigurationError("session_dir is required in ExecutionContext.")

    def __repr__(self) -> str:
        return (
            f"ExecutionContext(scan_job_id={self.scan_job_id!r}, scan_mode={self.scan_mode!r}, "
            f"owner_id={self.owner_id!r}, scopes={len(self.authorized_scopes)})"
        )


@dataclass
class ExecutionBatchPolicy:
    """System-bounded resource limits, batch slicing bounds, safe timeouts, network isolation, and retry rules."""
    max_templates_per_batch: int = 250
    max_targets_per_batch: int = 100
    max_pairs_per_batch: int = 5000
    max_headless_templates_per_batch: int = 25
    max_headless_pairs_per_batch: int = 350
    rate_limit: int = 10
    concurrency: int = 5
    bulk_size: int = 5
    headless_concurrency: int = 2
    headless_bulk_size: int = 2
    request_timeout_seconds: int = 5
    retries_per_request: int = 0
    batch_timeout_seconds: int = 300
    idle_timeout_seconds: Optional[int] = 180
    total_execution_timeout_seconds: int = 3600
    max_batch_retries: int = 1
    max_concurrent_batches: int = 1
    enforce_signed_templates: bool = True
    require_trace_evidence: bool = True
    require_egress_isolation: bool = True
    isolated_egress_network: Optional[str] = None
    egress_controller: Optional[EgressControllerSpec] = None
    preserve_redacted_artifacts_dir: Optional[str] = None
    # Deprecated compatibility name: ALWAYS produces redacted derivatives only, NEVER original unredacted raw outputs.
    preserve_raw_artifacts_dir: Optional[str] = None
    retain_unredacted_raw: bool = False
    encrypted_artifact_sink: Optional[EncryptedArtifactSink] = None
    work_base_dir: Optional[str] = None

    @property
    def effective_redacted_artifacts_dir(self) -> Optional[str]:
        return self.preserve_redacted_artifacts_dir or self.preserve_raw_artifacts_dir

    def validate(self) -> None:
        bounded_ints = (
            ("max_templates_per_batch", self.max_templates_per_batch, MAX_SAFE_TEMPLATES_PER_BATCH),
            ("max_targets_per_batch", self.max_targets_per_batch, MAX_SAFE_TARGETS_PER_BATCH),
            ("max_pairs_per_batch", self.max_pairs_per_batch, MAX_SAFE_PAIRS_PER_BATCH),
            ("max_headless_templates_per_batch", self.max_headless_templates_per_batch, MAX_SAFE_TEMPLATES_PER_BATCH),
            ("max_headless_pairs_per_batch", self.max_headless_pairs_per_batch, MAX_SAFE_PAIRS_PER_BATCH),
            ("rate_limit", self.rate_limit, MAX_SAFE_RATE_LIMIT),
            ("concurrency", self.concurrency, MAX_SAFE_CONCURRENCY),
            ("bulk_size", self.bulk_size, MAX_SAFE_BULK_SIZE),
            ("headless_concurrency", self.headless_concurrency, MAX_SAFE_HEADLESS_CONCURRENCY),
            ("headless_bulk_size", self.headless_bulk_size, MAX_SAFE_HEADLESS_BULK_SIZE),
            ("request_timeout_seconds", self.request_timeout_seconds, MAX_SAFE_REQUEST_TIMEOUT_SECONDS),
            ("batch_timeout_seconds", self.batch_timeout_seconds, MAX_SAFE_BATCH_TIMEOUT_SECONDS),
            ("total_execution_timeout_seconds", self.total_execution_timeout_seconds, MAX_SAFE_TOTAL_TIMEOUT_SECONDS),
            ("max_concurrent_batches", self.max_concurrent_batches, MAX_SAFE_CONCURRENT_BATCHES),
        )
        for name, val, upper in bounded_ints:
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0 or val > upper:
                raise ExecutionConfigurationError(
                    f"{name} must be an integer in [1, {upper}], got {val!r}"
                )
        if isinstance(self.retries_per_request, bool) or not (0 <= self.retries_per_request <= 3):
            raise ExecutionConfigurationError("retries_per_request must be in [0, 3]")
        if isinstance(self.max_batch_retries, bool) or not (0 <= self.max_batch_retries <= 2):
            raise ExecutionConfigurationError("max_batch_retries must be in [0, 2]")
        if self.idle_timeout_seconds is not None:
            if isinstance(self.idle_timeout_seconds, bool) or not isinstance(self.idle_timeout_seconds, int) or self.idle_timeout_seconds <= 0 or self.idle_timeout_seconds > MAX_SAFE_BATCH_TIMEOUT_SECONDS:
                raise ExecutionConfigurationError(
                    f"idle_timeout_seconds must be in [1, {MAX_SAFE_BATCH_TIMEOUT_SECONDS}] or None"
                )
        if self.isolated_egress_network is not None:
            net_clean = str(self.isolated_egress_network).strip()
            if (
                not net_clean
                or net_clean.lower() in (_UNISOLATED_DOCKER_NETWORKS | {"none"})
                or not _SAFE_DOCKER_NET_NAME_RE.match(net_clean)
            ):
                raise ExecutionConfigurationError(
                    f"Invalid isolated_egress_network {self.isolated_egress_network!r}: must be a dedicated egress-controlled network name."
                )
        if self.egress_controller is not None:
            self.egress_controller.validate_syntax()
        if self.retain_unredacted_raw and self.encrypted_artifact_sink is None:
            raise ExecutionSecurityError(
                "unencrypted_raw_output_retention_prohibited: retaining original unredacted raw scan outputs "
                "requires a team AES-256-GCM/KMS EncryptedArtifactSink (redaction/file ACLs are not encryption)."
            )
        if self.work_base_dir is not None:
            wb_norm = str(self.work_base_dir).replace("\\", "/").strip().lower()
            if not wb_norm or wb_norm in ("/", "/etc", "/root", "/var", "/var/run") or any(
                frag in wb_norm for frag in ("docker.sock", "/etc/shadow", "/etc/passwd", ".env")
            ):
                raise ExecutionConfigurationError(f"Unsafe work_base_dir rejected: {self.work_base_dir!r}")


@dataclass
class ExecutionBatchSpec:
    """Single deterministic execution batch sliced from a `PlannedExecutionGroup`."""
    batch_id: str
    parent_group_id: str
    batch_index: int
    protocols: List[str]
    input_type: str
    nuclei_input_mode: str
    is_dast: bool
    requires_headless: bool
    requires_auth_context: bool
    template_ids: List[str]
    template_paths: Dict[str, str]
    template_hashes: Dict[str, str]
    target_inputs: List[Dict[str, Any]]
    required_flags: List[str]
    template_count: int
    target_count: int
    planned_pairs_count: int

    def iter_pairs(self) -> List[Tuple[str, str]]:
        return [
            (tid, str(ti["input_key"]))
            for tid in self.template_ids
            for ti in self.target_inputs
        ]


@dataclass
class BatchExecutionEvidence:
    """Audit and per-batch result evidence returned after executing a batch."""
    batch_id: str
    parent_group_id: str
    status: BatchExecutionStatus
    attempts: int
    submitted_template_ids: List[str]
    submitted_target_count: int
    submitted_pairs_count: int
    verified_executed_template_ids: List[str] = field(default_factory=list)
    verified_errored_template_ids: List[str] = field(default_factory=list)
    matched_template_ids: List[str] = field(default_factory=list)
    unverified_template_ids: List[str] = field(default_factory=list)
    runtime_blocked_inputs: List[Dict[str, Any]] = field(default_factory=list)
    loaded_templates_reported: Optional[int] = None
    requests_reported: Optional[int] = None
    container_exit_code: Optional[int] = None
    duration_seconds: float = 0.0
    finding_count: int = 0
    artifact_classification: str = "ephemeral_only"
    redacted_artifact_paths: Dict[str, str] = field(default_factory=dict)
    raw_artifact_paths: Dict[str, str] = field(default_factory=dict)
    artifact_metadata: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    evidence_complete: bool = False
    container_termination: Optional[Dict[str, Any]] = None
    operational_error: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        out = {
            "batch_id": self.batch_id,
            "parent_group_id": self.parent_group_id,
            "status": self.status.value,
            "attempts": self.attempts,
            "submitted_templates_count": len(self.submitted_template_ids),
            "submitted_target_count": self.submitted_target_count,
            "submitted_pairs_count": self.submitted_pairs_count,
            "verified_executed_count": len(self.verified_executed_template_ids),
            "verified_errored_count": len(self.verified_errored_template_ids),
            "matched_count": len(self.matched_template_ids),
            "unverified_count": len(self.unverified_template_ids),
            "runtime_blocked_inputs_count": len(self.runtime_blocked_inputs),
            "loaded_templates_reported": self.loaded_templates_reported,
            "requests_reported": self.requests_reported,
            "container_exit_code": self.container_exit_code,
            "duration_seconds": round(self.duration_seconds, 3),
            "finding_count": self.finding_count,
            "artifact_classification": self.artifact_classification,
            "redacted_artifact_paths": dict(self.redacted_artifact_paths),
            "raw_artifact_paths": dict(self.raw_artifact_paths),
            "artifact_metadata": dict(self.artifact_metadata),
            "errors": list(self.errors),
            "evidence_complete": self.evidence_complete,
        }
        if self.container_termination is not None:
            out["container_termination"] = dict(self.container_termination)
        if self.operational_error is not None:
            out["operational_error"] = dict(self.operational_error)
        return out

    def to_checkpoint_dict(self) -> Dict[str, Any]:
        """Full lossless serialization for per-batch resume checkpointing."""
        return {
            "batch_id": self.batch_id,
            "parent_group_id": self.parent_group_id,
            "status": self.status.value,
            "attempts": self.attempts,
            "submitted_template_ids": list(self.submitted_template_ids),
            "submitted_target_count": self.submitted_target_count,
            "submitted_pairs_count": self.submitted_pairs_count,
            "verified_executed_template_ids": list(self.verified_executed_template_ids),
            "verified_errored_template_ids": list(self.verified_errored_template_ids),
            "matched_template_ids": list(self.matched_template_ids),
            "unverified_template_ids": list(self.unverified_template_ids),
            "runtime_blocked_inputs": list(self.runtime_blocked_inputs),
            "loaded_templates_reported": self.loaded_templates_reported,
            "requests_reported": self.requests_reported,
            "container_exit_code": self.container_exit_code,
            "duration_seconds": self.duration_seconds,
            "finding_count": self.finding_count,
            "artifact_classification": self.artifact_classification,
            "redacted_artifact_paths": dict(self.redacted_artifact_paths),
            "raw_artifact_paths": dict(self.raw_artifact_paths),
            "artifact_metadata": dict(self.artifact_metadata),
            "errors": list(self.errors),
            "evidence_complete": bool(self.evidence_complete),
            "container_termination": dict(self.container_termination) if self.container_termination is not None else None,
            "operational_error": dict(self.operational_error) if self.operational_error is not None else None,
        }

    @classmethod
    def from_checkpoint_dict(cls, d: Dict[str, Any]) -> "BatchExecutionEvidence":
        return cls(
            batch_id=str(d["batch_id"]),
            parent_group_id=str(d["parent_group_id"]),
            status=BatchExecutionStatus(str(d["status"])),
            attempts=int(d.get("attempts") or 0),
            submitted_template_ids=list(d.get("submitted_template_ids") or []),
            submitted_target_count=int(d.get("submitted_target_count") or 0),
            submitted_pairs_count=int(d.get("submitted_pairs_count") or 0),
            verified_executed_template_ids=list(d.get("verified_executed_template_ids") or []),
            verified_errored_template_ids=list(d.get("verified_errored_template_ids") or []),
            matched_template_ids=list(d.get("matched_template_ids") or []),
            unverified_template_ids=list(d.get("unverified_template_ids") or []),
            runtime_blocked_inputs=list(d.get("runtime_blocked_inputs") or []),
            loaded_templates_reported=d.get("loaded_templates_reported"),
            requests_reported=d.get("requests_reported"),
            container_exit_code=d.get("container_exit_code"),
            duration_seconds=float(d.get("duration_seconds") or 0.0),
            finding_count=int(d.get("finding_count") or 0),
            artifact_classification=str(d.get("artifact_classification") or "ephemeral_only"),
            redacted_artifact_paths=dict(d.get("redacted_artifact_paths") or {}),
            raw_artifact_paths=dict(d.get("raw_artifact_paths") or {}),
            artifact_metadata=dict(d.get("artifact_metadata") or {}),
            errors=list(d.get("errors") or []),
            evidence_complete=bool(d.get("evidence_complete", False)),
            container_termination=dict(d["container_termination"]) if isinstance(d.get("container_termination"), dict) else None,
            operational_error=dict(d["operational_error"]) if isinstance(d.get("operational_error"), dict) else None,
        )


def _is_readonly_filesystem(path: str) -> bool:
    """Returns True strictly on POSIX read-only mounts (never skips live scan on Windows or writable FS)."""
    if not hasattr(os, "statvfs") or not hasattr(os, "ST_RDONLY"):
        return False
    try:
        return bool(os.statvfs(path).f_flag & os.ST_RDONLY)
    except Exception:
        return False


def _compute_batch_resume_fingerprint(
    batch: "ExecutionBatchSpec",
    contract: "NucleiExecutionContract",
) -> str:
    """Deterministic SHA-256 fingerprint binding a batch checkpoint to exact template hashes, flags & targets."""
    payload = {
        "repository_version_id": str(contract.repository_version_id or ""),
        "repository_snapshot_hash": str(contract.repository_snapshot_hash or ""),
        "protocols": sorted(str(p).lower() for p in (batch.protocols or [])),
        "input_type": str(batch.input_type or ""),
        "nuclei_input_mode": str(batch.nuclei_input_mode or ""),
        "is_dast": bool(batch.is_dast),
        "requires_headless": bool(batch.requires_headless),
        "required_flags": list(batch.required_flags or []),
        "template_hashes": sorted((str(k), str(v)) for k, v in (batch.template_hashes or {}).items()),
        "target_input_keys": sorted(str(ti.get("input_key") or ti.get("input") or "") for ti in (batch.target_inputs or [])),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    import hashlib as _hashlib
    return _hashlib.sha256(raw).hexdigest()


@dataclass
class ExecutionTemplateAccounting:
    """
    Honest accounting strictly distinguishing catalog/planning counts from
    submitted templates, verified individual execution traces, and findings.
    """
    eligible_templates_count: int
    planned_templates_count: int
    blocked_templates_count: int
    submitted_templates_count: int
    verified_executed_templates_count: int
    verified_errored_templates_count: int
    unverified_execution_templates_count: int
    matched_templates_count: int
    detected_findings_count: int
    loaded_by_engine_aggregate: int = 0
    runtime_blocked_templates_count: int = 0
    unprocessed_batches_count: int = 0
    unprocessed_batch_ids: List[str] = field(default_factory=list)
    execution_evidence_complete: bool = False
    evidence_notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "eligible_templates_count": self.eligible_templates_count,
            "planned_templates_count": self.planned_templates_count,
            "blocked_templates_count": self.blocked_templates_count,
            "submitted_templates_count": self.submitted_templates_count,
            "verified_executed_templates_count": self.verified_executed_templates_count,
            "verified_errored_templates_count": self.verified_errored_templates_count,
            "unverified_execution_templates_count": self.unverified_execution_templates_count,
            "matched_templates_count": self.matched_templates_count,
            "detected_findings_count": self.detected_findings_count,
            "loaded_by_engine_aggregate": self.loaded_by_engine_aggregate,
            "runtime_blocked_templates_count": self.runtime_blocked_templates_count,
            "unprocessed_batches_count": self.unprocessed_batches_count,
            "unprocessed_batch_ids": list(self.unprocessed_batch_ids),
            "execution_evidence_complete": self.execution_evidence_complete,
            "evidence_notes": list(self.evidence_notes),
        }


@dataclass
class ExecutionRunResult:
    """Normalized execution outcome and audit trail returned to storage/API layers."""
    scan_job_id: str
    scan_mode: str
    owner_id: str
    repository_version_id: str
    upstream_templates_version: str
    nuclei_engine_version: str
    nuclei_image_digest: str
    status: ExecutionRunStatus
    template_accounting: ExecutionTemplateAccounting
    findings: List[Dict[str, Any]] = field(default_factory=list)
    finding_parser_counts: Dict[str, int] = field(default_factory=dict)
    batch_results: List[BatchExecutionEvidence] = field(default_factory=list)
    unprocessed_batches: List[Dict[str, Any]] = field(default_factory=list)
    runtime_blocked_inputs: List[Dict[str, Any]] = field(default_factory=list)
    planned_pairs_count: int = 0
    submitted_pairs_count: int = 0
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: str = ""
    duration_seconds: float = 0.0
    cancelled: bool = False
    cancellation_reason: Optional[str] = None
    cross_process_cancellation_supported: bool = False
    egress_isolation_mode: str = "unrestricted_bridge"
    egress_isolation_enforced: bool = False
    egress_verification_detail: str = ""
    errors: List[str] = field(default_factory=list)
    total_errors_count: Optional[int] = None
    redacted_artifacts_dir: Optional[str] = None
    # Deprecated alias retained solely for backward attribute visibility (never stores unredacted raw outputs).
    raw_output_preserved_dir: Optional[str] = None
    artifact_classification: str = "ephemeral_shredded_no_raw_retained"
    unencrypted_raw_retention_supported: bool = False
    cleanup_completed: bool = False

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "scan_job_id": self.scan_job_id,
            "scan_mode": self.scan_mode,
            "owner_id": self.owner_id,
            "repository_version_id": self.repository_version_id,
            "upstream_templates_version": self.upstream_templates_version,
            "nuclei_engine_version": self.nuclei_engine_version,
            "nuclei_image_digest": self.nuclei_image_digest,
            "status": self.status.value,
            "template_accounting": self.template_accounting.to_dict(),
            "finding_parser_counts": dict(self.finding_parser_counts),
            "planned_pairs_count": self.planned_pairs_count,
            "submitted_pairs_count": self.submitted_pairs_count,
            "batches": [b.to_dict() for b in self.batch_results],
            "unprocessed_batches": list(self.unprocessed_batches),
            "runtime_blocked_inputs_count": len(self.runtime_blocked_inputs),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "cancelled": self.cancelled,
            "cancellation_reason": self.cancellation_reason,
            "cross_process_cancellation_supported": self.cross_process_cancellation_supported,
            "egress_isolation_mode": self.egress_isolation_mode,
            "egress_isolation_enforced": self.egress_isolation_enforced,
            "egress_verification_detail": self.egress_verification_detail,
            "artifact_classification": self.artifact_classification,
            "redacted_artifacts_dir": self.redacted_artifacts_dir,
            "unencrypted_raw_retention_supported": self.unencrypted_raw_retention_supported,
            "errors": list(self.errors),
            "cleanup_completed": self.cleanup_completed,
        }


@dataclass
class NucleiExecutionContract:
    """
    Unified, mode-agnostic execution contract consumed by `NucleiExecutionEngine`.
    Supports BOTH Phase 7.3.1 `SequentialExecutionPlan` and Phase 7.4 Independent scans.
    """
    contract_id: str
    scan_job_id: str
    scan_mode: str
    context: ExecutionContext
    repository_version_id: str
    upstream_templates_version: str
    upstream_templates_commit: str
    repository_snapshot_hash: str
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
    eligible_templates_total: int
    source_sequential_plan: Optional[SequentialExecutionPlan] = None
    snapshot_dir_hint: Optional[str] = None

    @classmethod
    def from_sequential_plan(
        cls,
        plan: SequentialExecutionPlan,
        context: ExecutionContext,
        snapshot_dir: Optional[str] = None,
    ) -> "NucleiExecutionContract":
        if context.scan_mode != ScanMode.SEQUENTIAL.value:
            raise ExecutionConfigurationError(
                f"from_sequential_plan requires scan_mode='sequential', got {context.scan_mode!r}"
            )
        context.validate()
        if str(plan.repository_version_id) != str(context.repository_version_id):
            raise ExecutionSecurityError(
                f"Context repository_version_id={context.repository_version_id!r} != "
                f"plan.repository_version_id={plan.repository_version_id!r}"
            )
        if str(plan.scan_job_id) != str(context.scan_job_id):
            raise ExecutionSecurityError(
                f"Context scan_job_id={context.scan_job_id!r} != "
                f"plan.scan_job_id={plan.scan_job_id!r}"
            )
        eligible_total = int(
            (plan.coverage_statistics or {}).get("total_sequential_eligible_count")
            or (len(plan.planned_templates) + len(plan.blocked_templates))
        )
        return cls(
            contract_id=f"exec-seq-{plan.scan_job_id}",
            scan_job_id=context.scan_job_id,
            scan_mode=ScanMode.SEQUENTIAL.value,
            context=context,
            repository_version_id=plan.repository_version_id,
            upstream_templates_version=plan.upstream_templates_version,
            upstream_templates_commit=plan.upstream_templates_commit,
            repository_snapshot_hash=plan.repository_snapshot_hash,
            classification_policy_version=plan.classification_policy_version,
            nuclei_engine_version=plan.nuclei_engine_version,
            nuclei_image_digest=plan.nuclei_image_digest,
            nuclei_docker_image=plan.nuclei_docker_image,
            authorized_target_scope=copy.deepcopy(plan.authorized_target_scope),
            planned_templates=copy.deepcopy(plan.planned_templates),
            compatible_targets_and_inputs=copy.deepcopy(plan.compatible_targets_and_inputs),
            planned_execution_groups=copy.deepcopy(plan.planned_execution_groups),
            execution_requirements=copy.deepcopy(plan.execution_requirements),
            blocked_templates=copy.deepcopy(plan.blocked_templates),
            eligible_templates_total=eligible_total,
            source_sequential_plan=plan,
            snapshot_dir_hint=snapshot_dir,
        )

    @classmethod
    def from_independent_plan(
        cls,
        context: ExecutionContext,
        upstream_templates_version: str,
        upstream_templates_commit: str,
        repository_snapshot_hash: str,
        classification_policy_version: str,
        planned_templates: Sequence[TemplateExecutionEntry],
        execution_groups: Sequence[PlannedExecutionGroup],
        compatible_targets_and_inputs: Dict[str, Any],
        execution_requirements: Optional[Dict[str, Any]] = None,
        blocked_templates: Sequence[BlockedTemplateEntry] = (),
        eligible_templates_total: Optional[int] = None,
        snapshot_dir: Optional[str] = None,
    ) -> "NucleiExecutionContract":
        """Build a shared execution contract for Phase 7.4 Independent Scanning."""
        if context.scan_mode != ScanMode.INDEPENDENT.value:
            raise ExecutionConfigurationError(
                f"from_independent_plan requires scan_mode='independent', got {context.scan_mode!r}"
            )
        context.validate()
        p_list = copy.deepcopy(list(planned_templates))
        b_list = copy.deepcopy(list(blocked_templates))
        return cls(
            contract_id=f"exec-ind-{context.scan_job_id}",
            scan_job_id=context.scan_job_id,
            scan_mode=ScanMode.INDEPENDENT.value,
            context=context,
            repository_version_id=context.repository_version_id,
            upstream_templates_version=str(upstream_templates_version or ""),
            upstream_templates_commit=str(upstream_templates_commit or ""),
            repository_snapshot_hash=str(repository_snapshot_hash or ""),
            classification_policy_version=str(classification_policy_version or ""),
            nuclei_engine_version=NUCLEI_ENGINE_VERSION,
            nuclei_image_digest=NUCLEI_ENGINE_DIGEST,
            nuclei_docker_image=NUCLEI_DOCKER_IMAGE,
            authorized_target_scope={
                "primary_target": context.primary_target,
                "authorized_scopes": list(context.authorized_scopes),
            },
            planned_templates=p_list,
            compatible_targets_and_inputs=copy.deepcopy(compatible_targets_and_inputs),
            planned_execution_groups=copy.deepcopy(list(execution_groups)),
            execution_requirements=copy.deepcopy(
                execution_requirements
                or {
                    "oast_available": False,
                    "oast_status": "deferred",
                    "headless_available": False,
                    "allow_intrusive": False,
                }
            ),
            blocked_templates=b_list,
            eligible_templates_total=int(
                eligible_templates_total if eligible_templates_total is not None else (len(p_list) + len(b_list))
            ),
            source_sequential_plan=None,
            snapshot_dir_hint=snapshot_dir,
        )

    @classmethod
    def from_independent_selection(
        cls,
        context: ExecutionContext,
        templates: Sequence[TemplateRecord],
        target_inputs: Sequence[Dict[str, Any]],
        protocols: Sequence[str],
        input_type: str = "web_origin_list",
        nuclei_input_mode: str = "list",
        is_dast: bool = False,
        requires_headless: bool = False,
        requires_auth_context: bool = False,
        upstream_templates_version: str = "",
        upstream_templates_commit: str = "",
        repository_snapshot_hash: str = "",
        classification_policy_version: str = "v1.2.0",
        blocked_templates: Sequence[BlockedTemplateEntry] = (),
        eligible_templates_total: Optional[int] = None,
        snapshot_dir: Optional[str] = None,
    ) -> "NucleiExecutionContract":
        """Convenience adapter converting `TemplateRecord` items from `TemplateSelectionService` directly."""
        protos_norm = sorted({str(p).lower() for p in protocols if str(p).strip()})
        planned_entries: List[TemplateExecutionEntry] = []
        t_ids: List[str] = []
        t_hashes: Dict[str, str] = {}
        t_paths: Dict[str, str] = {}
        for t in templates:
            t_protos = sorted({str(p).lower() for p in (t.protocols or []) if str(p).strip()})
            planned_entries.append(
                TemplateExecutionEntry(
                    template_id=t.template_id,
                    relative_path=t.relative_path,
                    content_hash=t.content_hash,
                    protocols=t_protos,
                    severity=t.severity,
                    tags=list(t.tags or []),
                    policy_version=t.policy_version,
                    engine_validation_status=t.engine_validation_status,
                    is_dast=is_dast,
                    requires_headless=requires_headless,
                    requires_interactsh=bool(t.requires_interactsh),
                    requires_authentication=bool(t.requires_authentication),
                    requires_variables=list(t.requires_variables or []),
                )
            )
            t_ids.append(t.template_id)
            t_hashes[t.template_id] = t.content_hash
            t_paths[t.template_id] = t.relative_path

        flags = [
            "-pt", ",".join(protos_norm),
            "-etags", ",".join(sorted(OPERATIONAL_RESTRICTED_TAGS)),
            "-duc", "-nc", "-silent", "-ni",
        ]
        if is_dast:
            flags.append("-dast")
        if nuclei_input_mode != "list":
            flags.extend(["-im", nuclei_input_mode])
        if requires_headless:
            flags.extend(["-headless", "-cdpe", "<cdp_ws_url>"])

        t_inputs_copy = copy.deepcopy(list(target_inputs))
        grp = PlannedExecutionGroup(
            group_id=f"ind-grp-001-{'_'.join(protos_norm) or 'http'}",
            protocols=protos_norm,
            input_type=input_type,
            nuclei_input_mode=nuclei_input_mode,
            is_dast=is_dast,
            requires_headless=requires_headless,
            requires_auth_context=requires_auth_context,
            template_ids=t_ids,
            template_hashes=t_hashes,
            template_paths=t_paths,
            target_inputs=t_inputs_copy,
            template_count=len(t_ids),
            target_count=len(t_inputs_copy),
            planned_pairs_count=len(t_ids) * len(t_inputs_copy),
            required_flags=flags,
            revalidation_required=True,
        )

        # Build explicit compatible inventory map strictly matching input_type
        comp: Dict[str, Any] = {
            "web_origins": [],
            "https_origins": [],
            "domain_web_origins": [],
            "web_urls": [],
            "dast_input_urls": [],
            "domains": [],
            "network_endpoints": [],
            "tls_endpoints": [],
        }
        for ti in t_inputs_copy:
            if input_type == "web_origin_list" and ti.get("url"):
                comp["web_origins"].append(ti["url"])
            elif input_type == "domain_list" and ti.get("domain"):
                comp["domains"].append(ti["domain"])
            elif input_type == "domain_web_origin_list" and ti.get("url"):
                comp["domain_web_origins"].append(ti["url"])
            elif input_type == "tls_endpoint_list" and ti.get("address"):
                comp["tls_endpoints"].append(ti["address"])
            elif input_type == "https_origin_list" and ti.get("url"):
                comp["https_origins"].append(ti["url"])
                if ti.get("tls_endpoint"):
                    comp["tls_endpoints"].append(ti["tls_endpoint"])
            elif input_type == "network_host_port_list" and ti.get("endpoint"):
                comp["network_endpoints"].append(ti["endpoint"])
            elif input_type == "multi_protocol_bundle" and ti.get("url"):
                comp["web_origins"].append(ti["url"])
                comp["network_endpoints"].extend(ti.get("network_endpoints") or [])
            elif input_type in ("dast_url_list", "dast_jsonl") and ti.get("url"):
                comp["dast_input_urls"].append(ti["url"])

        return cls.from_independent_plan(
            context=context,
            upstream_templates_version=upstream_templates_version,
            upstream_templates_commit=upstream_templates_commit,
            repository_snapshot_hash=repository_snapshot_hash,
            classification_policy_version=classification_policy_version,
            planned_templates=planned_entries,
            execution_groups=[grp],
            compatible_targets_and_inputs=comp,
            execution_requirements={
                "oast_available": False,
                "oast_status": "deferred",
                "headless_available": bool(requires_headless),
                "allow_intrusive": False,
            },
            blocked_templates=blocked_templates,
            eligible_templates_total=eligible_templates_total,
            snapshot_dir=snapshot_dir,
        )


# ---------------------------------------------------------------------------
# Pre-Execution Security Gate (Section 6 + Readiness Integration)
# ---------------------------------------------------------------------------

class ExecutionSecurityValidator:
    """
    Fail-closed pre-execution gate verifying:
      - Trusted ownership & DB ScanSessions parity (when present or required)
      - Trusted DB `TemplateRepositoryVersion.status == 'active'` (blocking staging)
      - Snapshot & per-template YAML SHA-256 verification via `validate_plan_for_execution`
      - Mode-specific catalog eligibility (`sequential_eligible` vs `independent_eligible`)
      - Authorized scope parity against trusted `ExecutionContext.authorized_scopes`
      - Live SSRF checks on all target hosts + Auth/Vars & Headless readiness
      - Strict CLI flag allowlist (`validate_group_flags_strict`)
    """

    def __init__(
        self,
        headless_service: Optional[HeadlessReadinessService] = None,
    ) -> None:
        self._headless_service = headless_service or HeadlessReadinessService()

    @staticmethod
    def _verify_trusted_ownership_and_scopes(
        contract: NucleiExecutionContract,
        db: Session,
    ) -> None:
        ctx = contract.context
        ctx.validate()

        if str(ctx.authorization_mode or "public").strip().lower() == "local_lab":
            status_json_path = os.path.join(ctx.session_dir, "status.json")
            if os.path.isfile(status_json_path):
                from core.session import get_session_execution_context
                sess_ctx = get_session_execution_context(ctx.session_dir)
                if str(sess_ctx.get("authorization_mode") or "").strip().lower() != "local_lab":
                    raise ExecutionSecurityError(
                        "ExecutionContext authorization_mode='local_lab' rejected: session execution context is not local_lab."
                    )
            else:
                from core.target_validator import evaluate_target_policy
                pol_dec = evaluate_target_policy(ctx.primary_target, check_dns=False, verify_lab_network=False)
                if pol_dec.authorization.authorization_mode != "local_lab":
                    raise ExecutionSecurityError(
                        "ExecutionContext authorization_mode='local_lab' rejected: target is not authorized as local_lab."
                    )

        if ctx.auth_vars_context is not None:
            av_owner = getattr(ctx.auth_vars_context, "owner_id", None)
            if str(av_owner or "") != str(ctx.owner_id):
                raise ExecutionAuthorizationError(
                    f"AuthVarsContext owner_id {av_owner!r} does not match trusted context owner_id {ctx.owner_id!r}."
                )
            ok_bind, bind_err = ctx.auth_vars_context.validate_binding(
                request_owner_id=ctx.owner_id,
                target=ctx.primary_target,
                fresh_ssrf_check=True,
            )
            if not ok_bind:
                raise ExecutionAuthorizationError(
                    f"AuthVarsContext binding verification failed: {bind_err}"
                )
            ctx_scopes_norm = [str(s).strip().lower() for s in ctx.authorized_scopes if str(s).strip()]
            for av_sc in (getattr(ctx.auth_vars_context, "authorized_scopes", None) or []):
                av_clean = str(av_sc).strip().lower().lstrip("*.")
                if av_clean and not _host_matches_scope(av_clean, ctx_scopes_norm):
                    raise ExecutionSecurityError(
                        f"AuthVarsContext scope {av_sc!r} exceeds trusted ExecutionContext.authorized_scopes."
                    )

        for grp in contract.planned_execution_groups:
            if grp.requires_auth_context and (
                ctx.auth_vars_context is None or not ctx.auth_vars_context.is_binding_valid
            ):
                raise ExecutionSecurityError(
                    f"Group {grp.group_id} requires valid AuthVarsContext, which is missing or unbound."
                )

        # Verify DB ScanSessions ownership and cancellation status when available
        # Retry once after rollback on transient idle-connection disconnects (pool_pre_ping re-checks out a fresh socket).
        session_row = None
        for _db_attempt in range(2):
            try:
                session_row = db.execute(
                    select(ScanSessions).where(ScanSessions.scan_id == ctx.scan_job_id)
                ).scalar_one_or_none()
                break
            except Exception as exc:
                if is_lifecycle_abort_exception(exc):
                    raise
                _is_transient_db = False
                try:
                    from sqlalchemy.exc import DBAPIError, DisconnectionError, OperationalError
                    if isinstance(exc, (OperationalError, DisconnectionError)):
                        _is_transient_db = True
                    elif isinstance(exc, DBAPIError) and bool(getattr(exc, "connection_invalidated", False)):
                        _is_transient_db = True
                except Exception:
                    _is_transient_db = False
                if not _is_transient_db:
                    _msg_low = str(exc).lower()
                    _is_transient_db = any(
                        tok in _msg_low
                        for tok in (
                            "server closed the connection unexpectedly",
                            "connection already closed",
                            "connection reset by peer",
                            "broken pipe",
                            "ssl syscall error",
                        )
                    )
                if _db_attempt == 0 and _is_transient_db:
                    try:
                        db.rollback()
                    except Exception:
                        pass
                    continue
                if ctx.require_db_scan_session:
                    raise ExecutionAuthorizationError(
                        f"Failed verifying trusted DB ScanSessions record for {ctx.scan_job_id!r}: {exc}"
                    ) from exc
                break

        if ctx.require_db_scan_session and session_row is None:
            raise ExecutionAuthorizationError(
                f"No trusted DB ScanSessions record found for scan_job_id={ctx.scan_job_id!r}."
            )

        if session_row is not None:
            if ctx.require_db_scan_session and session_row.owner_id is None:
                raise ExecutionAuthorizationError(
                    f"ScanSessions owner_id is null for {ctx.scan_job_id!r}; unowned execution is blocked."
                )
            if session_row.owner_id is not None and str(session_row.owner_id) != str(ctx.owner_id):
                raise ExecutionAuthorizationError(
                    f"ScanSessions owner mismatch for {ctx.scan_job_id!r}."
                )
            if str(session_row.status or "").lower() in ("stopped", "cancelled"):
                raise ExecutionCancelledError(
                    f"Scan {ctx.scan_job_id!r} is already stopped/cancelled in trusted DB."
                )

        # Enforce that contract scopes never exceed caller's trusted authorized_scopes
        plan_scopes = list((contract.authorized_target_scope or {}).get("authorized_scopes") or [])
        trusted_scopes = [str(s).strip().lower() for s in ctx.authorized_scopes if str(s).strip()]
        for ps in plan_scopes:
            ps_clean = str(ps).strip().lower().lstrip("*.")
            if ps_clean and not _host_matches_scope(ps_clean, trusted_scopes):
                raise ExecutionSecurityError(
                    f"Contract authorized scope {ps!r} exceeds trusted ExecutionContext scopes."
                )

        # Independently check every planned group template path and target host against trusted context scopes & SSRF
        cached_seq_exec_ctx: Optional[Dict[str, Any]] = None
        if ctx.scan_mode == ScanMode.SEQUENTIAL.value and ctx.session_dir and os.path.isdir(ctx.session_dir):
            try:
                from core.session import get_session_execution_context
                cached_seq_exec_ctx = get_session_execution_context(ctx.session_dir)
            except Exception:
                cached_seq_exec_ctx = None
        checked_hosts: Set[str] = set()
        for grp in contract.planned_execution_groups:
            for tid, tp in (grp.template_paths or {}).items():
                tp_s = str(tp or "")
                if any(ch in tp_s for ch in ("\n", "\r", "\x00")):
                    raise ExecutionSecurityError(
                        f"Control characters in planned template path rejected pre-execution: {tid!r}"
                    )
            for ti in grp.target_inputs:
                for fk in ("input", "url", "domain", "address", "tls_endpoint", "endpoint"):
                    raw_val = ti.get(fk)
                    if not raw_val:
                        continue
                    raw_s = str(raw_val)
                    if any(ch in raw_s for ch in ("\n", "\r", "\x00")):
                        raise ExecutionSecurityError(
                            f"Control characters in target input field {fk!r} rejected pre-execution."
                        )
                    h = _extract_host(raw_s)
                    if not h or h in checked_hosts:
                        continue
                    if not _host_matches_scope(h, trusted_scopes):
                        raise ExecutionSecurityError(
                            f"Target host {h!r} unauthorized under trusted ExecutionContext.authorized_scopes."
                        )
                    ok_s, s_msg = _verify_execution_host(h, ctx, cached_exec_ctx=cached_seq_exec_ctx)
                    if not ok_s:
                        raise ExecutionSecurityError(f"Live SSRF validation blocked host {h!r}: {s_msg}")
                    checked_hosts.add(h)
                for nep in (ti.get("network_endpoints") or []):
                    nep_s = str(nep)
                    if any(ch in nep_s for ch in ("\n", "\r", "\x00")):
                        raise ExecutionSecurityError(
                            "Control characters in multi-protocol network_endpoints rejected pre-execution."
                        )
                    nh = _extract_host(nep_s)
                    if nh and nh not in checked_hosts:
                        if not _host_matches_scope(nh, trusted_scopes):
                            raise ExecutionSecurityError(
                                f"Multi-protocol endpoint host {nh!r} outside trusted authorized_scopes."
                            )
                        ok_s, s_msg = _verify_execution_host(nh, ctx, cached_exec_ctx=cached_seq_exec_ctx)
                        if not ok_s:
                            raise ExecutionSecurityError(f"Live SSRF validation blocked endpoint {nh!r}: {s_msg}")
                        checked_hosts.add(nh)

    def validate(
        self,
        contract: NucleiExecutionContract,
        db: Optional[Session] = None,
        verify_template_hashes: bool = True,
        verify_full_snapshot_tree: bool = False,
        verify_live_headless: bool = True,
    ) -> Tuple[str, Dict[str, Any]]:
        """
        Validate contract before any batch or container may start.
        Returns `(trusted_snapshot_dir, validation_metadata)`.
        """
        ctx = contract.context
        ctx.validate()

        if contract.nuclei_engine_version != NUCLEI_ENGINE_VERSION or contract.nuclei_image_digest != NUCLEI_ENGINE_DIGEST:
            raise ExecutionSecurityError("Nuclei engine version/digest mismatch in execution contract.")
        if contract.nuclei_docker_image != NUCLEI_DOCKER_IMAGE:
            raise ExecutionSecurityError(
                f"Unpinned or tampered docker image {contract.nuclei_docker_image!r} != {NUCLEI_DOCKER_IMAGE!r}"
            )
        if not contract.planned_templates or not contract.planned_execution_groups:
            raise SequentialPlanningError("Refusing to execute empty execution contract.")

        active_db = db
        owns_db = False
        if active_db is None:
            try:
                active_db = SessionLocal()
                owns_db = True
            except Exception as exc:
                if is_lifecycle_abort_exception(exc):
                    raise
                raise RepositoryUnavailableError(
                    f"Cannot verify trusted catalog repository state: {exc}"
                ) from exc

        try:
            # 1. Verify ownership, DB ScanSessions, trusted scopes & live SSRF independently
            self._verify_trusted_ownership_and_scopes(contract, active_db)

            # 2. Enforce flag allowlist and safety exclusions per group + no OAST/intrusive bypass
            oast_avail = bool(contract.execution_requirements.get("oast_available", False))
            if oast_avail:
                raise ExecutionSecurityError("OAST must remain deferred (oast_available=False) in Phase 7.3.2.")
            if bool(contract.execution_requirements.get("allow_intrusive", False)):
                raise ExecutionSecurityError("Intrusive templates/operations remain strictly forbidden in Phase 7.3.2.")
            for grp in contract.planned_execution_groups:
                validate_group_flags_strict(
                    flags=grp.required_flags,
                    expected_protocols=grp.protocols,
                    expected_input_mode=grp.nuclei_input_mode,
                    is_dast=grp.is_dast,
                    requires_headless=grp.requires_headless,
                    oast_available=False,
                )

            # 3. For sequential plans, run the canonical Phase 7.3.1 pre-execution gate directly
            if contract.scan_mode == ScanMode.SEQUENTIAL.value:
                if contract.source_sequential_plan is None:
                    raise ExecutionSecurityError(
                        "Sequential contract requires an authenticated SequentialExecutionPlan instance."
                    )
                trusted_seq_snap, meta = (
                    validate_plan_for_execution(
                        plan=contract.source_sequential_plan,
                        snapshot_dir=contract.snapshot_dir_hint,
                        verify_template_hashes=verify_template_hashes,
                        verify_full_snapshot_tree=verify_full_snapshot_tree,
                        allow_loopback_for_tests=ctx.allow_loopback_for_tests,
                        db=active_db,
                        verify_live_headless=verify_live_headless,
                        headless_service=self._headless_service,
                        session_dir=ctx.session_dir,
                    )[1]["trusted_snapshot_dir"],
                    None,
                )
                # Pre-execution operational safety, scope & active-exploitation recheck (Correction B parity)
                seq_verified_stat_map = get_verified_snapshot_stat_map(
                    contract.repository_version_id,
                    contract.repository_snapshot_hash,
                    str(trusted_seq_snap),
                )
                seq_av_svc = AuthVarsReadinessService(
                    snapshot_dir=str(trusted_seq_snap),
                    precomputed_stat_map=seq_verified_stat_map,
                )
                seq_auth_ctx = ctx.auth_vars_context or AuthVarsContext(
                    scan_mode=ScanMode.SEQUENTIAL.value,
                    owner_id=ctx.owner_id,
                    bound_target=ctx.primary_target,
                    authorized_scopes=ctx.authorized_scopes,
                    allow_loopback_for_tests=ctx.allow_loopback_for_tests,
                    session_dir=ctx.session_dir,
                )
                total_seq_t = len(contract.planned_templates)
                for e_idx, entry in enumerate(contract.planned_templates):
                    if e_idx % 200 == 0:
                        check_active_lifecycle(ctx.scan_job_id)
                        report_lifecycle_progress(
                            ctx.scan_job_id,
                            stage="phase3_vulnerabilities",
                            tool="nuclei_validation",
                            work_done=e_idx + 1,
                            work_total=total_seq_t,
                        )
                    av_req = seq_av_svc.inspect_template(
                        template_id=entry.template_id,
                        relative_path=entry.relative_path,
                        protocols=entry.protocols,
                        tags=entry.tags,
                    )
                    ok_av, av_reasons, _ = evaluate_template_auth_and_vars(
                        req=av_req,
                        auth_vars_context=seq_auth_ctx,
                        target=ctx.primary_target,
                        authorized_scopes=ctx.authorized_scopes,
                        allow_intrusive=False,
                        allow_active_exploitation=False,
                    )
                    if not ok_av:
                        raise ExecutionSecurityError(
                            f"Pre-execution operational/readiness safety check blocked template "
                            f"{entry.template_id!r}: {', '.join(av_reasons)}"
                        )
                return str(trusted_seq_snap), {"trusted_snapshot_dir": str(trusted_seq_snap)}

            # 4. For independent mode contracts, perform the identical trusted DB + snapshot + group verification
            return self._validate_independent_contract(
                contract=contract,
                db=active_db,
                verify_template_hashes=verify_template_hashes,
                verify_full_snapshot_tree=verify_full_snapshot_tree,
                verify_live_headless=verify_live_headless,
            )
        finally:
            if owns_db and active_db is not None:
                active_db.close()

    def verify_post_egress_integrity(
        self,
        contract: NucleiExecutionContract,
        trusted_snapshot_dir: str,
        db: Optional[Session] = None,
        verify_template_hashes: bool = True,
        verify_full_snapshot_tree: bool = False,
        verify_live_headless: bool = True,
    ) -> None:
        """
        Run only the heavy post-egress integrity checks (snapshot tree, template SHA-256 hashes,
        and live headless readiness) WITHOUT repeating the full DB/manifest/AuthVars validation pass.
        """
        ctx = contract.context
        trusted_snap = os.path.realpath(trusted_snapshot_dir)

        if verify_full_snapshot_tree:
            ok_snap, snap_info = verify_snapshot_integrity(contract.repository_version_id, db=db)
            if not ok_snap:
                raise PlanIntegrityError(f"Snapshot tree integrity verification failed: {snap_info}")

        if verify_template_hashes:
            verified_stat_map = get_verified_snapshot_stat_map(
                contract.repository_version_id,
                contract.repository_snapshot_hash,
                trusted_snap,
            )
            live_stat_map: Optional[Dict[str, Tuple[int, int]]] = None
            if verified_stat_map is not None:
                if verify_full_snapshot_tree:
                    live_stat_map = verified_stat_map
                elif (
                    len(contract.planned_templates) > 64
                    and _is_readonly_filesystem(trusted_snap)
                    and is_snapshot_recently_verified(
                        contract.repository_version_id,
                        contract.repository_snapshot_hash,
                        trusted_snap,
                        max_age_seconds=600.0,
                    )
                ):
                    live_stat_map = verified_stat_map
                elif len(contract.planned_templates) > 64:
                    live_stat_map = scan_snapshot_live_stat_map(trusted_snap)
            hash_candidates: List[Tuple[str, str, str]] = []
            for entry in contract.planned_templates:
                rel_norm = (entry.relative_path or "").replace("\\", "/")
                if (
                    not rel_norm
                    or any(ch in rel_norm for ch in ("\x00", "\r", "\n"))
                    or os.path.isabs(rel_norm)
                    or ".." in rel_norm.split("/")
                ):
                    raise PlanIntegrityError(f"Unsafe template relative_path: {entry.relative_path!r}")
                matched_verified = False
                if live_stat_map is not None and verified_stat_map is not None:
                    cur_stat = live_stat_map.get(rel_norm)
                    if cur_stat is None:
                        full_t = os.path.realpath(os.path.join(trusted_snap, entry.relative_path))
                        if not full_t.startswith(trusted_snap + os.sep) or not os.path.isfile(full_t):
                            raise PlanIntegrityError(f"Missing or escaped planned template on disk: {entry.relative_path!r}")
                        hash_candidates.append((entry.template_id, full_t, entry.content_hash))
                        continue
                    expected_stat = verified_stat_map.get(rel_norm)
                    is_aged = (time.time_ns() - cur_stat[1]) > _SNAPSHOT_CACHE_MTIME_SAFETY_NS
                    if expected_stat is not None and cur_stat == expected_stat and is_aged:
                        matched_verified = True
                    else:
                        full_t = os.path.realpath(os.path.join(trusted_snap, entry.relative_path))
                        if not full_t.startswith(trusted_snap + os.sep) or not os.path.isfile(full_t):
                            raise PlanIntegrityError(f"Missing or escaped planned template on disk: {entry.relative_path!r}")
                        hash_candidates.append((entry.template_id, full_t, entry.content_hash))
                    continue

                full_t = os.path.realpath(os.path.join(trusted_snap, entry.relative_path))
                if not full_t.startswith(trusted_snap + os.sep) or not os.path.isfile(full_t):
                    raise PlanIntegrityError(f"Missing or escaped planned template on disk: {entry.relative_path!r}")
                if verified_stat_map is not None:
                    expected_stat = verified_stat_map.get(rel_norm)
                    if expected_stat is not None:
                        try:
                            st = os.stat(full_t)
                            cur_mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))
                            cur_stat = (int(st.st_size), cur_mtime_ns)
                            is_aged = (time.time_ns() - cur_mtime_ns) > _SNAPSHOT_CACHE_MTIME_SAFETY_NS
                            if cur_stat == expected_stat and is_aged:
                                matched_verified = True
                        except OSError:
                            matched_verified = False
                if not matched_verified:
                    hash_candidates.append((entry.template_id, full_t, entry.content_hash))

            if hash_candidates:
                max_workers = min(8, os.cpu_count() or 4)
                if len(hash_candidates) <= 32 or max_workers <= 1:
                    for tid, full_t, exp_h in hash_candidates:
                        actual_h = _compute_sha256_file_local(full_t)
                        if actual_h != exp_h:
                            raise PlanIntegrityError(
                                f"Template content hash mismatch for {tid}: expected={exp_h}, actual={actual_h}"
                            )
                else:
                    with ThreadPoolExecutor(max_workers=max_workers) as pool:
                        paths = [fp for _, fp, _ in hash_candidates]
                        for (tid, _, exp_h), actual_h in zip(hash_candidates, pool.map(_compute_sha256_file_local, paths)):
                            if actual_h != exp_h:
                                raise PlanIntegrityError(
                                    f"Template content hash mismatch for {tid}: expected={exp_h}, actual={actual_h}"
                                )

        any_group_requires_headless = any(bool(g.requires_headless) for g in contract.planned_execution_groups)
        if any_group_requires_headless and verify_live_headless:
            if not bool(contract.execution_requirements.get("headless_available", False)):
                raise PlanIntegrityError("Plan includes headless execution group while headless_available=False.")
            check_active_lifecycle(ctx.scan_job_id)
            hl_svc = self._headless_service
            has_fresh_hl = bool(hasattr(hl_svc, "has_fresh_ready_report") and hl_svc.has_fresh_ready_report())
            hl_rep = hl_svc.check_readiness(force_refresh=not has_fresh_hl)
            check_active_lifecycle(ctx.scan_job_id)
            if not bool(getattr(hl_rep, "ready", False)):
                raise PlanIntegrityError(
                    f"Headless runtime readiness failed at execution time: {getattr(hl_rep, 'blocking_reasons', [])}"
                )

    def _validate_independent_contract(
        self,
        contract: NucleiExecutionContract,
        db: Session,
        verify_template_hashes: bool,
        verify_full_snapshot_tree: bool,
        verify_live_headless: bool,
    ) -> Tuple[str, Dict[str, Any]]:
        try:
            ver_rec = get_version(contract.repository_version_id, db=db)
        except Exception as exc:
            if is_lifecycle_abort_exception(exc):
                raise
            raise RepositoryUnavailableError(f"Trusted repository version lookup failed: {exc}") from exc

        if ver_rec is None:
            raise RepositoryUnavailableError(
                f"Repository version '{contract.repository_version_id}' missing in trusted catalog."
            )
        if ver_rec.status != "active":
            raise StagingExecutionBlockedError(
                f"Trusted repository version '{ver_rec.id}' is '{ver_rec.status}', not 'active'."
            )
        if ver_rec.snapshot_hash != contract.repository_snapshot_hash:
            raise PlanIntegrityError("Contract repository_snapshot_hash mismatch against trusted catalog.")
        if str(ver_rec.policy_version or "").strip() != str(contract.classification_policy_version or "").strip():
            raise PlanIntegrityError("Contract classification_policy_version mismatch against trusted catalog.")
        if ver_rec.upstream_version and str(contract.upstream_templates_version or "") != str(ver_rec.upstream_version):
            raise PlanIntegrityError("Contract upstream_templates_version mismatch against trusted catalog.")
        if ver_rec.upstream_commit and contract.upstream_templates_commit and str(contract.upstream_templates_commit) != str(ver_rec.upstream_commit):
            raise PlanIntegrityError("Contract upstream_templates_commit mismatch against trusted catalog.")

        rel_p = ver_rec.repository_path
        trusted_snap = os.path.realpath(os.path.join(BASE_DIR, rel_p) if not os.path.isabs(rel_p) else rel_p)
        if not trusted_snap or not os.path.isdir(trusted_snap):
            raise PlanIntegrityError(f"Trusted snapshot directory missing: {trusted_snap!r}")
        if contract.snapshot_dir_hint is not None and os.path.realpath(contract.snapshot_dir_hint) != trusted_snap:
            raise PlanIntegrityError("Provided snapshot_dir does not match trusted DB repository_path.")

        if verify_full_snapshot_tree:
            ok_snap, snap_info = verify_snapshot_integrity(contract.repository_version_id, db=db)
            if not ok_snap:
                raise PlanIntegrityError(f"Snapshot tree integrity verification failed: {snap_info}")

        planned_map: Dict[str, TemplateExecutionEntry] = {}
        for entry in contract.planned_templates:
            if entry.template_id in planned_map:
                raise PlanIntegrityError(f"Duplicate template_id in contract: {entry.template_id!r}")
            if entry.requires_interactsh:
                raise ExecutionSecurityError(f"Template {entry.template_id!r} requires deferred OAST.")
            if {str(tg).lower() for tg in (entry.tags or [])} & OPERATIONAL_RESTRICTED_TAGS:
                raise ExecutionSecurityError(f"Template {entry.template_id!r} carries restricted operational tags.")
            planned_map[entry.template_id] = entry

        blocked_ids = {b.template_id for b in contract.blocked_templates}
        if blocked_ids & set(planned_map.keys()):
            raise PlanIntegrityError("Blocked templates overlap planned_templates in contract.")

        rows = db.execute(
            select(NucleiTemplate).where(
                NucleiTemplate.repository_version_id == contract.repository_version_id,
                NucleiTemplate.template_id.in_(list(planned_map.keys())),
            )
        ).scalars().all()
        db_map = {str(r.template_id): r for r in rows}

        ind_verified_stat_map = get_verified_snapshot_stat_map(
            contract.repository_version_id,
            contract.repository_snapshot_hash,
            trusted_snap,
        )
        ind_live_stat_map: Optional[Dict[str, Tuple[int, int]]] = None
        if verify_template_hashes and ind_verified_stat_map is not None:
            if verify_full_snapshot_tree:
                ind_live_stat_map = ind_verified_stat_map
            elif len(planned_map) > 64:
                ind_live_stat_map = scan_snapshot_live_stat_map(trusted_snap)
        auth_svc = AuthVarsReadinessService(
            snapshot_dir=trusted_snap,
            precomputed_stat_map=ind_verified_stat_map,
        )
        dast_svc = DastReadinessService(
            snapshot_dir=trusted_snap,
            precomputed_stat_map=ind_verified_stat_map,
        )
        ind_auth_ctx = contract.context.auth_vars_context or AuthVarsContext(
            scan_mode=ScanMode.INDEPENDENT.value,
            owner_id=contract.context.owner_id,
            bound_target=contract.context.primary_target,
            authorized_scopes=contract.context.authorized_scopes,
            allow_loopback_for_tests=contract.context.allow_loopback_for_tests,
        )

        for tid, entry in planned_map.items():
            db_row = db_map.get(tid)
            if db_row is None:
                raise PlanIntegrityError(f"Template {tid!r} missing from trusted catalog version.")
            if not bool(db_row.independent_eligible):
                raise PlanIntegrityError(f"Template {tid!r} is NOT independent_eligible in trusted catalog.")
            if bool(getattr(db_row, "requires_interactsh", False)):
                raise ExecutionSecurityError(f"Template {tid!r} requires deferred OAST in trusted catalog.")
            db_ev = str(((db_row.policy_details or {}).get("engine_validation") or {}).get("status") or "")
            if db_ev != VALIDATION_STATUS_VALIDATED or entry.engine_validation_status != VALIDATION_STATUS_VALIDATED:
                raise PlanIntegrityError(f"Template {tid!r} engine_validation={db_ev!r}, not 'validated'.")
            if db_row.relative_path != entry.relative_path or db_row.content_hash != entry.content_hash:
                raise PlanIntegrityError(f"Template {tid!r} path/hash mismatch against catalog.")
            if {str(tg).lower() for tg in (db_row.tags or [])} & OPERATIONAL_RESTRICTED_TAGS:
                raise ExecutionSecurityError(f"Catalog tags on {tid!r} contain restricted operational tag.")

            rel_norm = (entry.relative_path or "").replace("\\", "/")
            if (
                not rel_norm
                or any(ch in rel_norm for ch in ("\x00", "\r", "\n"))
                or os.path.isabs(rel_norm)
                or ".." in rel_norm.split("/")
            ):
                raise PlanIntegrityError(f"Unsafe template relative_path: {entry.relative_path!r}")
            if ind_live_stat_map is not None and ind_verified_stat_map is not None:
                cur_stat = ind_live_stat_map.get(rel_norm)
                exp_stat = ind_verified_stat_map.get(rel_norm)
                if cur_stat is not None and exp_stat is not None and cur_stat == exp_stat and (time.time_ns() - cur_stat[1]) > _SNAPSHOT_CACHE_MTIME_SAFETY_NS:
                    pass
                else:
                    full_t = os.path.realpath(os.path.join(trusted_snap, entry.relative_path))
                    if not full_t.startswith(trusted_snap + os.sep) or not os.path.isfile(full_t):
                        raise PlanIntegrityError(f"Missing or escaped template file on disk: {entry.relative_path!r}")
                    if verify_template_hashes:
                        h_actual = _compute_sha256_file_local(full_t)
                        if h_actual != entry.content_hash:
                            raise PlanIntegrityError(f"Content hash mismatch for {tid!r}.")
            else:
                full_t = os.path.realpath(os.path.join(trusted_snap, entry.relative_path))
                if not full_t.startswith(trusted_snap + os.sep) or not os.path.isfile(full_t):
                    raise PlanIntegrityError(f"Missing or escaped template file on disk: {entry.relative_path!r}")
                if verify_template_hashes:
                    h_actual = _compute_sha256_file_local(full_t)
                    if h_actual != entry.content_hash:
                        raise PlanIntegrityError(f"Content hash mismatch for {tid!r}.")

            # Shared Auth/Vars, Scope & Safety readiness check (exact parity with Sequential mode)
            auth_req = auth_svc.inspect_template(
                template_id=tid,
                relative_path=entry.relative_path,
                protocols=db_row.protocols or entry.protocols,
                tags=db_row.tags or entry.tags,
                policy_details=db_row.policy_details,
            )
            ok_av, av_reasons, _ = evaluate_template_auth_and_vars(
                req=auth_req,
                auth_vars_context=ind_auth_ctx,
                target=contract.context.primary_target,
                authorized_scopes=contract.context.authorized_scopes,
                allow_intrusive=False,
            )
            if not ok_av:
                raise ExecutionSecurityError(
                    f"Shared readiness validation blocked template {tid!r}: {', '.join(av_reasons)}"
                )

        any_hl = False
        seen_pairs: Set[Tuple[str, str]] = set()
        for grp in contract.planned_execution_groups:
            if not grp.template_ids or set(grp.template_ids) != set(grp.template_paths.keys()) or set(grp.template_ids) != set(grp.template_hashes.keys()):
                raise PlanIntegrityError(f"Group {grp.group_id} template mappings inconsistent.")
            if not (set(grp.template_ids) <= set(planned_map.keys())):
                raise PlanIntegrityError(f"Group {grp.group_id} contains templates absent from planned_templates.")
            for tid in grp.template_ids:
                pt = planned_map[tid]
                if grp.template_paths[tid] != pt.relative_path or grp.template_hashes[tid] != pt.content_hash:
                    raise PlanIntegrityError(f"Group {grp.group_id} path/hash mismatch on {tid!r}.")
            if not grp.target_inputs or grp.template_count != len(grp.template_ids) or grp.target_count != len(grp.target_inputs):
                raise PlanIntegrityError(f"Group {grp.group_id} count inconsistency.")
            if grp.requires_headless:
                any_hl = True
            dast_group_urls: List[DastInputRecord] = []
            for ti in grp.target_inputs:
                if not ti.get("input_key") or not ti.get("input"):
                    raise PlanIntegrityError(f"Group {grp.group_id} malformed target_input.")
                if grp.is_dast:
                    u_val = str(ti.get("url") or ti.get("input") or "")
                    sp = urlsplit(u_val)
                    dast_group_urls.append(
                        DastInputRecord(
                            url=u_val,
                            method=str(ti.get("method") or (ti.get("jsonl_record") or {}).get("method") or "GET").upper(),
                            scheme=(sp.scheme or "https").lower(),
                            host=(sp.hostname or "").lower(),
                            port=sp.port or (443 if (sp.scheme or "https").lower() == "https" else 80),
                            path=sp.path or "/",
                            has_non_root_path=(sp.path or "/") not in ("", "/"),
                            query_params={},
                            has_query_params=bool(sp.query),
                            headers={},
                            has_custom_headers=bool(grp.nuclei_input_mode == "jsonl"),
                            body="",
                            has_body=bool(grp.nuclei_input_mode == "jsonl"),
                            cookies={},
                            has_cookies=False,
                            source=str(ti.get("source") or "independent"),
                            in_scope=True,
                        )
                    )
                for tid in grp.template_ids:
                    pair = (tid, str(ti["input_key"]))
                    if pair in seen_pairs:
                        raise PlanIntegrityError(f"Duplicate execution pair {pair} in independent contract.")
                    seen_pairs.add(pair)

            if grp.is_dast:
                d_ctx = DastInputContext(records=dast_group_urls)
                for tid in grp.template_ids:
                    db_row = db_map[tid]
                    d_req = dast_svc.inspect_template(
                        template_id=tid,
                        relative_path=db_row.relative_path,
                        protocols=db_row.protocols,
                        tags=db_row.tags,
                        policy_details=db_row.policy_details,
                    )
                    ok_dast, d_reasons = evaluate_dast_template_inputs(d_req, d_ctx)
                    if not ok_dast:
                        raise ExecutionSecurityError(
                            f"Shared DAST readiness blocked template {tid!r}: {', '.join(d_reasons)}"
                        )

        if any_hl and verify_live_headless:
            hl_rep = self._headless_service.check_readiness(force_refresh=True)
            if not bool(getattr(hl_rep, "ready", False)):
                raise ExecutionSecurityError(
                    f"Headless runtime readiness failed: {getattr(hl_rep, 'blocking_reasons', [])}"
                )

        return trusted_snap, {
            "execution_validated": True,
            "scan_mode": ScanMode.INDEPENDENT.value,
            "trusted_snapshot_dir": trusted_snap,
            "templates_validated": len(planned_map),
            "groups_validated": len(contract.planned_execution_groups),
            "validated_pairs_count": len(seen_pairs),
        }


def _compute_sha256_file_local(path: str) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Group & Batch Planner (Sections 7 & 8)
# ---------------------------------------------------------------------------

class BatchPlanner:
    """
    Splits `PlannedExecutionGroup` objects cleanly across Cartesian template × target
    chunks respecting resource limits while guaranteeing ZERO lost or duplicate pairs
    and ZERO modification of approved group memberships or flags.
    """

    @staticmethod
    def plan_batches(
        groups: Sequence[PlannedExecutionGroup],
        policy: ExecutionBatchPolicy,
    ) -> List[ExecutionBatchSpec]:
        policy.validate()
        batches: List[ExecutionBatchSpec] = []
        global_pair_check: Set[Tuple[str, str]] = set()

        for grp in groups:
            t_ids = list(grp.template_ids)
            t_inputs = list(grp.target_inputs)
            if not t_ids or not t_inputs:
                continue

            if grp.requires_headless:
                # Headless/DAST-headless batches run real Chromium per target; cap pairs tightly so every batch finishes
                # and checkpoints well inside `batch_timeout_seconds`, while leaving small groups (<=350 pairs) untouched.
                eff_max_pairs = min(policy.max_pairs_per_batch, policy.max_headless_pairs_per_batch)
                eff_target_span = min(len(t_inputs), policy.max_targets_per_batch)
                pairs_bounded_templates = max(1, eff_max_pairs // max(1, eff_target_span))
                max_t = min(
                    policy.max_templates_per_batch,
                    policy.max_headless_templates_per_batch,
                    pairs_bounded_templates,
                )
            else:
                eff_max_pairs = policy.max_pairs_per_batch
                max_t = policy.max_templates_per_batch
            t_chunks = [t_ids[i : i + max_t] for i in range(0, len(t_ids), max_t)]

            batch_num = 0
            for t_chunk in t_chunks:
                # Choose target slice size so `len(t_chunk) * len(tgt_chunk) <= eff_max_pairs`
                pairs_bounded_targets = max(1, eff_max_pairs // len(t_chunk))
                max_u = min(policy.max_targets_per_batch, pairs_bounded_targets)
                u_chunks = [t_inputs[j : j + max_u] for j in range(0, len(t_inputs), max_u)]

                for u_chunk in u_chunks:
                    batch_num += 1
                    chunk_paths = {tid: grp.template_paths[tid] for tid in t_chunk}
                    chunk_hashes = {tid: grp.template_hashes[tid] for tid in t_chunk}
                    batch_spec = ExecutionBatchSpec(
                        batch_id=f"{grp.group_id}--b{batch_num:03d}",
                        parent_group_id=grp.group_id,
                        batch_index=batch_num,
                        protocols=list(grp.protocols),
                        input_type=grp.input_type,
                        nuclei_input_mode=grp.nuclei_input_mode,
                        is_dast=grp.is_dast,
                        requires_headless=grp.requires_headless,
                        requires_auth_context=grp.requires_auth_context,
                        template_ids=list(t_chunk),
                        template_paths=chunk_paths,
                        template_hashes=chunk_hashes,
                        target_inputs=copy.deepcopy(u_chunk),
                        required_flags=list(grp.required_flags),
                        template_count=len(t_chunk),
                        target_count=len(u_chunk),
                        planned_pairs_count=len(t_chunk) * len(u_chunk),
                    )
                    for pk in batch_spec.iter_pairs():
                        if pk in global_pair_check:
                            raise PlanIntegrityError(f"Batch splitting produced duplicate pair: {pk}")
                        global_pair_check.add(pk)
                    batches.append(batch_spec)

        expected_pairs = sum(len(g.template_ids) * len(g.target_inputs) for g in groups)
        if len(global_pair_check) != expected_pairs:
            raise PlanIntegrityError(
                f"Batch splitting lost or added pairs: got {len(global_pair_check)}, expected {expected_pairs}"
            )
        return batches


# ---------------------------------------------------------------------------
# Distributed-Aware Cancellation Coordinator (Section 13)
# ---------------------------------------------------------------------------

class SharedCancellationCoordinator:
    """
    Coordinates scan cancellation checks across three layers:
      1. Caller-supplied distributed callback (e.g. test hook or external state)
      2. Trusted PostgreSQL `ScanSessions.status` (`stopped` / `cancelled`)
      3. Shared Redis cancellation key (`yemenscan:nuclei:cancel:<scan_job_id>`)
         with graceful fallback to `core.runner.is_scan_cancelled`.

    NOTE: In-process memory flags alone (`core.runner._CANCELLED_SCANS`) are NOT
    reliable across separate FastAPI web processes and Celery worker processes;
    this coordinator explicitly reports whether a distributed channel was active.
    """

    def __init__(
        self,
        redis_client: Optional[Any] = None,
        db_session: Optional[Session] = None,
        external_check: Optional[Callable[[str], bool]] = None,
        enable_redis: bool = True,
    ) -> None:
        self._redis = redis_client
        self._db = db_session
        self._external_check = external_check
        self._enable_redis = enable_redis
        self._local_cancelled: Set[str] = set()
        self._reasons: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._redis_checked = redis_client is not None

    def _get_redis(self) -> Optional[Any]:
        if not self._enable_redis:
            return None
        if self._redis is not None:
            return self._redis
        if not self._redis_checked:
            self._redis_checked = True
            try:
                import redis
                client = redis.Redis.from_url(REDIS_URL, socket_connect_timeout=0.3, socket_timeout=0.5)
                if client.ping():
                    self._redis = client
            except Exception:
                self._redis = None
        return self._redis

    @property
    def supports_cross_process_cancellation(self) -> bool:
        return (
            self._external_check is not None
            or self._db is not None
            or self._get_redis() is not None
        )

    def request_cancel(self, scan_job_id: str, reason: str = "cancelled_by_request") -> bool:
        """
        Signal cancellation across local process + Docker runner + Redis (when reachable).
        Returns True if a distributed signal (Redis/DB) succeeded, False if local-only.
        """
        with self._lock:
            self._local_cancelled.add(scan_job_id)
            self._reasons[scan_job_id] = reason
        mark_scan_cancelled(scan_job_id)

        distributed_ok = False
        rc = self._get_redis()
        if rc is not None:
            try:
                rc.set(f"{CANCEL_REDIS_KEY_PREFIX}{scan_job_id}", reason, ex=86400)
                distributed_ok = True
            except Exception as exc:
                logger.warning("Redis cancellation signal failed for %s: %s", scan_job_id, exc)
        return distributed_ok

    def is_cancelled(self, scan_job_id: str) -> Tuple[bool, Optional[str]]:
        with self._lock:
            if scan_job_id in self._local_cancelled:
                return True, self._reasons.get(scan_job_id, "local_cancellation_requested")

        if self._external_check is not None:
            try:
                if self._external_check(scan_job_id):
                    return True, "external_cancellation_signal"
            except Exception as exc:
                if is_lifecycle_abort_exception(exc):
                    raise

        if self._db is not None:
            try:
                row = self._db.execute(
                    select(ScanSessions.status).where(ScanSessions.scan_id == scan_job_id)
                ).scalar_one_or_none()
                if row and str(row).lower() in ("stopped", "cancelled"):
                    return True, f"db_scan_session_status:{row}"
            except Exception as exc:
                if is_lifecycle_abort_exception(exc):
                    raise

        rc = self._get_redis()
        if rc is not None:
            try:
                val = rc.get(f"{CANCEL_REDIS_KEY_PREFIX}{scan_job_id}")
                if val is not None:
                    decoded = val.decode("utf-8", errors="replace") if isinstance(val, bytes) else str(val)
                    return True, decoded or "redis_cancellation_signal"
            except Exception as exc:
                if is_lifecycle_abort_exception(exc):
                    raise

        if is_scan_cancelled(scan_job_id):
            return True, "runner_in_process_cancelled"

        return False, None

    def check_lifecycle_abort(
        self,
        scan_job_id: str,
        lease_manager: Optional[Any] = None,
    ) -> Tuple[Optional[str], Optional[str]]:
        """
        Evaluates user cancellation, lease ownership loss, and stall state distinctly
        without ever conflating stall/ownership_lost with user cancellation.
        """
        lm = lease_manager or get_active_lease_manager(scan_job_id)
        if lm is not None:
            if lm.lease.ownership_lost or not lm.has_ownership():
                return "ownership_lost", lm.lease.loss_reason or "ownership_lost"
            abort_kind, abort_reason = lm.get_abort_state()
            if abort_kind == "stalled":
                return "stalled", abort_reason or "stalled"
        canc, c_reason = self.is_cancelled(scan_job_id)
        if canc:
            return "cancelled", c_reason or "cancelled"
        return None, None


# ---------------------------------------------------------------------------
# Hardened Container Backend Abstraction (Section 9)
# ---------------------------------------------------------------------------

@dataclass
class ContainerRunRequest:
    batch_id: str
    scan_job_id: str
    docker_image: str
    docker_command: List[str]
    volume_mounts: List[Tuple[str, str, str]]
    input_dir: str
    output_dir: str
    timeout_seconds: int
    idle_timeout_seconds: Optional[int]
    container_name: str
    requires_headless: bool
    network_mode: str
    egress_isolation_mode: str = "unrestricted_bridge"
    egress_verification_proof: Optional[str] = None
    required_protocols: Tuple[str, ...] = ()
    execution_attempt_id: Optional[str] = None


@dataclass
class ContainerRunResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False
    duration_seconds: float = 0.0
    error_message: Optional[str] = None
    container_id: Optional[str] = None
    oom_killed: Optional[bool] = None
    ownership_lost: bool = False
    termination_reason: Optional[str] = None
    cleanup_status: Optional[str] = None
    container_termination: Optional[Dict[str, Any]] = None
    operational_error: Optional[Dict[str, Any]] = None


class ContainerExecutionBackend(Protocol):
    """Protocol allowing real hardened Docker execution or deterministic lab mock backends."""

    def execute_batch(
        self,
        request: ContainerRunRequest,
        cancellation: SharedCancellationCoordinator,
    ) -> ContainerRunResult:
        ...


class HardenedDockerBackend:
    """
    Executes a single Nuclei batch container inside an ephemeral, least-privilege Docker
    container (`--rm --init --cap-drop=ALL --security-opt no-new-privileges:true`,
    seccomp, read-only rootfs, non-root user 65534:65534), monitoring active cancellation,
    hard timeout, and real I/O idle watchdog.

    Fail-closed egress guarantee: rejects `--network host`, default/unisolated
    `bridge` / `default` / `nat`, AND any custom Docker network unless verified against
    Docker daemon (`Internal=True`) AND paired with a cryptographically/session-bound
    `EgressVerificationResult` proof from `EgressIsolationVerifier`.
    """

    def __init__(self, egress_verifier: Optional[EgressIsolationVerifier] = None) -> None:
        self._egress_verifier = egress_verifier or EgressIsolationVerifier()

    def execute_batch(
        self,
        request: ContainerRunRequest,
        cancellation: SharedCancellationCoordinator,
    ) -> ContainerRunResult:
        net_low = (request.network_mode or "").strip().lower()
        if net_low == "host":
            raise ExecutionSecurityError("Host networking mode (--network host) is strictly forbidden.")
        if (
            not net_low
            or net_low in _UNISOLATED_DOCKER_NETWORKS
            or (net_low != "none" and request.egress_isolation_mode == "unrestricted_bridge")
        ):
            raise ExecutionSecurityError(
                f"Live container execution blocked: network_mode={request.network_mode!r} lacks egress isolation "
                "(only closed '--network none' loopback labs or a verified multi-protocol internal egress network are allowed)."
            )

        # Verify --network inside docker_command itself cannot diverge from declared network_mode
        cmd_net = _extract_flag_value(request.docker_command, "--network")
        if cmd_net is not None and cmd_net.strip().lower() != net_low:
            raise ExecutionSecurityError(
                f"Container CLI --network flag ({cmd_net!r}) mismatches request.network_mode ({request.network_mode!r})."
            )

        if net_low != "none":
            net_orig = request.network_mode.strip()
            if not self._egress_verifier.verify_proof(
                request.egress_verification_proof, net_orig, request.required_protocols
            ):
                raise ExecutionSecurityError(
                    f"Live container execution blocked: custom network {net_orig!r} lacks verified "
                    "multi-protocol egress controller proof (network name alone is not isolation proof)."
                )
            if self._egress_verifier._docker_inspector is not None:
                net_info = self._egress_verifier._docker_inspector(net_orig)
                insp_err = None if net_info is not None else "docker_network_not_found"
            else:
                net_info, insp_err = EgressIsolationVerifier.inspect_docker_network_live(net_orig)
            if insp_err or not isinstance(net_info, dict) or net_info.get("Internal") is not True:
                raise ExecutionSecurityError(
                    f"Live container execution blocked: Docker network {net_orig!r} failed live daemon "
                    f"Internal=True verification ({insp_err or 'Internal!=True'})."
                )
        forced_setting = os.getenv("YEMENSCAN_USE_DOCKER", "").strip().lower()
        if forced_setting in ("0", "false", "no", "off"):
            docker_ok = False
        elif is_docker_available():
            docker_ok = True
        else:
            try:
                chk = subprocess.run(
                    [get_docker_cmd(), "version", "--format", "{{.Server.Version}}"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=8.0,
                )
                docker_ok = (chk.returncode == 0)
            except Exception:
                docker_ok = False
        if not docker_ok:
            dep_err = classify_operational_error(
                dependency_missing=True,
                error_message="Docker daemon unavailable or inaccessible.",
            )
            return ContainerRunResult(
                returncode=125,
                stdout="",
                stderr="",
                error_message="Docker daemon unavailable or inaccessible.",
                termination_reason="runtime_dependency_missing",
                cleanup_status="not_created",
                operational_error=dep_err.to_dict(),
            )

        cancelled, c_reason = cancellation.is_cancelled(request.scan_job_id)
        if cancelled:
            can_err = classify_operational_error(cancelled=True, error_message=c_reason or "cancelled")
            return ContainerRunResult(
                returncode=130,
                stdout="",
                stderr="",
                cancelled=True,
                error_message=c_reason or "cancelled",
                termination_reason="user_cancellation",
                cleanup_status="not_created",
                operational_error=can_err.to_dict(),
            )

        lm = get_active_lease_manager(request.scan_job_id)
        if lm is not None:
            lm.assert_healthy()

        dcmd = get_docker_cmd()
        tool_prof = "nuclei_headless" if request.requires_headless else "nuclei"
        adm = GLOBAL_RESOURCE_MANAGER.admit_and_reserve(
            allocation_id=request.container_name,
            image=request.docker_image,
            volume_dir=request.output_dir,
            tool_profile=tool_prof,
            scan_id=request.scan_job_id,
            docker_cmd=dcmd,
        )
        if not adm.admitted:
            err_msg = f"Insufficient runtime resources for nuclei_batch: {adm.reason}"
            return ContainerRunResult(
                returncode=125,
                stdout="",
                stderr="",
                error_message=err_msg,
                termination_reason="resource_exhaustion",
                cleanup_status="not_created",
                operational_error=(adm.operational_error.to_dict() if adm.operational_error else None),
            )

        start_ts = time.monotonic()
        started_at_iso = datetime.now(timezone.utc).isoformat()
        proc: Optional[subprocess.Popen] = None
        stdout_chunks: List[str] = []
        stderr_chunks: List[str] = []
        last_activity = [start_ts]
        last_progress = [start_ts]
        last_requests = [0]
        last_matched = [0]
        last_percent = [-1]
        last_norm_line = [""]
        repeat_count = [0]
        error_spam_active = [False]
        act_lock = threading.Lock()
        finalized = False

        def _drain(stream, sink: List[str]) -> None:
            if stream is None:
                return
            try:
                for line in iter(stream.readline, ""):
                    sink.append(line)
                    now_l = time.monotonic()
                    s_line = line.strip()
                    handled_stats = False
                    if s_line.startswith("{") and s_line.endswith("}"):
                        try:
                            obj = json.loads(s_line)
                            if isinstance(obj, dict) and ("requests" in obj or "matched" in obj or "percent" in obj):
                                handled_stats = True
                                req_n = int(float(obj.get("requests") or 0))
                                mat_n = int(float(obj.get("matched") or 0))
                                pct_n = int(float(obj.get("percent") or -1))
                                advanced = False
                                with act_lock:
                                    last_activity[0] = now_l
                                    if req_n > last_requests[0] or mat_n > last_matched[0] or pct_n > last_percent[0]:
                                        last_requests[0] = max(last_requests[0], req_n)
                                        last_matched[0] = max(last_matched[0], mat_n)
                                        last_percent[0] = max(last_percent[0], pct_n)
                                        last_progress[0] = now_l
                                        error_spam_active[0] = False
                                        repeat_count[0] = 0
                                        advanced = True
                                if lm is not None:
                                    if advanced:
                                        lm.record_progress(
                                            stage="phase3_vulnerabilities",
                                            tool="nuclei",
                                            work_done=req_n,
                                            state="progressing",
                                        )
                                    else:
                                        lm.record_liveness(state="running_silent")
                        except Exception:
                            handled_stats = False
                    if not handled_stats:
                        norm = _normalize_output_line_pattern(line)
                        is_spam = False
                        meaningful_line = False
                        with act_lock:
                            last_activity[0] = now_l
                            if norm:
                                if norm == last_norm_line[0]:
                                    repeat_count[0] += 1
                                else:
                                    last_norm_line[0] = norm
                                    repeat_count[0] = 1
                                if repeat_count[0] >= 5 and (_looks_like_error_or_warning(line) or repeat_count[0] >= 12):
                                    is_spam = True
                                    error_spam_active[0] = True
                                else:
                                    error_spam_active[0] = False
                                    last_progress[0] = now_l
                                    meaningful_line = True
                        if lm is not None:
                            if is_spam:
                                lm.record_error_noise()
                            elif meaningful_line:
                                lm.record_activity(is_meaningful_progress=True)
            except Exception:
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        def _stop_host_proc() -> None:
            if proc is not None:
                try:
                    proc.kill()
                except Exception:
                    pass

        try:
            if lm is not None:
                lm.assert_healthy()
            proc = subprocess.Popen(
                request.docker_command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            with RUNNER_LOCK:
                _ACTIVE_PROCS.setdefault(request.scan_job_id, set()).add(proc)
                _ACTIVE_CONTAINERS.setdefault(request.scan_job_id, set()).add(request.container_name)
                if request.execution_attempt_id:
                    _ACTIVE_ATTEMPT_PROCS.setdefault((request.scan_job_id, request.execution_attempt_id), set()).add(proc)

            t_out = threading.Thread(target=_drain, args=(proc.stdout, stdout_chunks), daemon=True)
            t_err = threading.Thread(target=_drain, args=(proc.stderr, stderr_chunks), daemon=True)
            t_out.start()
            t_err.start()

            prev_snap = _snapshot_dir_activity(request.output_dir)
            last_disk_check = start_ts

            while proc.poll() is None:
                c_hit, c_msg = cancellation.is_cancelled(request.scan_job_id)
                if c_hit:
                    _stop_host_proc()
                    term_info, op_err = finalize_container_termination(
                        container_name=request.container_name,
                        tool_name="nuclei_batch",
                        scan_id=request.scan_job_id,
                        attempt_id=request.execution_attempt_id,
                        expected_role="nuclei_batch",
                        proc_returncode=130,
                        cancelled=True,
                        started_at_iso=started_at_iso,
                        finished_at_iso=datetime.now(timezone.utc).isoformat(),
                        elapsed_seconds=time.monotonic() - start_ts,
                        stderr="".join(stderr_chunks),
                        error_message=c_msg or "cancelled",
                        docker_cmd=dcmd,
                        kill_first=True,
                    )
                    finalized = True
                    t_out.join(timeout=1.0)
                    t_err.join(timeout=1.0)
                    return ContainerRunResult(
                        returncode=130,
                        stdout="".join(stdout_chunks),
                        stderr="".join(stderr_chunks),
                        cancelled=True,
                        duration_seconds=time.monotonic() - start_ts,
                        error_message=c_msg,
                        container_id=term_info.container_id,
                        oom_killed=term_info.oom_killed,
                        termination_reason=term_info.termination_reason,
                        cleanup_status=term_info.cleanup_status,
                        container_termination=term_info.to_dict(),
                        operational_error=(op_err.to_dict() if op_err else None),
                    )

                if lm is not None:
                    try:
                        lm.assert_healthy()
                    except (OwnershipLostError, ScanStalledError, ScanCancelledException) as lc_exc:
                        _stop_host_proc()
                        is_own = isinstance(lc_exc, OwnershipLostError)
                        is_stl = isinstance(lc_exc, ScanStalledError)
                        is_can = isinstance(lc_exc, ScanCancelledException)
                        term_info, op_err = finalize_container_termination(
                            container_name=request.container_name,
                            tool_name="nuclei_batch",
                            scan_id=request.scan_job_id,
                            attempt_id=request.execution_attempt_id,
                            expected_role="nuclei_batch",
                            proc_returncode=130 if is_can else None,
                            timed_out=is_stl,
                            cancelled=is_can,
                            ownership_lost=is_own,
                            started_at_iso=started_at_iso,
                            finished_at_iso=datetime.now(timezone.utc).isoformat(),
                            elapsed_seconds=time.monotonic() - start_ts,
                            stderr="".join(stderr_chunks),
                            error_message=str(lc_exc),
                            exception=lc_exc,
                            docker_cmd=dcmd,
                            kill_first=True,
                        )
                        finalized = True
                        t_out.join(timeout=1.0)
                        t_err.join(timeout=1.0)
                        if is_can:
                            return ContainerRunResult(
                                returncode=130,
                                stdout="".join(stdout_chunks),
                                stderr="".join(stderr_chunks),
                                cancelled=True,
                                duration_seconds=time.monotonic() - start_ts,
                                error_message=str(lc_exc),
                                container_id=term_info.container_id,
                                oom_killed=term_info.oom_killed,
                                termination_reason=term_info.termination_reason,
                                cleanup_status=term_info.cleanup_status,
                                container_termination=term_info.to_dict(),
                                operational_error=(op_err.to_dict() if op_err else None),
                            )
                        raise

                now = time.monotonic()
                if now - last_disk_check >= 3.0:
                    last_disk_check = now
                    cur_snap = _snapshot_dir_activity(request.output_dir)
                    if cur_snap[0] > prev_snap[0] or cur_snap[2] > prev_snap[2]:
                        prev_snap = cur_snap
                        with act_lock:
                            last_activity[0] = now
                            last_progress[0] = now
                            error_spam_active[0] = False
                            repeat_count[0] = 0
                        if lm is not None:
                            lm.record_activity(is_meaningful_progress=True)
                    else:
                        with act_lock:
                            spam_on = error_spam_active[0]
                        if not spam_on and lm is not None:
                            lm.record_liveness(state="running_silent")

                if request.timeout_seconds > 0 and (now - start_ts) >= request.timeout_seconds:
                    _stop_host_proc()
                    to_msg = f"Batch hard timeout exceeded ({request.timeout_seconds}s)"
                    term_info, op_err = finalize_container_termination(
                        container_name=request.container_name,
                        tool_name="nuclei_batch",
                        scan_id=request.scan_job_id,
                        attempt_id=request.execution_attempt_id,
                        expected_role="nuclei_batch",
                        proc_returncode=124,
                        timed_out=True,
                        started_at_iso=started_at_iso,
                        finished_at_iso=datetime.now(timezone.utc).isoformat(),
                        elapsed_seconds=now - start_ts,
                        stderr="".join(stderr_chunks),
                        error_message=to_msg,
                        docker_cmd=dcmd,
                        kill_first=True,
                    )
                    finalized = True
                    t_out.join(timeout=1.0)
                    t_err.join(timeout=1.0)
                    return ContainerRunResult(
                        returncode=124,
                        stdout="".join(stdout_chunks),
                        stderr="".join(stderr_chunks),
                        timed_out=True,
                        duration_seconds=now - start_ts,
                        error_message=to_msg,
                        container_id=term_info.container_id,
                        oom_killed=term_info.oom_killed,
                        termination_reason=term_info.termination_reason,
                        cleanup_status=term_info.cleanup_status,
                        container_termination=term_info.to_dict(),
                        operational_error=(op_err.to_dict() if op_err else None),
                    )

                if request.idle_timeout_seconds and request.idle_timeout_seconds > 0:
                    with act_lock:
                        idle_elapsed = now - last_activity[0]
                    if idle_elapsed >= request.idle_timeout_seconds:
                        _stop_host_proc()
                        idle_msg = f"Batch idle watchdog exceeded ({request.idle_timeout_seconds}s)"
                        term_info, op_err = finalize_container_termination(
                            container_name=request.container_name,
                            tool_name="nuclei_batch",
                            scan_id=request.scan_job_id,
                            attempt_id=request.execution_attempt_id,
                            expected_role="nuclei_batch",
                            proc_returncode=124,
                            timed_out=True,
                            started_at_iso=started_at_iso,
                            finished_at_iso=datetime.now(timezone.utc).isoformat(),
                            elapsed_seconds=now - start_ts,
                            stderr="".join(stderr_chunks),
                            error_message=idle_msg,
                            docker_cmd=dcmd,
                            kill_first=True,
                        )
                        finalized = True
                        t_out.join(timeout=1.0)
                        t_err.join(timeout=1.0)
                        return ContainerRunResult(
                            returncode=124,
                            stdout="".join(stdout_chunks),
                            stderr="".join(stderr_chunks),
                            timed_out=True,
                            duration_seconds=now - start_ts,
                            error_message=idle_msg,
                            container_id=term_info.container_id,
                            oom_killed=term_info.oom_killed,
                            termination_reason=term_info.termination_reason,
                            cleanup_status=term_info.cleanup_status,
                            container_termination=term_info.to_dict(),
                            operational_error=(op_err.to_dict() if op_err else None),
                        )

                time.sleep(0.05 if (now - start_ts) < 2.0 else 0.3)

            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            elapsed = time.monotonic() - start_ts
            rc = int(proc.returncode if proc.returncode is not None else 1)
            raw_stderr = "".join(stderr_chunks)
            raw_stdout = "".join(stdout_chunks)
            err_txt = None
            if rc != 0:
                raw_err = (raw_stderr or raw_stdout).strip()
                err_txt = f"Container exited with status {rc}: {raw_err[:400]}"
            term_info, op_err = finalize_container_termination(
                container_name=request.container_name,
                tool_name="nuclei_batch",
                scan_id=request.scan_job_id,
                attempt_id=request.execution_attempt_id,
                expected_role="nuclei_batch",
                proc_returncode=rc,
                timed_out=False,
                started_at_iso=started_at_iso,
                finished_at_iso=datetime.now(timezone.utc).isoformat(),
                elapsed_seconds=elapsed,
                stderr=raw_stderr,
                error_message=err_txt,
                docker_cmd=dcmd,
                kill_first=False,
            )
            finalized = True
            return ContainerRunResult(
                returncode=rc,
                stdout=raw_stdout,
                stderr=raw_stderr,
                duration_seconds=elapsed,
                error_message=err_txt,
                container_id=term_info.container_id,
                oom_killed=term_info.oom_killed,
                termination_reason=term_info.termination_reason,
                cleanup_status=term_info.cleanup_status,
                container_termination=term_info.to_dict(),
                operational_error=(op_err.to_dict() if op_err else None),
            )
        except Exception as exc:
            _stop_host_proc()
            if is_lifecycle_abort_exception(exc):
                is_own = isinstance(exc, OwnershipLostError)
                is_stl = isinstance(exc, ScanStalledError) or is_soft_time_limit_exception(exc)
                is_can = isinstance(exc, ScanCancelledException)
                finalize_container_termination(
                    container_name=request.container_name,
                    tool_name="nuclei_batch",
                    scan_id=request.scan_job_id,
                    attempt_id=request.execution_attempt_id,
                    expected_role="nuclei_batch",
                    proc_returncode=130 if is_can else None,
                    timed_out=is_stl,
                    cancelled=is_can,
                    ownership_lost=is_own,
                    started_at_iso=started_at_iso,
                    finished_at_iso=datetime.now(timezone.utc).isoformat(),
                    elapsed_seconds=time.monotonic() - start_ts,
                    stderr="".join(stderr_chunks),
                    error_message=str(exc),
                    exception=exc,
                    docker_cmd=dcmd,
                    kill_first=True,
                )
                finalized = True
                raise
            term_info, op_err = finalize_container_termination(
                container_name=request.container_name,
                tool_name="nuclei_batch",
                scan_id=request.scan_job_id,
                attempt_id=request.execution_attempt_id,
                expected_role="nuclei_batch",
                proc_returncode=1,
                started_at_iso=started_at_iso,
                finished_at_iso=datetime.now(timezone.utc).isoformat(),
                elapsed_seconds=time.monotonic() - start_ts,
                stderr="".join(stderr_chunks),
                error_message=f"Docker invocation exception: {exc}",
                exception=exc,
                docker_cmd=dcmd,
                kill_first=True,
            )
            finalized = True
            return ContainerRunResult(
                returncode=1,
                stdout="".join(stdout_chunks),
                stderr="".join(stderr_chunks),
                duration_seconds=time.monotonic() - start_ts,
                error_message=f"Docker invocation exception: {exc}",
                container_id=term_info.container_id,
                oom_killed=term_info.oom_killed,
                termination_reason=term_info.termination_reason,
                cleanup_status=term_info.cleanup_status,
                container_termination=term_info.to_dict(),
                operational_error=(op_err.to_dict() if op_err else None),
            )
        finally:
            if not finalized:
                try:
                    remove_container_safely(
                        request.container_name,
                        dcmd,
                        expected_scan_id=request.scan_job_id,
                        expected_attempt_id=request.execution_attempt_id,
                        expected_role="nuclei_batch",
                    )
                except Exception:
                    pass
            GLOBAL_RESOURCE_MANAGER.release(request.container_name)
            if proc is not None:
                with RUNNER_LOCK:
                    _ACTIVE_PROCS.get(request.scan_job_id, set()).discard(proc)
                    if request.execution_attempt_id:
                        key_a = (request.scan_job_id, request.execution_attempt_id)
                        _ACTIVE_ATTEMPT_PROCS.get(key_a, set()).discard(proc)
                        if key_a in _ACTIVE_ATTEMPT_PROCS and not _ACTIVE_ATTEMPT_PROCS[key_a]:
                            _ACTIVE_ATTEMPT_PROCS.pop(key_a, None)
                    _ACTIVE_CONTAINERS.get(request.scan_job_id, set()).discard(request.container_name)


# ---------------------------------------------------------------------------
# Runtime Preparation & Cleanup (Sections 9, 10, 12)
# ---------------------------------------------------------------------------

class RuntimeEnvironmentManager:
    """
    Prepares isolated per-batch directories (`in_dir` `:ro` and `out_dir` `:rw`),
    resolves `protected_input_ref` credentials JIT without leaving redacted
    placeholders or persistent secret files, mounts ephemeral AuthVars `-config`,
    builds hardened container commands, and shreds/cleans temp artifacts.
    """

    def __init__(self, headless_config: Optional[HeadlessEnvironmentConfig] = None) -> None:
        self._hl_cfg = headless_config or HeadlessEnvironmentConfig()

    @staticmethod
    def _resolve_target_inputs_for_batch(
        batch: ExecutionBatchSpec,
        context: ExecutionContext,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Resolve protected DAST references at runtime; any entry whose `protected_input_ref`
        cannot be resolved (missing store / expired / cross-process unavailable) is
        strictly withheld into `runtime_blocked` (NEVER run with REDACTED values).
        """
        runnable: List[Dict[str, Any]] = []
        blocked: List[Dict[str, Any]] = []
        trusted_scopes = [str(s).strip().lower() for s in context.authorized_scopes if str(s).strip()]

        for ti in batch.target_inputs:
            ref_id = ti.get("protected_input_ref")
            if not ref_id:
                ti_url = str(ti.get("url") or ti.get("input") or "")
                if "***REDACTED***" in ti_url:
                    blocked.append({
                        "input_key": ti.get("input_key"),
                        "display_url": ti_url,
                        "reason": "redacted_input_without_protected_ref",
                    })
                    continue
                runnable.append(ti)
                continue

            store = context.protected_input_store
            resolved = store.resolve(str(ref_id)) if store is not None else None
            if not resolved or not resolved.get("url"):
                blocked.append({
                    "input_key": ti.get("input_key"),
                    "display_url": str(ti.get("url") or ti.get("input") or ""),
                    "protected_input_ref": ref_id,
                    "reason": "protected_input_ref_unavailable_or_expired",
                })
                continue

            # Re-verify resolved target destination cleanly before writing batch input
            r_url = str(resolved["url"])
            r_host = _extract_host(r_url)
            if not r_host or not _host_matches_scope(r_host, trusted_scopes):
                blocked.append({
                    "input_key": ti.get("input_key"),
                    "display_url": _detect_and_redact_sensitive_url(r_url)[0],
                    "reason": "resolved_protected_input_outside_scope",
                })
                continue
            ok_s, s_msg = _verify_execution_host(r_host, context)
            if not ok_s:
                blocked.append({
                    "input_key": ti.get("input_key"),
                    "display_url": _detect_and_redact_sensitive_url(r_url)[0],
                    "reason": f"resolved_protected_input_ssrf_blocked:{s_msg}",
                })
                continue

            headers = json.loads(resolved.get("headers_json") or "{}")
            cookies = json.loads(resolved.get("cookies_json") or "{}")
            body = str(resolved.get("body") or "")
            sp = urlsplit(r_url)
            scheme = (sp.scheme or "https").lower()
            port = sp.port or (443 if scheme == "https" else 80)
            from urllib.parse import parse_qs
            qp = parse_qs(sp.query, keep_blank_values=True)

            rec = DastInputRecord(
                url=r_url,
                method=str(resolved.get("method") or ti.get("method") or "GET").upper(),
                scheme=scheme,
                host=r_host,
                port=port,
                path=sp.path or "/",
                has_non_root_path=(sp.path or "/") not in ("", "/"),
                query_params=qp,
                has_query_params=bool(sp.query),
                headers=headers if isinstance(headers, dict) else {},
                has_custom_headers=bool(headers),
                body=body,
                has_body=bool(body),
                cookies=cookies if isinstance(cookies, dict) else {},
                has_cookies=bool(cookies),
                source=str(ti.get("source") or "protected_store"),
                in_scope=True,
            )
            hydrated = dict(ti)
            hydrated["url"] = r_url
            hydrated["input"] = r_url
            hydrated["jsonl_record"] = rec.to_nuclei_jsonl_obj()
            runnable.append(hydrated)

        return runnable, blocked

    @staticmethod
    def _write_batch_files(
        batch: ExecutionBatchSpec,
        runnable_inputs: Sequence[Dict[str, Any]],
        in_dir: str,
        trusted_snapshot_dir: str,
        verified_stat_map: Optional[Dict[str, Tuple[int, int]]] = None,
    ) -> Tuple[str, str, str]:
        """
        Write read-only template list (`tpls.txt`) and input file (`targets.txt` or
        `targets.jsonl`) inside `in_dir`. Returns `(container_tpl_list, container_targets, container_targets_flag)`.
        """
        tpl_file = os.path.join(in_dir, "tpls.txt")
        snap_real = os.path.realpath(trusted_snapshot_dir)
        with open(tpl_file, "w", encoding="utf-8", newline="\n") as tf:
            for tid in batch.template_ids:
                rel = batch.template_paths[tid].replace("\\", "/").lstrip("/")
                if (
                    not rel
                    or any(ch in rel for ch in ("\n", "\r", "\x00"))
                    or os.path.isabs(rel)
                    or ".." in rel.split("/")
                ):
                    raise ExecutionSecurityError(f"Control characters or unsafe template path rejected: {tid!r}")
                if verified_stat_map is None or rel not in verified_stat_map:
                    full_t = os.path.realpath(os.path.join(snap_real, rel))
                    if not full_t.startswith(snap_real + os.sep) or not os.path.isfile(full_t):
                        raise ExecutionSecurityError(f"Template path outside trusted snapshot boundary: {rel!r}")
                tf.write(f"{_CONTAINER_TEMPLATES_MOUNT}/{rel}\n")
        _prepare_container_input_path(tpl_file, is_dir=False)

        if batch.nuclei_input_mode == "jsonl":
            tgt_name = "targets.jsonl"
            tgt_path = os.path.join(in_dir, tgt_name)
            with open(tgt_path, "w", encoding="utf-8", newline="\n") as uf:
                for ti in runnable_inputs:
                    jrec = ti.get("jsonl_record")
                    if not isinstance(jrec, dict):
                        raise ExecutionConfigurationError(f"Missing jsonl_record for {batch.batch_id}")
                    uf.write(json.dumps(jrec, ensure_ascii=False) + "\n")
            _prepare_container_input_path(tgt_path, is_dir=False)
            return f"{_CONTAINER_INPUT_MOUNT}/tpls.txt", f"{_CONTAINER_INPUT_MOUNT}/{tgt_name}", "jsonl"

        tgt_name = "targets.txt"
        tgt_path = os.path.join(in_dir, tgt_name)
        with open(tgt_path, "w", encoding="utf-8", newline="\n") as uf:
            for ti in runnable_inputs:
                inp_val = str(ti["input"]).strip()
                if not inp_val or any(ch in inp_val for ch in ("\n", "\r", "\x00")):
                    raise ExecutionSecurityError(f"Invalid or control-character target input rejected in {batch.batch_id}")
                uf.write(f"{inp_val}\n")
        _prepare_container_input_path(tgt_path, is_dir=False)
        return f"{_CONTAINER_INPUT_MOUNT}/tpls.txt", f"{_CONTAINER_INPUT_MOUNT}/{tgt_name}", "list"

    def build_container_request(
        self,
        batch: ExecutionBatchSpec,
        context: ExecutionContext,
        policy: ExecutionBatchPolicy,
        trusted_snapshot_dir: str,
        in_dir: str,
        out_dir: str,
        runnable_inputs: Sequence[Dict[str, Any]],
        auth_cfg_container_path: Optional[str] = None,
        timeout_seconds_override: Optional[int] = None,
        egress_verification: Optional[EgressVerificationResult] = None,
        verified_stat_map: Optional[Dict[str, Tuple[int, int]]] = None,
    ) -> ContainerRunRequest:
        """Assemble a complete hardened `docker run` invocation for `batch`."""
        c_tpl_list, c_targets, _ = self._write_batch_files(
            batch=batch,
            runnable_inputs=runnable_inputs,
            in_dir=in_dir,
            trusted_snapshot_dir=trusted_snapshot_dir,
            verified_stat_map=verified_stat_map,
        )

        # Build explicit, bounded CLI flags
        nuclei_args: List[str] = []
        if not batch.requires_headless:
            nuclei_args.extend(["-no-stdin", "-duc", "-nc"])

        cli_protocols = sorted({
            "tcp" if str(p).strip().lower() == "network" else str(p).strip().lower()
            for p in (batch.protocols or [])
            if str(p).strip()
        })
        nuclei_args.extend([
            "-ud", _CONTAINER_TEMPLATES_MOUNT,
            "-l", c_targets,
            "-t", c_tpl_list,
            "-pt", ",".join(cli_protocols),
            "-etags", ",".join(sorted(OPERATIONAL_RESTRICTED_TAGS)),
            "-ni",
            "-iv", "4",
            "-irr",
            "-jsonl",
            "-o", f"{_CONTAINER_OUTPUT_MOUNT}/findings.jsonl",
            "-tlog", f"{_CONTAINER_OUTPUT_MOUNT}/trace.log",
            "-elog", f"{_CONTAINER_OUTPUT_MOUNT}/err.log",
            "-sj",
            "-si", "2",
            "-vv",
            "-dc",
        ])
        if policy.enforce_signed_templates:
            nuclei_args.append("-dut")
        if batch.is_dast:
            nuclei_args.append("-dast")
        if batch.nuclei_input_mode != "list":
            nuclei_args.extend(["-im", batch.nuclei_input_mode])

        all_loopback = all(
            _is_loopback_host(_extract_host(str(ti.get("input") or "")))
            for ti in runnable_inputs
        )
        # Restrict local/private RFC-1918 connections (`-lna`) strictly on public scans.
        # Omit `-lna` ONLY for loopback unit tests OR verified internal `local_lab` networks
        # backed by EgressIsolationVerifier + verified multi-protocol egress controller.
        is_verified_isolated_lab = (
            str(getattr(context, "authorization_mode", "public")).strip().lower() == "local_lab"
            and egress_verification is not None
            and egress_verification.verified
            and egress_verification.network_mode not in ("bridge", "host", "default", "nat", "none")
            and bool(egress_verification.docker_network_internal)
            and bool(egress_verification.controller_verified)
        )
        is_verified_isolated_external = (
            egress_verification is not None
            and egress_verification.verified
            and getattr(egress_verification, "controller_mode", "local_lab") == "external_scoped_egress"
            and egress_verification.network_mode not in ("bridge", "host", "default", "nat", "none")
            and bool(egress_verification.docker_network_internal)
            and bool(egress_verification.controller_verified)
        )
        if (
            not (context.allow_loopback_for_tests and all_loopback)
            and not is_verified_isolated_lab
            and not is_verified_isolated_external
        ):
            nuclei_args.append("-lna")

        # Bound max host errors proportionally (30..250) so transient single-template
        # timeouts inside 1000-template batches do not prematurely abort the remaining batch.
        bounded_mhe = max(30, min(250, int(batch.template_count or 30)))
        nuclei_args.extend(["-mhe", str(bounded_mhe)])

        if batch.requires_headless:
            nuclei_args.extend([
                "-rl", str(policy.rate_limit),
                "-headc", str(policy.headless_concurrency),
                "-hbs", str(policy.headless_bulk_size),
                "-page-timeout", str(max(20, min(60, policy.request_timeout_seconds * 4))),
            ])
        else:
            nuclei_args.extend([
                "-rl", str(policy.rate_limit),
                "-c", str(policy.concurrency),
                "-bs", str(policy.bulk_size),
                "-timeout", str(policy.request_timeout_seconds),
                "-retries", str(policy.retries_per_request),
            ])

        auth_flags = build_nuclei_auth_var_args(
            config_file_path=auth_cfg_container_path,
            auth_context=context.auth_vars_context,
        )
        nuclei_args.extend(auth_flags)

        # Defense-in-depth re-check of every generated CLI token BEFORE adding trusted egress proxy/resolver args
        for tok in nuclei_args:
            if tok.startswith("-") and tok.lower() in FORBIDDEN_ENGINE_CLI_FLAGS:
                raise ExecutionSecurityError(f"Generated forbidden CLI flag: {tok!r}")

        hl_proxy_server: Optional[str] = None
        if (
            egress_verification is not None
            and egress_verification.verified
            and getattr(egress_verification, "controller_mode", "local_lab") == "external_scoped_egress"
        ):
            batch_protos = {str(p).strip().lower() for p in (batch.protocols or [])}
            socks_ep = getattr(egress_verification, "socks5_proxy_endpoint", None)
            http_ep = getattr(egress_verification, "http_proxy_endpoint", None)
            dns_ep = getattr(egress_verification, "dns_resolver_endpoint", None)
            if batch_protos & {"network", "ssl", "javascript", "websocket", "whois"}:
                chosen_proxy = socks_ep or http_ep
            else:
                chosen_proxy = http_ep or socks_ep
            if chosen_proxy:
                nuclei_args.extend(["-p", chosen_proxy, "-pi"])
            if (batch_protos & {"dns", "ssl", "network", "javascript", "whois"}) and dns_ep:
                res_path = os.path.join(in_dir, "resolvers.txt")
                with open(res_path, "w", encoding="utf-8", newline="\n") as rf:
                    rf.write(f"{dns_ep}\n")
                _prepare_container_input_path(res_path, is_dir=False)
                nuclei_args.extend(["-r", f"{_CONTAINER_INPUT_MOUNT}/resolvers.txt"])
            if batch.requires_headless and http_ep:
                hl_proxy_server = http_ep

        container_name = f"ys_exec_{batch.batch_id}_{uuid.uuid4().hex[:6]}"
        if egress_verification is not None and egress_verification.verified:
            net_mode = egress_verification.network_mode
            egress_mode = egress_verification.egress_isolation_mode
            egress_proof = egress_verification.proof_token
        elif context.allow_loopback_for_tests and all_loopback:
            net_mode = "none"
            egress_mode = "network_none"
            egress_proof = None
        else:
            net_mode = "bridge"
            egress_mode = "unrestricted_bridge"
            egress_proof = None

        eff_timeout = (
            max(1, min(policy.batch_timeout_seconds, int(timeout_seconds_override)))
            if timeout_seconds_override is not None
            else policy.batch_timeout_seconds
        )

        mounts: List[Tuple[str, str, str]] = [
            (trusted_snapshot_dir, _CONTAINER_TEMPLATES_MOUNT, "ro"),
            (in_dir, _CONTAINER_INPUT_MOUNT, "ro"),
            (out_dir, _CONTAINER_OUTPUT_MOUNT, "rw"),
        ]

        act_ctx = get_active_execution_context()
        attempt_id = (
            str(act_ctx["attempt_id"])
            if act_ctx.get("attempt_id") and act_ctx.get("scan_id") == context.scan_job_id
            else None
        )
        batch_labels = {
            "yemenscan.managed": "true",
            "yemenscan.ephemeral": "true",
            "yemenscan.role": "nuclei_batch",
            "yemenscan.scan_id": context.scan_job_id,
        }
        if attempt_id:
            batch_labels["yemenscan.attempt_id"] = attempt_id

        cpu_env_name = "YEMENSCAN_TOOL_NUCLEI_HEADLESS_CPUS" if batch.requires_headless else "YEMENSCAN_TOOL_NUCLEI_CPUS"
        eff_batch_cpu = self._hl_cfg.cpu_limit
        raw_cpu_env = (os.getenv(cpu_env_name) or "").strip()
        if raw_cpu_env:
            try:
                parsed_cpu = float(raw_cpu_env)
            except ValueError as exc:
                raise ExecutionConfigurationError(
                    f"Invalid numeric CPU limit in {cpu_env_name}: {raw_cpu_env!r}"
                ) from exc
            if not (parsed_cpu > 0.0):
                raise ExecutionConfigurationError(f"Invalid positive CPU limit in {cpu_env_name}: {raw_cpu_env!r}")
            eff_batch_cpu = parsed_cpu

        dargs = build_hardened_docker_run_args(
            config=self._hl_cfg,
            volume_mounts=mounts,
            network_mode=net_mode,
            container_name=container_name,
            extra_labels=batch_labels,
            auto_remove=False,
            cpu_limit=eff_batch_cpu,
        )

        if batch.requires_headless:
            scopes_for_chr = list(context.authorized_scopes)
            cdp_script = build_cdp_container_entrypoint_script(
                nuclei_args=nuclei_args,
                config=self._hl_cfg,
                authorized_scopes=scopes_for_chr,
                proxy_server=hl_proxy_server,
            )
            docker_cmd = dargs + ["--entrypoint", "sh", NUCLEI_DOCKER_IMAGE, "-c", cdp_script]
        else:
            docker_cmd = dargs + [NUCLEI_DOCKER_IMAGE] + nuclei_args

        return ContainerRunRequest(
            batch_id=batch.batch_id,
            scan_job_id=context.scan_job_id,
            docker_image=NUCLEI_DOCKER_IMAGE,
            docker_command=docker_cmd,
            volume_mounts=mounts,
            input_dir=in_dir,
            output_dir=out_dir,
            timeout_seconds=eff_timeout,
            idle_timeout_seconds=min(policy.idle_timeout_seconds, eff_timeout) if policy.idle_timeout_seconds else None,
            container_name=container_name,
            requires_headless=batch.requires_headless,
            network_mode=net_mode,
            egress_isolation_mode=egress_mode,
            egress_verification_proof=egress_proof,
            required_protocols=tuple(sorted(str(p).lower() for p in batch.protocols)),
            execution_attempt_id=attempt_id,
        )


# ---------------------------------------------------------------------------
# Result Collection & Individual Execution Evidence (Section 14)
# ---------------------------------------------------------------------------

class ResultEvidenceCollector:
    """
    Parses findings, per-template trace evidence (`-tlog`), error logs (`-elog`),
    and aggregate JSONL stats (`-sj`) while enforcing:
      - Exact provenance (`matched_origin` within authorized targets/scopes)
      - Sensitive URL/secret redaction in all returned finding/trace summaries
      - Explicit non-fabrication rule: NEVER claims templates executed just
        because container exited 0; marks any template without individual trace or
        finding proof as `unverified`.
    """

    @staticmethod
    def _build_valid_origins_and_hosts(contract: NucleiExecutionContract) -> Tuple[Set[str], Set[str]]:
        origins: Set[str] = set()
        hosts: Set[str] = set()
        for grp in contract.planned_execution_groups:
            for ti in grp.target_inputs:
                for fk in ("input", "url", "domain", "address", "tls_endpoint", "endpoint"):
                    val = str(ti.get(fk) or "").strip()
                    if not val:
                        continue
                    h = _extract_host(val)
                    if h:
                        hosts.add(h)
                        origins.add(f"http://{h}")
                        origins.add(f"https://{h}")
                    orig = normalize_target_origin(val)
                    if orig:
                        origins.add(orig)
                    if ":" in val and "://" not in val:
                        origins.add(f"http://{val.lower()}")
                        origins.add(f"https://{val.lower()}")
                for nep in (ti.get("network_endpoints") or []):
                    nh = _extract_host(str(nep))
                    if nh:
                        hosts.add(nh)
                        origins.add(f"http://{nh}")
                        origins.add(f"https://{nh}")
                        origins.add(f"http://{str(nep).lower()}")
        return origins, hosts

    @staticmethod
    def _build_template_lookup(batch: ExecutionBatchSpec) -> Dict[str, str]:
        lookup: Dict[str, str] = {}
        prefix = f"{_CONTAINER_TEMPLATES_MOUNT}/"
        for tid in batch.template_ids:
            rp = batch.template_paths[tid].replace("\\", "/").lstrip("/")
            base = os.path.basename(rp)
            stem = os.path.splitext(base)[0]
            for key in (
                rp,
                f"{prefix}{rp}",
                f"{tid}.yaml",
                f"{tid}.yml",
                base,
                stem,
                tid,
                tid.lower(),
            ):
                if key and key not in lookup:
                    lookup[key] = tid
        return lookup

    @classmethod
    def _map_container_template_to_id(
        cls,
        tpl_path: str,
        batch: ExecutionBatchSpec,
        _lookup: Optional[Dict[str, str]] = None,
    ) -> Optional[str]:
        clean = (tpl_path or "").strip().replace("\\", "/")
        if not clean:
            return None
        lookup = _lookup if _lookup is not None else cls._build_template_lookup(batch)
        prefix = f"{_CONTAINER_TEMPLATES_MOUNT}/"
        rel = clean[len(prefix):] if clean.startswith(prefix) else clean.lstrip("/")
        base = os.path.basename(clean)
        stem = os.path.splitext(base)[0]
        for cand in (clean, rel, base, stem, clean.lower(), stem.lower()):
            hit = lookup.get(cand)
            if hit:
                return hit
        return None

    @staticmethod
    def _parse_stats_json_lines(stderr_text: str) -> Tuple[Optional[int], Optional[int]]:
        loaded_tpls: Optional[int] = None
        requests_cnt: Optional[int] = None
        for line in (stderr_text or "").splitlines():
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        t_raw = obj.get("templates")
                        r_raw = obj.get("requests")
                        if t_raw is not None and str(t_raw).isdigit():
                            loaded_tpls = int(t_raw)
                        if r_raw is not None and str(r_raw).isdigit():
                            requests_cnt = int(r_raw)
                except Exception:
                    pass
            m_ld = re.search(r"Templates loaded for current scan:\s*(\d+)", s)
            if m_ld:
                loaded_tpls = int(m_ld.group(1))
        return loaded_tpls, requests_cnt

    def collect_batch_evidence(
        self,
        batch: ExecutionBatchSpec,
        contract: NucleiExecutionContract,
        run_res: ContainerRunResult,
        out_dir: str,
        attempts: int,
        require_trace_evidence: bool = True,
        raw_preserve_dir: Optional[str] = None,
        retain_unredacted_raw: bool = False,
        encrypted_artifact_sink: Optional[EncryptedArtifactSink] = None,
    ) -> Tuple[BatchExecutionEvidence, List[Dict[str, Any]], Dict[str, int]]:
        valid_origins, _ = self._build_valid_origins_and_hosts(contract)
        trusted_scopes = [str(s).strip().lower() for s in contract.context.authorized_scopes if str(s).strip()]

        findings_path = os.path.join(out_dir, "findings.jsonl")
        trace_path = os.path.join(out_dir, "trace.log")
        err_path = os.path.join(out_dir, "err.log")

        # 1. Parse and scope-check valid JSONL findings via shared parser
        parsed_findings, parser_counts = parse_nuclei_json_output(
            findings_path,
            valid_target_origins=valid_origins or None,
        )
        verified_findings: List[Dict[str, Any]] = []
        matched_tids: Set[str] = set()
        for f_item in parsed_findings:
            m_url = str(f_item.get("matched_at") or f_item.get("url") or "")
            m_host = _extract_host(m_url)
            if not m_host or not _host_matches_scope(m_host, trusted_scopes):
                parser_counts["out_of_scope_count"] = parser_counts.get("out_of_scope_count", 0) + 1
                parser_counts["valid_count"] = max(0, parser_counts.get("valid_count", 0) - 1)
                continue
            tid = str(f_item.get("template_id") or "")
            if tid not in batch.template_paths:
                # Reject unexpected template IDs not belonging to this batch
                parser_counts["invalid_count"] = parser_counts.get("invalid_count", 0) + 1
                parser_counts["valid_count"] = max(0, parser_counts.get("valid_count", 0) - 1)
                continue

            # Redact sensitive query/userinfo/auth strings in returned normalized findings unconditionally
            sanitized = dict(f_item)
            if m_url:
                sanitized["matched_at"] = _detect_and_redact_sensitive_url(m_url)[0]
                sanitized["url"] = sanitized["matched_at"]
            auth_ctx = contract.context.auth_vars_context
            for txt_k in ("curl_command", "request", "response"):
                if isinstance(sanitized.get(txt_k), str):
                    sanitized[txt_k] = _sanitize_secret_patterns(sanitized[txt_k], auth_ctx=auth_ctx)
            if isinstance(sanitized.get("extracted_results"), list):
                sanitized["extracted_results"] = [
                    _sanitize_secret_patterns(str(x), auth_ctx=auth_ctx) for x in sanitized["extracted_results"]
                ]
            sanitized["scan_job_id"] = contract.scan_job_id
            sanitized["scan_mode"] = contract.scan_mode
            sanitized["batch_id"] = batch.batch_id
            sanitized["repository_version_id"] = contract.repository_version_id
            verified_findings.append(sanitized)
            matched_tids.add(tid)

        # 2. Parse individual `-tlog` execution traces
        trace_ok_tids: Set[str] = set()
        trace_hard_err_tids: Set[str] = set()
        trace_port_closed_tids: Set[str] = set()
        tpl_lookup = self._build_template_lookup(batch)
        if os.path.isfile(trace_path):
            with open(trace_path, "r", encoding="utf-8", errors="replace") as tf:
                for line in tf:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        t_obj = json.loads(s)
                    except Exception:
                        continue
                    if not isinstance(t_obj, dict):
                        continue
                    raw_tpl_ref = str(t_obj.get("template") or t_obj.get("template-id") or "")
                    mapped_tid = self._map_container_template_to_id(
                        raw_tpl_ref,
                        batch=batch,
                        _lookup=tpl_lookup,
                    )
                    if not mapped_tid:
                        continue
                    t_err = str(t_obj.get("error") or "none").strip().lower()
                    if t_err in ("", "none"):
                        trace_ok_tids.add(mapped_tid)
                    elif "port closed or filtered" in t_err:
                        trace_port_closed_tids.add(mapped_tid)
                    else:
                        trace_hard_err_tids.add(mapped_tid)

        # Findings constitute confirmed proof that a matched template executed cleanly.
        # Dual-path HTTP templates that succeeded on the open target port (`trace_ok_tids`)
        # and only hit `port closed or filtered` on an optional closed fallback port count as
        # `verified_executed`, whereas hard errors or 100%-port-closed templates stay errored.
        trace_err_only = (trace_hard_err_tids | (trace_port_closed_tids - trace_ok_tids)) - matched_tids
        verified_executed_tids = (trace_ok_tids - trace_err_only) | matched_tids

        # 3. Parse `-elog` / stderr error records & aggregate stats
        err_lines: List[str] = []
        if run_res.error_message:
            err_lines.append(
                _sanitize_error_for_caller(
                    run_res.error_message,
                    contract.context.session_dir,
                    auth_ctx=contract.context.auth_vars_context,
                )
            )
        if os.path.isfile(err_path) and os.path.getsize(err_path) > 0:
            with open(err_path, "r", encoding="utf-8", errors="replace") as ef:
                for ln in ef:
                    if ln.strip():
                        err_lines.append(
                            _sanitize_error_for_caller(
                                ln.strip(),
                                contract.context.session_dir,
                                auth_ctx=contract.context.auth_vars_context,
                            )
                        )

        loaded_agg, reqs_agg = self._parse_stats_json_lines(run_res.stderr)

        submitted_set = set(batch.template_ids)
        unverified_tids = sorted(submitted_set - verified_executed_tids - trace_err_only)

        if run_res.cancelled:
            b_status = BatchExecutionStatus.CANCELLED
        elif run_res.timed_out:
            b_status = BatchExecutionStatus.TIMED_OUT
        elif run_res.returncode == 0:
            if require_trace_evidence and len(submitted_set) > 0 and len(unverified_tids) > 0 and len(verified_executed_tids) == 0:
                b_status = BatchExecutionStatus.FAILED
                if not err_lines:
                    err_lines.append("zero_verified_executed_templates_no_tlog_proof")
            else:
                b_status = BatchExecutionStatus.COMPLETED
        else:
            b_status = BatchExecutionStatus.FAILED

        # Explicitly separate Original Raw Artifacts (NEVER saved in plaintext unencrypted!)
        # from Redacted Derivative Artifacts (marked `is_redacted=True`, `.redacted.*` suffix, owner-only ACL).
        redacted_artifacts: Dict[str, str] = {}
        encrypted_raw_refs: Dict[str, str] = {}
        artifact_meta: Dict[str, Dict[str, Any]] = {}
        redacted_name_map = {
            "findings.jsonl": "findings.redacted.jsonl",
            "trace.log": "trace.redacted.log",
            "err.log": "err.redacted.log",
        }

        if retain_unredacted_raw:
            if encrypted_artifact_sink is None:
                raise ExecutionSecurityError(
                    "unencrypted_raw_output_retention_prohibited: AES-256-GCM EncryptedArtifactSink required."
                )
            for fname in ("findings.jsonl", "trace.log", "err.log"):
                src = os.path.join(out_dir, fname)
                if os.path.isfile(src):
                    with open(src, "rb") as rbf:
                        raw_bytes = rbf.read()
                    enc_res = encrypted_artifact_sink.store_encrypted(
                        artifact_name=f"{batch.batch_id}/{fname}",
                        payload=raw_bytes,
                        metadata={
                            "scan_job_id": contract.scan_job_id,
                            "batch_id": batch.batch_id,
                            "artifact_class": "original_raw_encrypted",
                            "is_redacted": False,
                            "is_complete_unredacted_original": True,
                        },
                    )
                    ref_s = str((enc_res or {}).get("storage_ref") or f"enc://{batch.batch_id}/{fname}")
                    encrypted_raw_refs[fname] = ref_s
                    artifact_meta[fname] = {
                        "artifact_class": "original_raw_encrypted",
                        "is_redacted": False,
                        "is_complete_unredacted_original": True,
                        "encrypted": True,
                        "encryption_algorithm": getattr(encrypted_artifact_sink, "encryption_algorithm", "AES-256-GCM"),
                        "storage_ref": ref_s,
                    }

        if raw_preserve_dir:
            batch_art_dir = os.path.join(raw_preserve_dir, batch.batch_id)
            os.makedirs(batch_art_dir, exist_ok=True)
            _restrict_owner_only_acl(batch_art_dir, is_dir=True)
            for fname, red_fname in redacted_name_map.items():
                src = os.path.join(out_dir, fname)
                if os.path.isfile(src):
                    dst = os.path.join(batch_art_dir, red_fname)
                    with open(src, "r", encoding="utf-8", errors="replace") as rf:
                        raw_txt = rf.read()
                    red_txt = _sanitize_secret_patterns(raw_txt, auth_ctx=contract.context.auth_vars_context)
                    with open(dst, "w", encoding="utf-8", newline="\n") as wf:
                        wf.write(red_txt)
                    acl_mode = _restrict_owner_only_acl(dst, is_dir=False)
                    redacted_artifacts[red_fname] = dst
                    artifact_meta[red_fname] = {
                        "artifact_class": "redacted_derivative",
                        "derived_from": fname,
                        "is_redacted": True,
                        "is_complete_unredacted_original": False,
                        "encrypted": False,
                        "acl_mode": acl_mode,
                        "note": "Redacted forensic derivative only; NOT original unredacted raw output.",
                    }

        if encrypted_raw_refs and redacted_artifacts:
            art_class = "encrypted_raw_and_redacted_derivative"
        elif encrypted_raw_refs:
            art_class = "encrypted_original_raw"
        elif redacted_artifacts:
            art_class = "redacted_derivative_only"
        else:
            art_class = "ephemeral_only"

        evidence_complete = (not require_trace_evidence and b_status == BatchExecutionStatus.COMPLETED) or (
            len(unverified_tids) == 0 and len(submitted_set) > 0
        )

        ev = BatchExecutionEvidence(
            batch_id=batch.batch_id,
            parent_group_id=batch.parent_group_id,
            status=b_status,
            attempts=attempts,
            submitted_template_ids=list(batch.template_ids),
            submitted_target_count=batch.target_count,
            submitted_pairs_count=batch.planned_pairs_count,
            verified_executed_template_ids=sorted(verified_executed_tids),
            verified_errored_template_ids=sorted(trace_err_only),
            matched_template_ids=sorted(matched_tids),
            unverified_template_ids=unverified_tids,
            loaded_templates_reported=loaded_agg,
            requests_reported=reqs_agg,
            container_exit_code=run_res.returncode,
            duration_seconds=run_res.duration_seconds,
            finding_count=len(verified_findings),
            artifact_classification=art_class,
            redacted_artifact_paths=redacted_artifacts,
            raw_artifact_paths=encrypted_raw_refs,
            artifact_metadata=artifact_meta,
            errors=err_lines[:20],
            evidence_complete=evidence_complete,
            container_termination=run_res.container_termination,
            operational_error=run_res.operational_error,
        )
        return ev, verified_findings, parser_counts


# ---------------------------------------------------------------------------
# Main Shared Nuclei Execution Engine (Coordinator)
# ---------------------------------------------------------------------------

class NucleiExecutionEngine:
    """
    Shared Nuclei Execution Engine usable identically by Sequential Scanning
    and future Independent Scanning through `NucleiExecutionContract`.
    """

    def __init__(
        self,
        backend: Optional[ContainerExecutionBackend] = None,
        validator: Optional[ExecutionSecurityValidator] = None,
        headless_service: Optional[HeadlessReadinessService] = None,
        cancellation: Optional[SharedCancellationCoordinator] = None,
        egress_verifier: Optional[EgressIsolationVerifier] = None,
    ) -> None:
        self._hl_svc = headless_service or HeadlessReadinessService()
        self._validator = validator or ExecutionSecurityValidator(headless_service=self._hl_svc)
        self._egress_verifier = egress_verifier or EgressIsolationVerifier()
        self._backend: ContainerExecutionBackend = backend or HardenedDockerBackend(
            egress_verifier=self._egress_verifier
        )
        self._cancellation = cancellation or SharedCancellationCoordinator()
        self._runtime_mgr = RuntimeEnvironmentManager()
        self._evidence_collector = ResultEvidenceCollector()

    def execute(
        self,
        contract: NucleiExecutionContract,
        policy: Optional[ExecutionBatchPolicy] = None,
        db: Optional[Session] = None,
        verify_template_hashes: bool = True,
        verify_full_snapshot_tree: bool = False,
        verify_live_headless: bool = True,
        resume_checkpoints: bool = False,
    ) -> ExecutionRunResult:
        """
        Validate `contract`, partition execution groups into bounded batches,
        run isolated containers safely with retry/timeout/cancellation handling,
        collect individual trace evidence & normalized findings, and guarantee cleanup.
        """
        eff_policy = policy or ExecutionBatchPolicy()
        eff_policy.validate()
        run_started_mono = time.monotonic()
        run_started_iso = datetime.now(timezone.utc).isoformat()
        ctx = contract.context

        # Ensure cancellation coordinator knows about active DB session for cross-process status checks
        coordinator = self._cancellation
        if coordinator._db is None and db is not None:
            coordinator = SharedCancellationCoordinator(
                redis_client=coordinator._redis,
                db_session=db,
                external_check=coordinator._external_check,
                enable_redis=coordinator._enable_redis,
            )

        planned_pairs_total = sum(
            g.template_count * g.target_count for g in contract.planned_execution_groups
        )

        # 1. Fast pre-execution contract/scope/flag gate (defer heavy disk hashing until egress is verified)
        try:
            trusted_snapshot_dir, _ = self._validator.validate(
                contract=contract,
                db=db,
                verify_template_hashes=False,
                verify_full_snapshot_tree=False,
                verify_live_headless=False,
            )
        except (
            StagingExecutionBlockedError,
            ExecutionSecurityError,
            ExecutionConfigurationError,
            RepositoryUnavailableError,
            PlanIntegrityError,
            SequentialPlanningError,
            PermissionError,
        ) as exc:
            return ExecutionRunResult(
                scan_job_id=ctx.scan_job_id,
                scan_mode=ctx.scan_mode,
                owner_id=ctx.owner_id,
                repository_version_id=contract.repository_version_id,
                upstream_templates_version=contract.upstream_templates_version,
                nuclei_engine_version=contract.nuclei_engine_version,
                nuclei_image_digest=contract.nuclei_image_digest,
                status=ExecutionRunStatus.BLOCKED_PRE_EXECUTION,
                template_accounting=ExecutionTemplateAccounting(
                    eligible_templates_count=contract.eligible_templates_total,
                    planned_templates_count=len(contract.planned_templates),
                    blocked_templates_count=len(contract.blocked_templates) + len(contract.planned_templates),
                    submitted_templates_count=0,
                    verified_executed_templates_count=0,
                    verified_errored_templates_count=0,
                    unverified_execution_templates_count=0,
                    matched_templates_count=0,
                    detected_findings_count=0,
                    execution_evidence_complete=False,
                    evidence_notes=["pre_execution_validation_blocked"],
                ),
                planned_pairs_count=planned_pairs_total,
                submitted_pairs_count=0,
                finished_at=datetime.now(timezone.utc).isoformat(),
                duration_seconds=time.monotonic() - run_started_mono,
                cross_process_cancellation_supported=coordinator.supports_cross_process_cancellation,
                errors=[_sanitize_error_for_caller(str(exc), ctx.session_dir)],
                cleanup_completed=True,
            )
        except ExecutionCancelledError as c_exc:
            return ExecutionRunResult(
                scan_job_id=ctx.scan_job_id,
                scan_mode=ctx.scan_mode,
                owner_id=ctx.owner_id,
                repository_version_id=contract.repository_version_id,
                upstream_templates_version=contract.upstream_templates_version,
                nuclei_engine_version=contract.nuclei_engine_version,
                nuclei_image_digest=contract.nuclei_image_digest,
                status=ExecutionRunStatus.CANCELLED,
                template_accounting=ExecutionTemplateAccounting(
                    eligible_templates_count=contract.eligible_templates_total,
                    planned_templates_count=len(contract.planned_templates),
                    blocked_templates_count=len(contract.blocked_templates),
                    submitted_templates_count=0,
                    verified_executed_templates_count=0,
                    verified_errored_templates_count=0,
                    unverified_execution_templates_count=0,
                    matched_templates_count=0,
                    detected_findings_count=0,
                    execution_evidence_complete=False,
                    evidence_notes=["cancelled_before_execution"],
                ),
                planned_pairs_count=planned_pairs_total,
                submitted_pairs_count=0,
                finished_at=datetime.now(timezone.utc).isoformat(),
                duration_seconds=time.monotonic() - run_started_mono,
                cancelled=True,
                cancellation_reason=str(c_exc),
                cross_process_cancellation_supported=coordinator.supports_cross_process_cancellation,
                cleanup_completed=True,
            )

        # 2. Assess container runtime egress posture via EgressIsolationVerifier before ANY container starts
        all_loopback_contract = all(
            _is_loopback_host(_extract_host(str(ti.get("input") or "")))
            for grp in contract.planned_execution_groups
            for ti in grp.target_inputs
        )
        contract_protocols = sorted({
            str(p).strip().lower()
            for grp in contract.planned_execution_groups
            for p in (grp.protocols or [])
            if str(p).strip()
        })
        is_real_docker = isinstance(self._backend, HardenedDockerBackend)
        egress_res = self._egress_verifier.verify_posture(
            scan_job_id=ctx.scan_job_id,
            all_loopback_contract=all_loopback_contract,
            allow_loopback_for_tests=ctx.allow_loopback_for_tests,
            require_egress_isolation=eff_policy.require_egress_isolation,
            isolated_egress_network=eff_policy.isolated_egress_network,
            egress_controller=eff_policy.egress_controller,
            contract_protocols=contract_protocols,
            authorized_scopes=ctx.authorized_scopes,
            is_real_docker_backend=is_real_docker,
        )
        custom_net_requested = bool(eff_policy.isolated_egress_network or eff_policy.egress_controller)
        must_block_egress = (
            not egress_res.verified
            and (
                (is_real_docker and eff_policy.require_egress_isolation)
                or custom_net_requested
            )
        )
        if must_block_egress:
            return ExecutionRunResult(
                scan_job_id=ctx.scan_job_id,
                scan_mode=ctx.scan_mode,
                owner_id=ctx.owner_id,
                repository_version_id=contract.repository_version_id,
                upstream_templates_version=contract.upstream_templates_version,
                nuclei_engine_version=contract.nuclei_engine_version,
                nuclei_image_digest=contract.nuclei_image_digest,
                status=ExecutionRunStatus.BLOCKED_PRE_EXECUTION,
                template_accounting=ExecutionTemplateAccounting(
                    eligible_templates_count=contract.eligible_templates_total,
                    planned_templates_count=len(contract.planned_templates),
                    blocked_templates_count=len(contract.blocked_templates) + len(contract.planned_templates),
                    submitted_templates_count=0,
                    verified_executed_templates_count=0,
                    verified_errored_templates_count=0,
                    unverified_execution_templates_count=0,
                    matched_templates_count=0,
                    detected_findings_count=0,
                    execution_evidence_complete=False,
                    evidence_notes=[egress_res.reason],
                ),
                planned_pairs_count=planned_pairs_total,
                submitted_pairs_count=0,
                finished_at=datetime.now(timezone.utc).isoformat(),
                duration_seconds=time.monotonic() - run_started_mono,
                cross_process_cancellation_supported=coordinator.supports_cross_process_cancellation,
                egress_isolation_mode=egress_res.egress_isolation_mode,
                egress_isolation_enforced=False,
                egress_verification_detail=egress_res.reason,
                errors=[egress_res.reason],
                cleanup_completed=True,
            )

        if verify_template_hashes or verify_full_snapshot_tree or verify_live_headless:
            try:
                self._validator.verify_post_egress_integrity(
                    contract=contract,
                    trusted_snapshot_dir=trusted_snapshot_dir,
                    db=db,
                    verify_template_hashes=verify_template_hashes,
                    verify_full_snapshot_tree=verify_full_snapshot_tree,
                    verify_live_headless=verify_live_headless,
                )
            except (
                StagingExecutionBlockedError,
                ExecutionSecurityError,
                ExecutionConfigurationError,
                RepositoryUnavailableError,
                PlanIntegrityError,
                SequentialPlanningError,
                PermissionError,
            ) as exc:
                return ExecutionRunResult(
                    scan_job_id=ctx.scan_job_id,
                    scan_mode=ctx.scan_mode,
                    owner_id=ctx.owner_id,
                    repository_version_id=contract.repository_version_id,
                    upstream_templates_version=contract.upstream_templates_version,
                    nuclei_engine_version=contract.nuclei_engine_version,
                    nuclei_image_digest=contract.nuclei_image_digest,
                    status=ExecutionRunStatus.BLOCKED_PRE_EXECUTION,
                    template_accounting=ExecutionTemplateAccounting(
                        eligible_templates_count=contract.eligible_templates_total,
                        planned_templates_count=len(contract.planned_templates),
                        blocked_templates_count=len(contract.blocked_templates) + len(contract.planned_templates),
                        submitted_templates_count=0,
                        verified_executed_templates_count=0,
                        verified_errored_templates_count=0,
                        unverified_execution_templates_count=0,
                        matched_templates_count=0,
                        detected_findings_count=0,
                        execution_evidence_complete=False,
                        evidence_notes=["pre_execution_validation_blocked"],
                    ),
                    planned_pairs_count=planned_pairs_total,
                    submitted_pairs_count=0,
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    duration_seconds=time.monotonic() - run_started_mono,
                    cross_process_cancellation_supported=coordinator.supports_cross_process_cancellation,
                    errors=[_sanitize_error_for_caller(str(exc), ctx.session_dir)],
                    cleanup_completed=True,
                )

        exec_verified_stat_map = get_verified_snapshot_stat_map(
            contract.repository_version_id,
            contract.repository_snapshot_hash,
            trusted_snapshot_dir,
        )
        run_egress_mode = egress_res.egress_isolation_mode
        run_egress_enforced = egress_res.verified

        lm_exec = get_active_lease_manager(ctx.scan_job_id)

        def _abort_or_cancel_check() -> Tuple[bool, Optional[str]]:
            is_canc, c_msg = coordinator.is_cancelled(ctx.scan_job_id)
            if is_canc:
                return True, c_msg or "cancelled"
            if lm_exec is not None:
                try:
                    lm_exec.assert_healthy()
                except ScanCancelledException as ce:
                    return True, str(ce)
            return False, None

        # 3. Split validated groups cleanly into bounded batches (0 lost/duplicate pairs)
        canc_pre, _ = _abort_or_cancel_check()
        if not canc_pre:
            batches = BatchPlanner.plan_batches(contract.planned_execution_groups, eff_policy)
        else:
            batches = BatchPlanner.plan_batches(contract.planned_execution_groups, eff_policy)

        def _shred_dir_files(dpath: str) -> None:
            for root_p, _, files_p in os.walk(dpath):
                for fn in files_p:
                    _secure_delete_file(os.path.join(root_p, fn))

        all_findings: List[Dict[str, Any]] = []
        seen_finding_keys: Set[Tuple[str, str, str]] = set()
        total_parser_counts = {"raw_count": 0, "valid_count": 0, "invalid_count": 0, "duplicate_count": 0, "out_of_scope_count": 0}
        batch_evidences: List[BatchExecutionEvidence] = []
        all_runtime_blocked_inputs: List[Dict[str, Any]] = []
        run_errors: List[str] = []

        submitted_ids_all: Set[str] = set()
        verified_exec_ids_all: Set[str] = set()
        verified_err_ids_all: Set[str] = set()
        matched_ids_all: Set[str] = set()
        unverified_ids_all: Set[str] = set()
        runtime_blocked_tids: Set[str] = set()
        loaded_agg_total = 0
        submitted_pairs_total = 0
        cancelled_flag = False
        cancel_reason: Optional[str] = None
        budget_exhausted = False

        preserve_dir = eff_policy.effective_redacted_artifacts_dir
        if preserve_dir:
            os.makedirs(preserve_dir, exist_ok=True)
            _restrict_owner_only_acl(preserve_dir, is_dir=True)

        # 4. Execute batches sequentially with strict budget tracking, per-batch resume checkpoints, and guaranteed cleanup
        checkpoint_dir: Optional[str] = (
            os.path.join(ctx.session_dir, "nuclei_batch_checkpoints")
            if ctx.session_dir
            else None
        )
        resumed_batches_count = 0
        executed_batches_this_run = 0
        if checkpoint_dir:
            if not resume_checkpoints and os.path.isdir(checkpoint_dir):
                shutil.rmtree(checkpoint_dir, ignore_errors=True)
            os.makedirs(checkpoint_dir, exist_ok=True)

        def _update_checkpoint_index(completed_n: int) -> None:
            if not checkpoint_dir:
                return
            try:
                idx_payload = {
                    "repository_version_id": contract.repository_version_id,
                    "repository_snapshot_hash": contract.repository_snapshot_hash,
                    "total_batches": len(batches),
                    "completed_batches": completed_n,
                    "remaining_batches": max(0, len(batches) - completed_n),
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                }
                idx_tmp = os.path.join(checkpoint_dir, f"index_{uuid.uuid4().hex[:6]}.tmp")
                with open(idx_tmp, "w", encoding="utf-8") as _ixf:
                    json.dump(idx_payload, _ixf, ensure_ascii=False, indent=2)
                os.replace(idx_tmp, os.path.join(checkpoint_dir, "index.json"))
            except Exception:
                pass

        planned_map = {t.template_id: t for t in contract.planned_templates}
        auto_work_parent: Optional[str] = None
        created_auto_parent = False
        if eff_policy.work_base_dir:
            auto_work_parent = str(eff_policy.work_base_dir)
            os.makedirs(auto_work_parent, exist_ok=True)
        elif os.getenv("HOST_PROJECT_DIR", "").strip() and ctx.session_dir:
            base_norm = os.path.abspath(BASE_DIR).rstrip("/\\")
            sess_norm = os.path.abspath(ctx.session_dir)
            if sess_norm == base_norm or sess_norm.startswith(base_norm + os.sep):
                auto_work_parent = os.path.join(sess_norm, ".nuclei_exec_tmp")
                created_auto_parent = not os.path.exists(auto_work_parent)
                os.makedirs(auto_work_parent, exist_ok=True)
        work_root = tempfile.mkdtemp(prefix=f"ys_nuc_run_{uuid.uuid4().hex[:8]}_", dir=auto_work_parent)
        _restrict_owner_only_acl(work_root, is_dir=True)

        try:
            completed_cp_total = 0
            logged_resume_handoff = False
            for b_idx, batch in enumerate(batches):
                is_canc, c_msg = _abort_or_cancel_check()
                if is_canc:
                    cancelled_flag = True
                    cancel_reason = c_msg or "cancelled"
                    break

                batch_fp = _compute_batch_resume_fingerprint(batch, contract)
                cp_file = os.path.join(checkpoint_dir, f"batch_{batch_fp[:24]}.json") if checkpoint_dir else None

                # Task 3.5: Per-Batch Checkpointing / Resume
                if resume_checkpoints and cp_file and os.path.isfile(cp_file):
                    try:
                        with open(cp_file, "r", encoding="utf-8") as _cpf:
                            cp_obj = json.load(_cpf) or {}
                        cp_ev_raw = cp_obj.get("evidence") or {}
                        if (
                            cp_obj.get("batch_fingerprint") == batch_fp
                            and cp_obj.get("repository_version_id") == contract.repository_version_id
                            and cp_obj.get("repository_snapshot_hash") == contract.repository_snapshot_hash
                            and str(cp_ev_raw.get("status") or "") == BatchExecutionStatus.COMPLETED.value
                            and bool(cp_ev_raw.get("evidence_complete", False))
                        ):
                            ev_cp = BatchExecutionEvidence.from_checkpoint_dict(cp_ev_raw)
                            # Keep current batch_id for accurate manifest alignment
                            ev_cp.batch_id = batch.batch_id
                            ev_cp.parent_group_id = batch.parent_group_id
                            b_cp_findings = list(cp_obj.get("findings") or [])
                            b_cp_counts = dict(cp_obj.get("parser_counts") or {})
                            batch_evidences.append(ev_cp)
                            submitted_ids_all.update(ev_cp.submitted_template_ids or batch.template_ids)
                            submitted_pairs_total += int(ev_cp.submitted_pairs_count or 0)
                            verified_exec_ids_all.update(ev_cp.verified_executed_template_ids)
                            verified_err_ids_all.update(ev_cp.verified_errored_template_ids)
                            matched_ids_all.update(ev_cp.matched_template_ids)
                            unverified_ids_all.update(ev_cp.unverified_template_ids)
                            if ev_cp.loaded_templates_reported is not None:
                                loaded_agg_total += int(ev_cp.loaded_templates_reported)
                            if ev_cp.errors:
                                run_errors.extend(ev_cp.errors)
                            for ck, cv in b_cp_counts.items():
                                total_parser_counts[ck] = total_parser_counts.get(ck, 0) + int(cv)
                            for f_item in b_cp_findings:
                                fk = (
                                    str(f_item.get("template_id") or ""),
                                    str(f_item.get("matched_at") or ""),
                                    str(f_item.get("matcher_name") or ""),
                                )
                                if fk not in seen_finding_keys:
                                    seen_finding_keys.add(fk)
                                    all_findings.append(f_item)
                            resumed_batches_count += 1
                            completed_cp_total += 1
                            print(
                                f"[+] [Resume] Skipped Nuclei batch {b_idx + 1}/{len(batches)} "
                                f"({batch.batch_id}) - already verified ({len(b_cp_findings)} findings).",
                                flush=True,
                            )
                            if ctx.scan_mode == ScanMode.SEQUENTIAL.value:
                                try:
                                    batch_prog = 70 + int(((b_idx + 1) / max(1, len(batches))) * 23)
                                    update_status(
                                        ctx.scan_job_id,
                                        stage="phase3_vulnerabilities",
                                        tool="nuclei",
                                        progress=min(93, batch_prog),
                                        log_message=(
                                            f"[Resume] تم تخطي دفعة Nuclei {b_idx + 1}/{len(batches)} "
                                            f"— مكتملة وموثقة مسبقاً ({len(b_cp_findings)} نتيجة)."
                                        ),
                                    )
                                except Exception:
                                    pass
                            report_lifecycle_progress(
                                ctx.scan_job_id,
                                stage="phase3_vulnerabilities",
                                tool="nuclei",
                                work_done=len(verified_exec_ids_all),
                                work_total=len(contract.planned_templates),
                                state="progressing",
                            )
                            continue
                    except Exception:
                        # Any corrupted/unreadable checkpoint falls back to re-executing the batch cleanly
                        pass

                elapsed_total = time.monotonic() - run_started_mono
                if elapsed_total >= eff_policy.total_execution_timeout_seconds:
                    budget_exhausted = True
                    run_errors.append(
                        f"Total execution time budget exceeded ({eff_policy.total_execution_timeout_seconds}s) "
                        f"at batch {batch.batch_id}; remaining batches skipped without claiming execution."
                    )
                    batch_evidences.append(
                        BatchExecutionEvidence(
                            batch_id=batch.batch_id,
                            parent_group_id=batch.parent_group_id,
                            status=BatchExecutionStatus.SKIPPED_BUDGET_EXHAUSTED,
                            attempts=0,
                            submitted_template_ids=[],
                            submitted_target_count=0,
                            submitted_pairs_count=0,
                            errors=["total_execution_timeout_exceeded"],
                            evidence_complete=False,
                        )
                    )
                    continue

                # Resolve protected references cleanly JIT (never execute REDACTED values!)
                runnable_inputs, rt_blocked = self._runtime_mgr._resolve_target_inputs_for_batch(batch, ctx)
                all_runtime_blocked_inputs.extend(rt_blocked)
                if not runnable_inputs:
                    runtime_blocked_tids.update(batch.template_ids)
                    batch_evidences.append(
                        BatchExecutionEvidence(
                            batch_id=batch.batch_id,
                            parent_group_id=batch.parent_group_id,
                            status=BatchExecutionStatus.BLOCKED_READINESS,
                            attempts=0,
                            submitted_template_ids=[],
                            submitted_target_count=0,
                            submitted_pairs_count=0,
                            runtime_blocked_inputs=rt_blocked,
                            errors=["no_runnable_targets_after_protected_input_resolution"],
                            evidence_complete=False,
                        )
                    )
                    continue

                b_in_dir = tempfile.mkdtemp(prefix=f"in_{b_idx:03d}_", dir=work_root)
                b_out_dir = tempfile.mkdtemp(prefix=f"out_{b_idx:03d}_", dir=work_root)
                _prepare_container_input_path(b_in_dir, is_dir=True)
                _prepare_container_output_dir(b_out_dir)

                auth_needed = bool(
                    batch.requires_auth_context
                    or any(
                        (tid in planned_map and (planned_map[tid].requires_authentication or planned_map[tid].requires_variables))
                        for tid in batch.template_ids
                    )
                )
                use_auth_ctx = bool(
                    ctx.auth_vars_context is not None
                    and auth_needed
                    and (ctx.auth_vars_context.has_any_credentials or ctx.auth_vars_context.available_variable_names())
                )

                try:
                    if resumed_batches_count > 0 and not logged_resume_handoff:
                        logged_resume_handoff = True
                        _handoff_console_msg = (
                            f"[Resume] Restored {resumed_batches_count} completed batch(es) from checkpoints; "
                            f"resuming directly from batch {b_idx + 1}/{len(batches)}..."
                        )
                        _handoff_ui_msg = (
                            f"✅ [Resume] تم استرجاع {resumed_batches_count} دفعة مكتملة من نقاط الحفظ؛ "
                            f"استكمال التنفيذ مباشرةً من الدفعة {b_idx + 1}/{len(batches)}..."
                        )
                        print(f"[+] {_handoff_console_msg}", flush=True)
                        if batches and ctx.scan_mode == ScanMode.SEQUENTIAL.value:
                            try:
                                _handoff_prog = 70 + int((b_idx / max(1, len(batches))) * 23)
                                update_status(
                                    ctx.scan_job_id,
                                    stage="phase3_vulnerabilities",
                                    tool="nuclei",
                                    progress=min(93, _handoff_prog),
                                    log_message=_handoff_ui_msg,
                                )
                            except Exception:
                                pass
                    if batches and ctx.scan_mode == ScanMode.SEQUENTIAL.value:
                        try:
                            batch_prog = 70 + int((b_idx / max(1, len(batches))) * 23)
                            update_status(
                                ctx.scan_job_id,
                                stage="phase3_vulnerabilities",
                                tool="nuclei",
                                progress=min(93, batch_prog),
                                log_message=(
                                    f"جاري تنفيذ دفعة Nuclei {b_idx + 1}/{len(batches)} "
                                    f"({batch.template_count} قالبًا × {len(runnable_inputs)} هدفًا)..."
                                ),
                            )
                        except Exception:
                            pass
                    max_attempts = 1 + eff_policy.max_batch_retries
                    last_run_res: Optional[ContainerRunResult] = None
                    attempts_used = 0

                    for attempt in range(1, max_attempts + 1):
                        is_canc, c_msg = _abort_or_cancel_check()
                        if is_canc:
                            cancelled_flag = True
                            cancel_reason = c_msg or "cancelled"
                            break

                        elapsed_attempt = time.monotonic() - run_started_mono
                        rem_budget = eff_policy.total_execution_timeout_seconds - elapsed_attempt
                        if rem_budget <= 0:
                            budget_exhausted = True
                            break

                        if attempt > 1:
                            _shred_dir_files(b_out_dir)

                        attempts_used = attempt
                        batch_timeout_capped = max(1, min(eff_policy.batch_timeout_seconds, int(rem_budget)))
                        if use_auth_ctx and ctx.auth_vars_context is not None:
                            batch_target = str(runnable_inputs[0].get("url") or runnable_inputs[0].get("input") or ctx.primary_target)
                            with ctx.auth_vars_context.ephemeral_nuclei_config_context(
                                target=batch_target,
                                request_owner_id=ctx.owner_id,
                                config_dir=b_in_dir,
                                filename="ncfg.yaml",
                                wipe_secrets_on_exit=False,
                            ) as (host_cfg_path, _):
                                _prepare_container_input_path(os.path.dirname(host_cfg_path), is_dir=True)
                                _prepare_container_input_path(host_cfg_path, is_dir=False)
                                rel_cfg = os.path.relpath(host_cfg_path, b_in_dir).replace(os.sep, "/")
                                c_cfg_path = f"{_CONTAINER_INPUT_MOUNT}/{rel_cfg}"
                                req = self._runtime_mgr.build_container_request(
                                    batch=batch,
                                    context=ctx,
                                    policy=eff_policy,
                                    trusted_snapshot_dir=trusted_snapshot_dir,
                                    in_dir=b_in_dir,
                                    out_dir=b_out_dir,
                                    runnable_inputs=runnable_inputs,
                                    auth_cfg_container_path=c_cfg_path,
                                    timeout_seconds_override=batch_timeout_capped,
                                    egress_verification=egress_res,
                                    verified_stat_map=exec_verified_stat_map,
                                )
                                last_run_res = self._backend.execute_batch(req, coordinator)
                        else:
                            req = self._runtime_mgr.build_container_request(
                                batch=batch,
                                context=ctx,
                                policy=eff_policy,
                                trusted_snapshot_dir=trusted_snapshot_dir,
                                in_dir=b_in_dir,
                                out_dir=b_out_dir,
                                runnable_inputs=runnable_inputs,
                                auth_cfg_container_path=None,
                                timeout_seconds_override=batch_timeout_capped,
                                egress_verification=egress_res,
                                verified_stat_map=exec_verified_stat_map,
                            )
                            last_run_res = self._backend.execute_batch(req, coordinator)

                        if last_run_res.cancelled:
                            cancelled_flag = True
                            cancel_reason = last_run_res.error_message or "cancelled_during_batch"
                            break
                        if last_run_res.ownership_lost:
                            raise OwnershipLostError(last_run_res.error_message or "Execution lease lost during batch")
                        is_canc_post, c_msg_post = _abort_or_cancel_check()
                        if is_canc_post:
                            cancelled_flag = True
                            cancel_reason = c_msg_post or "cancelled_after_batch"
                            break
                        if last_run_res.returncode == 0 or last_run_res.timed_out:
                            break
                        if attempt < max_attempts:
                            time.sleep(0.2)
                            is_canc_sleep, c_msg_sleep = _abort_or_cancel_check()
                            if is_canc_sleep:
                                cancelled_flag = True
                                cancel_reason = c_msg_sleep or "cancelled_before_retry"
                                break

                    if last_run_res is None:
                        if budget_exhausted:
                            batch_evidences.append(
                                BatchExecutionEvidence(
                                    batch_id=batch.batch_id,
                                    parent_group_id=batch.parent_group_id,
                                    status=BatchExecutionStatus.SKIPPED_BUDGET_EXHAUSTED,
                                    attempts=0,
                                    submitted_template_ids=[],
                                    submitted_target_count=0,
                                    submitted_pairs_count=0,
                                    errors=["total_execution_timeout_exceeded"],
                                    evidence_complete=False,
                                )
                            )
                        continue

                    submitted_ids_all.update(batch.template_ids)
                    submitted_pairs_total += len(batch.template_ids) * len(runnable_inputs)

                    # Always collect whatever valid partial findings & trace evidence were emitted!
                    ev, b_findings, b_counts = self._evidence_collector.collect_batch_evidence(
                        batch=batch,
                        contract=contract,
                        run_res=last_run_res,
                        out_dir=b_out_dir,
                        attempts=attempts_used,
                        require_trace_evidence=eff_policy.require_trace_evidence,
                        raw_preserve_dir=preserve_dir,
                        retain_unredacted_raw=eff_policy.retain_unredacted_raw,
                        encrypted_artifact_sink=eff_policy.encrypted_artifact_sink,
                    )
                    ev.runtime_blocked_inputs = rt_blocked
                    ev.submitted_target_count = len(runnable_inputs)
                    ev.submitted_pairs_count = len(batch.template_ids) * len(runnable_inputs)
                    batch_evidences.append(ev)

                    verified_exec_ids_all.update(ev.verified_executed_template_ids)
                    verified_err_ids_all.update(ev.verified_errored_template_ids)
                    matched_ids_all.update(ev.matched_template_ids)
                    unverified_ids_all.update(ev.unverified_template_ids)
                    if ev.loaded_templates_reported is not None:
                        loaded_agg_total += ev.loaded_templates_reported
                    if ev.errors:
                        run_errors.extend(ev.errors)

                    for k, v in b_counts.items():
                        total_parser_counts[k] = total_parser_counts.get(k, 0) + int(v)

                    for f_item in b_findings:
                        fk = (
                            str(f_item.get("template_id") or ""),
                            str(f_item.get("matched_at") or ""),
                            str(f_item.get("matcher_name") or ""),
                        )
                        if fk not in seen_finding_keys:
                            seen_finding_keys.add(fk)
                            all_findings.append(f_item)

                    if (
                        len(ev.verified_executed_template_ids) > 0
                        or len(b_findings) > 0
                        or ev.status == BatchExecutionStatus.COMPLETED
                    ):
                        executed_batches_this_run += 1
                        report_lifecycle_progress(
                            ctx.scan_job_id,
                            stage="phase3_vulnerabilities",
                            tool="nuclei",
                            work_done=len(verified_exec_ids_all),
                            work_total=len(contract.planned_templates),
                            state="progressing",
                        )
                    elif ev.status in (BatchExecutionStatus.FAILED, BatchExecutionStatus.TIMED_OUT):
                        report_lifecycle_error_noise(ctx.scan_job_id)

                    if (
                        ev.status == BatchExecutionStatus.COMPLETED
                        and ev.evidence_complete
                        and not cancelled_flag
                        and cp_file
                        and checkpoint_dir
                    ):
                        try:
                            cp_payload = {
                                "schema_version": "1.0",
                                "batch_fingerprint": batch_fp,
                                "batch_id": batch.batch_id,
                                "repository_version_id": contract.repository_version_id,
                                "repository_snapshot_hash": contract.repository_snapshot_hash,
                                "evidence": ev.to_checkpoint_dict(),
                                "findings": b_findings,
                                "parser_counts": b_counts,
                                "saved_at": datetime.now(timezone.utc).isoformat(),
                            }
                            cp_tmp = os.path.join(checkpoint_dir, f"batch_{batch_fp[:24]}_{uuid.uuid4().hex[:6]}.tmp")
                            with open(cp_tmp, "w", encoding="utf-8") as _cpf:
                                json.dump(cp_payload, _cpf, ensure_ascii=False)
                            os.replace(cp_tmp, cp_file)
                            completed_cp_total += 1
                            _update_checkpoint_index(completed_cp_total)
                        except Exception:
                            pass

                    if cancelled_flag:
                        break
                except Exception as se:
                    if isinstance(se, ScanStalledError) or is_soft_time_limit_exception(se):
                        setattr(se, "partial_findings", list(all_findings))
                        setattr(se, "verified_executed_count", len(verified_exec_ids_all))
                        setattr(se, "batches_executed_count", executed_batches_this_run)
                    raise
                finally:
                    # Securely shred temp batch inputs AND outputs before deleting directories
                    _shred_dir_files(b_in_dir)
                    _shred_dir_files(b_out_dir)
                    shutil.rmtree(b_in_dir, ignore_errors=True)
                    shutil.rmtree(b_out_dir, ignore_errors=True)
        except Exception as se:
            if isinstance(se, ScanStalledError) or is_soft_time_limit_exception(se):
                if not hasattr(se, "partial_findings"):
                    setattr(se, "partial_findings", list(all_findings))
                if not hasattr(se, "verified_executed_count"):
                    setattr(se, "verified_executed_count", len(verified_exec_ids_all))
                if not hasattr(se, "batches_executed_count"):
                    setattr(se, "batches_executed_count", executed_batches_this_run)
            raise
        finally:
            _shred_dir_files(work_root)
            shutil.rmtree(work_root, ignore_errors=True)
            if created_auto_parent and auto_work_parent and os.path.isdir(auto_work_parent):
                try:
                    os.rmdir(auto_work_parent)
                except OSError:
                    pass
            if ctx.auth_vars_context is not None:
                ctx.auth_vars_context.cleanup_ephemeral_files()

        # Explicitly document any remaining batches skipped due to mid-run cancellation
        recorded_batch_ids = {b.batch_id for b in batch_evidences}
        for rem_b in batches:
            if rem_b.batch_id not in recorded_batch_ids:
                batch_evidences.append(
                    BatchExecutionEvidence(
                        batch_id=rem_b.batch_id,
                        parent_group_id=rem_b.parent_group_id,
                        status=BatchExecutionStatus.CANCELLED if cancelled_flag else BatchExecutionStatus.PENDING,
                        attempts=0,
                        submitted_template_ids=[],
                        submitted_target_count=0,
                        submitted_pairs_count=0,
                        errors=["skipped_after_scan_cancellation" if cancelled_flag else "not_executed"],
                        evidence_complete=False,
                    )
                )

        unprocessed_batches = [
            {
                "batch_id": b.batch_id,
                "parent_group_id": b.parent_group_id,
                "status": b.status.value,
                "errors": list(b.errors[:3]),
            }
            for b in batch_evidences
            if b.status != BatchExecutionStatus.COMPLETED
        ]

        # 5. Aggregate final status & honest individual template accounting (Sections 7, 8 & 14)
        unverified_net = sorted(unverified_ids_all - verified_exec_ids_all - verified_err_ids_all)
        runtime_only_blocked_tids = runtime_blocked_tids - submitted_ids_all
        ev_notes: List[str] = []
        if unverified_net:
            ev_notes.append(
                f"{len(unverified_net)} submitted template(s) lack individual -tlog/finding execution proof; "
                "container exit code 0 alone never establishes individual template execution."
            )
        if runtime_blocked_tids:
            ev_notes.append(
                f"{len(runtime_blocked_tids)} template(s) withheld at runtime due to unavailable protected input refs."
            )
        if unprocessed_batches:
            ev_notes.append(
                f"{len(unprocessed_batches)} batch(es) did not reach completed status."
            )
        if not run_egress_enforced:
            ev_notes.append("container_egress_isolation_unverified_mock_backend")
        if not coordinator.supports_cross_process_cancellation:
            ev_notes.append("cancellation_coordinator_local_only_no_redis_or_db_attached")

        accounting = ExecutionTemplateAccounting(
            eligible_templates_count=contract.eligible_templates_total,
            planned_templates_count=len(contract.planned_templates),
            blocked_templates_count=len(contract.blocked_templates) + len(runtime_only_blocked_tids),
            submitted_templates_count=len(submitted_ids_all),
            verified_executed_templates_count=len(verified_exec_ids_all),
            verified_errored_templates_count=len(verified_err_ids_all),
            unverified_execution_templates_count=len(unverified_net),
            matched_templates_count=len(matched_ids_all),
            detected_findings_count=len(all_findings),
            loaded_by_engine_aggregate=loaded_agg_total,
            runtime_blocked_templates_count=len(runtime_blocked_tids),
            unprocessed_batches_count=len(unprocessed_batches),
            unprocessed_batch_ids=[ub["batch_id"] for ub in unprocessed_batches],
            execution_evidence_complete=(
                len(submitted_ids_all) > 0
                and len(unverified_net) == 0
                and len(unprocessed_batches) == 0
                and len(batch_evidences) == len(batches)
                and not cancelled_flag
                and not budget_exhausted
            ),
            evidence_notes=ev_notes,
        )

        # Determine final terminal status accurately across multiple groups/batches
        comp_cnt = sum(1 for b in batch_evidences if b.status == BatchExecutionStatus.COMPLETED)
        timed_out_cnt = sum(
            1
            for b in batch_evidences
            if b.status in (BatchExecutionStatus.TIMED_OUT, BatchExecutionStatus.SKIPPED_BUDGET_EXHAUSTED)
        )
        failed_cnt = sum(1 for b in batch_evidences if b.status == BatchExecutionStatus.FAILED)
        blocked_rt_cnt = sum(1 for b in batch_evidences if b.status == BatchExecutionStatus.BLOCKED_READINESS)

        if cancelled_flag:
            final_status = ExecutionRunStatus.CANCELLED
        elif not batch_evidences or (comp_cnt == 0 and blocked_rt_cnt == len(batch_evidences)):
            final_status = ExecutionRunStatus.BLOCKED_PRE_EXECUTION
        elif comp_cnt > 0 and (timed_out_cnt > 0 or failed_cnt > 0 or blocked_rt_cnt > 0 or budget_exhausted):
            final_status = ExecutionRunStatus.PARTIAL_SUCCESS
        elif comp_cnt == 0 and timed_out_cnt > 0:
            final_status = ExecutionRunStatus.PARTIAL_SUCCESS if all_findings else ExecutionRunStatus.TIMED_OUT
        elif comp_cnt == 0 and failed_cnt > 0:
            final_status = ExecutionRunStatus.PARTIAL_SUCCESS if all_findings else ExecutionRunStatus.FAILED
        else:
            final_status = ExecutionRunStatus.COMPLETED

        # Fail-closed guard: NEVER report `completed` without verified individual `-tlog`/finding proof.
        if (
            eff_policy.require_trace_evidence
            and len(submitted_ids_all) > 0
            and not accounting.execution_evidence_complete
            and final_status not in (
                ExecutionRunStatus.CANCELLED,
                ExecutionRunStatus.BLOCKED_PRE_EXECUTION,
                ExecutionRunStatus.TIMED_OUT,
            )
        ):
            if len(verified_exec_ids_all) == 0 and not all_findings:
                final_status = ExecutionRunStatus.FAILED
            elif final_status == ExecutionRunStatus.COMPLETED:
                final_status = ExecutionRunStatus.PARTIAL_SUCCESS

        if eff_policy.retain_unredacted_raw and eff_policy.encrypted_artifact_sink is not None:
            run_art_class = "encrypted_original_raw_and_redacted_derivative" if preserve_dir else "encrypted_original_raw"
        elif preserve_dir:
            run_art_class = "redacted_derivative_only"
        else:
            run_art_class = "ephemeral_shredded_no_raw_retained"

        return ExecutionRunResult(
            scan_job_id=ctx.scan_job_id,
            scan_mode=ctx.scan_mode,
            owner_id=ctx.owner_id,
            repository_version_id=contract.repository_version_id,
            upstream_templates_version=contract.upstream_templates_version,
            nuclei_engine_version=contract.nuclei_engine_version,
            nuclei_image_digest=contract.nuclei_image_digest,
            status=final_status,
            template_accounting=accounting,
            findings=all_findings,
            finding_parser_counts=total_parser_counts,
            batch_results=batch_evidences,
            unprocessed_batches=unprocessed_batches,
            runtime_blocked_inputs=all_runtime_blocked_inputs,
            planned_pairs_count=planned_pairs_total,
            submitted_pairs_count=submitted_pairs_total,
            started_at=run_started_iso,
            finished_at=datetime.now(timezone.utc).isoformat(),
            duration_seconds=time.monotonic() - run_started_mono,
            cancelled=cancelled_flag,
            cancellation_reason=cancel_reason,
            cross_process_cancellation_supported=coordinator.supports_cross_process_cancellation,
            egress_isolation_mode=run_egress_mode,
            egress_isolation_enforced=run_egress_enforced,
            egress_verification_detail=egress_res.reason,
            errors=run_errors[:50],
            total_errors_count=len(run_errors),
            redacted_artifacts_dir=preserve_dir,
            raw_output_preserved_dir=None,
            artifact_classification=run_art_class,
            unencrypted_raw_retention_supported=False,
            cleanup_completed=True,
        )
