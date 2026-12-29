import os
import re
import json
import time
import subprocess
import shutil
import threading
import uuid
import atexit
from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, List, Tuple, Optional, Dict, Set

_REAL_SUBPROCESS_POPEN = subprocess.Popen
_REAL_SUBPROCESS_RUN = subprocess.run

from core.runtime_diagnostics import (
    GLOBAL_RESOURCE_MANAGER,
    ContainerTerminationInfo,
    classify_operational_error,
    finalize_container_termination,
    infer_tool_profile_name,
    remove_container_safely,
)

# Active processes and containers tracking per scan_id (Sets allow concurrent tools per scan without collision)
_ACTIVE_PROCS: Dict[str, Set[subprocess.Popen]] = {}
_ACTIVE_ATTEMPT_PROCS: Dict[Tuple[str, str], Set[subprocess.Popen]] = {}
_ACTIVE_CONTAINERS: Dict[str, Set[str]] = {}
_CANCELLED_SCANS: Set[str] = set()
_CANCEL_REDIS_CLIENT: Optional[Any] = None
_CANCEL_REDIS_URL: Optional[str] = None
_CANCEL_REDIS_LOCK = threading.Lock()
_DOCKER_EXECUTION_HISTORY: "OrderedDict[str, Tuple[float, Dict[str, Any]]]" = OrderedDict()
_THREAD_EXEC_STATE = threading.local()
_MAX_EXECUTION_HISTORY = 128
_EXECUTION_HISTORY_TTL_SECONDS = 300.0
_LOCK = threading.Lock()
_PROTECTED_CONTAINER_PREFIXES = (
    "yemenscan_prod-",
    "juice-shop",
    "yemenscan-lab-egress-controller",
)


def set_active_execution_context(
    scan_id: Optional[str],
    attempt_id: Optional[str] = None,
    lease_manager: Optional[Any] = None,
) -> None:
    """Binds current thread execution identity + lease watchdog for container labeling & health pulsing."""
    _THREAD_EXEC_STATE.active_scan_id = scan_id
    _THREAD_EXEC_STATE.active_attempt_id = attempt_id
    _THREAD_EXEC_STATE.lease_manager = lease_manager


def get_active_execution_context() -> Dict[str, Any]:
    return {
        "scan_id": getattr(_THREAD_EXEC_STATE, "active_scan_id", None),
        "attempt_id": getattr(_THREAD_EXEC_STATE, "active_attempt_id", None),
        "lease_manager": getattr(_THREAD_EXEC_STATE, "lease_manager", None),
    }


def clear_active_execution_context(scan_id: Optional[str] = None) -> None:
    if scan_id is not None and getattr(_THREAD_EXEC_STATE, "active_scan_id", None) not in (None, scan_id):
        return
    _THREAD_EXEC_STATE.active_scan_id = None
    _THREAD_EXEC_STATE.active_attempt_id = None
    _THREAD_EXEC_STATE.lease_manager = None


def capture_active_execution_context() -> Dict[str, Any]:
    """Captures a shallow snapshot of the current thread's active execution context."""
    return get_active_execution_context()


@contextmanager
def execution_context_scope(
    scan_id: Optional[str],
    attempt_id: Optional[str] = None,
    lease_manager: Optional[Any] = None,
):
    """Binds execution identity + lease manager onto the current thread and restores prior state on exit."""
    prev = get_active_execution_context()
    set_active_execution_context(scan_id, attempt_id=attempt_id, lease_manager=lease_manager)
    try:
        yield
    finally:
        set_active_execution_context(
            prev.get("scan_id"),
            attempt_id=prev.get("attempt_id"),
            lease_manager=prev.get("lease_manager"),
        )


def submit_with_execution_context(executor: Any, fn: Callable[..., Any], *args: Any, **kwargs: Any):
    """Submits `fn` to a ThreadPoolExecutor propagating the caller thread's execution context."""
    ctx = capture_active_execution_context()

    def _wrapped():
        with execution_context_scope(
            ctx.get("scan_id"),
            attempt_id=ctx.get("attempt_id"),
            lease_manager=ctx.get("lease_manager"),
        ):
            return fn(*args, **kwargs)

    return executor.submit(_wrapped)


def is_soft_time_limit_exception(exc: BaseException) -> bool:
    """Returns True for Celery/billiard SoftTimeLimitExceeded without importing Celery at module load."""
    soft_types: Tuple[type, ...] = ()
    try:
        from celery.exceptions import SoftTimeLimitExceeded as _CelerySoft
        soft_types += (_CelerySoft,)
    except Exception:
        pass
    try:
        from billiard.exceptions import SoftTimeLimitExceeded as _BilliardSoft
        if _BilliardSoft not in soft_types:
            soft_types += (_BilliardSoft,)
    except Exception:
        pass
    return bool(soft_types) and isinstance(exc, soft_types)


def is_lifecycle_abort_exception(exc: BaseException) -> bool:
    """Returns True for lifecycle abort exceptions that must NEVER be swallowed by generic except handlers."""
    if isinstance(exc, ScanCancelledException) or is_soft_time_limit_exception(exc):
        return True
    try:
        from core.scan_lifecycle import OwnershipLostError, ScanSliceBudgetExceeded, ScanStalledError
        return isinstance(exc, (OwnershipLostError, ScanStalledError, ScanSliceBudgetExceeded))
    except Exception:
        return False


def get_active_lease_manager(scan_id: Optional[str] = None) -> Optional[Any]:
    """Returns active thread's LeaseHeartbeatManager only when bound to the matching scan_id."""
    ctx = get_active_execution_context()
    lm = ctx.get("lease_manager")
    if lm is None:
        return None
    if scan_id and ctx.get("scan_id") != scan_id:
        return None
    return lm


def check_active_lifecycle(scan_id: Optional[str] = None) -> Optional[Any]:
    """
    Fail-closed lifecycle checkpoint usable across planning, readiness, helper fetches,
    container launch, retries, and batch loops.
    Raises `OwnershipLostError`, `ScanCancelledException`, or `ScanStalledError` immediately.
    """
    lm = get_active_lease_manager(scan_id)
    if lm is not None:
        lm.assert_healthy()
        return lm
    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} was cancelled by user.")
    return None


def report_lifecycle_progress(
    scan_id: Optional[str] = None,
    *,
    stage: Optional[str] = None,
    tool: Optional[str] = None,
    work_done: Optional[int] = None,
    work_total: Optional[int] = None,
    state: str = "progressing",
) -> None:
    lm = get_active_lease_manager(scan_id)
    if lm is None:
        return
    try:
        lm.record_progress(
            stage=stage,
            tool=tool,
            work_done=work_done,
            work_total=work_total,
            state=state,
        )
    except Exception:
        pass


def report_lifecycle_liveness(
    scan_id: Optional[str] = None,
    state: Optional[str] = "running_silent",
) -> None:
    lm = get_active_lease_manager(scan_id)
    if lm is None:
        return
    try:
        lm.record_liveness(state=state)
    except Exception:
        pass


def report_lifecycle_error_noise(scan_id: Optional[str] = None) -> None:
    lm = get_active_lease_manager(scan_id)
    if lm is None:
        return
    try:
        lm.record_error_noise()
    except Exception:
        pass


def report_lifecycle_waiting_resource(
    scan_id: Optional[str] = None,
    reason: str = "waiting_resource",
    resource_kind: Optional[str] = None,
) -> None:
    lm = get_active_lease_manager(scan_id)
    if lm is None:
        return
    try:
        lm.mark_waiting_resource(reason=resource_kind or reason)
    except Exception:
        pass


def _prune_execution_history_locked(now_mono: float) -> None:
    stale_keys = [
        k for k, (ts, _) in _DOCKER_EXECUTION_HISTORY.items()
        if (now_mono - ts) > _EXECUTION_HISTORY_TTL_SECONDS
    ]
    for k in stale_keys:
        _DOCKER_EXECUTION_HISTORY.pop(k, None)
    while len(_DOCKER_EXECUTION_HISTORY) > _MAX_EXECUTION_HISTORY:
        _DOCKER_EXECUTION_HISTORY.popitem(last=False)


def clear_thread_docker_execution() -> None:
    """Clears the current thread's last Docker invocation pointer before a new tool call."""
    _THREAD_EXEC_STATE.last_invocation_id = None


def _record_last_docker_execution(
    invocation_id: str,
    meta: Dict[str, Any],
    exec_meta: Optional[Dict[str, Any]] = None,
) -> None:
    payload = dict(meta)
    payload["invocation_id"] = invocation_id
    if isinstance(exec_meta, dict):
        exec_meta.clear()
        exec_meta.update(payload)
    now_mono = time.monotonic()
    with _LOCK:
        _prune_execution_history_locked(now_mono)
        _DOCKER_EXECUTION_HISTORY[invocation_id] = (now_mono, payload)
        _DOCKER_EXECUTION_HISTORY.move_to_end(invocation_id)
        _prune_execution_history_locked(now_mono)
    _THREAD_EXEC_STATE.last_invocation_id = invocation_id


def get_last_docker_execution(
    invocation_id: Optional[str] = None,
    clear: bool = True,
) -> Dict[str, Any]:
    """
    Returns per-invocation execution telemetry bound to the specific invocation_id or
    to the current thread's latest `run_docker_tool` call. Prevents cross-talk across
    concurrent calls and evicts stale/expired history automatically.
    """
    target_id = invocation_id or getattr(_THREAD_EXEC_STATE, "last_invocation_id", None)
    if not target_id:
        return {}
    now_mono = time.monotonic()
    with _LOCK:
        _prune_execution_history_locked(now_mono)
        entry = _DOCKER_EXECUTION_HISTORY.get(target_id)
        if not entry:
            return {}
        _, data = entry
        if clear:
            _DOCKER_EXECUTION_HISTORY.pop(target_id, None)
            if getattr(_THREAD_EXEC_STATE, "last_invocation_id", None) == target_id:
                _THREAD_EXEC_STATE.last_invocation_id = None
        return dict(data)

def get_docker_cmd() -> str:
    """Finds the docker executable path, prioritizing native environment CLI."""
    for p in [
        shutil.which("docker"),
        r"C:\Program Files\Docker\Docker\resources\bin\docker.exe",
        shutil.which("docker.exe"),
    ]:
        if p and os.path.exists(p) and not os.path.isdir(p):
            return p
    return "docker"

def _cleanup_all_active_containers():
    """Cleanup all tracked active docker containers on interpreter exit to prevent orphans."""
    with _LOCK:
        for scan_id, containers in list(_ACTIVE_CONTAINERS.items()):
            for container_name in list(containers):
                try:
                    subprocess.run(
                        [get_docker_cmd(), "rm", "-f", container_name],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5
                    )
                except Exception:
                    pass

atexit.register(_cleanup_all_active_containers)

class ScanCancelledException(Exception):
    """Raised when a scan has been cancelled by the user."""
    pass

def _get_scan_session_dir(scan_id: str) -> Optional[str]:
    if not scan_id:
        return None
    try:
        from core.session import get_session_dir
        sdir = get_session_dir(scan_id)
        if os.path.isdir(sdir):
            return sdir
    except Exception:
        pass
    return None


def _get_scan_cancel_marker_path(scan_id: str) -> Optional[str]:
    sdir = _get_scan_session_dir(scan_id)
    if sdir:
        return os.path.join(sdir, ".cancel_requested")
    return None


def _get_cancel_redis_client():
    global _CANCEL_REDIS_CLIENT, _CANCEL_REDIS_URL
    if os.getenv("YEMENSCAN_DISABLE_REDIS", "").strip().lower() in ("1", "true", "yes"):
        return None
    try:
        import redis
        from core.celery_app import REDIS_URL
        with _CANCEL_REDIS_LOCK:
            if _CANCEL_REDIS_CLIENT is None or _CANCEL_REDIS_URL != REDIS_URL:
                _CANCEL_REDIS_CLIENT = redis.Redis.from_url(
                    REDIS_URL,
                    socket_connect_timeout=0.3,
                    socket_timeout=0.5,
                    decode_responses=True,
                    health_check_interval=30,
                )
                _CANCEL_REDIS_URL = REDIS_URL
            return _CANCEL_REDIS_CLIENT
    except Exception:
        return None


def _write_cross_process_cancel(scan_id: str, reason: str = "user_requested") -> None:
    marker_path = _get_scan_cancel_marker_path(scan_id)
    if marker_path:
        try:
            from core.fs_utils import atomic_write_json
            atomic_write_json(marker_path, {"scan_id": scan_id, "reason": reason, "ts": time.time()})
        except Exception:
            pass
    rc = _get_cancel_redis_client()
    if rc is not None:
        try:
            rc.set(f"yemenscan:scan:cancel:{scan_id}", reason or "user_requested", ex=86400)
        except Exception:
            pass


def _is_cross_process_cancelled(scan_id: str) -> Tuple[Optional[bool], bool]:
    """
    Returns `(shared_state_or_None, shared_source_authoritative)`:
    - `(True, True)` when `.cancel_requested`, Redis cancel key, manifest cancel epoch,
      or status.json explicitly shows cancellation.
    - `(False, True)` when durable shared sources exist and ALL agree cancellation was cleared.
    - `(True/None, False)` on Redis outage or absent session dir so caller fails safely
      without blindly trusting potentially stale or cleared state.
    """
    marker_path = _get_scan_cancel_marker_path(scan_id)
    if marker_path and os.path.isfile(marker_path):
        return True, True

    redis_unreachable = False
    redis_enabled = os.getenv("YEMENSCAN_DISABLE_REDIS", "").strip().lower() not in ("1", "true", "yes")
    try:
        rc = _get_cancel_redis_client()
    except Exception:
        rc = None
        redis_unreachable = True
    if rc is not None:
        try:
            if rc.get(f"yemenscan:scan:cancel:{scan_id}"):
                return True, True
        except Exception as exc:
            if is_lifecycle_abort_exception(exc):
                raise
            redis_unreachable = True
    elif redis_enabled:
        redis_unreachable = True

    sdir = _get_scan_session_dir(scan_id)
    if sdir:
        manifest_path = os.path.join(sdir, "execution_manifest.json")
        if os.path.isfile(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as mf:
                    mdata = json.load(mf)
                if isinstance(mdata, dict):
                    c_ep = int(mdata.get("cancellation_epoch") or 0)
                    r_ep = int(((mdata.get("last_resume") or {}).get("clears_cancellation_epoch")) or 0)
                    if c_ep > 0 and r_ep < c_ep:
                        return True, True
            except Exception as exc:
                if is_lifecycle_abort_exception(exc):
                    raise
                return True, False

        status_path = os.path.join(sdir, "status.json")
        if os.path.isfile(status_path):
            try:
                with open(status_path, "r", encoding="utf-8") as sf:
                    sdata = json.load(sf)
                if isinstance(sdata, dict):
                    st = str(sdata.get("status") or "").strip().lower()
                    if st in ("stopped", "cancelled"):
                        return True, True
            except Exception as exc:
                if is_lifecycle_abort_exception(exc):
                    raise
                return True, False

        if redis_unreachable:
            with _LOCK:
                if scan_id in _CANCELLED_SCANS:
                    return True, False
            return None, False
        return False, True

    return None, False


def _clear_cross_process_cancel(scan_id: str) -> None:
    marker_path = _get_scan_cancel_marker_path(scan_id)
    if marker_path and os.path.isfile(marker_path):
        try:
            os.remove(marker_path)
        except Exception:
            pass
    rc = _get_cancel_redis_client()
    if rc is not None:
        try:
            rc.delete(f"yemenscan:scan:cancel:{scan_id}")
        except Exception:
            pass


def _is_protected_container_name(name: str) -> bool:
    clean = str(name or "").strip().lstrip("/")
    return any(clean.startswith(pref) for pref in _PROTECTED_CONTAINER_PREFIXES)


def register_attempt_subprocess(
    scan_id: Optional[str],
    attempt_id: Optional[str],
    proc: Optional[subprocess.Popen],
) -> None:
    """Registers a host subprocess strictly under `(scan_id, attempt_id)` for scoped cleanup."""
    if not scan_id or proc is None:
        return
    with _LOCK:
        _ACTIVE_PROCS.setdefault(scan_id, set()).add(proc)
        if attempt_id:
            _ACTIVE_ATTEMPT_PROCS.setdefault((scan_id, str(attempt_id)), set()).add(proc)


def unregister_attempt_subprocess(
    scan_id: Optional[str],
    attempt_id: Optional[str],
    proc: Optional[subprocess.Popen],
) -> None:
    """Unregisters a host subprocess after completion/cleanup."""
    if not scan_id or proc is None:
        return
    with _LOCK:
        if scan_id in _ACTIVE_PROCS:
            _ACTIVE_PROCS[scan_id].discard(proc)
            if not _ACTIVE_PROCS[scan_id]:
                _ACTIVE_PROCS.pop(scan_id, None)
        if attempt_id:
            key = (scan_id, str(attempt_id))
            if key in _ACTIVE_ATTEMPT_PROCS:
                _ACTIVE_ATTEMPT_PROCS[key].discard(proc)
                if not _ACTIVE_ATTEMPT_PROCS[key]:
                    _ACTIVE_ATTEMPT_PROCS.pop(key, None)


def terminate_attempt_processes(scan_id: str, attempt_id: Optional[str] = None) -> int:
    """Terminates tracked host child processes strictly scoped to `(scan_id, attempt_id)` (or `scan_id`)."""
    if not scan_id:
        return 0
    killed = 0
    with _LOCK:
        if attempt_id:
            procs = list(_ACTIVE_ATTEMPT_PROCS.get((scan_id, attempt_id), set()))
        else:
            procs = list(_ACTIVE_PROCS.get(scan_id, set()))
    for proc in procs:
        try:
            if proc.poll() is None:
                proc.kill()
                killed += 1
        except Exception:
            pass
    return killed

def cleanup_scan_containers(scan_id: str, attempt_id: Optional[str] = None) -> List[str]:
    """
    Safely stops and removes ONLY temporary host child processes & YemScan containers
    labeled for `scan_id` (and optionally `attempt_id`). Never removes permanent containers
    or other attempts' processes/containers.
    """
    if not scan_id:
        return []
    terminate_attempt_processes(scan_id, attempt_id=attempt_id)
    docker_cmd = get_docker_cmd()
    filters = [
        "--filter", "label=yemenscan.managed=true",
        "--filter", "label=yemenscan.ephemeral=true",
        "--filter", f"label=yemenscan.scan_id={scan_id}",
    ]
    if attempt_id:
        filters.extend(["--filter", f"label=yemenscan.attempt_id={attempt_id}"])

    removed: List[str] = []
    try:
        res = subprocess.run(
            [docker_cmd, "ps", "-a", "--format", "{{.ID}}\t{{.Names}}"] + filters,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        for line in res.stdout.strip().splitlines():
            parts = line.strip().split("\t", 1)
            cid = parts[0].strip()
            cname = parts[1].strip() if len(parts) > 1 else cid
            if not cid or _is_protected_container_name(cname):
                continue
            try:
                rm_res = subprocess.run(
                    [docker_cmd, "rm", "-f", cid],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                if rm_res.returncode == 0:
                    removed.append(cname)
            except Exception:
                pass
    except Exception:
        pass
    return removed


def mark_scan_cancelled(scan_id: str, reason: str = "user_requested") -> None:
    """Marks a scan session as cancelled across processes and terminates active processes/containers for that scan only."""
    with _LOCK:
        _CANCELLED_SCANS.add(scan_id)

        # Terminate all active subprocesses belonging to this scan
        procs = list(_ACTIVE_PROCS.get(scan_id, set()))
        for proc in procs:
            try:
                proc.kill()
            except Exception:
                pass

        # Remove and stop all active docker containers belonging to this scan
        containers = list(_ACTIVE_CONTAINERS.get(scan_id, set()))
        for container_name in containers:
            if _is_protected_container_name(container_name):
                continue
            try:
                subprocess.run(
                    [get_docker_cmd(), "rm", "-f", container_name],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5
                )
            except Exception:
                pass
    _write_cross_process_cancel(scan_id, reason=reason)
    cleanup_scan_containers(scan_id)


def is_scan_cancelled(scan_id: str) -> bool:
    """
    Checks cross-process shared cancel sources (`.cancel_requested`, Redis, manifest,
    and status.json) with fail-safe behavior and heals stale in-memory `_CANCELLED_SCANS`
    entries when authoritative shared state was explicitly cleared by a valid resume.
    """
    shared_val, authoritative = _is_cross_process_cancelled(scan_id)
    if shared_val is True:
        with _LOCK:
            _CANCELLED_SCANS.add(scan_id)
        return True
    if shared_val is False and authoritative:
        with _LOCK:
            _CANCELLED_SCANS.discard(scan_id)
        return False
    with _LOCK:
        return scan_id in _CANCELLED_SCANS


def clear_scan_cancelled(scan_id: str) -> None:
    """Cleans up cancellation flags (memory, marker file, Redis) and process records for a scan session."""
    global _CANCEL_REDIS_CLIENT, _CANCEL_REDIS_FAIL_UNTIL
    if not scan_id:
        return
    with _LOCK:
        _CANCELLED_SCANS.discard(scan_id)
        _ACTIVE_PROCS.pop(scan_id, None)
        for k in [k for k in _ACTIVE_ATTEMPT_PROCS if k[0] == scan_id]:
            _ACTIVE_ATTEMPT_PROCS.pop(k, None)
        _ACTIVE_CONTAINERS.pop(scan_id, None)
    _clear_cross_process_cancel(scan_id)

def get_docker_volume_path(local_path: str) -> str:
    """
    Translates directory path for Docker volume mounting.
    Supports DooD (Docker-outside-of-Docker) where container mounts are mapped
    to the host project directory via HOST_PROJECT_DIR.
    """
    abs_path = os.path.abspath(local_path).replace("\\", "/")
    host_project_dir = os.getenv("HOST_PROJECT_DIR", "").strip()

    if host_project_dir and abs_path.startswith("/app"):
        clean_host = host_project_dir.replace("\\", "/").rstrip("/")
        rel_path = abs_path[len("/app"):].lstrip("/")
        return f"{clean_host}/{rel_path}"

    return abs_path

_DOCKER_AVAILABLE_CACHE: Optional[bool] = None
_DOCKER_CACHE_TIME: float = 0.0

def is_docker_available() -> bool:
    """
    Checks if Docker daemon is running AND actually capable of executing containers.
    Guards against environments where Docker daemon is active but 'docker run' hangs.
    Caches result for 60 seconds to prevent delay.
    """
    global _DOCKER_AVAILABLE_CACHE, _DOCKER_CACHE_TIME
    
    forced_setting = os.getenv("YEMENSCAN_USE_DOCKER", "").strip().lower()
    if forced_setting in ("0", "false", "no", "off"):
        return False
    if forced_setting in ("1", "true", "yes", "on"):
        return True

    now = time.time()
    if _DOCKER_AVAILABLE_CACHE is not None and (now - _DOCKER_CACHE_TIME) < 120:
        return _DOCKER_AVAILABLE_CACHE

    try:
        # Step 1: Quick Docker daemon ping
        res = subprocess.run(
            [get_docker_cmd(), "info"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0
        )
        if res.returncode != 0:
            _DOCKER_AVAILABLE_CACHE = False
            _DOCKER_CACHE_TIME = now
            return False

        _DOCKER_AVAILABLE_CACHE = True
    except Exception:
        _DOCKER_AVAILABLE_CACHE = False

    _DOCKER_CACHE_TIME = now
    return _DOCKER_AVAILABLE_CACHE

def _snapshot_dir_activity(volume_dir: str) -> Tuple[int, float, int]:
    """Returns lightweight (file_count, max_mtime, total_bytes) snapshot of volume_dir."""
    if not volume_dir or not os.path.exists(volume_dir):
        return (0, 0.0, 0)
    count = 0
    max_mt = 0.0
    total_sz = 0
    try:
        for root, _, files in os.walk(volume_dir):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    st = os.stat(fpath)
                    count += 1
                    total_sz += st.st_size
                    if st.st_mtime > max_mt:
                        max_mt = st.st_mtime
                except OSError:
                    pass
    except Exception:
        pass
    return (count, max_mt, total_sz)


def _normalize_output_line_pattern(line: str) -> str:
    clean = " ".join(str(line or "").strip().lower().split())
    if not clean:
        return ""
    return re.sub(r"\d+", "#", clean)[:160]


def _looks_like_error_or_warning(line: str) -> bool:
    low = str(line or "").lower()
    return any(
        tok in low
        for tok in (
            "error",
            "[err]",
            "warn",
            "retry",
            "timeout",
            "timed out",
            "refused",
            "failed",
            "exception",
            "unreachable",
            "429",
            "502",
            "503",
        )
    )


def _communicate_with_idle_watchdog(
    proc: subprocess.Popen,
    cmd: List[str],
    volume_dir: str,
    hard_timeout: Optional[float],
    idle_timeout: Optional[float],
    scan_id: Optional[str],
    no_progress_timeout: Optional[float] = None,
    silent_grace_timeout: Optional[float] = None,
) -> Tuple[str, str]:
    """
    Waits on a real Popen subprocess while distinguishing:
    - Genuine work progress (disk mutations in `volume_dir` or distinct informative output)
    - Process liveness (silent healthy child process alive within `silent_grace_timeout`)
    - Repeated identical error/warning output without work progress (`no_progress_timeout`)
    Never treats repeated error noise as forward progress and never prematurely kills
    a healthy silent tool prior to `silent_grace_timeout` / `hard_timeout`.
    """
    if not isinstance(proc, _REAL_SUBPROCESS_POPEN):
        check_active_lifecycle(scan_id)
        out_m, err_m = proc.communicate(timeout=hard_timeout)
        check_active_lifecycle(scan_id)
        return out_m, err_m

    stdout_chunks: List[str] = []
    stderr_chunks: List[str] = []
    start_ts = time.monotonic()
    last_liveness = [start_ts]
    last_progress = [start_ts]
    last_norm_line = [""]
    repeat_count = [0]
    error_spam_active = [False]
    act_lock = threading.Lock()
    parent_ctx = get_active_execution_context()
    parent_lm = (
        parent_ctx.get("lease_manager")
        if (not scan_id or parent_ctx.get("scan_id") == scan_id)
        else None
    )

    eff_no_prog: Optional[float] = (
        float(no_progress_timeout)
        if no_progress_timeout is not None and no_progress_timeout > 0
        else (float(idle_timeout) if idle_timeout is not None and idle_timeout > 0 else None)
    )
    eff_silent_grace: Optional[float] = (
        float(silent_grace_timeout)
        if silent_grace_timeout is not None and silent_grace_timeout > 0
        else (float(idle_timeout) if idle_timeout is not None and idle_timeout > 0 else None)
    )

    def _drain(stream, sink: List[str]) -> None:
        if stream is None:
            return
        try:
            for line in iter(stream.readline, ""):
                sink.append(line)
                now_l = time.monotonic()
                norm = _normalize_output_line_pattern(line)
                is_spam = False
                with act_lock:
                    last_liveness[0] = now_l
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
                ctx = get_active_execution_context()
                lm = ctx.get("lease_manager") if (not scan_id or ctx.get("scan_id") == scan_id) else None
                if lm is None:
                    lm = parent_lm
                if lm is not None:
                    try:
                        if is_spam and hasattr(lm, "record_error_noise"):
                            lm.record_error_noise()
                        elif not is_spam:
                            lm.record_activity()
                    except Exception:
                        pass
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, stdout_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, stderr_chunks), daemon=True)
    t_out.start()
    t_err.start()

    prev_snap = _snapshot_dir_activity(volume_dir)
    last_disk_check = start_ts
    check_interval = 5.0
    if eff_no_prog is not None:
        check_interval = min(check_interval, max(0.2, eff_no_prog / 3.0))
    if eff_silent_grace is not None:
        check_interval = min(check_interval, max(0.2, eff_silent_grace / 3.0))

    while proc.poll() is None:
        lm = get_active_lease_manager(scan_id) or parent_lm
        if lm is not None:
            lm.assert_healthy()
        elif scan_id and is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} was cancelled by user.")

        now = time.monotonic()
        if now - last_disk_check >= check_interval:
            last_disk_check = now
            cur_snap = _snapshot_dir_activity(volume_dir)
            if (
                cur_snap[0] != prev_snap[0]
                or cur_snap[2] != prev_snap[2]
                or (cur_snap[1] > prev_snap[1] and cur_snap[2] > 0)
            ):
                prev_snap = cur_snap
                with act_lock:
                    last_progress[0] = now
                    last_liveness[0] = now
                    error_spam_active[0] = False
                    repeat_count[0] = 0
                if lm is not None:
                    try:
                        lm.record_activity()
                    except Exception:
                        pass
            else:
                with act_lock:
                    spam_on = error_spam_active[0]
                if not spam_on and lm is not None:
                    try:
                        if hasattr(lm, "record_liveness"):
                            lm.record_liveness(state="running_silent")
                        with act_lock:
                            last_liveness[0] = now
                    except Exception:
                        pass

        if hard_timeout is not None and (now - start_ts) >= hard_timeout:
            partial = "".join(stdout_chunks)
            partial_err = "".join(stderr_chunks)
            raise subprocess.TimeoutExpired(cmd, hard_timeout, output=partial, stderr=partial_err)

        with act_lock:
            prog_elapsed = now - last_progress[0]
            spam_now = error_spam_active[0]

        if spam_now and eff_no_prog is not None and prog_elapsed >= eff_no_prog:
            partial = "".join(stdout_chunks)
            partial_err = "".join(stderr_chunks)
            raise subprocess.TimeoutExpired(cmd, eff_no_prog, output=partial, stderr=partial_err)

        if eff_silent_grace is not None and prog_elapsed >= eff_silent_grace:
            partial = "".join(stdout_chunks)
            partial_err = "".join(stderr_chunks)
            raise subprocess.TimeoutExpired(cmd, eff_silent_grace, output=partial, stderr=partial_err)

        time.sleep(0.05 if (now - start_ts) < 2.0 else min(0.5, check_interval))

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    return "".join(stdout_chunks), "".join(stderr_chunks)


def _sanitize_nuclei_args(raw_args: List[str]) -> List[str]:
    """
    Normalizes Nuclei v3 CLI flags:
      - Strips unsupported `-delay` / `--delay` flag and its argument.
      - Strips `-lna` / `-restrict-local-network-access` ONLY when explicit opt-in
        local lab targets (`YEMENSCAN_AUTHORIZED_LOCAL_TARGETS`) are configured.
        In production (empty allowlist), `-lna` remains strictly enforced.
    """
    from core.target_validator import _get_authorized_local_targets

    allow_local_lab = bool(_get_authorized_local_targets())
    sanitized_args: List[str] = []
    skip_val = False
    for a in raw_args:
        if skip_val:
            skip_val = False
            continue
        if a in ("-delay", "--delay"):
            skip_val = True
            continue
        if allow_local_lab and a in ("-lna", "-restrict-local-network-access"):
            continue
        sanitized_args.append(a)
    return sanitized_args


def run_docker_tool(
    image: str,
    args: List[str],
    volume_dir: str,
    timeout: int = 45,
    container_mount: str = "/data",
    extra_volumes: Optional[List[Tuple[str, str]]] = None,
    scan_id: Optional[str] = None,
    extra_hosts: Optional[Dict[str, str]] = None,
    retries: int = 0,
    idle_timeout: Optional[int] = None,
    combine_stderr_on_success: bool = False,
    network_mode: Optional[str] = None,
    exec_meta: Optional[Dict[str, Any]] = None,
    enforce_timeout: bool = False,
    total_budget_seconds: Optional[float] = None,
    resource_profile: Optional[str] = None,
    resource_overrides: Optional[Dict[str, Any]] = None,
    resource_manager: Optional[Any] = None,
) -> Tuple[bool, str]:
    """
    Executes a security tool inside a temporary Docker container mounting volume_dir to /data
    and any optional extra_volumes specified as (host_path, container_path).
    Supports scan_id tracking for graceful cancellation, retries for transient errors,
    fail-closed network isolation (`network_mode`), and isolated per-invocation telemetry (`exec_meta`).
    """
    invocation_id = uuid.uuid4().hex
    clear_thread_docker_execution()
    tool_name = infer_tool_profile_name(image, explicit_profile=resource_profile)
    _early_ctx = get_active_execution_context()
    _early_attempt_id = (
        _early_ctx.get("attempt_id")
        if (not scan_id or _early_ctx.get("scan_id") == scan_id)
        else None
    )

    if scan_id and is_scan_cancelled(scan_id):
        cancel_err = classify_operational_error(
            cancelled=True,
            error_message=f"Scan {scan_id} has been cancelled by user.",
        )
        _record_last_docker_execution(
            invocation_id,
            {
                "image": image,
                "scan_id": scan_id,
                "timed_out": False,
                "cancelled": True,
                "partial": False,
                "return_code": None,
                "stderr": "",
                "elapsed_seconds": 0.0,
                "timeout_seconds": timeout,
                "container_termination": ContainerTerminationInfo(
                    tool_name=tool_name,
                    scan_id=scan_id,
                    execution_attempt_id=_early_attempt_id,
                    cancelled=True,
                    termination_reason="user_cancellation",
                    cleanup_status="not_created",
                ).to_dict(),
                "resource_limits": None,
                "operational_error": cancel_err.to_dict(),
            },
            exec_meta=exec_meta,
        )
        raise ScanCancelledException(f"Scan {scan_id} has been cancelled by user.")

    check_active_lifecycle(scan_id)

    # Fail-closed check when isolated network mode (local_lab or closed none) is required
    verified_net_mode: Optional[str] = None
    if network_mode is not None:
        net_s = str(network_mode).strip()
        if net_s == "none":
            verified_net_mode = "none"
        else:
            from core.target_validator import verify_lab_network_isolation
            ok_net, net_msg, _ = verify_lab_network_isolation(net_s)
            if not ok_net:
                err_msg = f"تعذر التحقق من العزل الشبكي للحاوية ({net_s}): {net_msg}"
                eg_err = classify_operational_error(egress_denied=True, error_message=err_msg)
                _record_last_docker_execution(
                    invocation_id,
                    {
                        "image": image,
                        "scan_id": scan_id,
                        "timed_out": False,
                        "cancelled": False,
                        "partial": False,
                        "return_code": None,
                        "stderr": "",
                        "error": err_msg,
                        "elapsed_seconds": 0.0,
                        "timeout_seconds": timeout,
                        "container_termination": ContainerTerminationInfo(
                            tool_name=tool_name,
                            scan_id=scan_id,
                            execution_attempt_id=_early_attempt_id,
                            termination_reason="egress_policy_denial",
                            cleanup_status="not_created",
                        ).to_dict(),
                        "resource_limits": None,
                        "operational_error": eg_err.to_dict(),
                    },
                    exec_meta=exec_meta,
                )
                return False, err_msg
            verified_net_mode = net_s

    # 1. Primary Execution Mode: Isolated Docker Containers (DooD)
    # Enforces ephemeral sandbox execution. Local binary fallback is prohibited whenever network isolation is active.
    tool_binary = image.split("/")[-1].split(":")[0]
    prefer_local = os.getenv("PREFER_LOCAL_TOOLS", "false").lower() in ("true", "1", "yes")

    if prefer_local and verified_net_mode is None:
        local_bin = shutil.which(tool_binary) or shutil.which(f"{tool_binary}.exe")
        if not local_bin and "kiterunner" in tool_binary:
            local_bin = shutil.which("kr") or shutil.which("kr.exe")
        if local_bin:
            base_args = _sanitize_nuclei_args(list(args)) if "nuclei" in image.lower() else list(args)
            sorted_extra_vols = (
                sorted(extra_volumes, key=lambda pair: len(pair[1]), reverse=True)
                if extra_volumes
                else []
            )
            local_args = []
            for arg in base_args:
                translated = arg
                matched_extra = False
                for host_p, cont_p in sorted_extra_vols:
                    if cont_p in translated:
                        translated = translated.replace(cont_p, host_p)
                        matched_extra = True
                        break
                if not matched_extra:
                    translated = translated.replace(container_mount, volume_dir)
                local_args.append(translated)
            local_started = time.monotonic()
            local_meta: Dict[str, Any] = {}
            local_kwargs: Dict[str, Any] = {
                "cwd": volume_dir,
                "timeout": timeout,
                "scan_id": scan_id,
                "exec_meta": local_meta,
            }
            if combine_stderr_on_success:
                local_kwargs["combine_stderr_on_success"] = True
            try:
                ok_loc, out_loc = run_local_tool(
                    [local_bin] + local_args,
                    **local_kwargs,
                )
            except TypeError:
                fallback_kwargs: Dict[str, Any] = {
                    "cwd": volume_dir,
                    "timeout": timeout,
                    "scan_id": scan_id,
                }
                if combine_stderr_on_success:
                    try:
                        ok_loc, out_loc = run_local_tool(
                            [local_bin] + local_args,
                            combine_stderr_on_success=True,
                            **fallback_kwargs,
                        )
                    except TypeError:
                        ok_loc, out_loc = run_local_tool(
                            [local_bin] + local_args,
                            **fallback_kwargs,
                        )
                else:
                    ok_loc, out_loc = run_local_tool(
                        [local_bin] + local_args,
                        **fallback_kwargs,
                    )
            _record_last_docker_execution(
                invocation_id,
                {
                    "image": image,
                    "scan_id": scan_id,
                    "timed_out": bool(local_meta.get("timed_out")) or (not ok_loc and "timed out after" in (out_loc or "").lower()),
                    "cancelled": False,
                    "partial": False,
                    "return_code": local_meta.get("return_code", 0 if ok_loc else None),
                    "stderr": local_meta.get("stderr", "" if ok_loc else (out_loc or "")),
                    "elapsed_seconds": local_meta.get("elapsed_seconds", round(time.monotonic() - local_started, 3)),
                    "timeout_seconds": timeout,
                },
                exec_meta=exec_meta,
            )
            return ok_loc, out_loc

    # 2. Strict Docker Execution
    if not is_docker_available():
        err_msg = "محرك Docker غير متاح أو لا يمتلك صلاحية تشغيل الحاويات المعزولة."
        dep_err = classify_operational_error(dependency_missing=True, error_message=err_msg)
        _record_last_docker_execution(
            invocation_id,
            {
                "image": image,
                "scan_id": scan_id,
                "timed_out": False,
                "cancelled": False,
                "partial": False,
                "return_code": None,
                "stderr": "",
                "error": err_msg,
                "elapsed_seconds": 0.0,
                "timeout_seconds": timeout,
                "container_termination": ContainerTerminationInfo(
                    tool_name=tool_name,
                    scan_id=scan_id,
                    execution_attempt_id=_early_attempt_id,
                    termination_reason="runtime_dependency_missing",
                    cleanup_status="not_created",
                ).to_dict(),
                "resource_limits": None,
                "operational_error": dep_err.to_dict(),
            },
            exec_meta=exec_meta,
        )
        return False, err_msg

    rmgr = resource_manager or GLOBAL_RESOURCE_MANAGER
    attempts = 1 + max(0, retries)
    last_res: Tuple[bool, str] = (False, "Execution failed.")
    call_started = time.monotonic()

    def _can_retry(attempt_idx: int) -> bool:
        if attempt_idx >= attempts - 1 or (scan_id and is_scan_cancelled(scan_id)):
            return False
        lm_now = get_active_lease_manager(scan_id)
        if lm_now is not None and lm_now.is_aborted():
            return False
        if total_budget_seconds is not None:
            rem_after = float(total_budget_seconds) - (time.monotonic() - call_started)
            if rem_after < 2.0:
                return False
            time.sleep(min(2.0, max(0.0, rem_after - 1.0)))
            lm_after = get_active_lease_manager(scan_id)
            if lm_after is not None and lm_after.is_aborted():
                return False
            return (float(total_budget_seconds) - (time.monotonic() - call_started)) > 0.0
        time.sleep(2)
        lm_after = get_active_lease_manager(scan_id)
        if lm_after is not None and lm_after.is_aborted():
            return False
        return True

    for attempt in range(attempts):
        check_active_lifecycle(scan_id)
        if total_budget_seconds is not None:
            rem_call = float(total_budget_seconds) - (time.monotonic() - call_started)
            if rem_call <= 0.0:
                if attempt == 0:
                    _record_last_docker_execution(
                        invocation_id,
                        {
                            "image": image,
                            "scan_id": scan_id,
                            "timed_out": True,
                            "cancelled": False,
                            "partial": False,
                            "return_code": None,
                            "stderr": "",
                            "error": f"Total execution budget ({total_budget_seconds}s) exhausted before start",
                            "elapsed_seconds": round(time.monotonic() - call_started, 3),
                            "timeout_seconds": 0,
                        },
                        exec_meta=exec_meta,
                    )
                    return False, f"Total execution budget ({total_budget_seconds}s) exhausted before attempt 1"
                return last_res

        vol_path = get_docker_volume_path(volume_dir)
        docker_cmd = get_docker_cmd()
        # Generate a unique container name with random hex suffix to prevent Docker name collisions
        container_suffix = uuid.uuid4().hex[:6]
        clean_name = "".join(c if c.isalnum() or c in "_-" else "_" for c in scan_id) if scan_id else "tool"
        container_name = f"ys_{clean_name}_{container_suffix}"

        _act_ctx = get_active_execution_context()
        attempt_id = (
            _act_ctx.get("attempt_id")
            if (not scan_id or _act_ctx.get("scan_id") == scan_id)
            else None
        )

        check_active_lifecycle(scan_id)
        admission = rmgr.admit_and_reserve(
            allocation_id=container_name,
            image=image,
            volume_dir=volume_dir,
            tool_profile=resource_profile,
            overrides=resource_overrides,
            scan_id=scan_id,
            docker_cmd=docker_cmd,
        )
        if not admission.admitted:
            res_msg = f"Insufficient runtime resources for {tool_name}: {admission.reason}"
            _record_last_docker_execution(
                invocation_id,
                {
                    "image": image,
                    "scan_id": scan_id,
                    "timed_out": False,
                    "cancelled": False,
                    "partial": False,
                    "return_code": None,
                    "stderr": "",
                    "error": res_msg,
                    "elapsed_seconds": round(time.monotonic() - call_started, 3),
                    "timeout_seconds": timeout,
                    "container_termination": ContainerTerminationInfo(
                        container_name=container_name,
                        tool_name=tool_name,
                        scan_id=scan_id,
                        execution_attempt_id=attempt_id,
                        termination_reason="resource_exhaustion",
                        cleanup_status="not_created",
                    ).to_dict(),
                    "resource_limits": admission.to_dict(),
                    "operational_error": (admission.operational_error.to_dict() if admission.operational_error else None),
                },
                exec_meta=exec_meta,
            )
            return False, res_msg

        applied_limits_dict = admission.limits.to_dict() if admission.limits is not None else None
        proc: Optional[subprocess.Popen] = None
        started_at_iso = datetime.now(timezone.utc).isoformat()
        finalized = False
        try:
            # Do NOT pass --rm so container state (OOMKilled, ExitCode, timestamps) can be
            # inspected before explicit ownership-scoped removal.
            cmd = [docker_cmd, "run", "--name", container_name]
            cmd.extend([
                "--label", "yemenscan.managed=true",
                "--label", "yemenscan.ephemeral=true",
                "--label", f"yemenscan.tool={tool_name}",
            ])
            if scan_id:
                cmd.extend(["--label", f"yemenscan.scan_id={scan_id}"])
            if attempt_id:
                cmd.extend(["--label", f"yemenscan.attempt_id={attempt_id}"])
            if verified_net_mode is not None:
                cmd.extend(["--network", verified_net_mode])
            else:
                docker_network = os.getenv("YEMENSCAN_DOCKER_NETWORK", "").strip()
                if docker_network:
                    cmd.extend(["--network", docker_network])
            if admission.limits is not None:
                cmd.extend(admission.limits.to_docker_flags())
            cmd.extend(["-v", f"{vol_path}:{container_mount}"])
            if extra_volumes:
                for host_p, cont_p in extra_volumes:
                    cmd.extend(["-v", f"{get_docker_volume_path(host_p)}:{cont_p}"])
            if extra_hosts and verified_net_mode is None:
                from core.target_validator import is_safe_ip_address
                for host_name, host_ip in extra_hosts.items():
                    if host_name and host_ip and is_safe_ip_address(str(host_ip)):
                        cmd.extend(["--add-host", f"{host_name}:{host_ip}"])
            cmd.append(image)

            # Tool-specific CLI sanitization for isolated Docker containers
            tool_args = _sanitize_nuclei_args(list(args)) if "nuclei" in image.lower() else list(args)

            cmd.extend(tool_args)

            check_active_lifecycle(scan_id)
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace"
            )
            if scan_id:
                with _LOCK:
                    _ACTIVE_PROCS.setdefault(scan_id, set()).add(proc)
                    _ACTIVE_CONTAINERS.setdefault(scan_id, set()).add(container_name)
                    if attempt_id:
                        _ACTIVE_ATTEMPT_PROCS.setdefault((scan_id, attempt_id), set()).add(proc)

            disable_timeout = False if enforce_timeout else (os.getenv("DISABLE_TOOL_TIMEOUT", "true").lower() in ("true", "1", "yes"))
            effective_timeout: Optional[float] = None if (disable_timeout or timeout is None or (isinstance(timeout, (int, float)) and timeout <= 0)) else float(timeout)
            if total_budget_seconds is not None:
                rem_for_proc = max(0.05, float(total_budget_seconds) - (time.monotonic() - call_started))
                effective_timeout = min(effective_timeout, rem_for_proc) if effective_timeout is not None else rem_for_proc
            effective_idle: Optional[float] = None
            if idle_timeout is not None:
                effective_idle = float(idle_timeout) if idle_timeout > 0 else None
            else:
                env_idle = int(os.getenv("YEMENSCAN_IDLE_WATCHDOG_SECONDS", "420"))
                effective_idle = float(env_idle) if env_idle > 0 else None
            env_no_prog = int(os.getenv("YEMENSCAN_SCAN_NO_PROGRESS_TIMEOUT_SECONDS", "900"))
            effective_no_progress = float(env_no_prog) if env_no_prog > 0 else effective_idle
            env_silent = int(os.getenv("YEMENSCAN_SILENT_PROCESS_GRACE_SECONDS", "1800"))
            effective_silent_grace = (
                max(float(env_silent), effective_idle or 0.0) if env_silent > 0 else effective_idle
            )

            attempt_started = time.time()
            stdout, stderr = _communicate_with_idle_watchdog(
                proc=proc,
                cmd=cmd,
                volume_dir=volume_dir,
                hard_timeout=effective_timeout,
                idle_timeout=effective_idle,
                scan_id=scan_id,
                no_progress_timeout=effective_no_progress,
                silent_grace_timeout=effective_silent_grace,
            )

            if scan_id and is_scan_cancelled(scan_id):
                raise ScanCancelledException(f"Scan {scan_id} was cancelled by user.")
            check_active_lifecycle(scan_id)

            elapsed_s = round(time.time() - attempt_started, 3)
            finished_at_iso = datetime.now(timezone.utc).isoformat()
            term_info, op_err = finalize_container_termination(
                container_name=container_name,
                tool_name=tool_name,
                scan_id=scan_id,
                attempt_id=attempt_id,
                proc_returncode=proc.returncode,
                timed_out=False,
                cancelled=False,
                ownership_lost=False,
                started_at_iso=started_at_iso,
                finished_at_iso=finished_at_iso,
                elapsed_seconds=elapsed_s,
                stderr=stderr,
                docker_cmd=docker_cmd,
                kill_first=False,
            )
            finalized = True
            if proc.returncode == 0:
                _record_last_docker_execution(
                    invocation_id,
                    {
                        "image": image,
                        "scan_id": scan_id,
                        "timed_out": False,
                        "cancelled": False,
                        "partial": False,
                        "return_code": term_info.exit_code if term_info.exit_code is not None else 0,
                        "stderr": stderr or "",
                        "elapsed_seconds": elapsed_s,
                        "timeout_seconds": effective_timeout,
                        "container_termination": term_info.to_dict(),
                        "resource_limits": applied_limits_dict,
                        "operational_error": op_err.to_dict() if op_err else None,
                    },
                    exec_meta=exec_meta,
                )
                if (combine_stderr_on_success or "nuclei" in image.lower()) and stderr:
                    combined = f"{stdout}\n{stderr}".strip() if stdout else stderr
                    return True, combined
                return True, stdout
            else:
                err_msg = (stderr or "").strip()
                if not err_msg:
                    err_msg = (stdout or "").strip()
                _record_last_docker_execution(
                    invocation_id,
                    {
                        "image": image,
                        "scan_id": scan_id,
                        "timed_out": False,
                        "cancelled": False,
                        "partial": False,
                        "return_code": term_info.exit_code if term_info.exit_code is not None else proc.returncode,
                        "stderr": stderr or "",
                        "elapsed_seconds": elapsed_s,
                        "timeout_seconds": effective_timeout,
                        "container_termination": term_info.to_dict(),
                        "resource_limits": applied_limits_dict,
                        "operational_error": op_err.to_dict() if op_err else None,
                    },
                    exec_meta=exec_meta,
                )
                eff_rc = term_info.exit_code if term_info.exit_code is not None else proc.returncode
                last_res = (False, f"Process returned code {eff_rc}: {err_msg}")
                if _can_retry(attempt):
                    continue
                check_active_lifecycle(scan_id)
                return last_res
        except subprocess.TimeoutExpired as te:
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass
            partial_stdout = getattr(te, "stdout", None) or te.output or ""
            if isinstance(partial_stdout, bytes):
                partial_stdout = partial_stdout.decode("utf-8", errors="replace")
            partial_stderr = getattr(te, "stderr", None) or ""
            if isinstance(partial_stderr, bytes):
                partial_stderr = partial_stderr.decode("utf-8", errors="replace")

            elapsed_s = round(time.time() - attempt_started, 3) if "attempt_started" in locals() else None
            term_info, op_err = finalize_container_termination(
                container_name=container_name,
                tool_name=tool_name,
                scan_id=scan_id,
                attempt_id=attempt_id,
                proc_returncode=None,
                timed_out=True,
                cancelled=False,
                ownership_lost=False,
                started_at_iso=started_at_iso,
                finished_at_iso=datetime.now(timezone.utc).isoformat(),
                elapsed_seconds=elapsed_s,
                stderr=partial_stderr,
                error_message=f"Tool execution timed out after {getattr(te, 'timeout', timeout)} seconds",
                exception=te,
                docker_cmd=docker_cmd,
                kill_first=True,
            )
            finalized = True

            # Check if volume directory produced real output evidence before timeout
            # (strictly exclude pre-existing input/manifest files such as nuclei_targets.txt)
            _ignored_input_files = {
                "nuclei_targets.txt",
                "targets.txt",
                "input.txt",
                "hosts.txt",
                "domains.txt",
                "urls.txt",
                "status.json",
                "nuclei_frozen_selection.json",
                "nuclei_template_manifest.json",
            }
            has_vol_evidence = False
            try:
                if volume_dir and os.path.exists(volume_dir):
                    ev_files = [
                        f for f in os.listdir(volume_dir)
                        if not f.startswith(".")
                        and f.lower() not in _ignored_input_files
                        and f.endswith((".jsonl", ".txt", ".json"))
                        and os.path.isfile(os.path.join(volume_dir, f))
                        and os.path.getsize(os.path.join(volume_dir, f)) > 0
                    ]
                    if ev_files:
                        has_vol_evidence = True
            except Exception:
                pass

            has_partial = bool((partial_stdout and len(partial_stdout.strip()) > 0) or has_vol_evidence)
            _record_last_docker_execution(
                invocation_id,
                {
                    "image": image,
                    "scan_id": scan_id,
                    "timed_out": True,
                    "cancelled": False,
                    "partial": has_partial,
                    "return_code": None,
                    "stderr": partial_stderr,
                    "elapsed_seconds": elapsed_s,
                    "timeout_seconds": getattr(te, "timeout", timeout),
                    "error": f"Tool execution timed out after {getattr(te, 'timeout', timeout)} seconds",
                    "container_termination": term_info.to_dict(),
                    "resource_limits": applied_limits_dict,
                    "operational_error": op_err.to_dict() if op_err else None,
                },
                exec_meta=exec_meta,
            )
            if has_partial:
                return True, partial_stdout
            last_res = (False, f"Tool execution timed out after {timeout} seconds")
            if _can_retry(attempt):
                continue
            return last_res
        except ScanCancelledException as sce:
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass
            elapsed_s = round(time.time() - attempt_started, 3) if "attempt_started" in locals() else None
            term_info, op_err = finalize_container_termination(
                container_name=container_name,
                tool_name=tool_name,
                scan_id=scan_id,
                attempt_id=attempt_id,
                proc_returncode=None,
                timed_out=False,
                cancelled=True,
                ownership_lost=False,
                started_at_iso=started_at_iso,
                finished_at_iso=datetime.now(timezone.utc).isoformat(),
                elapsed_seconds=elapsed_s,
                error_message=str(sce),
                exception=sce,
                docker_cmd=docker_cmd,
                kill_first=True,
            )
            finalized = True
            _record_last_docker_execution(
                invocation_id,
                {
                    "image": image,
                    "scan_id": scan_id,
                    "timed_out": False,
                    "cancelled": True,
                    "partial": False,
                    "return_code": None,
                    "stderr": "",
                    "elapsed_seconds": elapsed_s,
                    "timeout_seconds": timeout,
                    "container_termination": term_info.to_dict(),
                    "resource_limits": applied_limits_dict,
                    "operational_error": op_err.to_dict() if op_err else None,
                },
                exec_meta=exec_meta,
            )
            raise
        except Exception as e:
            from core.scan_lifecycle import OwnershipLostError, ScanStalledError
            elapsed_s = round(time.time() - attempt_started, 3) if "attempt_started" in locals() else None
            if is_lifecycle_abort_exception(e):
                is_owner_lost = isinstance(e, OwnershipLostError)
                is_cancelled = isinstance(e, ScanCancelledException)
                is_timed_out = isinstance(e, ScanStalledError) or is_soft_time_limit_exception(e)
                if proc:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                term_info, op_err = finalize_container_termination(
                    container_name=container_name,
                    tool_name=tool_name,
                    scan_id=scan_id,
                    attempt_id=attempt_id,
                    proc_returncode=None,
                    timed_out=is_timed_out,
                    cancelled=is_cancelled,
                    ownership_lost=is_owner_lost,
                    started_at_iso=started_at_iso,
                    finished_at_iso=datetime.now(timezone.utc).isoformat(),
                    elapsed_seconds=elapsed_s,
                    error_message=str(e),
                    exception=e,
                    docker_cmd=docker_cmd,
                    kill_first=True,
                )
                finalized = True
                _record_last_docker_execution(
                    invocation_id,
                    {
                        "image": image,
                        "scan_id": scan_id,
                        "timed_out": is_timed_out,
                        "cancelled": is_cancelled,
                        "partial": False,
                        "return_code": None,
                        "stderr": "",
                        "error": str(e),
                        "elapsed_seconds": elapsed_s,
                        "timeout_seconds": timeout,
                        "container_termination": term_info.to_dict(),
                        "resource_limits": applied_limits_dict,
                        "operational_error": op_err.to_dict() if op_err else None,
                    },
                    exec_meta=exec_meta,
                )
                raise
            term_info, op_err = finalize_container_termination(
                container_name=container_name,
                tool_name=tool_name,
                scan_id=scan_id,
                attempt_id=attempt_id,
                proc_returncode=proc.returncode if proc is not None else None,
                timed_out=False,
                cancelled=False,
                ownership_lost=False,
                started_at_iso=started_at_iso,
                finished_at_iso=datetime.now(timezone.utc).isoformat(),
                elapsed_seconds=elapsed_s,
                error_message=str(e),
                exception=e,
                docker_cmd=docker_cmd,
                kill_first=bool(proc is not None and proc.poll() is None),
            )
            finalized = True
            _record_last_docker_execution(
                invocation_id,
                {
                    "image": image,
                    "scan_id": scan_id,
                    "timed_out": False,
                    "cancelled": False,
                    "partial": False,
                    "return_code": None,
                    "stderr": "",
                    "error": str(e),
                    "elapsed_seconds": elapsed_s,
                    "timeout_seconds": timeout,
                    "container_termination": term_info.to_dict(),
                    "resource_limits": applied_limits_dict,
                    "operational_error": op_err.to_dict() if op_err else None,
                },
                exec_meta=exec_meta,
            )
            last_res = (False, f"Exception while running {image}: {str(e)}")
            if _can_retry(attempt):
                continue
            check_active_lifecycle(scan_id)
            return last_res
        finally:
            if not finalized and (subprocess.Popen is _REAL_SUBPROCESS_POPEN and subprocess.run is _REAL_SUBPROCESS_RUN):
                try:
                    remove_container_safely(
                        container_name,
                        docker_cmd,
                        expected_scan_id=scan_id,
                        expected_attempt_id=attempt_id,
                    )
                except Exception:
                    pass
            rmgr.release(container_name)
            if scan_id and proc:
                with _LOCK:
                    if scan_id in _ACTIVE_PROCS:
                        _ACTIVE_PROCS[scan_id].discard(proc)
                    if attempt_id and (scan_id, attempt_id) in _ACTIVE_ATTEMPT_PROCS:
                        _ACTIVE_ATTEMPT_PROCS[(scan_id, attempt_id)].discard(proc)
                        if not _ACTIVE_ATTEMPT_PROCS[(scan_id, attempt_id)]:
                            _ACTIVE_ATTEMPT_PROCS.pop((scan_id, attempt_id), None)
                    if scan_id in _ACTIVE_CONTAINERS:
                        _ACTIVE_CONTAINERS[scan_id].discard(container_name)

    return last_res

def run_local_tool(
    cmd: List[str],
    cwd: str,
    timeout: int = 60,
    scan_id: Optional[str] = None,
    combine_stderr_on_success: bool = False,
    exec_meta: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str]:
    """Executes a local command line tool with working directory, timeout, and lifecycle cancellation/stall support."""
    check_active_lifecycle(scan_id)

    proc: Optional[subprocess.Popen] = None
    started_at = time.monotonic()
    try:
        check_active_lifecycle(scan_id)
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=cwd,
            encoding="utf-8",
            errors="replace"
        )
        if scan_id:
            with _LOCK:
                _ACTIVE_PROCS.setdefault(scan_id, set()).add(proc)

        disable_timeout = os.getenv("DISABLE_TOOL_TIMEOUT", "true").lower() in ("true", "1", "yes")
        effective_timeout = None if (disable_timeout or timeout is None or (isinstance(timeout, (int, float)) and timeout <= 0)) else timeout
        if isinstance(proc, _REAL_SUBPROCESS_POPEN):
            stdout, stderr = _communicate_with_idle_watchdog(
                proc=proc,
                cmd=cmd,
                volume_dir=cwd,
                hard_timeout=effective_timeout,
                idle_timeout=None,
                scan_id=scan_id,
            )
        else:
            stdout, stderr = proc.communicate(timeout=effective_timeout)

        elapsed_s = round(time.monotonic() - started_at, 3)
        if exec_meta is not None:
            exec_meta.update({
                "stderr": stderr or "",
                "return_code": proc.returncode,
                "elapsed_seconds": elapsed_s,
                "timed_out": False,
            })

        check_active_lifecycle(scan_id)

        if proc.returncode == 0:
            is_nuclei_cmd = bool(cmd) and os.path.basename(str(cmd[0])).lower().startswith("nuclei")
            if (combine_stderr_on_success or is_nuclei_cmd) and stderr:
                combined = f"{stdout}\n{stderr}".strip() if stdout else stderr
                return True, combined
            return True, stdout
        else:
            err_msg = (stderr or "").strip()
            if not err_msg:
                err_msg = (stdout or "").strip()
            return False, f"Process returned code {proc.returncode}: {err_msg}"
    except subprocess.TimeoutExpired as te:
        elapsed_s = round(time.monotonic() - started_at, 3)
        if exec_meta is not None:
            exec_meta.update({
                "stderr": getattr(te, "stderr", "") or "",
                "return_code": None,
                "elapsed_seconds": elapsed_s,
                "timed_out": True,
            })
        if proc:
            proc.kill()
        return False, f"Execution timed out after {timeout} seconds"
    except ScanCancelledException:
        if proc:
            try:
                proc.kill()
            except Exception:
                pass
        raise
    except Exception as e:
        if is_lifecycle_abort_exception(e):
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass
            raise
        return False, f"Exception executing local tool: {str(e)}"
    finally:
        if scan_id and proc:
            with _LOCK:
                if scan_id in _ACTIVE_PROCS:
                    _ACTIVE_PROCS[scan_id].discard(proc)
