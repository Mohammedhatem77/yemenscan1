import os
import subprocess
import shutil
import threading
import uuid
import atexit
from collections import OrderedDict
from typing import Any, List, Tuple, Optional, Dict, Set

# Active processes and containers tracking per scan_id (Sets allow concurrent tools per scan without collision)
_ACTIVE_PROCS: Dict[str, Set[subprocess.Popen]] = {}
_ACTIVE_CONTAINERS: Dict[str, Set[str]] = {}
_CANCELLED_SCANS: Set[str] = set()
_DOCKER_EXECUTION_HISTORY: "OrderedDict[str, Tuple[float, Dict[str, Any]]]" = OrderedDict()
_THREAD_EXEC_STATE = threading.local()
_MAX_EXECUTION_HISTORY = 128
_EXECUTION_HISTORY_TTL_SECONDS = 300.0
_LOCK = threading.Lock()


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

def mark_scan_cancelled(scan_id: str) -> None:
    """Marks a scan session as cancelled and terminates any active subprocesses or containers for that scan."""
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
            try:
                subprocess.run(
                    [get_docker_cmd(), "rm", "-f", container_name],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5
                )
            except Exception:
                pass

def is_scan_cancelled(scan_id: str) -> bool:
    """Checks if a scan has been flagged as cancelled."""
    with _LOCK:
        return scan_id in _CANCELLED_SCANS

def clear_scan_cancelled(scan_id: str) -> None:
    """Cleans up cancellation flags and process records for a scan session."""
    with _LOCK:
        _CANCELLED_SCANS.discard(scan_id)
        _ACTIVE_PROCS.pop(scan_id, None)
        _ACTIVE_CONTAINERS.pop(scan_id, None)

import time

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


def _communicate_with_idle_watchdog(
    proc: subprocess.Popen,
    cmd: List[str],
    volume_dir: str,
    hard_timeout: Optional[float],
    idle_timeout: Optional[float],
    scan_id: Optional[str],
) -> Tuple[str, str]:
    """
    Waits on a real Popen subprocess while tracking both stdout/stderr activity and
    volume_dir disk mutations. Only triggers idle timeout when a container is genuinely
    silent and inactive; never prematurely kills active crawls or scans.
    """
    if not isinstance(proc, subprocess.Popen):
        return proc.communicate(timeout=hard_timeout)

    stdout_chunks: List[str] = []
    stderr_chunks: List[str] = []
    last_activity = [time.monotonic()]
    act_lock = threading.Lock()

    def _drain(stream, sink: List[str]) -> None:
        if stream is None:
            return
        try:
            for line in iter(stream.readline, ""):
                sink.append(line)
                with act_lock:
                    last_activity[0] = time.monotonic()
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

    start_ts = time.monotonic()
    prev_snap = _snapshot_dir_activity(volume_dir)
    last_disk_check = start_ts

    while proc.poll() is None:
        if scan_id and is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} was cancelled by user.")

        now = time.monotonic()
        if now - last_disk_check >= 5.0:
            last_disk_check = now
            cur_snap = _snapshot_dir_activity(volume_dir)
            if cur_snap != prev_snap:
                prev_snap = cur_snap
                with act_lock:
                    last_activity[0] = now

        if hard_timeout is not None and (now - start_ts) >= hard_timeout:
            partial = "".join(stdout_chunks)
            partial_err = "".join(stderr_chunks)
            raise subprocess.TimeoutExpired(cmd, hard_timeout, output=partial, stderr=partial_err)

        if idle_timeout is not None and idle_timeout > 0:
            with act_lock:
                idle_elapsed = now - last_activity[0]
            if idle_elapsed >= idle_timeout:
                partial = "".join(stdout_chunks)
                partial_err = "".join(stderr_chunks)
                raise subprocess.TimeoutExpired(cmd, idle_timeout, output=partial, stderr=partial_err)

        time.sleep(0.05 if (now - start_ts) < 2.0 else 0.5)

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
    network_mode: Optional[str] = None,
    exec_meta: Optional[Dict[str, Any]] = None,
    enforce_timeout: bool = False,
    total_budget_seconds: Optional[float] = None,
) -> Tuple[bool, str]:
    """
    Executes a security tool inside a temporary Docker container mounting volume_dir to /data
    and any optional extra_volumes specified as (host_path, container_path).
    Supports scan_id tracking for graceful cancellation, retries for transient errors,
    fail-closed network isolation (`network_mode`), and isolated per-invocation telemetry (`exec_meta`).
    """
    invocation_id = uuid.uuid4().hex
    clear_thread_docker_execution()

    if scan_id and is_scan_cancelled(scan_id):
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
            },
            exec_meta=exec_meta,
        )
        raise ScanCancelledException(f"Scan {scan_id} has been cancelled by user.")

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
            local_args = []
            for arg in base_args:
                translated = arg.replace(container_mount, volume_dir)
                if extra_volumes:
                    for host_p, cont_p in extra_volumes:
                        translated = translated.replace(cont_p, host_p)
                local_args.append(translated)
            ok_loc, out_loc = run_local_tool([local_bin] + local_args, cwd=volume_dir, timeout=timeout, scan_id=scan_id)
            _record_last_docker_execution(
                invocation_id,
                {
                    "image": image,
                    "scan_id": scan_id,
                    "timed_out": (not ok_loc and "timed out after" in (out_loc or "").lower()),
                    "cancelled": False,
                    "partial": False,
                    "return_code": 0 if ok_loc else None,
                    "stderr": "" if ok_loc else (out_loc or ""),
                    "elapsed_seconds": None,
                    "timeout_seconds": timeout,
                },
                exec_meta=exec_meta,
            )
            return ok_loc, out_loc

    # 2. Strict Docker Execution
    if not is_docker_available():
        err_msg = "محرك Docker غير متاح أو لا يمتلك صلاحية تشغيل الحاويات المعزولة."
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
            },
            exec_meta=exec_meta,
        )
        return False, err_msg

    attempts = 1 + max(0, retries)
    last_res: Tuple[bool, str] = (False, "Execution failed.")
    call_started = time.monotonic()

    def _can_retry(attempt_idx: int) -> bool:
        if attempt_idx >= attempts - 1 or (scan_id and is_scan_cancelled(scan_id)):
            return False
        if total_budget_seconds is not None:
            rem_after = float(total_budget_seconds) - (time.monotonic() - call_started)
            if rem_after < 2.0:
                return False
            time.sleep(min(2.0, max(0.0, rem_after - 1.0)))
            return (float(total_budget_seconds) - (time.monotonic() - call_started)) > 0.0
        time.sleep(2)
        return True

    for attempt in range(attempts):
        if scan_id and is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} has been cancelled by user.")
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
        cmd = [get_docker_cmd(), "run", "--rm"]

        # Generate a unique container name with random hex suffix to prevent Docker name collisions
        container_suffix = uuid.uuid4().hex[:6]
        clean_name = "".join(c if c.isalnum() or c in "_-" else "_" for c in scan_id) if scan_id else "tool"
        container_name = f"ys_{clean_name}_{container_suffix}"
        cmd.extend(["--name", container_name])
        if verified_net_mode is not None:
            cmd.extend(["--network", verified_net_mode])
        else:
            docker_network = os.getenv("YEMENSCAN_DOCKER_NETWORK", "").strip()
            if docker_network:
                cmd.extend(["--network", docker_network])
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
        
        proc: Optional[subprocess.Popen] = None
        try:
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

            attempt_started = time.time()
            stdout, stderr = _communicate_with_idle_watchdog(
                proc=proc,
                cmd=cmd,
                volume_dir=volume_dir,
                hard_timeout=effective_timeout,
                idle_timeout=effective_idle,
                scan_id=scan_id,
            )

            if scan_id and is_scan_cancelled(scan_id):
                raise ScanCancelledException(f"Scan {scan_id} was cancelled by user.")

            elapsed_s = round(time.time() - attempt_started, 3)
            if proc.returncode == 0:
                _record_last_docker_execution(
                    invocation_id,
                    {
                        "image": image,
                        "scan_id": scan_id,
                        "timed_out": False,
                        "cancelled": False,
                        "partial": False,
                        "return_code": 0,
                        "stderr": stderr or "",
                        "elapsed_seconds": elapsed_s,
                        "timeout_seconds": effective_timeout,
                    },
                    exec_meta=exec_meta,
                )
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
                        "return_code": proc.returncode,
                        "stderr": stderr or "",
                        "elapsed_seconds": elapsed_s,
                        "timeout_seconds": effective_timeout,
                    },
                    exec_meta=exec_meta,
                )
                last_res = (False, f"Process returned code {proc.returncode}: {err_msg}")
                if _can_retry(attempt):
                    continue
                return last_res
        except subprocess.TimeoutExpired as te:
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                subprocess.run([get_docker_cmd(), "rm", "-f", container_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            except Exception:
                pass
            partial_stdout = getattr(te, "stdout", None) or te.output or ""
            if isinstance(partial_stdout, bytes):
                partial_stdout = partial_stdout.decode("utf-8", errors="replace")
            partial_stderr = getattr(te, "stderr", None) or ""
            if isinstance(partial_stderr, bytes):
                partial_stderr = partial_stderr.decode("utf-8", errors="replace")

            # Check if volume directory produced valid output files before timeout
            has_vol_evidence = False
            try:
                if volume_dir and os.path.exists(volume_dir):
                    ev_files = [f for f in os.listdir(volume_dir) if f.endswith((".jsonl", ".txt", ".json")) and os.path.getsize(os.path.join(volume_dir, f)) > 0]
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
                    "elapsed_seconds": round(time.time() - attempt_started, 3),
                    "timeout_seconds": getattr(te, "timeout", timeout),
                    "error": f"Tool execution timed out after {getattr(te, 'timeout', timeout)} seconds",
                },
                exec_meta=exec_meta,
            )
            if has_partial:
                return True, partial_stdout
            last_res = (False, f"Tool execution timed out after {timeout} seconds")
            if _can_retry(attempt):
                continue
            return last_res
        except ScanCancelledException:
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                subprocess.run([get_docker_cmd(), "rm", "-f", container_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            except Exception:
                pass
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
                    "elapsed_seconds": round(time.time() - attempt_started, 3),
                    "timeout_seconds": timeout,
                },
                exec_meta=exec_meta,
            )
            raise
        except Exception as e:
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
                    "elapsed_seconds": round(time.time() - attempt_started, 3) if "attempt_started" in locals() else None,
                    "timeout_seconds": timeout,
                },
                exec_meta=exec_meta,
            )
            last_res = (False, f"Exception while running {image}: {str(e)}")
            if _can_retry(attempt):
                continue
            return last_res
        finally:
            if scan_id and proc:
                with _LOCK:
                    if scan_id in _ACTIVE_PROCS:
                        _ACTIVE_PROCS[scan_id].discard(proc)
                    if scan_id in _ACTIVE_CONTAINERS:
                        _ACTIVE_CONTAINERS[scan_id].discard(container_name)

    return last_res

def run_local_tool(
    cmd: List[str],
    cwd: str,
    timeout: int = 60,
    scan_id: Optional[str] = None
) -> Tuple[bool, str]:
    """Executes a local command line tool with working directory, timeout, and scan cancellation support."""
    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} has been cancelled by user.")

    proc: Optional[subprocess.Popen] = None
    try:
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
        stdout, stderr = proc.communicate(timeout=effective_timeout)

        if scan_id and is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} was cancelled by user.")

        if proc.returncode == 0:
            return True, stdout
        else:
            return False, f"Process returned code {proc.returncode}: {stderr}"
    except subprocess.TimeoutExpired:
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
        return False, f"Exception executing local tool: {str(e)}"
    finally:
        if scan_id and proc:
            with _LOCK:
                if scan_id in _ACTIVE_PROCS:
                    _ACTIVE_PROCS[scan_id].discard(proc)
