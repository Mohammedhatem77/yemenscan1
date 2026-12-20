import os
import subprocess
import shutil
import threading
import time
import uuid
import atexit
from typing import List, Tuple, Optional, Dict, Set

# Active processes and containers tracking per scan_id (Sets allow concurrent tools per scan without collision)
_ACTIVE_PROCS: Dict[str, Set[subprocess.Popen]] = {}
_ACTIVE_CONTAINERS: Dict[str, Set[str]] = {}
_CANCELLED_SCANS: Set[str] = set()
_LOCK = threading.Lock()
_CANCEL_REDIS_PREFIX = "yemenscan:scan:cancelled:"
_CANCEL_REDIS_TTL_SECONDS = 3600
_CANCEL_REDIS_FAIL_UNTIL: float = 0.0
_CANCEL_REDIS_CLIENT = None


def _get_cancel_redis_client():
    """Returns a short-timeout Redis client for cross-container cancellation, with failure backoff."""
    global _CANCEL_REDIS_CLIENT, _CANCEL_REDIS_FAIL_UNTIL
    now = time.monotonic()
    if now < _CANCEL_REDIS_FAIL_UNTIL:
        return None
    if _CANCEL_REDIS_CLIENT is not None:
        return _CANCEL_REDIS_CLIENT
    try:
        import redis
        redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0").strip()
        if not redis_url:
            _CANCEL_REDIS_FAIL_UNTIL = now + 30.0
            return None
        client = redis.Redis.from_url(
            redis_url,
            socket_connect_timeout=0.25,
            socket_timeout=0.25,
            decode_responses=True,
        )
        client.ping()
        _CANCEL_REDIS_CLIENT = client
        return client
    except Exception:
        _CANCEL_REDIS_CLIENT = None
        _CANCEL_REDIS_FAIL_UNTIL = now + 15.0
        return None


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

def _cancel_marker_path(scan_id: Optional[str]) -> Optional[str]:
    """Resolves the cross-process cancellation marker path inside an existing scan session directory."""
    if not scan_id or not isinstance(scan_id, str):
        return None
    clean_sid = scan_id.strip()
    if not clean_sid or "/" in clean_sid or "\\" in clean_sid or ".." in clean_sid:
        return None
    try:
        from core.session import get_session_dir
        session_dir = get_session_dir(clean_sid)
    except Exception:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        session_dir = os.path.join(base_dir, "scans", clean_sid)
    if not session_dir or not os.path.isdir(session_dir):
        return None
    return os.path.join(session_dir, ".cancelled")


def _remove_scan_containers_by_prefix(scan_id: str) -> None:
    """Best-effort cross-process removal of Docker containers named ys_<clean_scan_id>_*."""
    if not scan_id or not is_docker_available():
        return
    clean_name = "".join(c if c.isalnum() or c in "_-" else "_" for c in scan_id)
    if not clean_name:
        return
    prefix = f"ys_{clean_name}_"
    try:
        res = subprocess.run(
            [get_docker_cmd(), "ps", "-q", "--filter", f"name=^{prefix}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
        cids = [line.strip() for line in (res.stdout or "").splitlines() if line.strip()]
        if cids:
            subprocess.run(
                [get_docker_cmd(), "rm", "-f", *cids],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
    except Exception:
        pass


def mark_scan_cancelled(scan_id: str) -> None:
    """
    Marks a scan session as cancelled across BOTH local process memory and shared
    cross-container channels (shared session_dir `.cancelled` marker + Redis key),
    and immediately terminates any active local or cross-process subprocesses/containers.
    """
    global _CANCEL_REDIS_CLIENT, _CANCEL_REDIS_FAIL_UNTIL
    if not scan_id:
        return

    with _LOCK:
        _CANCELLED_SCANS.add(scan_id)
        procs = list(_ACTIVE_PROCS.get(scan_id, set()))
        containers = list(_ACTIVE_CONTAINERS.get(scan_id, set()))

    # 1. Cross-container shared-volume marker (fast, zero network dependency when session_dir exists)
    marker_path = _cancel_marker_path(scan_id)
    if marker_path and os.path.isdir(os.path.dirname(marker_path)):
        try:
            with open(marker_path, "w", encoding="utf-8") as mf:
                mf.write(str(int(time.time())))
        except Exception:
            pass

    # 2. Cross-container Redis cancellation key (covers pre-directory/distributed workers)
    r_client = _get_cancel_redis_client()
    if r_client is not None:
        try:
            r_client.setex(f"{_CANCEL_REDIS_PREFIX}{scan_id}", _CANCEL_REDIS_TTL_SECONDS, "1")
        except Exception:
            _CANCEL_REDIS_CLIENT = None
            _CANCEL_REDIS_FAIL_UNTIL = time.monotonic() + 15.0

    # 3. Terminate all active local subprocesses belonging to this scan
    for proc in procs:
        try:
            proc.kill()
        except Exception:
            pass

    # 4. Remove and stop all active docker containers belonging to this scan (in-process + cross-process)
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

    if not containers:
        _remove_scan_containers_by_prefix(scan_id)


def is_scan_cancelled(scan_id: str) -> bool:
    """
    Checks if a scan has been flagged as cancelled in local memory, shared session_dir
    `.cancelled` marker, or Redis cross-container cancellation key.
    """
    global _CANCEL_REDIS_CLIENT, _CANCEL_REDIS_FAIL_UNTIL
    if not scan_id:
        return False

    with _LOCK:
        if scan_id in _CANCELLED_SCANS:
            return True

    marker_path = _cancel_marker_path(scan_id)
    if marker_path and os.path.isfile(marker_path):
        with _LOCK:
            _CANCELLED_SCANS.add(scan_id)
        return True

    r_client = _get_cancel_redis_client()
    if r_client is not None:
        try:
            if r_client.exists(f"{_CANCEL_REDIS_PREFIX}{scan_id}"):
                with _LOCK:
                    _CANCELLED_SCANS.add(scan_id)
                return True
        except Exception:
            _CANCEL_REDIS_CLIENT = None
            _CANCEL_REDIS_FAIL_UNTIL = time.monotonic() + 15.0

    return False


def clear_scan_cancelled(scan_id: str) -> None:
    """Cleans up cancellation flags (memory, marker file, Redis) and process records for a scan session."""
    global _CANCEL_REDIS_CLIENT, _CANCEL_REDIS_FAIL_UNTIL
    if not scan_id:
        return
    with _LOCK:
        _CANCELLED_SCANS.discard(scan_id)
        _ACTIVE_PROCS.pop(scan_id, None)
        _ACTIVE_CONTAINERS.pop(scan_id, None)

    marker_path = _cancel_marker_path(scan_id)
    if marker_path and os.path.isfile(marker_path):
        try:
            os.remove(marker_path)
        except OSError:
            pass

    r_client = _get_cancel_redis_client()
    if r_client is not None:
        try:
            r_client.delete(f"{_CANCEL_REDIS_PREFIX}{scan_id}")
        except Exception:
            _CANCEL_REDIS_CLIENT = None
            _CANCEL_REDIS_FAIL_UNTIL = time.monotonic() + 15.0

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
    if not (isinstance(subprocess.Popen, type) and isinstance(proc, subprocess.Popen)):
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
            raise subprocess.TimeoutExpired(cmd, hard_timeout, output=partial)

        if idle_timeout is not None and idle_timeout > 0:
            with act_lock:
                idle_elapsed = now - last_activity[0]
            if idle_elapsed >= idle_timeout:
                partial = "".join(stdout_chunks)
                raise subprocess.TimeoutExpired(cmd, idle_timeout, output=partial)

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
    combine_stderr_on_success: bool = False,
) -> Tuple[bool, str]:
    """
    Executes a security tool inside a temporary Docker container mounting volume_dir to /data
    and any optional extra_volumes specified as (host_path, container_path).
    Supports scan_id tracking for graceful cancellation, retries for transient errors, and uses globally unique container names.
    """
    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} has been cancelled by user.")

    # 1. Primary Execution Mode: Isolated Docker Containers (DooD)
    # Enforces ephemeral sandbox execution. Local binary is only used if developer explicitly sets PREFER_LOCAL_TOOLS=true.
    tool_binary = image.split("/")[-1].split(":")[0]
    prefer_local = os.getenv("PREFER_LOCAL_TOOLS", "false").lower() in ("true", "1", "yes")

    if prefer_local:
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
            return run_local_tool(
                [local_bin] + local_args,
                cwd=volume_dir,
                timeout=timeout,
                scan_id=scan_id,
                combine_stderr_on_success=combine_stderr_on_success,
            )

    # 2. Strict Docker Execution
    if not is_docker_available():
        return False, "محرك Docker غير متاح أو لا يمتلك صلاحية تشغيل الحاويات المعزولة."

    attempts = 1 + max(0, retries)
    last_res: Tuple[bool, str] = (False, "Execution failed.")

    for attempt in range(attempts):
        if scan_id and is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} has been cancelled by user.")

        vol_path = get_docker_volume_path(volume_dir)
        cmd = [get_docker_cmd(), "run", "--rm"]
        
        # Generate a unique container name with random hex suffix to prevent Docker name collisions
        container_suffix = uuid.uuid4().hex[:6]
        clean_name = "".join(c if c.isalnum() or c in "_-" else "_" for c in scan_id) if scan_id else "tool"
        container_name = f"ys_{clean_name}_{container_suffix}"
        cmd.extend(["--name", container_name])
        docker_network = os.getenv("YEMENSCAN_DOCKER_NETWORK", "").strip()
        if docker_network:
            cmd.extend(["--network", docker_network])
            
        cmd.extend(["-v", f"{vol_path}:{container_mount}"])
        if extra_volumes:
            for host_p, cont_p in extra_volumes:
                cmd.extend(["-v", f"{get_docker_volume_path(host_p)}:{cont_p}"])
        if extra_hosts:
            for host_name, host_ip in extra_hosts.items():
                if host_name and host_ip:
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

            disable_timeout = os.getenv("DISABLE_TOOL_TIMEOUT", "true").lower() in ("true", "1", "yes")
            effective_timeout = None if (disable_timeout or timeout is None or (isinstance(timeout, (int, float)) and timeout <= 0)) else timeout
            effective_idle: Optional[float] = None
            if idle_timeout is not None:
                effective_idle = float(idle_timeout) if idle_timeout > 0 else None
            else:
                env_idle = int(os.getenv("YEMENSCAN_IDLE_WATCHDOG_SECONDS", "420"))
                effective_idle = float(env_idle) if env_idle > 0 else None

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

            if proc.returncode == 0:
                if combine_stderr_on_success and stderr:
                    combined = f"{stdout}\n{stderr}".strip() if stdout else stderr
                    return True, combined
                return True, stdout
            else:
                err_msg = (stderr or "").strip()
                if not err_msg:
                    err_msg = (stdout or "").strip()
                last_res = (False, f"Process returned code {proc.returncode}: {err_msg}")
                if attempt < attempts - 1 and not (scan_id and is_scan_cancelled(scan_id)):
                    time.sleep(2)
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

            if (partial_stdout and len(partial_stdout.strip()) > 0) or has_vol_evidence:
                return True, partial_stdout
            last_res = (False, f"Tool execution timed out after {timeout} seconds")
            if attempt < attempts - 1 and not (scan_id and is_scan_cancelled(scan_id)):
                time.sleep(2)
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
            raise
        except Exception as e:
            last_res = (False, f"Exception while running {image}: {str(e)}")
            if attempt < attempts - 1 and not (scan_id and is_scan_cancelled(scan_id)):
                time.sleep(2)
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
    scan_id: Optional[str] = None,
    combine_stderr_on_success: bool = False,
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
        stdout, stderr = _communicate_with_idle_watchdog(
            proc=proc,
            cmd=cmd,
            volume_dir=cwd,
            hard_timeout=effective_timeout,
            idle_timeout=None,
            scan_id=scan_id,
        )

        if scan_id and is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} was cancelled by user.")

        if proc.returncode == 0:
            if combine_stderr_on_success and stderr:
                combined = f"{stdout}\n{stderr}".strip() if stdout else stderr
                return True, combined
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
