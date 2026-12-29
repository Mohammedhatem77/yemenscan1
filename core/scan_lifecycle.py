"""
Scan Execution Reliability and Adaptive Lifecycle Management for YemenScan.

Provides:
1. Execution identity (`scan_id`, `task_id`, `attempt_id`, `fencing_token`, `owner`).
2. Atomic distributed execution lease (Redis NX+PX with Lua compare-and-renew /
   compare-and-delete + filesystem O_CREAT|O_EXCL mirror & stale-TTL recovery).
3. Background lease heartbeat & progress-based watchdog (distinguishing active
   long-running progress from stalled/dead processes; fail-closed on sustained
   Redis loss or ownership loss).
4. Idempotent task admission gate preventing duplicate/concurrent/superseded/stale
   task execution.
5. Adaptive bounded lifecycle & slice budget planner tied strictly below Celery/Redis
   `visibility_timeout` safety headroom.
6. Attempt-isolated staging, cryptographic stage checkpoints, and fenced atomic
   multi-store result publication + interrupted publication reconciliation.
7. Read-only Redis queue & unacked inspection diagnostics.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import json
import logging
import os
import random
import socket
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

if os.name == "nt":
    import msvcrt
else:
    import fcntl

from core.fs_utils import atomic_replace, atomic_write_json

logger = logging.getLogger("yemenscan.lifecycle")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class OwnershipLostError(RuntimeError):
    """Raised when an execution attempt loses its lease or is superseded by a higher fencing token."""

    def __init__(
        self,
        message: str = "",
        *,
        primary_cause: Optional[str] = None,
        primary_reason: Optional[str] = None,
        secondary_ownership_loss_reason: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.primary_cause = primary_cause
        self.primary_reason = primary_reason
        self.secondary_ownership_loss_reason = secondary_ownership_loss_reason


class ScanStalledError(RuntimeError):
    """Raised when a scan makes zero recorded progress beyond stall_timeout_seconds."""

    def __init__(
        self,
        message: str = "",
        *,
        stall_reason: Optional[str] = None,
        elapsed_seconds: Optional[float] = None,
        limit_seconds: Optional[float] = None,
        secondary_reasons: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        super().__init__(message)
        self.stall_reason = stall_reason
        self.elapsed_seconds = elapsed_seconds
        self.limit_seconds = limit_seconds
        self.secondary_reasons = list(secondary_reasons or [])


class ScanSliceBudgetExceeded(RuntimeError):
    """Raised cleanly at a safe boundary when a bounded Celery slice reaches its soft checkpoint window."""


# ---------------------------------------------------------------------------
# Canonical Lifecycle Status Sets & Constants
# ---------------------------------------------------------------------------

TERMINAL_STATUSES = {
    "completed",
    "failed",
    "stopped",
    "cancelled",
    "blocked_no_targets",
    "timed_out",
}

RECOVERABLE_STATUSES = {
    "stopped",
    "cancelled",
    "partial",
    "failed",
    "timed_out",
    "interrupted",
}

ALL_VALID_STATUSES = {
    "queued",
    "pending",
    "running",
    "completed",
    "partial",
    "failed",
    "stopped",
    "cancelled",
    "interrupted",
    "timed_out",
    "blocked_no_targets",
    "scheduling_failed",
}

COMPLETED_TERMINAL_STATUSES = {
    "completed",
    "failed",
    "stopped",
    "cancelled",
    "blocked_no_targets",
    "partial",
    "timed_out",
}

VISIBILITY_SAFETY_MARGIN = 1800  # 30 minutes buffer below broker visibility_timeout
QUEUE_WAIT_HEADROOM_DEFAULT = int(os.getenv("YEMENSCAN_QUEUE_WAIT_HEADROOM_SECONDS", "1800"))
DEFAULT_VISIBILITY_TIMEOUT = int(os.getenv("YEMENSCAN_CELERY_VISIBILITY_TIMEOUT", "28800"))
DEFAULT_LEASE_TTL = float(os.getenv("YEMENSCAN_SCAN_LEASE_TTL_SECONDS", "300"))
DEFAULT_STALL_TIMEOUT = float(os.getenv("YEMENSCAN_SCAN_STALL_TIMEOUT_SECONDS", "900"))
DEFAULT_NO_PROGRESS_TIMEOUT = float(os.getenv("YEMENSCAN_SCAN_NO_PROGRESS_TIMEOUT_SECONDS", "900"))
DEFAULT_MAX_CONTINUATIONS = int(os.getenv("YEMENSCAN_SCAN_MAX_CONTINUATIONS", "4"))
DEFAULT_ABSOLUTE_MAX_WALL = int(os.getenv("YEMENSCAN_SCAN_ABSOLUTE_MAX_SECONDS", "43200"))

_MANIFEST_LOCK = threading.RLock()
_PROCESS_FILE_LOCKS: Dict[str, threading.RLock] = {}
_MANIFEST_LOCK_DEPTH = threading.local()

_LUA_ADVANCE_FENCING_TOKEN = """
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
local floor_val = tonumber(ARGV[1])
local nxt = cur + 1
if nxt <= floor_val then
    nxt = floor_val + 1
end
redis.call('SET', KEYS[1], tostring(nxt))
return nxt
"""


def _get_process_dir_lock(key: str) -> threading.RLock:
    with _MANIFEST_LOCK:
        lk = _PROCESS_FILE_LOCKS.get(key)
        if lk is None:
            lk = threading.RLock()
            _PROCESS_FILE_LOCKS[key] = lk
        return lk


@contextmanager
def _interprocess_manifest_lock(session_dir: Optional[str], create_dir: bool = False, timeout: float = 15.0) -> Iterator[None]:
    """
    Reentrant cross-process + cross-thread exclusive lock protecting
    `execution_manifest.json` across Celery workers and Web/API processes.
    """
    if not session_dir:
        with _MANIFEST_LOCK:
            yield
        return

    norm_dir = os.path.normcase(os.path.abspath(session_dir))
    if create_dir:
        os.makedirs(norm_dir, exist_ok=True)
    if not os.path.isdir(norm_dir):
        with _MANIFEST_LOCK:
            yield
        return

    tlock = _get_process_dir_lock(norm_dir)
    with tlock:
        depths = getattr(_MANIFEST_LOCK_DEPTH, "depths", None)
        if depths is None:
            depths = {}
            _MANIFEST_LOCK_DEPTH.depths = depths
        depth = depths.get(norm_dir, 0)
        if depth > 0:
            depths[norm_dir] = depth + 1
            try:
                yield
            finally:
                depths[norm_dir] = depth
            return

        lock_path = os.path.join(norm_dir, ".execution_manifest.lock")
        fd: Optional[int] = None
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o666)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"\0")
            if os.name == "nt":
                deadline = time.monotonic() + max(1.0, float(timeout))
                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out acquiring cross-process manifest lock for {norm_dir}")
                        time.sleep(random.uniform(0.004, 0.015))
            else:
                fcntl.flock(fd, fcntl.LOCK_EX)

            depths[norm_dir] = 1
            yield
        finally:
            if norm_dir in depths:
                cur_d = depths.get(norm_dir, 1) - 1
                if cur_d <= 0:
                    depths.pop(norm_dir, None)
                else:
                    depths[norm_dir] = cur_d
            if fd is not None:
                try:
                    if os.name == "nt":
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                try:
                    os.close(fd)
                except OSError:
                    pass


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_utc_now_iso() -> Optional[str]:
    try:
        return _utc_now_iso()
    except Exception:
        return None


def _parse_utc_dt(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _epoch_to_utc_iso(ts: Any) -> Optional[str]:
    try:
        val = float(ts or 0.0)
    except (TypeError, ValueError):
        return None
    if val <= 0.0:
        return None
    try:
        return datetime.fromtimestamp(val, tz=timezone.utc).isoformat()
    except Exception:
        return None


def _calc_elapsed_seconds(started_at: Any, ended_at: Any) -> Optional[float]:
    st_dt = _parse_utc_dt(started_at)
    en_dt = _parse_utc_dt(ended_at)
    if st_dt is None or en_dt is None:
        return None
    return round(max(0.0, (en_dt - st_dt).total_seconds()), 3)


def _is_lifecycle_exc(exc: BaseException) -> bool:
    try:
        from core.runner import is_lifecycle_abort_exception
        return bool(is_lifecycle_abort_exception(exc))
    except Exception:
        return False


def _reset_redis_after_lifecycle_interrupt(client: Any) -> None:
    """Drops pooled sockets if a signal/SoftTimeLimitExceeded interrupted a Redis read mid-protocol."""
    if client is None:
        return
    try:
        client.connection_pool.disconnect()
    except Exception:
        pass


def default_worker_owner() -> str:
    host = socket.gethostname() or "worker"
    return f"{host}:{os.getpid()}:{threading.get_ident()}"


# ---------------------------------------------------------------------------
# Redis Client Helper
# ---------------------------------------------------------------------------

def get_lifecycle_redis_client(redis_url: Optional[str] = None):
    """Returns a Redis client for lifecycle coordination or None if disabled/unreachable."""
    if not redis_url and os.getenv("YEMENSCAN_DISABLE_REDIS", "").strip().lower() in ("1", "true", "yes"):
        return None
    try:
        connect_timeout = max(0.2, float(os.getenv("YEMENSCAN_REDIS_CONNECT_TIMEOUT_SECONDS", "2.0")))
    except (TypeError, ValueError):
        connect_timeout = 2.0
    try:
        socket_timeout = max(0.5, float(os.getenv("YEMENSCAN_REDIS_SOCKET_TIMEOUT_SECONDS", "5.0")))
    except (TypeError, ValueError):
        socket_timeout = 5.0
    try:
        import redis
        target_url = redis_url
        if not target_url:
            from core.celery_app import REDIS_URL
            target_url = REDIS_URL
        client = redis.Redis.from_url(
            target_url,
            socket_connect_timeout=connect_timeout,
            socket_timeout=socket_timeout,
            decode_responses=True,
        )
        client.ping()
        return client
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Execution Identity & Manifest Store
# ---------------------------------------------------------------------------

@dataclass
class ExecutionIdentity:
    scan_id: str
    task_id: str
    attempt_id: str
    fencing_token: int
    owner: str
    dispatch_epoch: int = 0
    started_at: str = field(default_factory=_utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _sha256_file(path: str) -> Optional[str]:
    if not os.path.isfile(path):
        return None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class ExecutionManifestStore:
    """
    Thread-safe & cross-process-safe atomic store for `{session_dir}/execution_manifest.json`.
    Tracks dispatch epochs, superseded Celery task IDs, monotonic fencing tokens,
    cancellation/resume epochs, verified stage checkpoints, and multi-store publication state.
    """

    FILENAME = "execution_manifest.json"

    @classmethod
    def path_for(cls, session_dir: str) -> str:
        return os.path.join(session_dir, cls.FILENAME)

    @classmethod
    def _default_manifest(cls, scan_id: str = "", domain: str = "") -> Dict[str, Any]:
        now = _utc_now_iso()
        return {
            "schema_version": 2,
            "scan_id": scan_id,
            "target_domain": domain,
            "created_at": now,
            "updated_at": now,
            "current_dispatch_epoch": 0,
            "expected_task_id": None,
            "superseded_task_ids": [],
            "current_fencing_token": 0,
            "active_attempt_id": None,
            "published_attempt_id": None,
            "published_fencing_token": 0,
            "published_at": None,
            "publication_state": "none",
            "manual_recovery_required": False,
            "manual_recovery_reason": None,
            "continuations_used": 0,
            "cancellation_epoch": 0,
            "resume_epoch": 0,
            "last_cancellation": None,
            "last_resume": None,
            "pending_continuation": None,
            "attempts": {},
            "checkpoints": {},
            "budget_plan": None,
        }

    @classmethod
    def load(cls, session_dir: str, scan_id: str = "", domain: str = "") -> Dict[str, Any]:
        mpath = cls.path_for(session_dir)
        with _interprocess_manifest_lock(session_dir, create_dir=False):
            if not os.path.isfile(mpath):
                return cls._default_manifest(scan_id=scan_id, domain=domain)
            try:
                with open(mpath, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if not isinstance(data, dict):
                    return cls._default_manifest(scan_id=scan_id, domain=domain)
                defaults = cls._default_manifest(scan_id=scan_id, domain=domain)
                for k, v in defaults.items():
                    data.setdefault(k, v)
                if scan_id and not data.get("scan_id"):
                    data["scan_id"] = scan_id
                if domain and not data.get("target_domain"):
                    data["target_domain"] = domain
                return data
            except Exception:
                return cls._default_manifest(scan_id=scan_id, domain=domain)

    @classmethod
    def save(cls, session_dir: str, manifest: Dict[str, Any]) -> None:
        os.makedirs(session_dir, exist_ok=True)
        manifest["updated_at"] = _utc_now_iso()
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            atomic_write_json(cls.path_for(session_dir), manifest, indent=2, fsync=True)

    @classmethod
    def record_dispatch(
        cls,
        session_dir: str,
        scan_id: str,
        domain: str,
        task_id: str,
        scan_profile: str = "comprehensive",
        resume: bool = False,
        budget_plan: Optional[Dict[str, Any]] = None,
        continuations_used: Optional[int] = None,
        from_attempt_id: Optional[str] = None,
        is_continuation: bool = False,
    ) -> Dict[str, Any]:
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir, scan_id=scan_id, domain=domain)
            prev_task = manifest.get("expected_task_id")
            superseded = list(manifest.get("superseded_task_ids") or [])
            if prev_task and prev_task != task_id and prev_task not in superseded:
                superseded.append(prev_task)
            manifest["superseded_task_ids"] = superseded[-64:]
            manifest["current_dispatch_epoch"] = int(manifest.get("current_dispatch_epoch") or 0) + 1
            manifest["expected_task_id"] = task_id
            manifest["dispatched_at"] = _utc_now_iso()
            manifest["scan_profile"] = scan_profile
            manifest["last_dispatch_resume"] = bool(resume)
            if budget_plan is not None:
                manifest["budget_plan"] = budget_plan
                manifest["applied_slice_budget"] = {
                    "task_id": task_id,
                    "soft_time_limit": int(budget_plan.get("slice_soft_limit") or 0),
                    "hard_time_limit": int(budget_plan.get("slice_hard_limit") or 0),
                    "total_adaptive_ceiling": int(budget_plan.get("total_adaptive_ceiling") or 0),
                    "consumed_seconds": int(budget_plan.get("consumed_seconds") or 0),
                    "remaining_global_budget": int(budget_plan.get("remaining_global_budget") or 0),
                    "pre_discovery_estimate": bool(budget_plan.get("pre_discovery_estimate", True)),
                    "continuations_used": int(continuations_used if continuations_used is not None else (manifest.get("continuations_used") or 0)),
                    "dispatched_at": manifest["dispatched_at"],
                    "is_continuation": bool(is_continuation),
                }
            manifest["next_slice_estimate"] = None
            if continuations_used is not None:
                manifest["continuations_used"] = int(continuations_used)
            if is_continuation:
                manifest["pending_continuation"] = {
                    "next_task_id": task_id,
                    "from_attempt_id": from_attempt_id,
                    "continuations_used": int(continuations_used if continuations_used is not None else (manifest.get("continuations_used") or 0)),
                    "state": "dispatching",
                    "recorded_at": _utc_now_iso(),
                    "dispatch_epoch": manifest["current_dispatch_epoch"],
                }
            if resume:
                manifest["manual_recovery_required"] = False
                manifest["manual_recovery_reason"] = None
            cls.save(session_dir, manifest)
            return manifest

    @classmethod
    def record_next_slice_estimate(
        cls,
        session_dir: str,
        scan_id: str,
        estimate: Dict[str, Any],
    ) -> None:
        """Persists refreshed post-discovery workload estimate for the NEXT slice without altering the applied slice budget."""
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir, scan_id=scan_id)
            manifest["next_slice_estimate"] = {
                **estimate,
                "recorded_at": _utc_now_iso(),
                "for_task_id": manifest.get("expected_task_id"),
            }
            cls.save(session_dir, manifest)

    @classmethod
    def update_pending_continuation_state(
        cls,
        session_dir: str,
        next_task_id: str,
        state: str,
        detail: Optional[str] = None,
    ) -> None:
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir)
            pc = dict(manifest.get("pending_continuation") or {})
            if pc and pc.get("next_task_id") == next_task_id:
                pc["state"] = state
                pc["updated_at"] = _utc_now_iso()
                if detail is not None:
                    pc["detail"] = detail
                manifest["pending_continuation"] = pc
                cls.save(session_dir, manifest)

    @classmethod
    def clear_pending_continuation(cls, session_dir: str, task_id: Optional[str] = None) -> None:
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir)
            pc = manifest.get("pending_continuation")
            if isinstance(pc, dict) and (task_id is None or pc.get("next_task_id") == task_id):
                manifest["pending_continuation"] = None
                cls.save(session_dir, manifest)

    @classmethod
    def allocate_attempt(
        cls,
        session_dir: str,
        scan_id: str,
        task_id: str,
        owner: Optional[str] = None,
        domain: str = "",
        redis_client: Optional[Any] = None,
        db_min_token: int = 0,
    ) -> ExecutionIdentity:
        """
        Allocates a new ExecutionIdentity with a strictly monotonic fencing token
        backed by manifest + DB durable floor (surviving Redis restarts/flushes).
        Callers executing concurrent tasks MUST win `ScanExecutionLease` BEFORE calling
        `allocate_attempt` (use `acquire_owned_attempt`).
        """
        owner_str = owner or default_worker_owner()
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir, scan_id=scan_id, domain=domain)
            status_tok = 0
            st_path = os.path.join(session_dir, "status.json")
            if os.path.isfile(st_path):
                try:
                    with open(st_path, "r", encoding="utf-8") as sf:
                        status_tok = int((json.load(sf) or {}).get("active_fencing_token") or 0)
                except Exception:
                    status_tok = 0
            durable_floor = max(
                int(manifest.get("current_fencing_token") or 0),
                int(manifest.get("published_fencing_token") or 0),
                int(db_min_token or 0),
                status_tok,
            )
            if redis_client is not None:
                raw_tok = redis_client.eval(
                    _LUA_ADVANCE_FENCING_TOKEN,
                    1,
                    f"yemenscan:scan:fencing:{scan_id}",
                    str(durable_floor),
                )
                if isinstance(raw_tok, (int, float, str, bytes)):
                    token = max(durable_floor + 1, int(raw_tok))
                else:
                    token = durable_floor + 1
            else:
                token = durable_floor + 1

            attempt_id = f"att_{token}_{uuid.uuid4().hex[:8]}"
            started_at = _utc_now_iso()
            epoch = int(manifest.get("current_dispatch_epoch") or 0)
            attempts = dict(manifest.get("attempts") or {})
            attempts[attempt_id] = {
                "attempt_id": attempt_id,
                "task_id": task_id,
                "fencing_token": token,
                "owner": owner_str,
                "dispatch_epoch": epoch,
                "status": "running",
                "started_at": started_at,
                "ended_at": None,
                "reason": None,
            }
            manifest["current_fencing_token"] = token
            manifest["active_attempt_id"] = attempt_id
            manifest["attempts"] = attempts
            cls.save(session_dir, manifest)
            return ExecutionIdentity(
                scan_id=scan_id,
                task_id=task_id,
                attempt_id=attempt_id,
                fencing_token=token,
                owner=owner_str,
                dispatch_epoch=epoch,
                started_at=started_at,
            )

    @classmethod
    def mark_attempt_status(
        cls,
        session_dir: str,
        attempt_id: str,
        status: str,
        reason: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
        ended_at: Optional[str] = None,
    ) -> None:
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir)
            attempts = dict(manifest.get("attempts") or {})
            rec = dict(attempts.get(attempt_id) or {"attempt_id": attempt_id})
            rec["status"] = status
            if reason is not None:
                rec["reason"] = reason
            if status in TERMINAL_STATUSES or status in ("interrupted", "partial", "ownership_lost", "continued"):
                rec["ended_at"] = ended_at or _utc_now_iso()
            if isinstance(extra, dict):
                rec.update(extra)
            attempts[attempt_id] = rec
            manifest["attempts"] = attempts
            if manifest.get("active_attempt_id") == attempt_id and status != "running":
                manifest["active_attempt_id"] = None
            cls.save(session_dir, manifest)

    @classmethod
    def record_stage_checkpoint(
        cls,
        session_dir: str,
        stage_name: str,
        attempt_id: str,
        fencing_token: int,
        status: str,
        artifact_files: Sequence[str],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir)
            cur_tok = int(manifest.get("current_fencing_token") or 0)
            if fencing_token < cur_tok:
                raise OwnershipLostError(
                    f"Cannot record checkpoint '{stage_name}': fencing_token {fencing_token} < {cur_tok}"
                )
            artifacts: Dict[str, Dict[str, Any]] = {}
            for rel_name in artifact_files:
                fpath = os.path.join(session_dir, rel_name)
                if os.path.isfile(fpath):
                    artifacts[rel_name] = {
                        "size": os.path.getsize(fpath),
                        "sha256": _sha256_file(fpath),
                    }
            checkpoints = dict(manifest.get("checkpoints") or {})
            checkpoints[stage_name] = {
                "stage": stage_name,
                "status": status,
                "attempt_id": attempt_id,
                "fencing_token": fencing_token,
                "recorded_at": _utc_now_iso(),
                "artifacts": artifacts,
                "metadata": metadata or {},
            }
            manifest["checkpoints"] = checkpoints
            cls.save(session_dir, manifest)

    @classmethod
    def invalidate_stage_checkpoints(
        cls,
        session_dir: str,
        stage_names: Sequence[str],
        fencing_token: Optional[int] = None,
    ) -> None:
        if not session_dir or not os.path.isdir(session_dir) or not stage_names:
            return
        with _interprocess_manifest_lock(session_dir, create_dir=False):
            manifest = cls.load(session_dir)
            if fencing_token is not None:
                cur_tok = int(manifest.get("current_fencing_token") or 0)
                if int(fencing_token) < cur_tok:
                    raise OwnershipLostError(
                        f"Cannot invalidate checkpoints {list(stage_names)}: fencing_token {fencing_token} < {cur_tok}"
                    )
            checkpoints = dict(manifest.get("checkpoints") or {})
            changed = False
            for st_name in stage_names:
                if st_name in checkpoints:
                    checkpoints.pop(st_name, None)
                    changed = True
            if changed:
                manifest["checkpoints"] = checkpoints
                cls.save(session_dir, manifest)

    @classmethod
    def validate_stage_checkpoint(
        cls,
        session_dir: str,
        stage_name: str,
        required_files: Optional[Sequence[str]] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        with _interprocess_manifest_lock(session_dir, create_dir=False):
            manifest = cls.load(session_dir)
            cp = (manifest.get("checkpoints") or {}).get(stage_name)
            if not isinstance(cp, dict):
                return False, {"reason": "checkpoint_missing"}
            st = str(cp.get("status") or "").strip().lower()
            if st not in ("completed", "success", "empty", "not_applicable"):
                return False, {"reason": f"checkpoint_incomplete_status:{st}"}

            artifacts = cp.get("artifacts") or {}
            files_to_check = list(required_files or artifacts.keys())
            for rel_name in files_to_check:
                fpath = os.path.join(session_dir, rel_name)
                if not os.path.isfile(fpath):
                    return False, {"reason": f"missing_artifact:{rel_name}"}
                rec_info = artifacts.get(rel_name)
                if isinstance(rec_info, dict) and rec_info.get("sha256"):
                    actual_hash = _sha256_file(fpath)
                    if actual_hash != rec_info["sha256"]:
                        return False, {"reason": f"checksum_mismatch:{rel_name}"}
                if rel_name.endswith(".json"):
                    try:
                        with open(fpath, "r", encoding="utf-8") as jf:
                            json.load(jf)
                    except Exception:
                        return False, {"reason": f"corrupt_json:{rel_name}"}
            return True, dict(cp)

    @classmethod
    def set_publication_state(
        cls,
        session_dir: str,
        attempt_id: str,
        fencing_token: int,
        state: str,
        detail: Optional[str] = None,
        published_at: Optional[str] = None,
    ) -> None:
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir)
            cur_tok = int(manifest.get("current_fencing_token") or 0)
            if fencing_token < cur_tok:
                raise OwnershipLostError(
                    f"Cannot advance publication state to '{state}': fencing_token {fencing_token} < {cur_tok}"
                )
            manifest["publication_state"] = state
            if detail is not None:
                manifest["publication_detail"] = detail
            if state == "committed":
                manifest["published_attempt_id"] = attempt_id
                manifest["published_fencing_token"] = fencing_token
                manifest["published_at"] = published_at or _utc_now_iso()
            cls.save(session_dir, manifest)

    @classmethod
    def record_cancellation(cls, session_dir: str, reason: str, requested_by: str = "user") -> Dict[str, Any]:
        """Idempotently records a user stop request without inflating cancellation_epoch on repeats."""
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir)
            prev_task = manifest.get("expected_task_id")
            superseded = list(manifest.get("superseded_task_ids") or [])
            if prev_task and prev_task not in superseded:
                superseded.append(prev_task)
            manifest["superseded_task_ids"] = superseded[-64:]
            manifest["expected_task_id"] = None
            manifest["pending_continuation"] = None
            c_epoch = int(manifest.get("cancellation_epoch") or 0)
            r_cleared = int(((manifest.get("last_resume") or {}).get("clears_cancellation_epoch")) or 0)
            already_active = c_epoch > 0 and r_cleared < c_epoch
            if not already_active:
                c_epoch += 1
                manifest["cancellation_epoch"] = c_epoch
                manifest["last_cancellation"] = {
                    "reason": reason,
                    "requested_by": requested_by,
                    "requested_at": _utc_now_iso(),
                    "cancelled_at_epoch": time.time(),
                    "cancellation_epoch": c_epoch,
                    "superseded_task_id": prev_task,
                    "repeat_requests": 0,
                }
            else:
                lc = dict(manifest.get("last_cancellation") or {})
                lc["repeat_requests"] = int(lc.get("repeat_requests") or 0) + 1
                manifest["last_cancellation"] = lc
            cls.save(session_dir, manifest)
            return {"already_active": already_active, "cancellation_epoch": c_epoch}

    @classmethod
    def record_resume_authorization(
        cls,
        session_dir: str,
        scan_id: str = "",
        requested_by: str = "user",
    ) -> Dict[str, Any]:
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir, scan_id=scan_id)
            r_epoch = int(manifest.get("resume_epoch") or 0) + 1
            manifest["resume_epoch"] = r_epoch
            manifest["last_resume"] = {
                "requested_by": requested_by,
                "resumed_at": _utc_now_iso(),
                "resumed_at_epoch": time.time(),
                "resume_epoch": r_epoch,
                "clears_cancellation_epoch": int(manifest.get("cancellation_epoch") or 0),
            }
            manifest["manual_recovery_required"] = False
            manifest["manual_recovery_reason"] = None
            cls.save(session_dir, manifest)
            return manifest

    @classmethod
    def mark_manual_recovery_required(
        cls,
        session_dir: str,
        scan_id: str,
        reason: str,
        task_id: Optional[str] = None,
    ) -> None:
        with _interprocess_manifest_lock(session_dir, create_dir=True):
            manifest = cls.load(session_dir, scan_id=scan_id)
            manifest["manual_recovery_required"] = True
            manifest["manual_recovery_reason"] = reason
            if task_id:
                superseded = list(manifest.get("superseded_task_ids") or [])
                if task_id not in superseded:
                    superseded.append(task_id)
                manifest["superseded_task_ids"] = superseded[-64:]
            cls.save(session_dir, manifest)


RESUMABLE_SCAN_STATUSES = frozenset({
    "stopped",
    "cancelled",
    "interrupted",
    "partial",
    "failed",
    "timed_out",
})


def authorize_manual_resume(
    session_dir: str,
    scan_id: str,
    domain: str,
    task_id: str,
    scan_profile: str = "comprehensive",
    budget_plan: Optional[Dict[str, Any]] = None,
    requested_by: str = "user",
    redis_client: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Atomically validates and authorizes a manual resume under the cross-process manifest lock.
    Prevents duplicate dispatches, resume during active lease/finalization/publication, and
    closes the race window where status polling misclassifies a pending resume pickup as stranded.
    """
    from core.runner import clear_scan_cancelled, is_lifecycle_abort_exception
    from core.session import get_status, update_status

    with _interprocess_manifest_lock(session_dir, create_dir=True):
        manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id, domain=domain)
        status_dict = get_status(scan_id) or {}
        cur_st = str(status_dict.get("status") or status_dict.get("current_stage") or "").strip().lower()
        pub_state = str(manifest.get("publication_state") or "none").strip().lower()

        cancel_epoch = int(manifest.get("cancellation_epoch") or 0)
        cleared_epoch = int(((manifest.get("last_resume") or {}).get("clears_cancellation_epoch")) or 0)
        stop_pending = cancel_epoch > cleared_epoch
        holder, is_stale = ScanExecutionLease.read_active_lease(scan_id, session_dir, redis_client=redis_client)
        if holder and not is_stale:
            return {
                "eligible": False,
                "reason": "already_running" if (cur_st == "running" and not stop_pending) else "execution_in_progress",
                "detail": "active_lease_held",
            }
        if manifest.get("active_attempt_id"):
            active_att = str(manifest["active_attempt_id"])
            is_dead, dead_reason, last_alive_iso = _is_active_attempt_provably_dead(
                scan_id=scan_id,
                session_dir=session_dir,
                manifest=manifest,
                active_attempt_id=active_att,
                status_dict=status_dict,
                redis_client=redis_client,
            )
            if not is_dead:
                return {
                    "eligible": False,
                    "reason": "already_running" if (cur_st == "running" and not stop_pending) else "execution_in_progress",
                    "detail": "active_attempt_present",
                }
            ScanExecutionLease.cleanup_stale_lease(
                scan_id,
                session_dir,
                expected_attempt_id=active_att,
                redis_client=redis_client,
            )
            try:
                from core.runner import cleanup_scan_containers
                cleanup_scan_containers(scan_id, attempt_id=active_att)
            except Exception:
                pass
            attempts = dict(manifest.get("attempts") or {})
            active_rec = dict(attempts.get(active_att) or {"attempt_id": active_att})
            eff_end = last_alive_iso or _utc_now_iso()
            active_rec["status"] = "interrupted"
            active_rec["reason"] = dead_reason or "worker_lease_expired"
            active_rec["ended_at"] = eff_end
            if last_alive_iso:
                active_rec["last_heartbeat_at"] = last_alive_iso
            calc_elapsed = _calc_elapsed_seconds(active_rec.get("started_at"), eff_end)
            if calc_elapsed is not None:
                active_rec["elapsed_seconds"] = calc_elapsed
            attempts[active_att] = active_rec
            manifest["attempts"] = attempts
            manifest["active_attempt_id"] = None
            ExecutionManifestStore.save(session_dir, manifest)
        if status_dict.get("finalization_in_progress") is True or cur_st in ("stopping", "finalizing"):
            return {"eligible": False, "reason": "finalization_in_progress", "detail": "stop_finalization_active"}
        pc = manifest.get("pending_continuation")
        if isinstance(pc, dict) and pc.get("state") in ("dispatching", "enqueued"):
            return {"eligible": False, "reason": "continuation_in_progress", "detail": "continuation_handoff_active"}
        if pub_state in ("publishing_files", "publishing_db"):
            return {"eligible": False, "reason": "publication_in_progress", "detail": pub_state}
        if cur_st in ("completed", "blocked_no_targets"):
            return {"eligible": False, "reason": "scan_already_completed", "detail": cur_st}
        if cur_st != "running" and cur_st not in RESUMABLE_SCAN_STATUSES:
            return {"eligible": False, "reason": f"status_not_resumable:{cur_st or 'unknown'}", "detail": cur_st}

        expected_task = manifest.get("expected_task_id")
        if expected_task and not manifest.get("manual_recovery_required"):
            existing_attempts = manifest.get("attempts") or {}
            if not any((rec or {}).get("task_id") == expected_task for rec in existing_attempts.values()):
                return {
                    "eligible": False,
                    "reason": "resume_already_dispatched",
                    "detail": expected_task,
                }

        prev_status = cur_st if cur_st in RESUMABLE_SCAN_STATUSES else "interrupted"
        prev_progress = status_dict.get("progress_percentage", 0)
        manifest = ExecutionManifestStore.record_resume_authorization(
            session_dir, scan_id=scan_id, requested_by=requested_by
        )
        clear_scan_cancelled(scan_id)
        manifest = ExecutionManifestStore.record_dispatch(
            session_dir=session_dir,
            scan_id=scan_id,
            domain=domain,
            task_id=task_id,
            scan_profile=scan_profile,
            resume=True,
            budget_plan=budget_plan,
            continuations_used=int(manifest.get("continuations_used") or 0),
        )
        update_status(
            scan_id,
            status="running",
            stage="resuming",
            tool="none",
            is_completed=False,
            has_error=False,
            log_message="▶️ تم اعتماد استئناف عملية الفحص من نقطة التوقف.",
            extra_fields={
                "execution_finished": False,
                "scan_completed_fully": False,
                "finalization_in_progress": False,
                "resume_eligible": False,
                "cancellation_reason": None,
                "error_message": None,
            },
            force_transition=True,
        )
        return {
            "eligible": True,
            "task_id": task_id,
            "resume_epoch": int(manifest.get("resume_epoch") or 0),
            "dispatch_epoch": int(manifest.get("current_dispatch_epoch") or 0),
            "previous_status": prev_status,
            "previous_progress": prev_progress,
        }


def rollback_manual_resume_dispatch(
    session_dir: str,
    scan_id: str,
    task_id: str,
    previous_status: str = "stopped",
    previous_progress: Any = 0,
    reason: str = "resume_dispatch_failed",
) -> None:
    """Restores a non-running resumable state when Celery dispatch fails before worker pickup."""
    from core.session import update_status

    with _interprocess_manifest_lock(session_dir, create_dir=True):
        manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
        if manifest.get("expected_task_id") != task_id:
            return
        attempts = manifest.get("attempts") or {}
        if any((rec or {}).get("task_id") == task_id for rec in attempts.values()):
            return
        manifest["expected_task_id"] = None
        manifest["manual_recovery_required"] = True
        manifest["manual_recovery_reason"] = reason
        ExecutionManifestStore.save(session_dir, manifest)
        restore_st = previous_status if previous_status in RESUMABLE_SCAN_STATUSES else "stopped"
        try:
            prog_val = max(0, min(99, int(previous_progress or 0)))
        except (TypeError, ValueError):
            prog_val = 0
        update_status(
            scan_id,
            status=restore_st,
            stage=restore_st,
            tool="none",
            progress=prog_val,
            is_completed=restore_st == "stopped",
            has_error=True,
            error=f"تعذر إرسال مهمة الاستئناف إلى قائمة التنفيذ ({reason}). يمكنك إعادة المحاولة.",
            extra_fields={
                "execution_finished": True,
                "scan_completed_fully": False,
                "finalization_in_progress": False,
                "resume_eligible": True,
                "manual_recovery_required": True,
            },
            force_transition=True,
        )


# ---------------------------------------------------------------------------
# Atomic Distributed Execution Lease + Heartbeat Watchdog
# ---------------------------------------------------------------------------

_LUA_RENEW_LEASE = """
local cur = redis.call('GET', KEYS[1])
if not cur then
    return 0
end
local matched = (cur == ARGV[1])
if not matched and ARGV[4] and ARGV[4] ~= '' then
    local ok, obj = pcall(cjson.decode, cur)
    if ok and type(obj) == 'table' and obj['lease_token'] == ARGV[4] then
        matched = true
    end
end
if matched then
    redis.call('SET', KEYS[1], ARGV[2], 'PX', tonumber(ARGV[3]))
    return 1
end
return 0
"""

_LUA_RELEASE_LEASE = """
local cur = redis.call('GET', KEYS[1])
if not cur then
    return 0
end
local matched = (cur == ARGV[1])
if not matched and ARGV[2] and ARGV[2] ~= '' then
    local ok, obj = pcall(cjson.decode, cur)
    if ok and type(obj) == 'table' and obj['lease_token'] == ARGV[2] then
        matched = true
    end
end
if matched then
    return redis.call('DEL', KEYS[1])
end
return 0
"""


class ScanExecutionLease:
    """
    Atomic single-active-executor lease combining Redis `SET NX PX` (when in
    distributed mode) with an exclusive filesystem lock mirror `{session_dir}/.execution_lease.json`.
    Uses Lua compare-and-set scripts so one worker can NEVER renew or release another
    worker's lease, fails closed on Redis unavailability in distributed mode,
    and detects stale leases on TTL expiry.
    """

    LEASE_FILENAME = ".execution_lease.json"
    _FS_LOCK = threading.RLock()

    def __init__(
        self,
        scan_id: str,
        session_dir: str,
        identity: ExecutionIdentity,
        ttl_seconds: float = DEFAULT_LEASE_TTL,
        redis_client: Optional[Any] = None,
        local_only: Optional[bool] = None,
    ):
        self.scan_id = scan_id
        self.session_dir = session_dir
        self.identity = identity
        self.ttl_seconds = max(0.5, float(ttl_seconds))

        env_disabled = os.getenv("YEMENSCAN_DISABLE_REDIS", "").strip().lower() in ("1", "true", "yes")
        env_local_mode = os.getenv("YEMENSCAN_LEASE_MODE", "").strip().lower() == "local_only"
        self.local_only = bool(local_only) if local_only is not None else (env_disabled or env_local_mode)
        self._distributed_mode = not self.local_only

        if self.local_only:
            self.redis_client = None
        else:
            self.redis_client = redis_client if redis_client is not None else get_lifecycle_redis_client()

        self.redis_key = f"yemenscan:scan:lease:{scan_id}"
        self.fs_path = os.path.join(session_dir, self.LEASE_FILENAME)

        self._lock = threading.RLock()
        self._acquired = False
        self._acquired_with_redis = False
        self._ownership_lost = False
        self._loss_reason: Optional[str] = None
        self._lease_token: str = uuid.uuid4().hex
        self._current_redis_payload: Optional[str] = None
        self._last_redis_ok_mono: Optional[float] = None

    @property
    def lease_mode(self) -> str:
        return "local_only" if self.local_only else "distributed"

    def _build_payload(self, identity: Optional[ExecutionIdentity] = None) -> str:
        ident = identity or self.identity
        now_epoch = time.time()
        return json.dumps(
            {
                "scan_id": self.scan_id,
                "attempt_id": ident.attempt_id,
                "task_id": ident.task_id,
                "fencing_token": ident.fencing_token,
                "owner": ident.owner,
                "lease_mode": self.lease_mode,
                "lease_token": self._lease_token,
                "ttl_seconds": self.ttl_seconds,
                "acquired_at": ident.started_at,
                "heartbeat_at": now_epoch,
                "expires_at": now_epoch + self.ttl_seconds,
            },
            sort_keys=True,
        )

    @classmethod
    def _is_holder_owner_dead_local(cls, holder: Dict[str, Any]) -> bool:
        """POSIX same-host dead-PID check. Returns True ONLY on ProcessLookupError."""
        if os.name != "posix":
            return False
        owner = str(holder.get("owner") or "")
        parts = owner.split(":")
        if len(parts) != 3:
            return False
        if parts[0] != socket.gethostname():
            return False
        if not parts[1].isdigit():
            return False
        pid = int(parts[1])
        if pid <= 1 or pid == os.getpid():
            return False
        try:
            os.kill(pid, 0)
            return False
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        except Exception:
            return False

    @classmethod
    def read_active_lease(
        cls,
        scan_id: str,
        session_dir: str,
        redis_client: Optional[Any] = None,
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        """
        Inspects active lease (Redis first, then filesystem).
        Returns `(holder_dict_or_None, is_stale)`.
        """
        rc = redis_client if redis_client is not None else get_lifecycle_redis_client()
        if rc is not None:
            try:
                raw = rc.get(f"yemenscan:scan:lease:{scan_id}")
                if raw:
                    holder = json.loads(raw)
                    if isinstance(holder, dict):
                        ttl = float(holder.get("ttl_seconds") or DEFAULT_LEASE_TTL)
                        hb = float(holder.get("heartbeat_at") or 0.0)
                        stale = (time.time() - hb) > ttl if hb > 0 else False
                        if not stale and cls._is_holder_owner_dead_local(holder):
                            stale = True
                        return holder, stale
            except Exception:
                pass

        fs_path = os.path.join(session_dir, cls.LEASE_FILENAME)
        if os.path.isfile(fs_path):
            try:
                with open(fs_path, "r", encoding="utf-8") as fh:
                    holder = json.load(fh)
                if isinstance(holder, dict):
                    ttl = float(holder.get("ttl_seconds") or DEFAULT_LEASE_TTL)
                    hb = float(holder.get("heartbeat_at") or 0.0)
                    stale = (time.time() - hb) > ttl if hb > 0 else True
                    if not stale and cls._is_holder_owner_dead_local(holder):
                        stale = True
                    return holder, stale
            except Exception:
                return None, True
        return None, False

    @classmethod
    def cleanup_stale_lease(
        cls,
        scan_id: str,
        session_dir: str,
        expected_attempt_id: Optional[str] = None,
        redis_client: Optional[Any] = None,
    ) -> bool:
        """Removes a provably stale Redis/filesystem lease without touching live owners."""
        holder, is_stale = cls.read_active_lease(scan_id, session_dir, redis_client=redis_client)
        if not holder or not is_stale:
            return False
        if expected_attempt_id is not None and holder.get("attempt_id") != expected_attempt_id:
            return False

        removed = False
        lease_token = str(holder.get("lease_token") or "")
        rc = redis_client if redis_client is not None else get_lifecycle_redis_client()
        if rc is not None:
            try:
                redis_key = f"yemenscan:scan:lease:{scan_id}"
                raw_val = rc.get(redis_key)
                if raw_val:
                    res = rc.eval(_LUA_RELEASE_LEASE, 1, redis_key, raw_val, lease_token)
                    if int(res or 0) == 1:
                        removed = True
            except Exception:
                pass

        fs_path = os.path.join(session_dir, cls.LEASE_FILENAME)
        with cls._FS_LOCK:
            if os.path.isfile(fs_path):
                try:
                    with open(fs_path, "r", encoding="utf-8") as fh:
                        cur_fs = json.load(fh)
                    if isinstance(cur_fs, dict):
                        att_match = (
                            cur_fs.get("attempt_id") == holder.get("attempt_id")
                            if holder.get("attempt_id") is not None
                            else True
                        )
                        tok_match = (not cur_fs.get("lease_token")) or (not lease_token) or (cur_fs.get("lease_token") == lease_token)
                        if att_match and tok_match:
                            os.unlink(fs_path)
                            removed = True
                except Exception:
                    try:
                        os.unlink(fs_path)
                        removed = True
                    except OSError:
                        pass
        return removed

    @classmethod
    def is_actively_locked(
        cls,
        scan_id: str,
        session_dir: str,
        redis_client: Optional[Any] = None,
    ) -> bool:
        holder, stale = cls.read_active_lease(scan_id, session_dir, redis_client=redis_client)
        return bool(holder) and not stale

    def acquire(self) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Atomically acquires exclusive ownership for this attempt.
        In distributed mode, Redis unavailability fails closed rather than silently
        downgrading to a single-host filesystem lock (preventing split-brain).
        """
        os.makedirs(self.session_dir, exist_ok=True)
        ttl_ms = max(200, int(round(self.ttl_seconds * 1000)))
        payload = self._build_payload()

        with self._lock:
            redis_used = False
            if self._distributed_mode:
                if self.redis_client is None:
                    logger.error("[Lifecycle] Refusing distributed lease for %s: Redis unavailable (fail-closed).", self.scan_id)
                    return False, {"reason": "redis_unavailable_fail_closed", "mode": "distributed"}
                try:
                    ok = self.redis_client.set(self.redis_key, payload, nx=True, px=ttl_ms)
                    if not ok:
                        raw_holder = self.redis_client.get(self.redis_key)
                        holder = json.loads(raw_holder) if raw_holder else {"reason": "redis_lock_held"}
                        return False, holder if isinstance(holder, dict) else {"raw": str(holder)}
                    redis_used = True
                    self._current_redis_payload = payload
                    self._last_redis_ok_mono = time.monotonic()
                except Exception as exc:
                    if _is_lifecycle_exc(exc):
                        _reset_redis_after_lifecycle_interrupt(self.redis_client)
                        raise
                    logger.error("[Lifecycle] Distributed Redis lease acquire error for %s (fail-closed): %s", self.scan_id, exc)
                    return False, {"reason": f"redis_acquire_error_fail_closed:{exc}", "mode": "distributed"}

            # Acquire exclusive filesystem mirror atomically
            fs_acquired = self._acquire_fs_lock(payload, allow_reclaim_stale=True)
            if not fs_acquired:
                holder, _ = self.read_active_lease(self.scan_id, self.session_dir, redis_client=None)
                if redis_used and self.redis_client is not None and self._current_redis_payload:
                    try:
                        self.redis_client.eval(
                            _LUA_RELEASE_LEASE,
                            1,
                            self.redis_key,
                            self._current_redis_payload,
                            self._lease_token,
                        )
                    except Exception:
                        pass
                self._current_redis_payload = None
                return False, holder

            self._acquired = True
            self._acquired_with_redis = redis_used
            self._ownership_lost = False
            self._loss_reason = None
            return True, None

    def update_identity(self, new_identity: ExecutionIdentity) -> bool:
        """
        Atomically upgrades this already-acquired lease (e.g., from provisional ID to
        finalized `attempt_id` + `fencing_token`) via Lua CAS and FS owner verification.
        """
        with self._lock:
            if not self._acquired or self._ownership_lost:
                return False
            old_attempt_id = self.identity.attempt_id
            new_payload = self._build_payload(identity=new_identity)
            ttl_ms = max(200, int(round(self.ttl_seconds * 1000)))

            if self._acquired_with_redis and self.redis_client is not None:
                try:
                    res = self.redis_client.eval(
                        _LUA_RENEW_LEASE,
                        1,
                        self.redis_key,
                        self._current_redis_payload or "",
                        new_payload,
                        ttl_ms,
                        self._lease_token,
                    )
                    if int(res or 0) != 1:
                        self._ownership_lost = True
                        self._loss_reason = "redis_lease_lost_during_identity_upgrade"
                        return False
                    self._current_redis_payload = new_payload
                    self._last_redis_ok_mono = time.monotonic()
                except Exception as exc:
                    _reset_redis_after_lifecycle_interrupt(self.redis_client)
                    if _is_lifecycle_exc(exc):
                        raise
                    self._ownership_lost = True
                    self._loss_reason = f"redis_error_during_identity_upgrade:{exc}"
                    return False

            with self._FS_LOCK:
                if not os.path.isfile(self.fs_path):
                    self._ownership_lost = True
                    self._loss_reason = "fs_lease_missing_during_identity_upgrade"
                    return False
                try:
                    with open(self.fs_path, "r", encoding="utf-8") as fh:
                        cur_fs = json.load(fh)
                    if cur_fs.get("attempt_id") != old_attempt_id or (
                        cur_fs.get("lease_token") and cur_fs.get("lease_token") != self._lease_token
                    ):
                        self._ownership_lost = True
                        self._loss_reason = "fs_lease_stolen_during_identity_upgrade"
                        return False
                    tmp_path = f"{self.fs_path}.{uuid.uuid4().hex[:6]}.tmp"
                    with open(tmp_path, "w", encoding="utf-8") as tf:
                        tf.write(new_payload)
                    atomic_replace(tmp_path, self.fs_path)
                except Exception as exc:
                    self._ownership_lost = True
                    self._loss_reason = f"fs_error_during_identity_upgrade:{exc}"
                    return False

            self.identity = new_identity
            return True

    def _acquire_fs_lock(self, payload: str, allow_reclaim_stale: bool = True) -> bool:
        with self._FS_LOCK:
            for _ in range(3):
                try:
                    fd = os.open(self.fs_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                    try:
                        os.write(fd, payload.encode("utf-8"))
                    finally:
                        os.close(fd)
                    return True
                except FileExistsError:
                    if not allow_reclaim_stale:
                        return False
                    try:
                        with open(self.fs_path, "r", encoding="utf-8") as fh:
                            existing = json.load(fh)
                        ttl = float(existing.get("ttl_seconds") or DEFAULT_LEASE_TTL)
                        hb = float(existing.get("heartbeat_at") or 0.0)
                        is_live = hb > 0 and (time.time() - hb) <= ttl
                        if is_live:
                            return False
                        # Existing lock is stale -> remove and retry exclusive O_CREAT|O_EXCL race
                        try:
                            os.unlink(self.fs_path)
                        except FileNotFoundError:
                            pass
                    except Exception:
                        # Corrupt lock file -> unlink and retry
                        try:
                            os.unlink(self.fs_path)
                        except OSError:
                            return False
            return False

    def renew(self) -> bool:
        """
        Atomically renews the lease using compare-and-set.
        Returns False and permanently latches `ownership_lost=True` if stolen, expired,
        or if a Redis-backed lease loses Redis connectivity past fail-closed grace.
        """
        with self._lock:
            if not self._acquired or self._ownership_lost:
                return False

            new_payload = self._build_payload()
            ttl_ms = max(200, int(round(self.ttl_seconds * 1000)))

            if self._acquired_with_redis and self.redis_client is not None:
                try:
                    res = self.redis_client.eval(
                        _LUA_RENEW_LEASE,
                        1,
                        self.redis_key,
                        self._current_redis_payload or "",
                        new_payload,
                        ttl_ms,
                        self._lease_token,
                    )
                    if int(res or 0) != 1:
                        self._ownership_lost = True
                        self._loss_reason = "redis_lease_lost_or_superseded"
                        return False
                    self._current_redis_payload = new_payload
                    self._last_redis_ok_mono = time.monotonic()
                except Exception as exc:
                    _reset_redis_after_lifecycle_interrupt(self.redis_client)
                    if _is_lifecycle_exc(exc):
                        raise
                    now_m = time.monotonic()
                    last_ok = self._last_redis_ok_mono or now_m
                    grace_limit = min(self.ttl_seconds * 0.7, max(1.0, self.ttl_seconds - 0.5))
                    if (now_m - last_ok) >= grace_limit:
                        self._ownership_lost = True
                        self._loss_reason = f"redis_outage_exceeded_grace:{exc}"
                        return False
                    logger.warning("[Lifecycle] Transient Redis renewal warning for %s: %s", self.scan_id, exc)

            # Verify filesystem mirror still belongs to THIS attempt_id and higher/equal token
            with self._FS_LOCK:
                if not os.path.isfile(self.fs_path):
                    self._ownership_lost = True
                    self._loss_reason = "fs_lease_missing"
                    return False
                try:
                    with open(self.fs_path, "r", encoding="utf-8") as fh:
                        cur_fs = json.load(fh)
                    if cur_fs.get("attempt_id") != self.identity.attempt_id or (
                        cur_fs.get("lease_token") and cur_fs.get("lease_token") != self._lease_token
                    ):
                        self._ownership_lost = True
                        self._loss_reason = "fs_lease_stolen"
                        return False
                    existing_mode = cur_fs.get("lease_mode")
                    if existing_mode and existing_mode != self.lease_mode:
                        self._ownership_lost = True
                        self._loss_reason = f"lease_mode_mismatch:{existing_mode}"
                        return False
                    tmp_path = f"{self.fs_path}.{uuid.uuid4().hex[:6]}.tmp"
                    with open(tmp_path, "w", encoding="utf-8") as tf:
                        tf.write(new_payload)
                    atomic_replace(tmp_path, self.fs_path)
                except Exception as exc:
                    self._ownership_lost = True
                    self._loss_reason = f"fs_lease_renew_error:{exc}"
                    return False

            # Also fence against execution_manifest.json token supersession
            manifest = ExecutionManifestStore.load(self.session_dir)
            if int(manifest.get("current_fencing_token") or 0) > self.identity.fencing_token:
                self._ownership_lost = True
                self._loss_reason = "fencing_token_superseded"
                return False

            return True

    def has_ownership(self, strict: bool = False) -> bool:
        with self._lock:
            if not self._acquired or self._ownership_lost:
                return False
        manifest = ExecutionManifestStore.load(self.session_dir)
        if int(manifest.get("current_fencing_token") or 0) > self.identity.fencing_token:
            with self._lock:
                self._ownership_lost = True
                self._loss_reason = "fencing_token_superseded"
            return False
        if self._acquired_with_redis and self.redis_client is not None:
            try:
                raw = self.redis_client.get(self.redis_key)
                if not raw:
                    with self._lock:
                        self._ownership_lost = True
                        self._loss_reason = "redis_lease_expired_or_deleted"
                    return False
                holder = json.loads(raw)
                if holder.get("attempt_id") != self.identity.attempt_id or (
                    holder.get("lease_token") and holder.get("lease_token") != self._lease_token
                ):
                    with self._lock:
                        self._ownership_lost = True
                        self._loss_reason = "redis_lease_owned_by_other"
                    return False
            except Exception as exc:
                if _is_lifecycle_exc(exc):
                    _reset_redis_after_lifecycle_interrupt(self.redis_client)
                    raise
                if strict:
                    with self._lock:
                        self._ownership_lost = True
                        self._loss_reason = f"redis_unavailable_strict_check:{exc}"
                    return False
                with self._lock:
                    if self._ownership_lost:
                        return False
        return True

    @property
    def ownership_lost(self) -> bool:
        with self._lock:
            return self._ownership_lost

    @property
    def loss_reason(self) -> Optional[str]:
        with self._lock:
            return self._loss_reason

    def release(self) -> bool:
        """Atomically releases only if THIS attempt still holds the lease."""
        released_any = False
        with self._lock:
            if not self._acquired:
                return False
            if self._acquired_with_redis and self.redis_client is not None and (self._current_redis_payload or self._lease_token):
                for _attempt in range(2):
                    try:
                        res = self.redis_client.eval(
                            _LUA_RELEASE_LEASE,
                            1,
                            self.redis_key,
                            self._current_redis_payload or "",
                            self._lease_token,
                        )
                        released_any = released_any or (int(res or 0) == 1)
                        break
                    except Exception as exc:
                        _reset_redis_after_lifecycle_interrupt(self.redis_client)
                        if _is_lifecycle_exc(exc):
                            raise
                        if _attempt == 1:
                            logger.warning(
                                "[Lifecycle] Failed to release Redis lease for %s (attempt=%s): %s",
                                self.scan_id,
                                self.identity.attempt_id,
                                exc,
                            )
            with self._FS_LOCK:
                if os.path.isfile(self.fs_path):
                    try:
                        with open(self.fs_path, "r", encoding="utf-8") as fh:
                            cur = json.load(fh)
                        if cur.get("attempt_id") == self.identity.attempt_id and (
                            not cur.get("lease_token") or cur.get("lease_token") == self._lease_token
                        ):
                            os.unlink(self.fs_path)
                            released_any = True
                    except Exception:
                        pass
            self._acquired = False
            self._current_redis_payload = None
        return released_any


def acquire_owned_attempt(
    scan_id: str,
    session_dir: str,
    task_id: str,
    owner: Optional[str] = None,
    domain: str = "",
    ttl_seconds: float = DEFAULT_LEASE_TTL,
    redis_client: Optional[Any] = None,
    local_only: Optional[bool] = None,
    db_session_factory: Optional[Callable[[], Any]] = None,
) -> Tuple[bool, Optional[ExecutionIdentity], Optional[ScanExecutionLease], Optional[Dict[str, Any]]]:
    """
    Atomically acquires exclusive `ScanExecutionLease` BEFORE allocating a durable
    execution attempt or advancing `current_fencing_token`.
    Losing racers NEVER mutate `execution_manifest.json` or disrupt a live winner.
    """
    owner_str = owner or default_worker_owner()
    os.makedirs(session_dir, exist_ok=True)
    provisional = ExecutionIdentity(
        scan_id=scan_id,
        task_id=task_id,
        attempt_id=f"prov_{uuid.uuid4().hex[:10]}",
        fencing_token=0,
        owner=owner_str,
    )
    lease = ScanExecutionLease(
        scan_id=scan_id,
        session_dir=session_dir,
        identity=provisional,
        ttl_seconds=ttl_seconds,
        redis_client=redis_client,
        local_only=local_only,
    )
    acquired, holder = lease.acquire()
    if not acquired:
        return False, None, None, holder

    db_min_token = 0
    if db_session_factory is not None:
        try:
            from models import ScanSessions
            with db_session_factory() as db:
                sess = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
                if sess and isinstance(sess.stats_summary, dict):
                    db_min_token = int(sess.stats_summary.get("published_fencing_token") or 0)
        except Exception:
            db_min_token = 0

    try:
        identity = ExecutionManifestStore.allocate_attempt(
            session_dir=session_dir,
            scan_id=scan_id,
            task_id=task_id,
            owner=owner_str,
            domain=domain,
            redis_client=lease.redis_client,
            db_min_token=db_min_token,
        )
    except Exception as exc:
        lease.release()
        if _is_lifecycle_exc(exc):
            raise
        return False, None, None, {"reason": f"fencing_allocation_failed:{exc}"}

    if not lease.update_identity(identity):
        ExecutionManifestStore.mark_attempt_status(
            session_dir,
            identity.attempt_id,
            "ownership_lost",
            reason=lease.loss_reason or "lease_upgrade_failed",
        )
        lease.release()
        return False, None, None, {"reason": lease.loss_reason or "lease_upgrade_failed"}

    ExecutionManifestStore.clear_pending_continuation(session_dir, task_id=task_id)
    return True, identity, lease, None


class LeaseHeartbeatManager:
    """
    Runs a background daemon thread that:
    - Periodically renews `ScanExecutionLease`.
    - Tracks both process liveness and genuine work progress (`progressing`,
      `running_silent`, `waiting_resource`, `no_progress`, `stalled`, `cancelled`, `ownership_lost`).
    - Invokes `on_abort(reason)` immediately if ownership is lost, scan is cancelled,
      or progress/liveness violates configured timeouts, while keeping the lease
      renewed for a bounded `graceful_shutdown_seconds` window on local abort
      so the executor can unwind and publish fenced terminal state safely.
    """

    def __init__(
        self,
        lease: ScanExecutionLease,
        renew_interval: Optional[float] = None,
        stall_timeout_seconds: float = DEFAULT_STALL_TIMEOUT,
        on_abort: Optional[Callable[[str], None]] = None,
        check_cancelled_fn: Optional[Callable[[str], bool]] = None,
        no_progress_timeout_seconds: Optional[float] = None,
        silent_process_grace_seconds: Optional[float] = None,
        graceful_shutdown_seconds: Optional[float] = None,
    ):
        self.lease = lease
        self.renew_interval = max(
            0.05,
            float(renew_interval if renew_interval is not None else min(30.0, lease.ttl_seconds / 3.0)),
        )
        self.stall_timeout_seconds = max(0.5, float(stall_timeout_seconds))
        self.no_progress_timeout_seconds = max(
            0.5,
            float(no_progress_timeout_seconds if no_progress_timeout_seconds is not None else self.stall_timeout_seconds),
        )
        self.silent_process_grace_seconds = max(
            self.stall_timeout_seconds,
            float(
                silent_process_grace_seconds
                if silent_process_grace_seconds is not None
                else max(self.stall_timeout_seconds * 2.0, 1800.0)
            ),
        )
        default_grace = float(
            os.getenv(
                "YEMENSCAN_GRACEFUL_ABORT_RENEW_SECONDS",
                str(min(120.0, max(15.0, float(lease.ttl_seconds)))),
            )
        )
        self.graceful_shutdown_seconds = max(
            0.5,
            float(graceful_shutdown_seconds if graceful_shutdown_seconds is not None else default_grace),
        )
        self.on_abort = on_abort
        self._check_cancelled_fn = check_cancelled_fn

        self._stop_event = threading.Event()
        self._abort_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state_lock = threading.RLock()
        self._start_mono = time.monotonic()
        self._start_wall = _safe_utc_now_iso()
        self._last_progress_mono = self._start_mono
        self._last_liveness_mono = self._start_mono
        self._last_progress_wall = self._start_wall
        self._last_liveness_wall = self._start_wall
        self._error_spam_detected = False
        self._progress_state = "progressing"
        self._current_stage = "initializing"
        self._current_tool = "none"
        self._work_done = 0
        self._work_total = 0
        self._stall_detected = False
        self._stall_reason: Optional[str] = None
        self._stall_elapsed_seconds: Optional[float] = None
        self._stall_limit_seconds: Optional[float] = None
        self._stall_detected_mono: Optional[float] = None
        self._stall_detected_at: Optional[str] = None
        self._stall_progress_age_at_detection: Optional[float] = None
        self._stall_liveness_age_at_detection: Optional[float] = None
        self._secondary_stall_reasons: List[Dict[str, Any]] = []
        self._cancelled_detected = False
        self._abort_reason: Optional[str] = None
        self._primary_abort_kind: Optional[str] = None
        self._primary_abort_reason: Optional[str] = None
        self._secondary_ownership_loss_reason: Optional[str] = None
        self._abort_triggered_mono: Optional[float] = None
        self._waiting_reason: Optional[str] = None
        self._abort_invoked = False

    def _is_cancelled(self) -> bool:
        if self._check_cancelled_fn is not None:
            try:
                return bool(self._check_cancelled_fn(self.lease.scan_id))
            except Exception:
                return False
        try:
            from core.runner import is_scan_cancelled
            return bool(is_scan_cancelled(self.lease.scan_id))
        except Exception:
            return False

    def record_progress(
        self,
        stage: Optional[str] = None,
        tool: Optional[str] = None,
        work_done: Optional[int] = None,
        work_total: Optional[int] = None,
        state: str = "progressing",
    ) -> None:
        with self._state_lock:
            now_m = time.monotonic()
            now_w = _safe_utc_now_iso()
            self._last_progress_mono = now_m
            self._last_liveness_mono = now_m
            self._last_progress_wall = now_w
            self._last_liveness_wall = now_w
            self._error_spam_detected = False
            self._waiting_reason = None
            if stage is not None:
                self._current_stage = stage
            if tool is not None:
                self._current_tool = tool
            if work_done is not None:
                self._work_done = int(work_done)
            if work_total is not None:
                self._work_total = int(work_total)
            if not self._stall_detected and not self.lease.ownership_lost and not self._cancelled_detected:
                self._progress_state = state

    def record_liveness(self, state: Optional[str] = "running_silent") -> None:
        """Records that the worker/child process is alive without asserting new work output."""
        with self._state_lock:
            self._last_liveness_mono = time.monotonic()
            self._last_liveness_wall = _safe_utc_now_iso()
            if state is not None and not self._stall_detected and not self.lease.ownership_lost and not self._cancelled_detected:
                self._progress_state = state

    def record_error_noise(self) -> None:
        """
        Records repeated identical error/stderr output: process is alive,
        but genuine work progress is NOT advancing.
        """
        with self._state_lock:
            self._last_liveness_mono = time.monotonic()
            self._last_liveness_wall = _safe_utc_now_iso()
            self._error_spam_detected = True
            if not self._stall_detected and not self.lease.ownership_lost and not self._cancelled_detected:
                self._progress_state = "no_progress_errors"

    def record_activity(self, state: Optional[str] = None, is_meaningful_progress: bool = True) -> None:
        with self._state_lock:
            now_m = time.monotonic()
            now_w = _safe_utc_now_iso()
            self._last_liveness_mono = now_m
            self._last_liveness_wall = now_w
            if is_meaningful_progress:
                self._last_progress_mono = now_m
                self._last_progress_wall = now_w
                self._error_spam_detected = False
                self._waiting_reason = None
            if state is not None and not self._stall_detected and not self.lease.ownership_lost and not self._cancelled_detected:
                self._progress_state = state

    def mark_waiting_resource(self, reason: str = "waiting_resource") -> None:
        """
        Records bounded waiting on a resource/dependency without resetting meaningful
        progress timestamps (prevents infinite waiting loops from masking a stall).
        """
        with self._state_lock:
            now_m = time.monotonic()
            self._last_liveness_mono = now_m
            self._last_liveness_wall = _safe_utc_now_iso()
            self._waiting_reason = reason
            if not self._stall_detected and not self.lease.ownership_lost and not self._cancelled_detected:
                self._progress_state = "waiting_resource"

    def is_aborted(self) -> bool:
        with self._state_lock:
            return bool(
                self._abort_event.is_set()
                or self._stall_detected
                or self._cancelled_detected
                or self.lease.ownership_lost
            )

    def get_abort_state(self) -> Tuple[Optional[str], Optional[str]]:
        with self._state_lock:
            if self.lease.ownership_lost:
                return ("ownership_lost", self.lease.loss_reason or "ownership_lost")
            if self._cancelled_detected:
                return ("cancelled", self._primary_abort_reason or "cancelled")
            if self._stall_detected:
                return ("stalled", self._stall_reason or self._primary_abort_reason or "stalled")
            if self._primary_abort_kind is not None:
                return (self._primary_abort_kind, self._primary_abort_reason)
            return (None, None)

    def get_snapshot(self) -> Dict[str, Any]:
        with self._state_lock:
            now_m = time.monotonic()
            return {
                "progress_state": self._progress_state,
                "current_stage": self._current_stage,
                "current_tool": self._current_tool,
                "work_done": self._work_done,
                "work_total": self._work_total,
                "elapsed_seconds": round(now_m - self._start_mono, 2),
                "started_at": self._start_wall,
                "seconds_since_progress": round(now_m - self._last_progress_mono, 2),
                "seconds_since_liveness": round(now_m - self._last_liveness_mono, 2),
                "last_progress_at": self._last_progress_wall,
                "last_liveness_at": self._last_liveness_wall,
                "last_progress_mono": round(self._last_progress_mono, 6),
                "last_liveness_mono": round(self._last_liveness_mono, 6),
                "stall_timeout_seconds": self.stall_timeout_seconds,
                "no_progress_timeout_seconds": self.no_progress_timeout_seconds,
                "silent_process_grace_seconds": self.silent_process_grace_seconds,
                "error_spam_detected": self._error_spam_detected,
                "stall_detected": self._stall_detected,
                "stall_reason": self._stall_reason,
                "stall_elapsed_seconds": self._stall_elapsed_seconds,
                "stall_limit_seconds": self._stall_limit_seconds,
                "stall_detected_at": self._stall_detected_at,
                "stall_progress_age_at_detection": self._stall_progress_age_at_detection,
                "stall_liveness_age_at_detection": self._stall_liveness_age_at_detection,
                "secondary_stall_reasons": [dict(item) for item in self._secondary_stall_reasons],
                "ownership_lost": self.lease.ownership_lost,
                "loss_reason": self.lease.loss_reason,
                "abort_reason": self._abort_reason,
                "primary_abort_kind": self._primary_abort_kind,
                "primary_abort_reason": self._primary_abort_reason,
                "secondary_ownership_loss_reason": self._secondary_ownership_loss_reason,
                "waiting_reason": self._waiting_reason,
                "aborted": self.is_aborted(),
            }

    def has_ownership(self, strict: bool = False) -> bool:
        try:
            return self.lease.has_ownership(strict=strict)
        except TypeError:
            return self.lease.has_ownership()

    def _evaluate_stall_locked(self, now_m: float) -> Optional[Tuple[str, float, float]]:
        no_prog_s = now_m - self._last_progress_mono
        no_live_s = now_m - self._last_liveness_mono
        if self._error_spam_detected and no_prog_s > self.no_progress_timeout_seconds:
            return ("no_progress_repeated_errors", no_prog_s, self.no_progress_timeout_seconds)
        if no_live_s > self.stall_timeout_seconds:
            return ("stalled", no_live_s, self.stall_timeout_seconds)
        if no_prog_s > self.silent_process_grace_seconds:
            return ("silent_grace_exceeded", no_prog_s, self.silent_process_grace_seconds)
        return None

    def _record_stall_locked(self, stall_hit: Optional[Tuple[str, float, float]], now_m: float) -> None:
        """Preserves the first stall detection measurement; appends later conditions as secondary."""
        if stall_hit is None:
            self._stall_detected = True
            return
        reason, elapsed_s, limit_s = stall_hit
        if not self._stall_detected or self._stall_reason is None:
            self._stall_detected = True
            self._stall_reason = reason
            self._stall_elapsed_seconds = round(max(0.0, float(elapsed_s)), 3)
            self._stall_limit_seconds = float(limit_s)
            self._stall_detected_mono = now_m
            self._stall_detected_at = _safe_utc_now_iso()
            self._stall_progress_age_at_detection = round(max(0.0, now_m - self._last_progress_mono), 3)
            self._stall_liveness_age_at_detection = round(max(0.0, now_m - self._last_liveness_mono), 3)
        elif reason != self._stall_reason and not any(
            item.get("reason") == reason for item in self._secondary_stall_reasons
        ):
            self._secondary_stall_reasons.append(
                {
                    "reason": reason,
                    "elapsed_seconds": round(max(0.0, float(elapsed_s)), 3),
                    "limit_seconds": float(limit_s),
                    "observed_at": _safe_utc_now_iso(),
                    "progress_age_seconds": round(max(0.0, now_m - self._last_progress_mono), 3),
                    "liveness_age_seconds": round(max(0.0, now_m - self._last_liveness_mono), 3),
                }
            )

    def _effective_stall_measure_locked(self, now_m: float) -> Tuple[float, float]:
        if self._stall_elapsed_seconds is not None and self._stall_limit_seconds is not None:
            return self._stall_elapsed_seconds, self._stall_limit_seconds
        if self._stall_reason == "no_progress_repeated_errors":
            return max(0.0, now_m - self._last_progress_mono), self.no_progress_timeout_seconds
        if self._stall_reason == "silent_grace_exceeded":
            return max(0.0, now_m - self._last_progress_mono), self.silent_process_grace_seconds
        return max(0.0, now_m - self._last_liveness_mono), self.stall_timeout_seconds

    def assert_healthy(self) -> None:
        if self.lease.ownership_lost or not self.lease.has_ownership():
            with self._state_lock:
                p_kind = self._primary_abort_kind
                p_reason = self._primary_abort_reason
                loss_r = self.lease.loss_reason or "unknown"
            msg = f"Execution lease lost for {self.lease.scan_id}: {loss_r}"
            sec_loss = None
            if p_kind and p_kind != "ownership_lost":
                sec_loss = loss_r
                msg = f"{msg} (original_cause={p_kind}:{p_reason or p_kind})"
            raise OwnershipLostError(
                msg,
                primary_cause=p_kind or "ownership_lost",
                primary_reason=p_reason or loss_r,
                secondary_ownership_loss_reason=sec_loss,
            )
        if self._is_cancelled() or self._cancelled_detected:
            from core.runner import ScanCancelledException
            raise ScanCancelledException(f"Scan {self.lease.scan_id} was cancelled.")
        with self._state_lock:
            now_m = time.monotonic()
            stall_hit = self._evaluate_stall_locked(now_m)
            if self._stall_detected or stall_hit is not None:
                self._record_stall_locked(stall_hit, now_m)
                if self._primary_abort_kind is None:
                    self._primary_abort_kind = "stalled"
                    self._primary_abort_reason = self._stall_reason or "stalled"
                self._progress_state = "stalled"
                elapsed_s, limit_s = self._effective_stall_measure_locked(now_m)
                raise ScanStalledError(
                    f"Scan {self.lease.scan_id} {self._stall_reason or 'stalled'} at stage={self._current_stage} "
                    f"tool={self._current_tool} ({elapsed_s:.1f}s > {limit_s:.1f}s).",
                    stall_reason=self._stall_reason,
                    elapsed_seconds=elapsed_s,
                    limit_seconds=limit_s,
                    secondary_reasons=self._secondary_stall_reasons,
                )

    def _trigger_abort(self, reason: str) -> None:
        self._abort_event.set()
        with self._state_lock:
            if self._abort_invoked:
                return
            self._abort_invoked = True
            self._abort_reason = reason
        if self.on_abort is not None:
            try:
                self.on_abort(reason)
            except Exception as exc:
                logger.warning("[Lifecycle] on_abort failed for %s: %s", self.lease.scan_id, exc)

    def _loop(self) -> None:
        while not self._stop_event.wait(self.renew_interval):
            if not self.lease.renew():
                loss_r = self.lease.loss_reason or "ownership_lost"
                with self._state_lock:
                    if self._primary_abort_kind is not None and self._primary_abort_kind != "ownership_lost":
                        self._secondary_ownership_loss_reason = loss_r
                    else:
                        self._primary_abort_kind = "ownership_lost"
                        self._primary_abort_reason = loss_r
                        self._progress_state = "ownership_lost"
                self._trigger_abort(loss_r)
                break

            with self._state_lock:
                in_grace = self._abort_triggered_mono is not None
                grace_expired = (
                    in_grace
                    and (time.monotonic() - float(self._abort_triggered_mono)) >= self.graceful_shutdown_seconds
                )
            if in_grace:
                if grace_expired:
                    break
                continue

            if self._is_cancelled():
                with self._state_lock:
                    self._cancelled_detected = True
                    self._progress_state = "cancelled"
                    if self._primary_abort_kind is None:
                        self._primary_abort_kind = "cancelled"
                        self._primary_abort_reason = "cancelled"
                    self._abort_triggered_mono = time.monotonic()
                self._trigger_abort("cancelled")
                continue

            abort_stall: Optional[str] = None
            with self._state_lock:
                now_m = time.monotonic()
                stall_hit = self._evaluate_stall_locked(now_m)
                if stall_hit is not None:
                    self._record_stall_locked(stall_hit, now_m)
                    self._progress_state = "stalled"
                    if self._primary_abort_kind is None:
                        self._primary_abort_kind = "stalled"
                        self._primary_abort_reason = stall_hit[0]
                    self._abort_triggered_mono = now_m
                    abort_stall = stall_hit[0]
            if abort_stall is not None:
                self._trigger_abort(abort_stall)
                continue

    def start(self) -> "LeaseHeartbeatManager":
        if self._thread is not None and self._thread.is_alive():
            return self
        with self._state_lock:
            now_m = time.monotonic()
            now_w = _safe_utc_now_iso()
            self._last_progress_mono = now_m
            self._last_liveness_mono = now_m
            self._last_progress_wall = now_w
            self._last_liveness_wall = now_w
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name=f"lease-hb-{self.lease.scan_id[:20]}",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self, release_lease: bool = False) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        if release_lease:
            self.lease.release()

    def __enter__(self) -> "LeaseHeartbeatManager":
        return self.start()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop(release_lease=True)


# ---------------------------------------------------------------------------
# Idempotent Task Admission Gate
# ---------------------------------------------------------------------------

@dataclass
class AdmissionDecision:
    allowed: bool
    action: str  # "run", "recover_and_run", "handoff_wait", "skip", "park_interrupted"
    reason: str
    effective_resume: bool = False
    recovered_stale_attempt: Optional[str] = None


def evaluate_task_admission(
    scan_id: str,
    session_dir: str,
    task_id: Optional[str],
    resume: bool = False,
    redelivered: bool = False,
    redis_client: Optional[Any] = None,
    stale_untracked_redelivery_guard: bool = True,
) -> AdmissionDecision:
    """
    Application-level idempotency & stale-redelivery guard.
    Ensures Celery at-least-once delivery NEVER creates duplicate execution or
    unexpectedly revives completed, cancelled, superseded, or pre-upgrade stale tasks.
    """
    try:
        from core.runner import is_scan_cancelled
        cancelled_flag = bool(is_scan_cancelled(scan_id))
    except Exception:
        cancelled_flag = False

    status_file = os.path.join(session_dir, "status.json")
    status_dict: Dict[str, Any] = {}
    if os.path.isfile(status_file):
        try:
            with open(status_file, "r", encoding="utf-8") as fh:
                status_dict = json.load(fh)
        except Exception:
            status_dict = {}

    cur_status = str(status_dict.get("status") or "").strip().lower()
    manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
    expected_task_id = manifest.get("expected_task_id")
    superseded_ids = set(manifest.get("superseded_task_ids") or [])

    # 1. Cancelled / Stopped guard (resume=True alone NEVER overrides cancellation!)
    cancel_epoch = int(manifest.get("cancellation_epoch") or 0)
    last_resume = manifest.get("last_resume") if isinstance(manifest.get("last_resume"), dict) else {}
    cleared_cancel_epoch = int(last_resume.get("clears_cancellation_epoch") or 0)
    unacknowledged_cancellation = cancel_epoch > 0 and cleared_cancel_epoch < cancel_epoch

    if cancelled_flag or cur_status in ("stopped", "cancelled") or unacknowledged_cancellation:
        return AdmissionDecision(False, "skip", "scan_cancelled")

    # 2. Superseded / mismatched task check (ALWAYS wins, even if resume=True)
    if task_id:
        if task_id in superseded_ids:
            return AdmissionDecision(False, "skip", "superseded_task")
        if expected_task_id and task_id != expected_task_id:
            return AdmissionDecision(False, "skip", "superseded_by_newer_dispatch")

    # 3. Explicit manual recovery required guard (only fresh explicit resume dispatch clears it)
    if manifest.get("manual_recovery_required") and not (
        resume and expected_task_id and task_id == expected_task_id
    ):
        return AdmissionDecision(False, "skip", "manual_recovery_required")

    # 4. Already cleanly completed guard (redeliveries of finished tasks must be no-op!)
    if cur_status in ("completed", "blocked_no_targets") and not resume:
        return AdmissionDecision(False, "skip", "already_completed")

    # 5. Stale / untracked redelivery guard (e.g., pre-upgrade unacked tasks re-queued on worker start)
    if (
        stale_untracked_redelivery_guard
        and redelivered
        and not expected_task_id
        and cur_status in ("running", "queued", "pending", "")
    ):
        ExecutionManifestStore.mark_manual_recovery_required(
            session_dir,
            scan_id=scan_id,
            reason="stale_untracked_redelivery_parked",
            task_id=task_id,
        )
        try:
            from core.session import update_status
            update_status(
                scan_id,
                status="interrupted",
                stage="interrupted",
                is_completed=False,
                has_error=True,
                error="تم تعليق إعادة تسليم مهمة قديمة غير متتبعة بأمان بانتظار الاستئناف الصريح.",
                log_message="⏸️ تم إيقاف إعادة تسليم مهمة قديمة (redelivered) وتصنيف الجلسة كـ interrupted لحمايتها من التكرار.",
                extra_fields={"manual_recovery_required": True},
                force_transition=True,
            )
        except Exception:
            pass
        return AdmissionDecision(False, "park_interrupted", "stale_untracked_redelivery")

    # 6. Active lease check (allow brief cooperative handoff ONLY for expected continuation task)
    holder, is_stale = ScanExecutionLease.read_active_lease(
        scan_id,
        session_dir,
        redis_client=redis_client,
    )
    if holder and not is_stale:
        pending_cont = manifest.get("pending_continuation")
        if (
            isinstance(pending_cont, dict)
            and task_id
            and pending_cont.get("next_task_id") == task_id
            and holder.get("attempt_id")
            and holder.get("attempt_id") == pending_cont.get("from_attempt_id")
        ):
            return AdmissionDecision(
                allowed=True,
                action="handoff_wait",
                reason="continuation_handoff_in_progress",
                effective_resume=True,
            )
        return AdmissionDecision(False, "skip", "already_running_active_lease")

    if holder and is_stale:
        stale_attempt_id = str(holder.get("attempt_id") or "")
        if stale_attempt_id:
            hb_iso = _epoch_to_utc_iso(holder.get("heartbeat_at"))
            stale_extra: Dict[str, Any] = {}
            if hb_iso:
                stale_extra["last_heartbeat_at"] = hb_iso
                stale_rec = (manifest.get("attempts") or {}).get(stale_attempt_id) or {}
                calc_el = _calc_elapsed_seconds(stale_rec.get("started_at"), hb_iso)
                if calc_el is not None:
                    stale_extra["elapsed_seconds"] = calc_el
            ExecutionManifestStore.mark_attempt_status(
                session_dir,
                stale_attempt_id,
                "interrupted",
                reason="worker_lease_expired",
                extra=stale_extra or None,
                ended_at=hb_iso,
            )
        return AdmissionDecision(
            allowed=True,
            action="recover_and_run",
            reason="recovered_from_stale_lease",
            effective_resume=True,
            recovered_stale_attempt=stale_attempt_id or None,
        )

    # 7. Running state without lease after crash
    if cur_status in ("running", "interrupted") and not resume and (redelivered or expected_task_id == task_id):
        return AdmissionDecision(
            allowed=True,
            action="recover_and_run",
            reason="recovered_after_worker_interruption",
            effective_resume=True,
        )

    return AdmissionDecision(
        allowed=True,
        action="run",
        reason="admitted",
        effective_resume=bool(resume),
    )


# ---------------------------------------------------------------------------
# Adaptive Time & Lifecycle Budget Planner
# ---------------------------------------------------------------------------

def _inspect_workload_counts(session_dir: Optional[str]) -> Dict[str, int]:
    counts = {
        "subdomains": 0,
        "ports": 0,
        "origins": 0,
        "endpoints": 0,
    }
    if not session_dir or not os.path.isdir(session_dir):
        return counts
    try:
        sub_p = os.path.join(session_dir, "subdomains.txt")
        if os.path.isfile(sub_p):
            with open(sub_p, "r", encoding="utf-8", errors="replace") as f:
                counts["subdomains"] = sum(1 for ln in f if ln.strip())
        ports_p = os.path.join(session_dir, "ports.txt")
        if os.path.isfile(ports_p):
            with open(ports_p, "r", encoding="utf-8", errors="replace") as f:
                counts["ports"] = sum(1 for ln in f if ln.strip())
        active_p = os.path.join(session_dir, "active_urls.txt")
        if os.path.isfile(active_p):
            from urllib.parse import urlparse
            with open(active_p, "r", encoding="utf-8", errors="replace") as f:
                lines = [ln.strip() for ln in f if ln.strip()]
            origins = {f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in lines if "://" in u}
            counts["origins"] = max(len(origins), 1 if lines else 0)
        ep_p = os.path.join(session_dir, "api_endpoints.json")
        if os.path.isfile(ep_p):
            with open(ep_p, "r", encoding="utf-8") as f:
                eps = json.load(f)
            if isinstance(eps, list):
                counts["endpoints"] = len(eps)
    except Exception:
        pass
    return counts


def _get_accumulated_consumed_seconds(session_dir: Optional[str], manifest: Optional[Dict[str, Any]] = None) -> int:
    """Sums execution wall seconds across all recorded attempts (ended + currently running)."""
    m = manifest or (ExecutionManifestStore.load(session_dir) if session_dir else {})
    attempts = m.get("attempts") or {}
    applied_b = m.get("applied_slice_budget") if isinstance(m.get("applied_slice_budget"), dict) else {}
    budget_p = m.get("budget_plan") if isinstance(m.get("budget_plan"), dict) else {}
    try:
        slice_hard_cap = float(applied_b.get("hard_time_limit") or budget_p.get("slice_hard_limit") or 0.0)
    except (TypeError, ValueError):
        slice_hard_cap = 0.0

    now_dt = datetime.now(timezone.utc)
    total = 0.0
    for rec in attempts.values():
        if not isinstance(rec, dict):
            continue
        if rec.get("elapsed_seconds") is not None and rec.get("ended_at"):
            try:
                total += max(0.0, float(rec.get("elapsed_seconds") or 0.0))
                continue
            except (TypeError, ValueError):
                pass
        st_raw = rec.get("started_at")
        if not st_raw:
            continue
        try:
            st_dt = _parse_utc_dt(st_raw)
            if st_dt is None:
                continue
            rec_status = str(rec.get("status") or "").strip().lower()
            rec_reason = str(rec.get("reason") or "").strip().lower()
            is_expired_interruption = (rec_status == "interrupted" or rec_reason == "worker_lease_expired")
            end_raw = (
                rec.get("last_heartbeat_at") or rec.get("ended_at")
                if is_expired_interruption
                else rec.get("ended_at")
            )
            if end_raw:
                en_dt = _parse_utc_dt(end_raw) or now_dt
            else:
                en_dt = now_dt
            dur = max(0.0, (en_dt - st_dt).total_seconds())
            if is_expired_interruption and slice_hard_cap > 0.0:
                dur = min(dur, slice_hard_cap)
            total += dur
        except Exception:
            continue
    return int(total)


def compute_adaptive_lifecycle_budget(
    profile_cfg: Dict[str, Any],
    session_dir: Optional[str] = None,
    completed_stages: Optional[Sequence[str]] = None,
    continuations_used: int = 0,
    visibility_timeout: Optional[int] = None,
    max_continuations: Optional[int] = None,
    absolute_max_wall: Optional[int] = None,
    consumed_seconds: float = 0.0,
) -> Dict[str, Any]:
    """
    Computes an adaptive execution budget scaled by actual discovered workload
    (subdomains, ports, live origins, API endpoints) and remaining pipeline stages,
    WITHOUT inflating pre-discovery estimates before targets are known and WITHOUT
    exceeding `visibility_timeout - effective_margin` (accounting for queue/prefetch wait).
    """
    vis_to = int(visibility_timeout or int(os.getenv("YEMENSCAN_CELERY_VISIBILITY_TIMEOUT", str(DEFAULT_VISIBILITY_TIMEOUT))))
    max_cont = int(max_continuations if max_continuations is not None else os.getenv("YEMENSCAN_SCAN_MAX_CONTINUATIONS", str(DEFAULT_MAX_CONTINUATIONS)))
    abs_wall = int(absolute_max_wall if absolute_max_wall is not None else os.getenv("YEMENSCAN_SCAN_ABSOLUTE_MAX_SECONDS", str(DEFAULT_ABSOLUTE_MAX_WALL)))
    queue_wait_headroom = max(0, int(os.getenv("YEMENSCAN_QUEUE_WAIT_HEADROOM_SECONDS", str(QUEUE_WAIT_HEADROOM_DEFAULT))))

    workload = _inspect_workload_counts(session_dir)
    done_set = {str(s).strip().lower() for s in (completed_stages or [])}
    has_discovered_workload = any(workload[k] > 0 for k in ("subdomains", "ports", "origins", "endpoints"))

    base_soft = int(profile_cfg.get("celery_soft_time_limit", 2400))
    base_hard = int(profile_cfg.get("celery_time_limit", 3000))
    max_origins = int(profile_cfg.get("wapiti_max_origins", 10))
    per_origin_scan = int(profile_cfg.get("wapiti_max_scan_time", 240))
    per_origin_attack = int(profile_cfg.get("wapiti_max_attack_time", 0) or 0)
    nuc_budget = int(profile_cfg.get("nuclei_total_timeout", 0) or 0)
    wap_budget = int(profile_cfg.get("container_timeout_wapiti", 0) or 0)
    is_uncapped = bool(profile_cfg.get("uncapped_templates", False))
    consumed_int = max(0, int(consumed_seconds or 0))

    # Reflect real per-origin Wapiti container budget rather than crawl-only scan time
    per_origin_wapiti = max(wap_budget or 0, per_origin_scan + per_origin_attack) if is_uncapped else max(per_origin_scan, min(wap_budget or per_origin_scan, per_origin_scan + per_origin_attack))

    if has_discovered_workload:
        origins_eff = max(1, workload["origins"])
    else:
        # Modest pre-discovery estimate; re-evaluated dynamically once discovery outputs arrive
        origins_eff = min(3, max(1, max_origins))

    endpoints_eff = workload["endpoints"]
    subdomains_eff = workload["subdomains"]

    # Check Nuclei per-batch resume checkpoint index if present
    nuc_rem_batches_est: Optional[int] = None
    if session_dir and "nuclei" not in done_set:
        idx_file = os.path.join(session_dir, "nuclei_batch_checkpoints", "index.json")
        if os.path.isfile(idx_file):
            try:
                with open(idx_file, "r", encoding="utf-8") as _ixf:
                    _ix_obj = json.load(_ixf) or {}
                if "remaining_batches" in _ix_obj:
                    nuc_rem_batches_est = max(0, int(_ix_obj["remaining_batches"]))
            except Exception:
                nuc_rem_batches_est = None

    stage1_est = 0 if ("subfinder" in done_set and "naabu" in done_set) else (600 + min(1800, subdomains_eff * 15))
    stage2_est = 0 if ("httpx" in done_set and "kiterunner" in done_set) else (900 + min(3600, origins_eff * 180))
    if has_discovered_workload:
        wap_est = 0 if "wapiti" in done_set else min(max(3600, abs_wall // 2), max(wap_budget or 600, origins_eff * max(per_origin_scan, per_origin_wapiti)))
        if "nuclei" in done_set:
            nuc_est = 0
        elif nuc_rem_batches_est is not None:
            nuc_est = max(1800, min(28800, nuc_rem_batches_est * 300 + 900))
        elif is_uncapped:
            nuc_est = max(nuc_budget or 14400, min(28800, 3600 + origins_eff * 1800 + endpoints_eff * 30))
        else:
            nuc_est = max(nuc_budget or 900, min(14400, 1800 + origins_eff * 240 + endpoints_eff * 15))
    else:
        wap_est = 0 if "wapiti" in done_set else min(wap_budget or 900, origins_eff * per_origin_scan)
        nuc_est = 0 if "nuclei" in done_set else min(nuc_budget or 1800, 1800 + origins_eff * 240)

    estimated_remaining = max(600, stage1_est + stage2_est + wap_est + nuc_est + 600)
    if has_discovered_workload:
        # Include already-consumed seconds when stages have completed or on continuation slices
        # so Wapiti execution time does NOT eat Nuclei's remaining budget in Slice 2+.
        effective_need = (
            consumed_int + estimated_remaining + 1800
            if (done_set or continuations_used > 0)
            else estimated_remaining + 1800
        )
        total_adaptive_ceiling = min(
            abs_wall,
            max(
                base_hard,
                effective_need,
                base_soft + max(0, origins_eff - 5) * per_origin_scan + min(7200, endpoints_eff * 15),
            ),
        )
    else:
        total_adaptive_ceiling = min(abs_wall, max(base_hard, estimated_remaining + 1200))

    # Bound SINGLE Celery task slice strictly below Redis visibility_timeout (including queue/prefetch headroom)
    effective_vis_margin = VISIBILITY_SAFETY_MARGIN + (queue_wait_headroom if vis_to >= (VISIBILITY_SAFETY_MARGIN + queue_wait_headroom + 600) else 0)
    max_slice_hard_allowed = max(300, vis_to - effective_vis_margin)
    max_slice_soft_allowed = max(180, max_slice_hard_allowed - 600)

    if has_discovered_workload:
        desired_soft = max(min(base_soft, max_slice_soft_allowed), min(estimated_remaining, max_slice_soft_allowed))
    else:
        desired_soft = min(base_soft, estimated_remaining, max_slice_soft_allowed)

    slice_soft = min(max_slice_soft_allowed, max(300, desired_soft))
    slice_hard = min(max_slice_hard_allowed, max(slice_soft + 300, min(base_hard, max_slice_hard_allowed)))
    if slice_soft >= slice_hard:
        slice_soft = max(60, slice_hard - 300)

    remaining_global = max(0, int(total_adaptive_ceiling) - consumed_int)
    if remaining_global <= 0:
        slice_soft = 0
        slice_hard = 0
    elif remaining_global < slice_hard:
        slice_hard = remaining_global
        slice_soft = max(0, min(slice_soft, slice_hard - 60))

    can_continue = (
        continuations_used < max_cont
        and remaining_global > 600
        and total_adaptive_ceiling > slice_soft
    )

    stall_default = max(1.0, float(os.getenv("YEMENSCAN_SCAN_STALL_TIMEOUT_SECONDS", str(DEFAULT_STALL_TIMEOUT))))
    no_prog_default = max(1.0, float(os.getenv("YEMENSCAN_SCAN_NO_PROGRESS_TIMEOUT_SECONDS", str(stall_default))))
    silent_grace_default = max(
        stall_default * 2.0,
        float(os.getenv("YEMENSCAN_SILENT_PROCESS_GRACE_SECONDS", str(max(stall_default * 2.0, 1800.0)))),
    )

    return {
        "slice_soft_limit": int(slice_soft),
        "slice_hard_limit": int(slice_hard),
        "visibility_timeout": int(vis_to),
        "visibility_safety_margin": int(VISIBILITY_SAFETY_MARGIN),
        "queue_wait_headroom_seconds": int(queue_wait_headroom),
        "effective_visibility_margin": int(effective_vis_margin),
        "total_adaptive_ceiling": int(total_adaptive_ceiling),
        "consumed_seconds": consumed_int,
        "remaining_global_budget": int(remaining_global),
        "estimated_remaining_seconds": int(estimated_remaining),
        "pre_discovery_estimate": not has_discovered_workload,
        "continuations_used": int(continuations_used),
        "max_continuations": int(max_cont),
        "can_continue": bool(can_continue),
        "stall_timeout_seconds": float(stall_default),
        "no_progress_timeout_seconds": float(no_prog_default),
        "silent_process_grace_seconds": float(silent_grace_default),
        "lease_ttl_seconds": float(os.getenv("YEMENSCAN_SCAN_LEASE_TTL_SECONDS", str(DEFAULT_LEASE_TTL))),
        "workload_snapshot": workload,
        "completed_stages": sorted(done_set),
    }


# ---------------------------------------------------------------------------
# Attempt-Isolated Staging & Atomic Fenced Result Publisher
# ---------------------------------------------------------------------------

def _call_has_ownership(lease_or_mgr: Any, strict: bool = False) -> bool:
    if lease_or_mgr is None:
        return True
    if strict:
        import inspect
        try:
            sig = inspect.signature(lease_or_mgr.has_ownership)
            if "strict" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            ):
                return bool(lease_or_mgr.has_ownership(strict=True))
        except (ValueError, TypeError):
            pass
    return bool(lease_or_mgr.has_ownership())


def _call_ingest_fn(ingest_fn: Callable[..., Any], db: Any, scan_id: str, **kwargs: Any) -> Any:
    import inspect
    try:
        sig = inspect.signature(ingest_fn)
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if not has_var_kw:
            kwargs = {k: v for k, v in kwargs.items() if k in sig.parameters}
    except (ValueError, TypeError):
        pass
    return ingest_fn(db, scan_id, **kwargs)


def _resolve_terminal_progress(
    session_dir: str,
    final_status: str,
    explicit_progress: Optional[int] = None,
) -> int:
    """Computes truthful terminal progress: 100 only for completed/blocked_no_targets, clamped <100 otherwise."""
    st_norm = str(final_status or "").strip().lower()
    is_full_complete = st_norm in ("completed", "blocked_no_targets")
    if explicit_progress is not None:
        try:
            val = max(0, min(100, int(explicit_progress)))
            return val if is_full_complete else min(val, 99)
        except (TypeError, ValueError):
            pass
    if is_full_complete:
        return 100
    status_path = os.path.join(session_dir, "status.json")
    if os.path.exists(status_path):
        try:
            with open(status_path, "r", encoding="utf-8") as sf:
                st_data = json.load(sf) or {}
            raw = st_data.get("progress_percentage", st_data.get("progress", 0))
            return max(0, min(99, int(raw or 0)))
        except Exception:
            pass
    return 0


class AttemptResultPublisher:
    """
    Stages outputs inside `{session_dir}/attempts/{attempt_id}/`, validates lease &
    fencing token before every promotion phase, performs atomic file swaps, invokes
    DB transaction ingestion with explicit final status, and commits `execution_manifest.json`.
    """

    def __init__(self, session_dir: str, scan_id: str, identity: ExecutionIdentity):
        self.session_dir = session_dir
        self.scan_id = scan_id
        self.identity = identity
        self.staging_dir = os.path.join(session_dir, "attempts", identity.attempt_id)
        os.makedirs(self.staging_dir, exist_ok=True)

    def stage_json(self, filename: str, data: Any) -> str:
        target = os.path.join(self.staging_dir, filename)
        atomic_write_json(target, data, indent=2, fsync=True)
        return target

    def publish_atomic(
        self,
        domain: str,
        final_status: str,
        tool_statuses: Dict[str, str],
        scan_profile: str,
        unified_findings: List[Dict[str, Any]],
        metadata_dict: Dict[str, Any],
        lease_or_mgr: Any = None,
        db_session_factory: Optional[Callable[[], Any]] = None,
        ingest_fn: Optional[Callable[..., Any]] = None,
        on_after_files_before_db: Optional[Callable[[], None]] = None,
        progress: Optional[int] = None,
        terminal_reason: Optional[str] = None,
        terminal_reason_detail: Optional[str] = None,
    ) -> Dict[str, Any]:
        pub_t0 = time.perf_counter()
        timings_ms: Dict[str, float] = {}
        if lease_or_mgr is not None and not _call_has_ownership(lease_or_mgr, strict=True):
            raise OwnershipLostError(
                f"Refusing result publication for {self.scan_id}: attempt {self.identity.attempt_id} lost ownership."
            )

        manifest = ExecutionManifestStore.load(self.session_dir, scan_id=self.scan_id, domain=domain)
        cur_token = int(manifest.get("current_fencing_token") or 0)
        if self.identity.fencing_token < cur_token:
            raise OwnershipLostError(
                f"Refusing result publication for {self.scan_id}: token {self.identity.fencing_token} < {cur_token}"
            )

        published_at = _utc_now_iso()
        eff_progress = _resolve_terminal_progress(self.session_dir, final_status, progress)
        eff_reason = terminal_reason or final_status
        enriched_meta = dict(metadata_dict or {})
        enriched_meta["attempt_id"] = self.identity.attempt_id
        enriched_meta["fencing_token"] = self.identity.fencing_token
        enriched_meta["task_id"] = self.identity.task_id
        enriched_meta["final_status"] = final_status
        enriched_meta["progress_percentage"] = eff_progress
        enriched_meta["terminal_reason"] = eff_reason
        if terminal_reason_detail:
            enriched_meta["terminal_reason_detail"] = terminal_reason_detail
        enriched_meta["published_at"] = published_at
        if isinstance(metadata_dict, dict):
            metadata_dict["published_at"] = published_at
            metadata_dict["progress_percentage"] = eff_progress
            metadata_dict["terminal_reason"] = eff_reason

        # 1. Stage all outputs in isolated attempt directory
        t_stage = time.perf_counter()
        staged_vulns_path = self.stage_json("unified_vulnerabilities.json", unified_findings)
        staged_meta_path = self.stage_json("scan_metadata.json", enriched_meta)
        timings_ms["stage_ms"] = round((time.perf_counter() - t_stage) * 1000.0, 2)
        bundle = {
            "scan_id": self.scan_id,
            "target_domain": domain,
            "attempt_id": self.identity.attempt_id,
            "fencing_token": self.identity.fencing_token,
            "task_id": self.identity.task_id,
            "final_status": final_status,
            "progress": eff_progress,
            "terminal_reason": eff_reason,
            "terminal_reason_detail": terminal_reason_detail,
            "has_error": final_status in ("failed", "partial", "timed_out", "blocked_no_targets"),
            "scan_profile": scan_profile,
            "tool_statuses": dict(tool_statuses),
            "findings_count": len(unified_findings),
            "unified_vulnerabilities_sha256": _sha256_file(staged_vulns_path),
            "scan_metadata_sha256": _sha256_file(staged_meta_path),
            "staged_at": _utc_now_iso(),
            "published_at": published_at,
        }
        self.stage_json("publication_bundle.json", bundle)

        # Re-verify strict ownership after staging and immediately BEFORE canonical file promotion
        if lease_or_mgr is not None and not _call_has_ownership(lease_or_mgr, strict=True):
            raise OwnershipLostError(
                f"Ownership lost after staging before file promotion for {self.scan_id} (attempt={self.identity.attempt_id})."
            )
        manifest = ExecutionManifestStore.load(self.session_dir, scan_id=self.scan_id)
        if self.identity.fencing_token < int(manifest.get("current_fencing_token") or 0):
            raise OwnershipLostError(
                f"Fencing token superseded before file promotion for {self.scan_id} (attempt={self.identity.attempt_id})."
            )

        # 2. Promote staged files atomically
        t_promote = time.perf_counter()
        ExecutionManifestStore.set_publication_state(
            self.session_dir,
            self.identity.attempt_id,
            self.identity.fencing_token,
            "publishing_files",
        )
        try:
            atomic_write_json(os.path.join(self.session_dir, "unified_vulnerabilities.json"), unified_findings, indent=2, fsync=True)
            atomic_write_json(os.path.join(self.session_dir, "scan_metadata.json"), enriched_meta, indent=2, fsync=True)
        except Exception as file_exc:
            ExecutionManifestStore.set_publication_state(
                self.session_dir,
                self.identity.attempt_id,
                self.identity.fencing_token,
                "file_promote_failed",
                detail=f"{type(file_exc).__name__}: {str(file_exc)[:240]}",
            )
            raise
        timings_ms["promote_ms"] = round((time.perf_counter() - t_promote) * 1000.0, 2)

        if on_after_files_before_db is not None:
            on_after_files_before_db()

        # 3. Re-check ownership right before DB mutation (strict)
        if lease_or_mgr is not None and not _call_has_ownership(lease_or_mgr, strict=True):
            ExecutionManifestStore.set_publication_state(
                self.session_dir,
                self.identity.attempt_id,
                self.identity.fencing_token,
                "db_ingest_failed",
                detail="ownership_lost_before_db_commit",
            )
            raise OwnershipLostError(
                f"Ownership lost mid-publication before DB commit for {self.scan_id} (attempt={self.identity.attempt_id})."
            )

        ExecutionManifestStore.set_publication_state(
            self.session_dir,
            self.identity.attempt_id,
            self.identity.fencing_token,
            "publishing_db",
        )

        t_db = time.perf_counter()
        try:
            if db_session_factory is not None and ingest_fn is not None:
                with db_session_factory() as db:
                    _call_ingest_fn(
                        ingest_fn,
                        db,
                        self.scan_id,
                        domain=domain,
                        session_dir=self.session_dir,
                        attempt_id=self.identity.attempt_id,
                        fencing_token=self.identity.fencing_token,
                        replace_existing_findings=True,
                        override_final_status=final_status,
                        override_stage=final_status,
                        override_progress=eff_progress,
                        published_at=published_at,
                    )
        except Exception as db_exc:
            ExecutionManifestStore.set_publication_state(
                self.session_dir,
                self.identity.attempt_id,
                self.identity.fencing_token,
                "db_ingest_failed",
                detail=f"{type(db_exc).__name__}: {str(db_exc)[:240]}",
            )
            raise
        timings_ms["db_ingest_ms"] = round((time.perf_counter() - t_db) * 1000.0, 2)

        # 4. Mark publication committed BEFORE final status exposure
        timings_ms["publish_total_ms"] = round((time.perf_counter() - pub_t0) * 1000.0, 2)
        if isinstance(enriched_meta.get("finalization_timings_ms"), dict):
            enriched_meta["finalization_timings_ms"].update(timings_ms)
            enriched_meta["finalization_timings_ms"]["total_ms"] = round(
                float(enriched_meta["finalization_timings_ms"].get("unification_ms") or 0.0)
                + float(enriched_meta["finalization_timings_ms"].get("metadata_packaging_ms") or 0.0)
                + timings_ms["publish_total_ms"],
                2,
            )
            self.stage_json("scan_metadata.json", enriched_meta)
            atomic_write_json(os.path.join(self.session_dir, "scan_metadata.json"), enriched_meta, indent=2, fsync=True)
            bundle["scan_metadata_sha256"] = _sha256_file(staged_meta_path)
        bundle["timings_ms"] = timings_ms
        self.stage_json("publication_bundle.json", bundle)
        ExecutionManifestStore.set_publication_state(
            self.session_dir,
            self.identity.attempt_id,
            self.identity.fencing_token,
            "committed",
            published_at=published_at,
        )
        return bundle


def reconcile_interrupted_publication(
    session_dir: str,
    scan_id: str,
    db_session_factory: Optional[Callable[[], Any]] = None,
    ingest_fn: Optional[Callable[..., Any]] = None,
    lease_or_mgr: Any = None,
    redis_client: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Reconciles an interrupted publication found during recovery.
    Verifies non-stale ownership & highest fencing token, completes atomic file +
    PostgreSQL ingestion with explicit `override_final_status`, commits manifest state,
    and updates `status.json` consistently. Rejects stale superseded bundles.
    """
    if lease_or_mgr is not None:
        if not _call_has_ownership(lease_or_mgr, strict=True):
            return {"reconciled": False, "publication_state": "refused", "reason": "ownership_lost"}
    elif ScanExecutionLease.is_actively_locked(scan_id, session_dir, redis_client=redis_client):
        return {"reconciled": False, "publication_state": "refused", "reason": "active_lease_held"}

    with _interprocess_manifest_lock(session_dir, create_dir=False):
        manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
        pub_state = str(manifest.get("publication_state") or "none").strip().lower()
        if pub_state not in ("publishing_files", "publishing_db", "db_ingest_failed", "file_promote_failed"):
            return {"reconciled": False, "publication_state": pub_state}

        cur_tok = int(manifest.get("current_fencing_token") or 0)
        pub_tok = int(manifest.get("published_fencing_token") or 0)

        attempts = manifest.get("attempts") or {}
        candidate_att = None
        best_tok = -1
        for aid, rec in attempts.items():
            tok = int((rec or {}).get("fencing_token") or 0)
            bpath = os.path.join(session_dir, "attempts", aid, "publication_bundle.json")
            if tok > best_tok and os.path.isfile(bpath):
                best_tok = tok
                candidate_att = (aid, tok, bpath)

        if not candidate_att:
            manifest["publication_state"] = "failed"
            manifest["publication_detail"] = "missing_staged_bundle_on_recovery"
            ExecutionManifestStore.save(session_dir, manifest)
            try:
                from core.session import get_status, update_status
                cur_st = (get_status(scan_id) or {}).get("status")
                if cur_st == "running":
                    update_status(
                        scan_id,
                        status="interrupted",
                        stage="interrupted",
                        is_completed=False,
                        has_error=True,
                        error="تعذر استكمال نشر النتائج بعد الانقطاع لغياب الحزمة المرحلية.",
                        force_transition=True,
                    )
            except Exception:
                pass
            return {"reconciled": False, "publication_state": "failed", "reason": "missing_staged_bundle"}

        aid, tok, bpath = candidate_att
        if db_session_factory is not None:
            try:
                from models import ScanSessions
                with db_session_factory() as db_chk:
                    sess_chk = db_chk.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
                    if sess_chk and isinstance(sess_chk.stats_summary, dict):
                        db_pub_tok = int(sess_chk.stats_summary.get("published_fencing_token") or 0)
                        pub_tok = max(pub_tok, db_pub_tok)
            except Exception:
                pass
        if tok < cur_tok or tok < pub_tok:
            manifest["publication_state"] = "aborted_stale"
            manifest["publication_detail"] = f"stale_bundle_token_{tok}_lt_{max(cur_tok, pub_tok)}"
            ExecutionManifestStore.save(session_dir, manifest)
            return {
                "reconciled": False,
                "publication_state": "aborted_stale",
                "reason": "stale_attempt_superseded",
                "attempt_id": aid,
                "fencing_token": tok,
            }
        manifest_active_att = manifest.get("active_attempt_id")
        if manifest_active_att is not None and manifest_active_att != aid:
            manifest["publication_state"] = "aborted_stale"
            manifest["publication_detail"] = f"newer_active_attempt_{manifest_active_att}_supersedes_{aid}"
            ExecutionManifestStore.save(session_dir, manifest)
            return {
                "reconciled": False,
                "publication_state": "aborted_stale",
                "reason": "newer_active_attempt_present",
                "attempt_id": aid,
                "active_attempt_id": manifest_active_att,
                "fencing_token": tok,
            }

        att_dir = os.path.dirname(bpath)
        try:
            with open(bpath, "r", encoding="utf-8") as bf:
                bundle = json.load(bf)
            v_staged = os.path.join(att_dir, "unified_vulnerabilities.json")
            m_staged = os.path.join(att_dir, "scan_metadata.json")
            if _sha256_file(v_staged) != bundle.get("unified_vulnerabilities_sha256") or _sha256_file(m_staged) != bundle.get("scan_metadata_sha256"):
                raise ValueError("staged_bundle_checksum_mismatch")

            with open(v_staged, "r", encoding="utf-8") as vf:
                vulns = json.load(vf)
            with open(m_staged, "r", encoding="utf-8") as mf:
                meta = json.load(mf)

            final_status = str(bundle.get("final_status") or meta.get("final_status") or "completed").strip().lower()
            published_at = str(bundle.get("published_at") or meta.get("published_at") or _utc_now_iso())
            eff_progress = _resolve_terminal_progress(session_dir, final_status, bundle.get("progress"))
            eff_reason = str(bundle.get("terminal_reason") or meta.get("terminal_reason") or final_status)
            eff_detail = bundle.get("terminal_reason_detail") or meta.get("terminal_reason_detail") or meta.get("error_message")
            meta["published_at"] = published_at
            meta["final_status"] = final_status
            meta["progress_percentage"] = eff_progress
            meta["terminal_reason"] = eff_reason

            atomic_write_json(os.path.join(session_dir, "unified_vulnerabilities.json"), vulns, indent=2, fsync=True)
            atomic_write_json(os.path.join(session_dir, "scan_metadata.json"), meta, indent=2, fsync=True)

            if db_session_factory is not None and ingest_fn is not None:
                with db_session_factory() as db:
                    _call_ingest_fn(
                        ingest_fn,
                        db,
                        scan_id,
                        domain=bundle.get("target_domain"),
                        session_dir=session_dir,
                        attempt_id=aid,
                        fencing_token=tok,
                        replace_existing_findings=True,
                        override_final_status=final_status,
                        override_stage=final_status,
                        override_progress=eff_progress,
                        published_at=published_at,
                    )

            ExecutionManifestStore.set_publication_state(
                session_dir,
                aid,
                tok,
                "committed",
                detail="reconciled_from_staged_bundle",
                published_at=published_at,
            )
            ExecutionManifestStore.mark_attempt_status(session_dir, aid, final_status)

            try:
                from core.session import update_status
                has_err = final_status in ("failed", "partial", "timed_out", "blocked_no_targets")
                err_txt = str(eff_detail or f"انتهت عملية الفحص بالحالة {final_status} ({eff_reason}).") if has_err else None
                update_status(
                    scan_id,
                    status=final_status,
                    stage=final_status,
                    tool="none",
                    progress=eff_progress,
                    is_completed=True,
                    has_error=has_err,
                    error=err_txt,
                    tool_status=bundle.get("tool_statuses") if isinstance(bundle.get("tool_statuses"), dict) else None,
                    attempt_id=aid,
                    fencing_token=tok,
                    clear_active_attempt=True,
                    extra_fields={
                        "published_attempt_id": aid,
                        "published_at": published_at,
                        "publication_state": "committed",
                        "terminal_reason": eff_reason,
                    },
                    force_transition=True,
                )
            except Exception:
                pass

            return {
                "reconciled": True,
                "publication_state": "committed",
                "attempt_id": aid,
                "fencing_token": tok,
                "final_status": final_status,
                "progress": eff_progress,
                "published_at": published_at,
            }
        except Exception as exc:
            if _is_lifecycle_exc(exc):
                raise
            manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
            manifest["publication_state"] = "failed"
            manifest["publication_detail"] = f"reconcile_error:{exc}"
            ExecutionManifestStore.save(session_dir, manifest)
            return {"reconciled": False, "publication_state": "failed", "reason": str(exc)}


def _is_active_attempt_provably_dead(
    scan_id: str,
    session_dir: str,
    manifest: Dict[str, Any],
    active_attempt_id: str,
    status_dict: Optional[Dict[str, Any]] = None,
    redis_client: Optional[Any] = None,
) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Determines whether `manifest['active_attempt_id']` is provably dead based on
    an expired/dead-PID lease or a missing lease past the grace TTL window.
    Returns `(is_dead, reason, last_alive_iso)`.
    """
    holder, is_stale = ScanExecutionLease.read_active_lease(
        scan_id, session_dir, redis_client=redis_client
    )
    if holder and not is_stale:
        return False, None, None
    if holder and is_stale:
        holder_att = holder.get("attempt_id")
        if not holder_att or holder_att == active_attempt_id:
            last_hb_iso = _epoch_to_utc_iso(holder.get("heartbeat_at"))
            return True, "worker_lease_expired", last_hb_iso
        return False, None, None

    # holder is None -> check elapsed time since newest known activity timestamp
    active_rec = (manifest.get("attempts") or {}).get(active_attempt_id) or {}
    candidates = [
        _parse_utc_dt(active_rec.get("started_at")),
        _parse_utc_dt((status_dict or {}).get("updated_at")),
    ]
    valid_dts = [dt for dt in candidates if dt is not None]
    latest_dt = max(valid_dts) if valid_dts else None
    try:
        grace_ttl = max(
            60.0,
            float((manifest.get("budget_plan") or {}).get("lease_ttl_seconds") or DEFAULT_LEASE_TTL),
        )
    except (TypeError, ValueError):
        grace_ttl = max(60.0, float(DEFAULT_LEASE_TTL))
    if latest_dt is not None and (datetime.now(timezone.utc) - latest_dt).total_seconds() > grace_ttl:
        return True, "worker_lease_missing_expired", latest_dt.isoformat()
    return False, None, None


def reconcile_stranded_scan_status(
    session_dir: str,
    scan_id: str,
    *,
    expected_attempt_id: Optional[str] = None,
    expected_fencing_token: Optional[int] = None,
    primary_cause: Optional[str] = None,
    primary_reason: Optional[str] = None,
    secondary_ownership_loss_reason: Optional[str] = None,
    db_session_factory: Optional[Callable[[], Any]] = None,
    redis_client: Optional[Any] = None,
    ingest_fn: Optional[Callable[..., Any]] = None,
    cleanup_containers: bool = True,
) -> Dict[str, Any]:
    """
    Safely reconciles a scan left in `running`/`queued`/`pending` when an execution
    attempt terminated cleanly, lost ownership, or crashed with a provably expired/dead
    lease and NO newer/active attempt holds or supersedes it.

    Fail-closed guarantees:
    - Refuses whenever an active lease is held or a continuation is pending.
    - Refuses if a newer fencing token exists in manifest, status.json, or PostgreSQL.
    - Never promotes unverified/partial results or marks a failed/aborted scan as `completed`.
    - Preserves original failure cause plus secondary ownership loss details.
    """
    if not session_dir or not os.path.isdir(session_dir):
        return {"reconciled": False, "reason": "missing_session_dir"}

    cleanup_att_id: Optional[str] = None
    result_payload: Optional[Dict[str, Any]] = None

    with _interprocess_manifest_lock(session_dir, create_dir=False):
        if ScanExecutionLease.is_actively_locked(scan_id, session_dir, redis_client=redis_client):
            return {"reconciled": False, "reason": "active_lease_held"}

        st_path = os.path.join(session_dir, "status.json")
        if not os.path.isfile(st_path):
            return {"reconciled": False, "reason": "status_file_missing"}
        try:
            with open(st_path, "r", encoding="utf-8") as sf:
                status_dict = json.load(sf) or {}
        except Exception:
            return {"reconciled": False, "reason": "status_unreadable"}

        cur_st = str(status_dict.get("status") or "").strip().lower()
        if cur_st not in ("running", "queued", "pending"):
            return {"reconciled": False, "reason": "already_non_running", "current_status": cur_st}

        m_path = ExecutionManifestStore.path_for(session_dir)
        has_manifest = os.path.isfile(m_path)
        if expected_attempt_id is None and not has_manifest:
            return {"reconciled": False, "reason": "manifest_missing_untracked"}

        manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
        pub_state_now = str(manifest.get("publication_state") or "none").strip().lower()
        if pub_state_now in ("publishing_files", "publishing_db"):
            return {"reconciled": False, "reason": "publication_in_progress"}
        pc = manifest.get("pending_continuation")
        if isinstance(pc, dict) and pc.get("state") in ("dispatching", "enqueued"):
            return {"reconciled": False, "reason": "pending_continuation_active"}

        expected_dispatch_task = manifest.get("expected_task_id")
        if expected_dispatch_task and not manifest.get("manual_recovery_required") and not manifest.get("active_attempt_id"):
            known_attempts = manifest.get("attempts") or {}
            if not any((rec or {}).get("task_id") == expected_dispatch_task for rec in known_attempts.values()):
                return {"reconciled": False, "reason": "dispatched_task_pending_pickup"}

        manifest_active_att = manifest.get("active_attempt_id")
        attempts = dict(manifest.get("attempts") or {})
        dead_active_recovered = False
        last_alive_iso: Optional[str] = None
        dead_ended_at: Optional[str] = None

        cur_tok = int(manifest.get("current_fencing_token") or 0)
        pub_tok = int(manifest.get("published_fencing_token") or 0)
        st_tok = int(status_dict.get("active_fencing_token") or 0)
        db_pub_tok = 0
        if db_session_factory is not None:
            try:
                from models import ScanSessions
                with db_session_factory() as db_chk:
                    sess_chk = db_chk.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
                    if sess_chk and isinstance(sess_chk.stats_summary, dict):
                        db_pub_tok = int(sess_chk.stats_summary.get("published_fencing_token") or 0)
            except Exception:
                db_pub_tok = 0

        eff_att_id = expected_attempt_id
        eff_tok = expected_fencing_token
        eff_cause = primary_cause
        eff_reason = primary_reason
        eff_sec_loss = secondary_ownership_loss_reason

        if manifest_active_att:
            active_rec = attempts.get(manifest_active_att) or {}
            if expected_attempt_id is not None:
                if manifest_active_att != expected_attempt_id and active_rec.get("status") == "running":
                    return {"reconciled": False, "reason": "other_attempt_active", "active_attempt_id": manifest_active_att}
            else:
                is_dead, dead_reason, last_alive_iso = _is_active_attempt_provably_dead(
                    scan_id=scan_id,
                    session_dir=session_dir,
                    manifest=manifest,
                    active_attempt_id=str(manifest_active_att),
                    status_dict=status_dict,
                    redis_client=redis_client,
                )
                if not is_dead:
                    refuse_reason = "other_attempt_active" if active_rec.get("status") == "running" else "active_attempt_present"
                    return {"reconciled": False, "reason": refuse_reason, "active_attempt_id": manifest_active_att}
                eff_att_id = str(manifest_active_att)
                eff_tok = int(active_rec.get("fencing_token") or cur_tok)
                eff_cause = "worker_crashed"
                eff_reason = dead_reason
                eff_sec_loss = dead_reason
                dead_ended_at = last_alive_iso or _utc_now_iso()
                dead_active_recovered = True
                ScanExecutionLease.cleanup_stale_lease(
                    scan_id,
                    session_dir,
                    expected_attempt_id=eff_att_id,
                    redis_client=redis_client,
                )

        if eff_att_id is None:
            if manifest_active_att is not None:
                return {"reconciled": False, "reason": "active_attempt_present", "active_attempt_id": manifest_active_att}
            latest_att_id = None
            latest_att_rec: Dict[str, Any] = {}
            best_tok = -1
            for aid, rec in attempts.items():
                if not isinstance(rec, dict):
                    continue
                t_val = int(rec.get("fencing_token") or 0)
                if t_val >= best_tok:
                    best_tok = t_val
                    latest_att_id = aid
                    latest_att_rec = rec
            if not latest_att_id or latest_att_rec.get("status") not in (
                "ownership_lost",
                "timed_out",
                "failed",
                "interrupted",
                "cancelled",
            ):
                return {"reconciled": False, "reason": "no_ended_latest_attempt"}
            eff_att_id = latest_att_id
            eff_tok = best_tok
            eff_cause = eff_cause or latest_att_rec.get("original_abort_cause")
            eff_reason = eff_reason or latest_att_rec.get("original_abort_reason") or latest_att_rec.get("reason")
            eff_sec_loss = eff_sec_loss or latest_att_rec.get("secondary_ownership_loss_reason")

        if eff_tok is None and eff_att_id in attempts:
            eff_tok = int((attempts[eff_att_id] or {}).get("fencing_token") or 0)
        eff_tok_int = int(eff_tok or 0)

        max_tok = max(cur_tok, pub_tok, st_tok, db_pub_tok)
        if eff_tok_int < max_tok:
            return {
                "reconciled": False,
                "reason": "superseded_by_newer_attempt",
                "expected_fencing_token": eff_tok_int,
                "max_fencing_token": max_tok,
            }
        if manifest_active_att is not None and eff_att_id is not None and manifest_active_att != eff_att_id:
            return {
                "reconciled": False,
                "reason": "superseded_by_active_attempt",
                "expected_attempt_id": eff_att_id,
                "active_attempt_id": manifest_active_att,
            }

        reason_str = str(eff_reason or "").strip()
        cause_str = str(eff_cause or "").strip().lower()
        if cause_str == "stalled" or reason_str.startswith(("stalled", "no_progress", "silent_grace")):
            target_status = "timed_out"
            is_comp = True
            manual_rec = False
            msg = f"توقّف الفحص بعد رصد تعثّر التنفيذ ({reason_str or 'stalled'})"
            if eff_sec_loss:
                msg = f"{msg}؛ وفُقدت ملكية الجلسة لاحقًا ({eff_sec_loss})"
        elif cause_str == "cancelled":
            target_status = "stopped"
            is_comp = True
            manual_rec = False
            msg = None
        else:
            target_status = "interrupted"
            is_comp = False
            manual_rec = True
            msg = f"توقفت محاولة التنفيذ لعدم استقرار أو فقدان ملكية الجلسة ({eff_sec_loss or reason_str or 'ownership_lost'})، الجلسة جاهزة للاستئناف الصريح."

        eff_progress = _resolve_terminal_progress(session_dir, target_status)
        eff_term_reason = cause_str or reason_str or target_status
        resume_ok = target_status in ("interrupted", "timed_out", "stopped")
        running_tool_updates = {
            t_name: target_status
            for t_name, t_val in (status_dict.get("tool_statuses") or {}).items()
            if str(t_val or "").strip().lower() == "running"
        }
        try:
            from core.session import update_status
            update_status(
                scan_id,
                status=target_status,
                stage=target_status,
                tool="none",
                progress=eff_progress,
                tool_status=running_tool_updates or None,
                is_completed=is_comp,
                has_error=(target_status != "stopped"),
                error=msg,
                attempt_id=eff_att_id,
                fencing_token=eff_tok_int,
                clear_active_attempt=True,
                log_message=msg or "🛑 تم تحديث حالة الجلسة إلى stopped بعد انتهاء المحاولة.",
                extra_fields={
                    "original_abort_cause": cause_str or None,
                    "original_abort_reason": reason_str or None,
                    "secondary_ownership_loss_reason": eff_sec_loss,
                    "reconciled_stranded_state": True,
                    "manual_recovery_required": manual_rec,
                    "execution_finished": True,
                    "finalization_in_progress": False,
                    "resume_eligible": resume_ok,
                    "terminal_reason": eff_term_reason,
                },
                force_transition=True,
            )
        except Exception as exc:
            return {"reconciled": False, "reason": f"status_update_failed:{exc}"}

        if db_session_factory is not None:
            try:
                from models import ScanSessions
                with db_session_factory() as db_sess:
                    sess = db_sess.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
                    if sess is not None:
                        cur_db_pub = 0
                        if isinstance(sess.stats_summary, dict):
                            cur_db_pub = int(sess.stats_summary.get("published_fencing_token") or 0)
                        db_st = str(sess.status or "").strip().lower()
                        if cur_db_pub <= eff_tok_int and db_st in ("running", "queued", "pending"):
                            sess.status = target_status
                            sess.current_stage = target_status
                            sess.progress = eff_progress
                            merged_db_stats = dict(sess.stats_summary or {}) if isinstance(sess.stats_summary, dict) else {}
                            merged_db_stats["active_attempt_id"] = None
                            merged_db_stats["current_tool"] = "none"
                            merged_db_stats["terminal_reason"] = eff_term_reason
                            merged_db_stats["execution_finished"] = True
                            merged_db_stats["finalization_in_progress"] = False
                            merged_db_stats["resume_eligible"] = resume_ok
                            if eff_att_id:
                                merged_db_stats["last_attempt_id"] = eff_att_id
                            sess.stats_summary = merged_db_stats
                            if is_comp and sess.completed_at is None:
                                sess.completed_at = datetime.now(timezone.utc)
                            db_sess.commit()
            except Exception as db_exc:
                logger.warning("[Lifecycle] DB stranded reconciliation skipped/failed for %s: %s", scan_id, db_exc)

        manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
        attempts = dict(manifest.get("attempts") or {})
        if eff_att_id:
            rec = dict(attempts.get(eff_att_id) or {"attempt_id": eff_att_id, "fencing_token": eff_tok_int})
            if rec.get("status") == "running":
                rec["status"] = target_status
                rec["reason"] = reason_str or target_status
                eff_end = dead_ended_at or _utc_now_iso()
                rec["ended_at"] = eff_end
                if last_alive_iso:
                    rec["last_heartbeat_at"] = last_alive_iso
                calc_el = _calc_elapsed_seconds(rec.get("started_at"), eff_end)
                if calc_el is not None:
                    rec["elapsed_seconds"] = calc_el
            rec["reconciled_status"] = target_status
            if cause_str:
                rec["original_abort_cause"] = cause_str
            if reason_str:
                rec["original_abort_reason"] = reason_str
            if eff_sec_loss:
                rec["secondary_ownership_loss_reason"] = eff_sec_loss
            rec["reconciled_at"] = _utc_now_iso()
            attempts[eff_att_id] = rec
            manifest["attempts"] = attempts
            if target_status == "interrupted":
                crashed_tid = rec.get("task_id")
                if crashed_tid:
                    superseded = list(manifest.get("superseded_task_ids") or [])
                    if crashed_tid not in superseded:
                        superseded.append(crashed_tid)
                    manifest["superseded_task_ids"] = superseded[-64:]
                    if manifest.get("expected_task_id") == crashed_tid:
                        manifest["expected_task_id"] = None
        if manifest.get("active_attempt_id") == eff_att_id:
            manifest["active_attempt_id"] = None
        if target_status == "interrupted":
            manifest["manual_recovery_required"] = True
            manifest["manual_recovery_reason"] = eff_sec_loss or reason_str or "stranded_attempt_reconciled"
        ExecutionManifestStore.save(session_dir, manifest)

        published_partial_count = 0
        if ingest_fn is not None and db_session_factory is not None:
            try:
                from core.pipeline import _collect_verified_findings_for_terminal_publish
                from core.stage3_vulnerabilities import unify_and_save_vulnerabilities
                from core.session import update_status as _upd_st_rec
                v_nuc, v_wap, _prov = _collect_verified_findings_for_terminal_publish(
                    session_dir=session_dir,
                    scan_id=scan_id,
                    att_id=None,
                    tool_statuses=status_dict.get("tool_statuses") or {},
                )
                if v_nuc or v_wap:
                    unified_rec = unify_and_save_vulnerabilities(
                        session_dir,
                        scan_id,
                        v_nuc,
                        v_wap,
                        write_canonical=True,
                        update_session_status=False,
                        allow_network_probes=False,
                    ) or []
                    published_partial_count = len(unified_rec)
                    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
                    for v_item in unified_rec:
                        sv = str(v_item.get("effective_severity") or v_item.get("severity") or "unknown").lower()
                        if sv in ("informational", "none"):
                            sev_counts["info"] += 1
                        elif sv in sev_counts:
                            sev_counts[sv] += 1
                        else:
                            sev_counts["unknown"] += 1
                    _upd_st_rec(
                        scan_id,
                        status=target_status,
                        stage=target_status,
                        tool="none",
                        progress=eff_progress,
                        stage_output_counts={
                            **({"nuclei": len(v_nuc)} if v_nuc else {}),
                            **({"wapiti": len(v_wap)} if v_wap else {}),
                            "normalizer": published_partial_count,
                        },
                        stats_update={
                            "vulnerabilities_count": published_partial_count,
                            "vuln_by_severity": sev_counts,
                            "nuclei_preliminary_findings_count": len(v_nuc),
                            "wapiti_preliminary_findings_count": len(v_wap),
                        },
                        force_transition=True,
                    )
                    target_dom = str(status_dict.get("target_domain") or manifest.get("target_domain") or "")
                    with db_session_factory() as db_pub:
                        ingest_fn(
                            db_pub,
                            scan_id,
                            domain=target_dom or None,
                            session_dir=session_dir,
                            replace_existing_findings=True,
                            override_final_status=target_status,
                            override_stage=target_status,
                            override_progress=eff_progress,
                        )
            except Exception as pub_exc:
                logger.warning("[Lifecycle] Partial verified findings publication on reconcile failed for %s: %s", scan_id, pub_exc)

        if cleanup_containers and eff_att_id:
            cleanup_att_id = eff_att_id
        result_payload = {
            "reconciled": True,
            "status": target_status,
            "attempt_id": eff_att_id,
            "fencing_token": eff_tok_int,
            "original_abort_cause": cause_str or None,
            "original_abort_reason": reason_str or None,
            "secondary_ownership_loss_reason": eff_sec_loss,
            "published_partial_findings_count": published_partial_count,
            "dead_active_attempt_recovered": dead_active_recovered,
        }

    if cleanup_att_id:
        try:
            from core.runner import cleanup_scan_containers
            cleaned = cleanup_scan_containers(scan_id, attempt_id=cleanup_att_id)
            if result_payload is not None:
                result_payload["cleaned_containers"] = cleaned
        except Exception as c_exc:
            logger.warning("[Lifecycle] Container cleanup failed for %s attempt=%s: %s", scan_id, cleanup_att_id, c_exc)

    return result_payload or {"reconciled": False, "reason": "unknown"}


def cleanup_orphan_ephemeral_containers(
    scans_dir: str,
    redis_client: Optional[Any] = None,
) -> List[str]:
    """
    Removes YemScan-managed ephemeral containers whose owning scan/attempt is no longer
    actively executing (never touches protected containers or live leased attempts).
    """
    import subprocess
    try:
        from core.runner import get_docker_cmd, _is_protected_container_name
    except Exception:
        return []

    docker_cmd = get_docker_cmd()
    fmt = '{{.ID}}\t{{.Names}}\t{{.Label "yemenscan.scan_id"}}\t{{.Label "yemenscan.attempt_id"}}'
    try:
        res = subprocess.run(
            [
                docker_cmd,
                "ps",
                "-a",
                "--filter",
                "label=yemenscan.managed=true",
                "--filter",
                "label=yemenscan.ephemeral=true",
                "--format",
                fmt,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
    except Exception as exc:
        logger.warning("[Lifecycle] Orphan container listing failed: %s", exc)
        return []

    removed: List[str] = []
    for raw_line in res.stdout.strip().splitlines():
        parts = raw_line.split("\t")
        if len(parts) < 2:
            continue
        cid = parts[0].strip()
        cname = parts[1].strip()
        scan_id = parts[2].strip() if len(parts) > 2 else ""
        attempt_id = parts[3].strip() if len(parts) > 3 else ""
        if not cid or not scan_id or _is_protected_container_name(cname):
            continue

        session_dir = os.path.join(scans_dir, scan_id) if scans_dir else ""
        holder, is_stale = ScanExecutionLease.read_active_lease(
            scan_id, session_dir, redis_client=redis_client
        )
        if holder and not is_stale:
            holder_att = str(holder.get("attempt_id") or "")
            if not (attempt_id and holder_att and attempt_id != holder_att):
                continue  # Live owner; never touch
        else:
            if session_dir and os.path.isdir(session_dir):
                manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                active_att = manifest.get("active_attempt_id")
                status_dict: Dict[str, Any] = {}
                st_path = os.path.join(session_dir, "status.json")
                if os.path.isfile(st_path):
                    try:
                        with open(st_path, "r", encoding="utf-8") as sf:
                            status_dict = json.load(sf) or {}
                    except Exception:
                        status_dict = {}
                if active_att and (not attempt_id or attempt_id == str(active_att)):
                    is_dead, _, _ = _is_active_attempt_provably_dead(
                        scan_id=scan_id,
                        session_dir=session_dir,
                        manifest=manifest,
                        active_attempt_id=str(active_att),
                        status_dict=status_dict,
                        redis_client=redis_client,
                    )
                    if not is_dead:
                        continue  # Active attempt not provably dead; fail closed
                elif not active_att and not attempt_id and not os.path.isfile(ExecutionManifestStore.path_for(session_dir)):
                    # Defense-in-depth fail-closed guard for untracked standalone/direct scans
                    # whose status.json was updated recently and still reports `running`.
                    cur_st = str((status_dict or {}).get("status") or "").strip().lower()
                    if cur_st == "running" and os.path.isfile(st_path):
                        try:
                            age_sec = max(0.0, time.time() - os.path.getmtime(st_path))
                            untracked_grace = max(300.0, DEFAULT_LEASE_TTL * 3.0)
                            if age_sec < untracked_grace:
                                continue
                        except OSError:
                            pass

        try:
            rm_res = subprocess.run(
                [docker_cmd, "rm", "-f", cid],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
            if rm_res.returncode == 0:
                removed.append(cname)
        except Exception:
            pass
    return removed


def _heal_non_running_scan_artifacts(
    session_dir: str,
    scan_id: str,
    status_dict: Dict[str, Any],
    *,
    db_session_factory: Optional[Callable[[], Any]] = None,
    redis_client: Optional[Any] = None,
) -> bool:
    """
    Heals stale execution artifacts (expired lease file, dead `active_attempt_id`,
    unsuperseded crashed `expected_task_id`, `tool_statuses` still marked `running`,
    or `resume_eligible=False` on a finished resumable scan) left behind when a scan
    was already closed to a non-running state (e.g., by legacy startup/cancel cleanup).
    """
    if not session_dir or not os.path.isdir(session_dir):
        return False

    changed = False
    cur_st = str((status_dict or {}).get("status") or "").strip().lower()
    if cur_st in ("running", "queued", "pending", ""):
        return False

    with _interprocess_manifest_lock(session_dir, create_dir=False):
        if ScanExecutionLease.is_actively_locked(scan_id, session_dir, redis_client=redis_client):
            return False

        if ScanExecutionLease.cleanup_stale_lease(scan_id, session_dir, redis_client=redis_client):
            changed = True

        m_path = ExecutionManifestStore.path_for(session_dir)
        if os.path.isfile(m_path):
            manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
            active_att = manifest.get("active_attempt_id")
            if active_att:
                is_dead, dead_reason, last_alive_iso = _is_active_attempt_provably_dead(
                    scan_id=scan_id,
                    session_dir=session_dir,
                    manifest=manifest,
                    active_attempt_id=str(active_att),
                    status_dict=status_dict,
                    redis_client=redis_client,
                )
                if is_dead:
                    attempts = dict(manifest.get("attempts") or {})
                    rec = dict(attempts.get(str(active_att)) or {"attempt_id": str(active_att)})
                    target_att_st = "cancelled" if cur_st in ("stopped", "cancelled") else "interrupted"
                    eff_end = last_alive_iso or _utc_now_iso()
                    rec["status"] = target_att_st
                    rec["reason"] = dead_reason or "worker_lease_expired"
                    rec["ended_at"] = eff_end
                    if last_alive_iso:
                        rec["last_heartbeat_at"] = last_alive_iso
                    calc_el = _calc_elapsed_seconds(rec.get("started_at"), eff_end)
                    if calc_el is not None:
                        rec["elapsed_seconds"] = calc_el
                    attempts[str(active_att)] = rec
                    manifest["attempts"] = attempts
                    manifest["active_attempt_id"] = None
                    crashed_tid = rec.get("task_id")
                    if crashed_tid:
                        superseded = list(manifest.get("superseded_task_ids") or [])
                        if crashed_tid not in superseded:
                            superseded.append(crashed_tid)
                        manifest["superseded_task_ids"] = superseded[-64:]
                        if manifest.get("expected_task_id") == crashed_tid:
                            manifest["expected_task_id"] = None
                    ExecutionManifestStore.save(session_dir, manifest)
                    changed = True

        tool_statuses = (status_dict or {}).get("tool_statuses") or {}
        running_tools = {
            t_name: cur_st
            for t_name, t_val in tool_statuses.items()
            if str(t_val or "").strip().lower() == "running"
        }
        needs_resume_flag = (
            cur_st in RESUMABLE_SCAN_STATUSES
            and (status_dict or {}).get("resume_eligible") is False
            and (status_dict or {}).get("finalization_in_progress") is not True
        )
        if running_tools or needs_resume_flag:
            extra_upd: Dict[str, Any] = {}
            if cur_st in RESUMABLE_SCAN_STATUSES:
                extra_upd["resume_eligible"] = True
                extra_upd["execution_finished"] = True
                extra_upd["finalization_in_progress"] = False
            try:
                from core.session import update_status
                update_status(
                    scan_id,
                    status=cur_st,
                    stage=str((status_dict or {}).get("current_stage") or cur_st),
                    tool="none",
                    tool_status=running_tools or None,
                    clear_active_attempt=True,
                    extra_fields=extra_upd or None,
                    force_transition=True,
                )
                changed = True
            except Exception as exc:
                logger.warning("[Lifecycle] Healing status.json failed for %s: %s", scan_id, exc)

            if db_session_factory is not None and cur_st in RESUMABLE_SCAN_STATUSES:
                try:
                    from models import ScanSessions
                    with db_session_factory() as db_sess:
                        sess = db_sess.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
                        if sess is not None:
                            merged_stats = dict(sess.stats_summary or {}) if isinstance(sess.stats_summary, dict) else {}
                            if (
                                merged_stats.get("resume_eligible") is not True
                                or merged_stats.get("active_attempt_id") is not None
                            ):
                                merged_stats["resume_eligible"] = True
                                merged_stats["active_attempt_id"] = None
                                sess.stats_summary = merged_stats
                                db_sess.commit()
                except Exception as db_exc:
                    logger.warning("[Lifecycle] Healing DB stats_summary failed for %s: %s", scan_id, db_exc)

    return changed


def reconcile_all_stranded_scans(
    scans_dir: str,
    db_session_factory: Optional[Callable[[], Any]] = None,
    ingest_fn: Optional[Callable[..., Any]] = None,
    redis_client: Optional[Any] = None,
    cleanup_orphan_containers: bool = True,
) -> Dict[str, Any]:
    """
    Scans `scans_dir` (and optionally PostgreSQL `scan_sessions`) to reconcile
    all stranded `running`/`queued`/`pending` scans, heal stale artifacts on already
    non-running scans, and reap orphaned ephemeral containers.
    """
    checked = 0
    reconciled: List[Dict[str, Any]] = []
    healed_non_running: List[str] = []
    db_synced: List[Dict[str, Any]] = []
    reconciled_ids = set()

    if scans_dir and os.path.isdir(scans_dir):
        for entry in sorted(os.listdir(scans_dir)):
            sdir = os.path.join(scans_dir, entry)
            if not os.path.isdir(sdir):
                continue
            st_path = os.path.join(sdir, "status.json")
            if not os.path.isfile(st_path):
                continue
            checked += 1
            try:
                with open(st_path, "r", encoding="utf-8") as sf:
                    st_data = json.load(sf) or {}
            except Exception:
                continue
            cur_st = str(st_data.get("status") or "").strip().lower()
            scan_id = str(st_data.get("scan_id") or entry)
            if cur_st not in ("running", "queued", "pending"):
                try:
                    if _heal_non_running_scan_artifacts(
                        sdir,
                        scan_id,
                        st_data,
                        db_session_factory=db_session_factory,
                        redis_client=redis_client,
                    ):
                        healed_non_running.append(scan_id)
                except Exception as exc:
                    logger.warning("[Lifecycle] Non-running artifact healing failed for %s: %s", scan_id, exc)
                continue
            try:
                rec = reconcile_stranded_scan_status(
                    sdir,
                    scan_id,
                    db_session_factory=db_session_factory,
                    redis_client=redis_client,
                    ingest_fn=ingest_fn,
                    cleanup_containers=True,
                )
                if isinstance(rec, dict) and rec.get("reconciled"):
                    reconciled_ids.add(scan_id)
                    reconciled.append({"scan_id": scan_id, **rec})
            except Exception as exc:
                logger.warning("[Lifecycle] Startup/periodic reconcile failed for %s: %s", scan_id, exc)

    if db_session_factory is not None:
        try:
            from models import ScanSessions
            with db_session_factory() as db_sess:
                rows = (
                    db_sess.query(ScanSessions)
                    .filter(ScanSessions.status.in_(("running", "queued", "pending")))
                    .all()
                )
                dirty = False
                for sess in rows:
                    sid = str(sess.scan_id or "")
                    if not sid or sid in reconciled_ids:
                        continue
                    sdir = os.path.join(scans_dir, sid) if scans_dir else ""
                    if not sdir or not os.path.isdir(sdir):
                        continue
                    if ScanExecutionLease.is_actively_locked(sid, sdir, redis_client=redis_client):
                        continue
                    st_path = os.path.join(sdir, "status.json")
                    if not os.path.isfile(st_path):
                        continue
                    try:
                        with open(st_path, "r", encoding="utf-8") as sf:
                            disk_st = json.load(sf) or {}
                    except Exception:
                        continue
                    d_status = str(disk_st.get("status") or "").strip().lower()
                    if d_status in ("running", "queued", "pending", ""):
                        continue
                    sess.status = d_status
                    sess.current_stage = str(disk_st.get("current_stage") or d_status)
                    try:
                        raw_p = disk_st.get("progress_percentage", disk_st.get("progress", sess.progress))
                        if raw_p is not None:
                            sess.progress = int(raw_p)
                    except (TypeError, ValueError):
                        pass
                    merged_stats = dict(sess.stats_summary or {}) if isinstance(sess.stats_summary, dict) else {}
                    merged_stats["active_attempt_id"] = None
                    merged_stats["current_tool"] = str(disk_st.get("current_tool") or "none")
                    merged_stats["execution_finished"] = bool(disk_st.get("execution_finished", d_status in TERMINAL_STATUSES))
                    merged_stats["finalization_in_progress"] = bool(disk_st.get("finalization_in_progress", False))
                    if "resume_eligible" in disk_st:
                        merged_stats["resume_eligible"] = bool(disk_st.get("resume_eligible"))
                    if disk_st.get("terminal_reason"):
                        merged_stats["terminal_reason"] = disk_st.get("terminal_reason")
                    sess.stats_summary = merged_stats
                    if d_status in TERMINAL_STATUSES and sess.completed_at is None:
                        sess.completed_at = datetime.now(timezone.utc)
                    dirty = True
                    db_synced.append({"scan_id": sid, "status": d_status})
                if dirty:
                    db_sess.commit()
        except Exception as db_exc:
            logger.warning("[Lifecycle] DB stranded scan sync failed: %s", db_exc)

    cleaned_containers: List[str] = []
    if cleanup_orphan_containers and scans_dir:
        try:
            cleaned_containers = cleanup_orphan_ephemeral_containers(
                scans_dir, redis_client=redis_client
            )
        except Exception as exc:
            logger.warning("[Lifecycle] Orphan container cleanup failed: %s", exc)

    return {
        "checked": checked,
        "reconciled": reconciled,
        "healed_non_running": healed_non_running,
        "db_synced": db_synced,
        "cleaned_containers": cleaned_containers,
    }


# ---------------------------------------------------------------------------
# Read-Only Pending & Unacked Broker Diagnostics
# ---------------------------------------------------------------------------

def _decode_kombu_message(raw_str: str) -> Dict[str, Any]:
    msg = json.loads(raw_str)
    if isinstance(msg, list):
        msg = msg[0]
    headers = msg.get("headers") or {}
    body_raw = msg.get("body") or ""
    decoded_args: Any = None
    try:
        raw_bytes = base64.b64decode(body_raw.encode("utf-8"))
        parsed_body = json.loads(raw_bytes.decode("utf-8"))
        if isinstance(parsed_body, list) and parsed_body:
            decoded_args = parsed_body[0]
    except Exception:
        decoded_args = None
    props = msg.get("properties") or {}
    d_info = props.get("delivery_info") or {}
    return {
        "task": headers.get("task"),
        "task_id": headers.get("id"),
        "root_id": headers.get("root_id"),
        "argsrepr": headers.get("argsrepr"),
        "args": decoded_args,
        "redelivered": bool(d_info.get("redelivered", False)),
        "delivery_tag": props.get("delivery_tag"),
        "timelimit": headers.get("timelimit"),
        "origin": headers.get("origin"),
    }


def inspect_pending_and_unacked_tasks(
    redis_client: Optional[Any],
    scans_dir: Optional[str] = None,
    queue_name: str = "celery",
) -> Dict[str, Any]:
    """
    Strictly READ-ONLY inspection of queued and unacked Kombu/Celery entries in Redis,
    correlating each message with `status.json` and `execution_manifest.json` on disk.
    Never mutates, acks, rejects, or deletes any Redis key.
    """
    report: Dict[str, Any] = {
        "queue_name": queue_name,
        "queued_count": 0,
        "unacked_count": 0,
        "queued": [],
        "unacked": [],
    }
    if redis_client is None:
        return report

    raw_queued = redis_client.lrange(queue_name, 0, -1) or []
    raw_unacked = redis_client.hgetall("unacked") or {}
    scores = {}
    try:
        for tag, score in redis_client.zrange("unacked_index", 0, -1, withscores=True) or []:
            scores[tag] = float(score)
    except Exception:
        pass

    def _correlate(entry: Dict[str, Any]) -> Dict[str, Any]:
        args = entry.get("args")
        scan_id = None
        if isinstance(args, list):
            for item in args:
                if isinstance(item, str) and (item.startswith("scan_") or item.startswith("standalone_")):
                    scan_id = item
                    break
        entry["scan_id"] = scan_id
        if scan_id and scans_dir:
            sdir = os.path.join(scans_dir, scan_id)
            st_path = os.path.join(sdir, "status.json")
            if os.path.isfile(st_path):
                try:
                    with open(st_path, "r", encoding="utf-8") as sf:
                        st = json.load(sf)
                    entry["disk_status"] = st.get("status")
                    entry["disk_stage"] = st.get("current_stage")
                except Exception:
                    pass
            manifest = ExecutionManifestStore.load(sdir, scan_id=scan_id)
            entry["expected_task_id"] = manifest.get("expected_task_id")
            entry["has_manifest"] = os.path.isfile(ExecutionManifestStore.path_for(sdir))
            entry["is_stale_untracked"] = (not entry["has_manifest"]) or (
                entry.get("task_id") in (manifest.get("superseded_task_ids") or [])
            )
        return entry

    for raw in raw_queued:
        try:
            text = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
            report["queued"].append(_correlate(_decode_kombu_message(text)))
        except Exception as exc:
            report["queued"].append({"decode_error": str(exc)})

    for dtag, raw in raw_unacked.items():
        try:
            tag_s = dtag.decode("utf-8") if isinstance(dtag, bytes) else str(dtag)
            text = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
            item = _decode_kombu_message(text)
            item["delivery_tag"] = item.get("delivery_tag") or tag_s
            if tag_s in scores:
                item["unacked_since_epoch"] = scores[tag_s]
            report["unacked"].append(_correlate(item))
        except Exception as exc:
            report["unacked"].append({"decode_error": str(exc)})

    report["queued_count"] = len(report["queued"])
    report["unacked_count"] = len(report["unacked"])
    return report
