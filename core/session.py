import os
import json
import re
import time
import uuid
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional, List

from core.fs_utils import atomic_replace

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANS_DIR = os.path.join(BASE_DIR, "scans")

_STATUS_LOCK = threading.Lock()
_SAFE_SCAN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")


def validate_scan_id(scan_id: str) -> str:
    """
    Validates that `scan_id` is a safe single-segment identifier with no path
    traversal sequences (`..`), path separators, drive letters, or null bytes.
    Raises ValueError on invalid input.
    """
    if not isinstance(scan_id, str):
        raise ValueError("Invalid scan_id: must be a string.")
    cleaned = scan_id.strip()
    if (
        not cleaned
        or "\x00" in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ":" in cleaned
        or ".." in cleaned
        or not _SAFE_SCAN_ID_RE.match(cleaned)
    ):
        raise ValueError("Invalid scan_id: path traversal or disallowed characters rejected.")
    return cleaned

def ensure_scans_dir() -> str:
    """Ensures the base scans directory exists."""
    os.makedirs(SCANS_DIR, exist_ok=True)
    return SCANS_DIR

def _bind_scan_job_to_target_spec(
    target_spec: Optional[Dict[str, Any]],
    scan_id: str,
) -> Optional[Dict[str, Any]]:
    if not isinstance(target_spec, dict):
        return None
    spec_copy = dict(target_spec)
    auth = spec_copy.get("authorization")
    if isinstance(auth, dict):
        auth_copy = dict(auth)
        if not auth_copy.get("scan_job_id"):
            auth_copy["scan_job_id"] = scan_id
        spec_copy["authorization"] = auth_copy
    return spec_copy


_TERMINAL_SCAN_STATUSES = frozenset({
    "completed",
    "partial",
    "stopped",
    "cancelled",
    "timed_out",
    "failed",
    "interrupted",
    "blocked_no_targets",
})

def create_scan_session(
    domain: str,
    owner_id: Optional[int] = None,
    target_spec: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Creates a new scan session with an opaque unique ID and initialized status file.
    IAM.2.7: Uses an opaque random suffix instead of embedding raw target domains
    in `scan_id` so targets never leak via Celery task arguments, Flower, or URLs.
    Format: scan_YYYYMMDD_HHMMSS_<12-hex>
    Preserves full redacted `target_spec` metadata (scheme, explicit port, path, auth mode).
    """
    from core.target_validator import redact_target_string

    ensure_scans_dir()
    safe_domain = redact_target_string(domain)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    rand_suffix = uuid.uuid4().hex[:12]
    scan_id = f"scan_{timestamp}_{rand_suffix}"
    
    from core.runner import clear_scan_cancelled
    clear_scan_cancelled(scan_id)
    
    session_dir = os.path.join(SCANS_DIR, scan_id)
    os.makedirs(session_dir, exist_ok=True)
    
    initial_status = {
        "scan_id": scan_id,
        "owner_id": owner_id,
        "target_domain": safe_domain,
        "target_spec": _bind_scan_job_to_target_spec(target_spec, scan_id),
        "created_at": datetime.now().isoformat(),
        "updated_at": datetime.now().isoformat(),
        "status": "queued",
        "current_stage": "queued",
        "current_tool": "none",
        "progress_percentage": 0,
        "tool_statuses": {},
        "stage_output_counts": {},
        "stage_labels": {
            "phase1": "الاستكشاف وفحص المنافذ (Discovery & Port Scanning)",
            "phase2": "تحديد خدمات الويب واستكشاف الـ APIs (Web & API Probing)",
            "phase3": "فحص الثغرات الأمنية (Vulnerability Scanning)"
        },
        "stats": {
            "subdomains_count": 0,
            "open_ports_count": 0,
            "live_urls_count": 0,
            "api_endpoints_count": 0,
            "wapiti_preliminary_findings_count": 0,
            "nuclei_preliminary_findings_count": 0,
            "vulnerabilities_count": 0,
            "vuln_by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0
            }
        },
        "logs": [
            f"[{datetime.now().strftime('%H:%M:%S')}] تم إنشاء جلسة الفحص للنطاق: {safe_domain}"
        ],
        "is_completed": False,
        "has_error": False,
        "error_message": None,
        "active_attempt_id": None,
        "last_attempt_id": None,
        "active_fencing_token": 0,
        "last_fencing_token": 0,
        "published_attempt_id": None,
        "cancellation_reason": None,
        "terminal_reason": None,
        "execution_finished": False,
        "scan_completed_fully": False,
    }
    
    status_file = os.path.join(session_dir, "status.json")
    with _STATUS_LOCK:
        with open(status_file, "w", encoding="utf-8") as f:
            json.dump(initial_status, f, ensure_ascii=False, indent=2)
        
    return scan_id

def get_session_dir(scan_id: str) -> str:
    """
    Returns the absolute path to a scan session directory, strictly confined
    inside `SCANS_DIR` (blocks path traversal and symlink escapes).
    """
    clean_id = validate_scan_id(scan_id)
    base_dir = Path(SCANS_DIR).resolve()
    candidate = base_dir / clean_id
    if os.path.islink(candidate):
        raise ValueError("Invalid scan_id: symbolic link session path rejected.")
    resolved = candidate.resolve()
    try:
        rel = resolved.relative_to(base_dir)
    except ValueError as exc:
        raise ValueError("Invalid scan_id: resolved path escaped SCANS_DIR.") from exc
    if not rel.parts or len(rel.parts) != 1:
        raise ValueError("Invalid scan_id: must resolve to a direct child of SCANS_DIR.")
    return str(resolved)


def get_status(scan_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves current status data for a specific scan ID."""
    try:
        session_dir = get_session_dir(scan_id)
    except ValueError:
        return None
    status_file = os.path.join(session_dir, "status.json")
    if not os.path.exists(status_file):
        return None
    with _STATUS_LOCK:
        try:
            with open(status_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

def update_status(
    scan_id: str,
    status: Optional[str] = None,
    stage: Optional[str] = None,
    tool: Optional[str] = None,
    progress: Optional[int] = None,
    log_message: Optional[str] = None,
    stats_update: Optional[Dict[str, Any]] = None,
    tool_status: Optional[Dict[str, str]] = None,
    stage_output_counts: Optional[Dict[str, int]] = None,
    is_completed: Optional[bool] = None,
    has_error: Optional[bool] = None,
    error: Optional[str] = None,
    attempt_id: Optional[str] = None,
    fencing_token: Optional[int] = None,
    extra_fields: Optional[Dict[str, Any]] = None,
    force_transition: bool = False,
    clear_active_attempt: bool = False,
) -> None:
    """Updates session status file atomically and safely with fencing + lock, preventing invalid/stale overrides."""
    session_dir = get_session_dir(scan_id)
    status_file = os.path.join(session_dir, "status.json")
    
    with _STATUS_LOCK:
        if not os.path.exists(status_file):
            return
        try:
            with open(status_file, "r", encoding="utf-8") as f:
                status_dict = json.load(f)
        except Exception:
            return

        # 0. Fencing check: reject stale executor updates strictly below active fencing token
        cur_token = int(status_dict.get("active_fencing_token") or 0)
        if fencing_token is not None and int(fencing_token) < cur_token:
            return

        current_val = status_dict.get("status") or status_dict.get("current_stage")

        if not force_transition:
            # 1. Stopped/Cancelled protection: Once stopped, late callbacks must never reactivate or complete
            if current_val in ("stopped", "cancelled"):
                if status not in (None, "stopped", "cancelled") or stage not in (None, "stopped", "cancelled"):
                    return
                if is_completed is not None and not is_completed:
                    return

            # 2. Completed protection: Duplicate deliveries must never revert completed scans back to running
            if current_val == "completed" and status in ("running", "queued", "pending", "interrupted"):
                return

            # 3. Failed / Blocked / Timed Out protection: Never mark completed without explicit recovery
            if current_val in ("failed", "blocked_no_targets", "timed_out") and (
                status == "completed" or stage == "completed" or (is_completed and not has_error and error is None and status not in ("timed_out", "failed", "blocked_no_targets"))
            ):
                return

        if fencing_token is not None:
            status_dict["active_fencing_token"] = max(cur_token, int(fencing_token))
        if clear_active_attempt:
            hist_attempt = attempt_id or status_dict.get("active_attempt_id") or status_dict.get("last_attempt_id")
            if hist_attempt:
                status_dict["last_attempt_id"] = hist_attempt
            if fencing_token is not None:
                status_dict["last_fencing_token"] = int(fencing_token)
            elif status_dict.get("active_fencing_token") is not None:
                status_dict["last_fencing_token"] = int(status_dict.get("active_fencing_token") or 0)
            status_dict["active_attempt_id"] = None
        elif attempt_id is not None:
            status_dict["active_attempt_id"] = attempt_id
            status_dict["last_attempt_id"] = attempt_id
        if isinstance(extra_fields, dict):
            for ek, ev in extra_fields.items():
                status_dict[ek] = ev
            
        status_dict["updated_at"] = datetime.now().isoformat()
        
        if status is not None:
            status_dict["status"] = status
        if stage is not None:
            status_dict["current_stage"] = stage
        eff_status = str(status_dict.get("status") or "").strip().lower()
        if tool is not None:
            status_dict["current_tool"] = tool
        elif eff_status in _TERMINAL_SCAN_STATUSES:
            status_dict["current_tool"] = "none"
        if eff_status in _TERMINAL_SCAN_STATUSES:
            if not isinstance(extra_fields, dict) or "execution_finished" not in extra_fields:
                status_dict["execution_finished"] = True
            if not isinstance(extra_fields, dict) or "scan_completed_fully" not in extra_fields:
                status_dict["scan_completed_fully"] = (eff_status == "completed")
            if not isinstance(extra_fields, dict) or "finalization_in_progress" not in extra_fields:
                status_dict["finalization_in_progress"] = False
            if not isinstance(extra_fields, dict) or "resume_eligible" not in extra_fields:
                status_dict["resume_eligible"] = eff_status in (
                    "stopped", "cancelled", "interrupted", "partial", "failed", "timed_out"
                )
        elif eff_status == "running":
            status_dict["execution_finished"] = False
            status_dict["scan_completed_fully"] = False
            if not isinstance(extra_fields, dict) or "resume_eligible" not in extra_fields:
                status_dict["resume_eligible"] = False
        if tool_status:
            if "tool_statuses" not in status_dict:
                status_dict["tool_statuses"] = {}
            status_dict["tool_statuses"].update(tool_status)
        if stage_output_counts:
            if "stage_output_counts" not in status_dict or not isinstance(status_dict.get("stage_output_counts"), dict):
                status_dict["stage_output_counts"] = {}
            for sk, sv in stage_output_counts.items():
                if sv is not None:
                    try:
                        status_dict["stage_output_counts"][str(sk)] = int(sv)
                    except (TypeError, ValueError):
                        pass
        if progress is not None:
            new_prog = max(0, min(100, int(progress)))
            if (
                not force_transition
                and current_val in ("running", "resuming")
                and status in (None, "running", "resuming")
            ):
                try:
                    cur_prog = int(status_dict.get("progress_percentage") or 0)
                except (TypeError, ValueError):
                    cur_prog = 0
                new_prog = max(cur_prog, new_prog)
            status_dict["progress_percentage"] = new_prog
        if log_message:
            timestamp_str = datetime.now().strftime("%H:%M:%S")
            status_dict["logs"].append(f"[{timestamp_str}] {log_message}")
        if stats_update:
            if "stats" not in status_dict or not isinstance(status_dict["stats"], dict):
                status_dict["stats"] = {}
            for k, v in stats_update.items():
                if k == "vuln_by_severity" and isinstance(v, dict):
                    if "vuln_by_severity" not in status_dict["stats"] or not isinstance(status_dict["stats"]["vuln_by_severity"], dict):
                        status_dict["stats"]["vuln_by_severity"] = {}
                    status_dict["stats"]["vuln_by_severity"].update(v)
                else:
                    status_dict["stats"][k] = v
        if is_completed is not None:
            status_dict["is_completed"] = is_completed
        if has_error is not None:
            status_dict["has_error"] = has_error
        if error is not None:
            status_dict["has_error"] = True
            status_dict["error_message"] = error
            if status is None and status_dict.get("status") not in ("stopped", "cancelled"):
                status_dict["status"] = "failed"
            timestamp_str = datetime.now().strftime("%H:%M:%S")
            status_dict["logs"].append(f"[{timestamp_str}] خطأ: {error}")
            
        temp_file = os.path.join(session_dir, f"status_{uuid.uuid4().hex[:4]}.tmp")
        try:
            with open(temp_file, "w", encoding="utf-8") as f:
                json.dump(status_dict, f, ensure_ascii=False, indent=2)
            atomic_replace(temp_file, status_file)
        except Exception:
            if os.path.exists(temp_file):
                try:
                    os.remove(temp_file)
                except Exception:
                    pass

def list_all_scans() -> List[Dict[str, Any]]:
    """Lists all available scan sessions with summary metrics."""
    ensure_scans_dir()
    scans = []
    for item in os.listdir(SCANS_DIR):
        item_path = os.path.join(SCANS_DIR, item)
        if os.path.isdir(item_path):
            status = get_status(item)
            if isinstance(status, dict):
                sid = status.get("scan_id") or item
                is_standalone = status.get("session_type") == "standalone" or str(sid).startswith("standalone_")
                tool_val = status.get("tool")
                if not tool_val and str(sid).startswith("standalone_"):
                    parts = str(sid).split("_")
                    if len(parts) >= 2 and parts[1]:
                        tool_val = parts[1]
                scans.append({
                    "scan_id": sid,
                    "owner_id": status.get("owner_id"),
                    "target_domain": status.get("target_domain") or "unknown",
                    "mode": "independent" if is_standalone else "sequential",
                    "session_type": status.get("session_type"),
                    "tool": tool_val,
                    "created_at": status.get("created_at") or status.get("updated_at") or "",
                    "status": status.get("status") or status.get("current_stage"),
                    "current_stage": status.get("current_stage"),
                    "progress": status.get("progress_percentage", 0),
                    "is_completed": status.get("is_completed", False),
                    "has_error": status.get("has_error", False),
                    "stats": status.get("stats") or {}
                })
    # Sort scans descending by creation time
    scans.sort(key=lambda x: str(x.get("created_at") or ""), reverse=True)
    return scans

def stop_scan_session(scan_id: str, reason: str = "user_requested") -> bool:
    """
    Marks a scan session as stopped across processes, triggers process and container termination
    strictly scoped to `scan_id`, records cancellation idempotently, and tracks finalization progress
    while the owning worker is still cleaning up and publishing partial results.
    """
    from core.runner import mark_scan_cancelled, is_lifecycle_abort_exception
    from core.scan_lifecycle import ExecutionManifestStore, ScanExecutionLease

    session_dir = get_session_dir(scan_id)
    status = get_status(scan_id) or {}
    if not status:
        return False
    cur_st = str(status.get("status") or "").strip().lower()
    manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
    lease_active = ScanExecutionLease.is_actively_locked(scan_id, session_dir)
    pub_state = str(manifest.get("publication_state") or "none").strip().lower()
    already_finished = (
        cur_st in ("completed", "failed", "partial", "timed_out", "blocked_no_targets", "interrupted")
        or (
            cur_st == "stopped"
            and status.get("execution_finished") is True
            and pub_state not in ("publishing_files", "publishing_db")
        )
    )
    if already_finished and not lease_active:
        return True

    mark_scan_cancelled(scan_id, reason=reason)
    if os.path.isdir(session_dir):
        try:
            ExecutionManifestStore.record_cancellation(session_dir, reason=reason, requested_by="user")
        except Exception as exc:
            if is_lifecycle_abort_exception(exc):
                raise

    manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
    lease_active = ScanExecutionLease.is_actively_locked(scan_id, session_dir)
    if lease_active:
        update_status(
            scan_id,
            status="stopped",
            stage="stopped",
            tool="none",
            is_completed=False,
            extra_fields={
                "cancellation_reason": reason,
                "terminal_reason": reason,
                "execution_finished": False,
                "finalization_in_progress": True,
                "resume_eligible": False,
                "publication_state": manifest.get("publication_state") or "none",
            },
            log_message="🛑 تم إرسال أمر إيقاف عملية الفحص؛ جاري تنظيف الموارد ونشر النتائج النهائية قبل إتاحة الاستئناف."
        )
    else:
        update_status(
            scan_id,
            status="stopped",
            stage="stopped",
            tool="none",
            is_completed=True,
            clear_active_attempt=True,
            extra_fields={
                "cancellation_reason": reason,
                "terminal_reason": reason,
                "execution_finished": True,
                "finalization_in_progress": False,
                "resume_eligible": True,
                "publication_state": manifest.get("publication_state") or "none",
            },
            log_message="🛑 تم إيقاف عملية الفحص بواسطة المستخدم."
        )
    return True

def resume_scan_session(scan_id: str) -> bool:
    """
    Safely resets a stopped or interrupted scan session to 'running' state,
    refusing if an active non-stale execution lease still holds ownership,
    clearing cancellation flags, resetting is_completed and has_error to False,
    and enabling atomic resumption from the exact point of interruption.
    """
    session_dir = get_session_dir(scan_id)
    try:
        from core.scan_lifecycle import ScanExecutionLease
        if ScanExecutionLease.is_actively_locked(scan_id, session_dir):
            return False
    except Exception:
        pass

    status_file = os.path.join(session_dir, "status.json")
    with _STATUS_LOCK:
        if not os.path.exists(status_file):
            return False
        try:
            with open(status_file, "r", encoding="utf-8") as f:
                status_dict = json.load(f)
        except Exception:
            return False

        try:
            from core.scan_lifecycle import ExecutionManifestStore
            ExecutionManifestStore.record_resume_authorization(session_dir, scan_id=scan_id, requested_by="user")
        except Exception:
            pass

        from core.runner import clear_scan_cancelled
        clear_scan_cancelled(scan_id)

        status_dict["updated_at"] = datetime.now().isoformat()
        status_dict["status"] = "running"
        status_dict["current_stage"] = "resuming"
        status_dict["current_tool"] = "none"
        status_dict["is_completed"] = False
        status_dict["has_error"] = False
        status_dict["error_message"] = None
        status_dict["cancellation_reason"] = None
        status_dict["manual_recovery_required"] = False
        if isinstance(status_dict.get("tool_statuses"), dict):
            status_dict["tool_statuses"].pop("cancellation", None)
            status_dict["tool_statuses"].pop("pipeline_error", None)
        timestamp_str = datetime.now().strftime("%H:%M:%S")
        if "logs" not in status_dict:
            status_dict["logs"] = []
        status_dict["logs"].append(f"[{timestamp_str}] ▶️ تم استئناف عملية الفحص من نقطة التوقف.")
        
        temp_file = os.path.join(session_dir, f"status_{uuid.uuid4().hex[:4]}.tmp")
        try:
            with open(temp_file, "w", encoding="utf-8") as f:
                json.dump(status_dict, f, ensure_ascii=False, indent=2)
            atomic_replace(temp_file, status_file)
            return True
        except Exception:
            if os.path.exists(temp_file):
                try:
                    os.remove(temp_file)
                except Exception:
                    pass
            return False


def create_standalone_session(
    tool_name: str,
    target: Any,
    options: Optional[Dict[str, Any]] = None,
    target_spec: Optional[Dict[str, Any]] = None,
    owner_id: Optional[int] = None,
) -> str:
    """
    Initializes a tracked standalone tool scan session directory under SCANS_DIR
    with a fully standardized status.json.
    IAM.2.7: Uses an opaque random suffix so raw targets are not leaked in `scan_id`
    or Celery broker/Flower task metadata.
    Format: standalone_<tool>_<YYYYMMDD_HHMMSS>_<12-hex>
    """
    from core.target_validator import redact_target_string

    ensure_scans_dir()
    tool_clean = tool_name.strip().lower()
    if isinstance(target, list):
        safe_target_val: Any = [redact_target_string(x) for x in target]
        target_str = ", ".join(safe_target_val)
    else:
        safe_target_val = redact_target_string(target)
        target_str = str(safe_target_val or "")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    rand_suffix = uuid.uuid4().hex[:12]
    scan_id = f"standalone_{tool_clean}_{timestamp}_{rand_suffix}"

    from core.runner import clear_scan_cancelled
    clear_scan_cancelled(scan_id)

    session_dir = os.path.join(SCANS_DIR, scan_id)
    os.makedirs(session_dir, exist_ok=True)

    initial_status = {
        "scan_id": scan_id,
        "session_type": "standalone",
        "owner_id": owner_id,
        "tool": tool_clean,
        "target": safe_target_val,
        "target_domain": target_str,
        "target_spec": _bind_scan_job_to_target_spec(target_spec, scan_id),
        "options": options or {},
        "created_at": datetime.now().isoformat(),
        "updated_at": datetime.now().isoformat(),
        "status": "queued",
        "current_stage": f"queued_{tool_clean}",
        "current_tool": tool_clean,
        "progress_percentage": 0,
        "tool_statuses": {tool_clean: "queued"},
        "stats": {},
        "logs": [
            f"[{datetime.now().strftime('%H:%M:%S')}] تم إنشاء جلسة الفحص المستقل للأداة ({tool_clean}) للهدف: {target_str}"
        ],
        "results": None,
        "is_completed": False,
        "has_error": False,
        "error_message": None,
        "active_attempt_id": None,
        "last_attempt_id": None,
        "active_fencing_token": 0,
        "last_fencing_token": 0,
        "published_attempt_id": None,
        "cancellation_reason": None,
        "terminal_reason": None,
        "execution_finished": False,
        "scan_completed_fully": False,
    }

    status_file = os.path.join(session_dir, "status.json")
    with _STATUS_LOCK:
        with open(status_file, "w", encoding="utf-8") as f:
            json.dump(initial_status, f, ensure_ascii=False, indent=2)

    return scan_id


def get_session_execution_context(session_dir: str) -> Dict[str, Any]:
    """
    Extract verified execution metadata (target_spec, authorization_mode, lab_network_name,
    explicit_port, seed_url, executable_seed_url) from `session_dir/status.json` while re-checking
    server `get_lab_environment_config().is_local_lab_active` so status.json tampering never unlocks lab mode.
    """
    out: Dict[str, Any] = {
        "authorization_mode": "public",
        "network_mode": None,
        "explicit_port": None,
        "authorized_ports": [],
        "authorized_hosts": [],
        "seed_url": None,
        "executable_seed_url": None,
        "sensitive_query_omitted_for_execution": False,
        "omitted_sensitive_params": [],
        "target_kind": "domain",
        "effective_host": None,
    }
    status_file = os.path.join(session_dir, "status.json") if session_dir else ""
    if not status_file or not os.path.isfile(status_file):
        return out
    try:
        with open(status_file, "r", encoding="utf-8", errors="replace") as sf:
            st = json.load(sf)
    except Exception:
        return out

    spec = st.get("target_spec")
    if not isinstance(spec, dict):
        return out

    parsed = spec.get("parsed") or {}
    auth = spec.get("authorization") or {}
    auth_mode = str(auth.get("authorization_mode") or "public").strip().lower()

    out["target_kind"] = str(parsed.get("target_kind") or "domain")
    out["explicit_port"] = parsed.get("explicit_port") or spec.get("effective_port")
    out["authorized_ports"] = list(auth.get("authorized_ports") or [])
    out["authorized_hosts"] = list(auth.get("authorized_hosts") or [])
    out["effective_host"] = spec.get("effective_host") or parsed.get("normalized_host")
    out["sensitive_query_omitted_for_execution"] = bool(spec.get("sensitive_query_omitted_for_execution"))
    out["omitted_sensitive_params"] = list(spec.get("omitted_sensitive_params") or [])

    exec_seed = spec.get("executable_seed_url")
    if isinstance(exec_seed, str) and (exec_seed.startswith("http://") or exec_seed.startswith("https://")):
        out["executable_seed_url"] = exec_seed
        out["seed_url"] = exec_seed
    else:
        eff_dest = spec.get("effective_destination")
        if isinstance(eff_dest, str) and (eff_dest.startswith("http://") or eff_dest.startswith("https://")):
            if "?" in eff_dest:
                from core.target_validator import strip_sensitive_query_for_execution
                base_s, q_s = eff_dest.split("?", 1)
                clean_q, omitted = strip_sensitive_query_for_execution(q_s)
                if omitted or "***REDACTED***" in q_s:
                    safe_q_parts = [
                        p for p in (clean_q.split("&") if clean_q else [])
                        if "***REDACTED***" not in p
                    ]
                    clean_q = "&".join(safe_q_parts)
                sanitized = f"{base_s}?{clean_q}" if clean_q else base_s
            else:
                sanitized = eff_dest
            out["executable_seed_url"] = sanitized
            out["seed_url"] = sanitized

    if auth_mode == "local_lab":
        from core.target_validator import get_lab_environment_config, TargetValidationError, TargetErrorCode
        lab_cfg = get_lab_environment_config()
        if not lab_cfg.is_local_lab_active:
            raise TargetValidationError(
                "تم رفض تنفيذ الجلسة المختبرية لأن وضع المختبر غير مفعّل في إعدادات الخادم الحالية.",
                status_code=403,
                code=TargetErrorCode.LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION,
                stage="worker_execution",
            )
        lab_net = str(spec.get("lab_network_name") or auth.get("lab_network_name") or "").strip()
        if not lab_net:
            raise TargetValidationError(
                "الجلسة المختبرية تفتقد شبكة العزل المعتمدة.",
                status_code=403,
                code=TargetErrorCode.LABORATORY_NETWORK_NOT_VERIFIED,
                stage="network_isolation",
            )
        out["authorization_mode"] = "local_lab"
        out["network_mode"] = lab_net

    return out

