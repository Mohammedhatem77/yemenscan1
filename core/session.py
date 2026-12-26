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

def create_scan_session(domain: str, owner_id: Optional[int] = None) -> str:
    """
    Creates a new scan session with an opaque unique ID and initialized status file.
    IAM.2.7: Uses an opaque random suffix instead of embedding raw target domains
    in `scan_id` so targets never leak via Celery task arguments, Flower, or URLs.
    Format: scan_YYYYMMDD_HHMMSS_<12-hex>
    """
    ensure_scans_dir()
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
        "target_domain": domain,
        "created_at": datetime.now().isoformat(),
        "updated_at": datetime.now().isoformat(),
        "status": "queued",
        "current_stage": "queued",
        "current_tool": "none",
        "progress_percentage": 0,
        "tool_statuses": {},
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
            f"[{datetime.now().strftime('%H:%M:%S')}] تم إنشاء جلسة الفحص للنطاق: {domain}"
        ],
        "is_completed": False,
        "has_error": False,
        "error_message": None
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
    is_completed: Optional[bool] = None,
    has_error: Optional[bool] = None,
    error: Optional[str] = None
) -> None:
    """Updates session status file atomically and safely with lock, preventing invalid overrides."""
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

        current_val = status_dict.get("status") or status_dict.get("current_stage")

        # 1. Stopped/Cancelled protection: Once stopped, late callbacks must never reactivate or complete
        if current_val in ("stopped", "cancelled"):
            if status not in (None, "stopped", "cancelled") or stage not in (None, "stopped", "cancelled"):
                return
            if is_completed is not None and not is_completed:
                return

        # 2. Failed / Blocked protection: Once terminal failed or blocked, late callbacks must never mark it completed
        if current_val in ("failed", "blocked_no_targets") and (status == "completed" or stage == "completed" or (is_completed and not has_error and error is None)):
            return
            
        status_dict["updated_at"] = datetime.now().isoformat()
        
        if status is not None:
            status_dict["status"] = status
        if stage is not None:
            status_dict["current_stage"] = stage
        if tool is not None:
            status_dict["current_tool"] = tool
        if tool_status:
            if "tool_statuses" not in status_dict:
                status_dict["tool_statuses"] = {}
            status_dict["tool_statuses"].update(tool_status)
        if progress is not None:
            status_dict["progress_percentage"] = max(0, min(100, progress))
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

def stop_scan_session(scan_id: str) -> bool:
    """
    Marks a scan session as stopped, triggers process and container termination,
    and updates status.json with the stopped state.
    """
    from core.runner import mark_scan_cancelled
    mark_scan_cancelled(scan_id)
    update_status(
        scan_id,
        status="stopped",
        stage="stopped",
        tool="none",
        is_completed=True,
        log_message="🛑 تم إرسال أمر إيقاف عملية الفحص بواسطة المستخدم."
    )
    return True

def resume_scan_session(scan_id: str) -> bool:
    """
    Safely resets a stopped or interrupted scan session to 'running' state,
    clearing cancellation flags, resetting is_completed and has_error to False,
    and enabling atomic resumption from the exact point of interruption.
    """
    from core.runner import clear_scan_cancelled
    clear_scan_cancelled(scan_id)
    session_dir = get_session_dir(scan_id)
    status_file = os.path.join(session_dir, "status.json")
    with _STATUS_LOCK:
        if not os.path.exists(status_file):
            return False
        try:
            with open(status_file, "r", encoding="utf-8") as f:
                status_dict = json.load(f)
        except Exception:
            return False

        status_dict["updated_at"] = datetime.now().isoformat()
        status_dict["status"] = "running"
        status_dict["current_stage"] = "resuming"
        status_dict["current_tool"] = "none"
        status_dict["is_completed"] = False
        status_dict["has_error"] = False
        status_dict["error_message"] = None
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
    owner_id: Optional[int] = None,
) -> str:
    """
    Initializes a tracked standalone tool scan session directory under SCANS_DIR
    with a fully standardized status.json.
    IAM.2.7: Uses an opaque random suffix so raw targets are not leaked in `scan_id`
    or Celery broker/Flower task metadata.
    Format: standalone_<tool>_<YYYYMMDD_HHMMSS>_<12-hex>
    """
    ensure_scans_dir()
    tool_clean = tool_name.strip().lower()
    target_str = ", ".join(target) if isinstance(target, list) else str(target or "")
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
        "target": target,
        "target_domain": target_str,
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
        "error_message": None
    }

    status_file = os.path.join(session_dir, "status.json")
    with _STATUS_LOCK:
        with open(status_file, "w", encoding="utf-8") as f:
            json.dump(initial_status, f, ensure_ascii=False, indent=2)

    return scan_id

