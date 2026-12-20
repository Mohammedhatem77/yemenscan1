"""
Shared Infrastructure for Isolated Standalone Security Tools in YemenScan.

This module intentionally depends ONLY on neutral infrastructure modules:
- core.runner (Docker CLI resolution & daemon readiness)
- core.session (session directories & atomic status.json updates)
- core.nuclei_shared (pinned Nuclei image constant)

Strict Architectural Rule:
NEVER import sequential pipeline modules here (stage1_discovery,
stage2_web_probing, stage3_vulnerabilities, pipeline,
sequential_execution_planner, or execution_engine).
"""

from __future__ import annotations

import logging
import os
import subprocess
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from core.nuclei_shared import NUCLEI_DOCKER_IMAGE
from core.runner import get_docker_cmd, is_docker_available
from core.session import SCANS_DIR, update_status

logger = logging.getLogger("yemenscan.standalone.common")

# ---------------------------------------------------------------------------
# Directories & Pinned Container Images (Single Source of Truth for Standalone)
# ---------------------------------------------------------------------------

STANDALONE_DIR = os.path.join(SCANS_DIR, "_standalone")

SUBFINDER_DOCKER_IMAGE = "projectdiscovery/subfinder:v2.17.0"
NAABU_DOCKER_IMAGE = "projectdiscovery/naabu:v2.6.1"
HTTPX_DOCKER_IMAGE = "projectdiscovery/httpx:v1.12.0"
KITERUNNER_DOCKER_IMAGE = "yemscan/kiterunner:v1.0.2-yemscan1"
WAPITI_DOCKER_IMAGE = "yemscan/wapiti:3.3.2"

STANDALONE_TOOL_SPECS: Dict[str, Dict[str, str]] = {
    "subfinder": {
        "name": "ProjectDiscovery Subfinder",
        "type": "Passive Subdomain Enumeration",
        "docker_image": SUBFINDER_DOCKER_IMAGE,
    },
    "naabu": {
        "name": "ProjectDiscovery Naabu",
        "type": "High-Speed Port Scanner",
        "docker_image": NAABU_DOCKER_IMAGE,
    },
    "httpx": {
        "name": "ProjectDiscovery HTTPX",
        "type": "Web Service & Tech Stack Probing",
        "docker_image": HTTPX_DOCKER_IMAGE,
    },
    "kiterunner": {
        "name": "Assetnote Kiterunner",
        "type": "Content-Aware API Route Discovery",
        "docker_image": KITERUNNER_DOCKER_IMAGE,
    },
    "nuclei": {
        "name": "ProjectDiscovery Nuclei",
        "type": "Vulnerability Scanner (CVEs & OWASP)",
        "docker_image": NUCLEI_DOCKER_IMAGE,
    },
    "wapiti": {
        "name": "Wapiti DAST Scanner",
        "type": "Dynamic Application Security Testing",
        "docker_image": WAPITI_DOCKER_IMAGE,
    },
}

_FORBIDDEN_SEQUENTIAL_STAGES = frozenset({
    "phase0_origin_recon",
    "phase1_discovery",
    "phase2_web_probing",
    "phase3_vulnerabilities",
})

_TERMINAL_STATUSES = frozenset({
    "completed",
    "failed",
    "partial",
    "stopped",
    "cancelled",
})

# ---------------------------------------------------------------------------
# Standalone Session Directory & Isolated Status Helpers
# ---------------------------------------------------------------------------

def resolve_standalone_work_dir(
    tool_name: str,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
) -> Tuple[str, str]:
    """
    Resolves and creates an isolated working directory and run_id for a standalone tool.
    """
    clean_tool = "".join(
        ch for ch in str(tool_name or "tool").strip().lower()
        if ch.isalnum() or ch == "_"
    ) or "tool"
    run_id = scan_id or f"{clean_tool}_{uuid.uuid4().hex[:8]}"
    work_dir = session_dir or os.path.join(STANDALONE_DIR, run_id)
    os.makedirs(work_dir, exist_ok=True)
    return run_id, work_dir


def update_standalone_status(
    scan_id: Optional[str],
    tool: str,
    *,
    status: Optional[str] = None,
    stage: Optional[str] = None,
    progress: Optional[int] = None,
    log_message: Optional[str] = None,
    tool_status: Optional[Dict[str, str]] = None,
    stats_update: Optional[Dict[str, Any]] = None,
    is_completed: Optional[bool] = None,
    has_error: Optional[bool] = None,
    error: Optional[str] = None,
) -> None:
    """
    Updates status.json for an independent standalone tool run while guaranteeing
    that sequential pipeline stage identifiers (phase1/2/3) are never written.
    """
    if not scan_id:
        return

    tool_clean = str(tool or "standalone").strip().lower()
    default_running_stage = f"running_{tool_clean}"

    if stage is None:
        if status in _TERMINAL_STATUSES:
            resolved_stage = status
        else:
            resolved_stage = default_running_stage
    elif stage in _FORBIDDEN_SEQUENTIAL_STAGES:
        logger.warning(
            "Blocked sequential stage '%s' on standalone tool '%s'; normalized to '%s'.",
            stage,
            tool_clean,
            default_running_stage,
        )
        resolved_stage = default_running_stage
    else:
        resolved_stage = stage

    update_status(
        scan_id,
        status=status,
        stage=resolved_stage,
        tool=tool_clean,
        tool_status=tool_status,
        progress=progress,
        log_message=log_message,
        stats_update=stats_update,
        is_completed=is_completed,
        has_error=has_error,
        error=error,
    )


# ---------------------------------------------------------------------------
# Real Docker Image Readiness Inspection (with short TTL cache)
# ---------------------------------------------------------------------------

_IMAGE_CACHE_TTL_SECONDS = 30.0
_IMAGE_INSPECT_TIMEOUT_SECONDS = 5
_IMAGE_CACHE: Dict[str, Tuple[float, bool]] = {}
_IMAGE_CACHE_LOCK = threading.Lock()


def clear_readiness_cache() -> None:
    """Clears the cached Docker image presence checks."""
    with _IMAGE_CACHE_LOCK:
        _IMAGE_CACHE.clear()


def is_docker_image_present(
    image: str,
    *,
    force_refresh: bool = False,
    ttl_seconds: float = _IMAGE_CACHE_TTL_SECONDS,
) -> bool:
    """
    Checks whether a specific Docker image reference exists locally via
    `docker image inspect <image>`, caching results briefly to keep
    `/api/tools/status` fast.
    """
    image_ref = str(image or "").strip()
    if not image_ref:
        return False

    now = time.monotonic()
    if not force_refresh and ttl_seconds > 0:
        with _IMAGE_CACHE_LOCK:
            cached = _IMAGE_CACHE.get(image_ref)
            if cached is not None and (now - cached[0]) < ttl_seconds:
                return cached[1]

    present = False
    try:
        proc = subprocess.run(
            [get_docker_cmd(), "image", "inspect", image_ref],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_IMAGE_INSPECT_TIMEOUT_SECONDS,
            check=False,
        )
        present = proc.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("Docker image inspect failed for '%s': %s", image_ref, exc)
        present = False
    except Exception as exc:
        logger.warning("Unexpected error inspecting Docker image '%s': %s", image_ref, exc)
        present = False

    with _IMAGE_CACHE_LOCK:
        _IMAGE_CACHE[image_ref] = (time.monotonic(), present)

    return present


def get_tools_readiness_status(force_refresh: bool = False) -> Dict[str, Any]:
    """
    Checks Docker engine availability and verifies actual local presence of all
    6 pinned security tool container images:
    Subfinder, Naabu, HTTPX, Kiterunner, Nuclei, Wapiti.
    """
    docker_ready = bool(is_docker_available())
    tools: Dict[str, Dict[str, Any]] = {}
    missing_images: List[str] = []
    ready_tools_count = 0

    for tool_key, spec in STANDALONE_TOOL_SPECS.items():
        image_ref = spec["docker_image"]
        image_present = (
            is_docker_image_present(image_ref, force_refresh=force_refresh)
            if docker_ready
            else False
        )
        tool_ready = bool(docker_ready and image_present)
        if tool_ready:
            ready_tools_count += 1
        if not image_present:
            missing_images.append(image_ref)

        tools[tool_key] = {
            "name": spec["name"],
            "type": spec["type"],
            "docker_image": image_ref,
            "image_present": image_present,
            "ready": tool_ready,
        }

    overall_healthy = docker_ready and (ready_tools_count == len(tools))
    return {
        "status": "healthy" if overall_healthy else "degraded",
        "docker_available": docker_ready,
        "tools_count": len(tools),
        "ready_tools_count": ready_tools_count,
        "missing_images": missing_images,
        "tools": tools,
        "engine": "Docker Engine (yemenscan_prod)" if docker_ready else "Host Process Fallback",
    }
