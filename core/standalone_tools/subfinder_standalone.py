"""
Isolated Standalone Subfinder Execution Engine for YemenScan.

Executes passive subdomain discovery independently inside Docker without
importing any sequential pipeline module (`stage1_discovery`, `stage2_web_probing`,
`stage3_vulnerabilities`, `pipeline`, `sequential_execution_planner`, or
`execution_engine`).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set

from core.runner import run_docker_tool
from core.session import get_session_execution_context
from core.standalone_tools.common import (
    SUBFINDER_DOCKER_IMAGE,
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.target_prioritizer import prioritize_hosts
from core.target_validator import (
    TargetErrorCode,
    TargetValidationError,
    parse_and_normalize_target,
    redact_target_string,
)

logger = logging.getLogger("yemenscan.standalone.subfinder")

_HOSTNAME_LABEL_REGEX = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _is_ip_address(val: str) -> bool:
    """Checks whether the value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def _clean_root_domain(domain: str) -> str:
    """Normalizes a target root domain string."""
    clean = str(domain or "").strip().lower()
    if "://" in clean:
        clean = clean.split("://", 1)[1]
    return clean.split("/", 1)[0].split(":", 1)[0].rstrip(".")


def normalize_and_validate_subdomain(raw: str, root_domain: str) -> Optional[str]:
    """
    Validates and normalizes a candidate subdomain discovered by Subfinder:
    - Trims whitespace, lowercases, and strips trailing dots.
    - Rejects empty values, wildcards (*.domain), URLs, paths, ports, and IP addresses.
    - Enforces RFC 1123 hostname label validity.
    - Enforces strict subdomain ownership (`host.endswith("." + root_domain)` and `host != root_domain`).
    """
    if not raw or not isinstance(raw, str):
        return None

    clean_root = _clean_root_domain(root_domain)
    if not clean_root:
        return None

    candidate = raw.strip().lower().rstrip(".")
    if not candidate:
        return None

    if "*" in candidate:
        return None

    if (
        "://" in candidate
        or "/" in candidate
        or ":" in candidate
        or "@" in candidate
        or "\\" in candidate
    ):
        return None

    if _is_ip_address(candidate):
        return None

    if candidate == clean_root:
        return None

    expected_suffix = "." + clean_root
    if not candidate.endswith(expected_suffix):
        return None

    subdomain_prefix = candidate[: -len(expected_suffix)]
    if not subdomain_prefix:
        return None

    labels = candidate.split(".")
    if len(labels) < 2 or len(candidate) > 253:
        return None

    for label in labels:
        if not label or len(label) > 63:
            return None
        if not _HOSTNAME_LABEL_REGEX.match(label):
            return None

    return candidate


def parse_subfinder_output(raw_lines: List[str], clean_domain: str) -> Dict[str, Any]:
    """
    Parses raw Subfinder JSONL or plain-text lines into deduplicated, validated,
    and prioritized subdomains along with source statistics.
    """
    seen: Set[str] = set()
    valid_subdomains: List[str] = []
    invalid_count = 0
    duplicate_count = 0
    sources_summary: Dict[str, int] = {}

    for raw_line in raw_lines:
        line = str(raw_line or "").strip()
        if not line:
            continue

        candidate_host = line
        if line.startswith("{"):
            try:
                data = json.loads(line)
                candidate_host = data.get("host") or line
                srcs = data.get("sources")
                if isinstance(srcs, list):
                    for src in srcs:
                        src_clean = str(src).strip().lower()
                        if src_clean:
                            sources_summary[src_clean] = sources_summary.get(src_clean, 0) + 1
            except Exception:
                candidate_host = line

        norm = normalize_and_validate_subdomain(candidate_host, clean_domain)
        if not norm:
            invalid_count += 1
            continue

        if norm in seen:
            duplicate_count += 1
            continue

        seen.add(norm)
        valid_subdomains.append(norm)

    valid_subdomains = prioritize_hosts(valid_subdomains, clean_domain, include_root=False)

    return {
        "subdomains": valid_subdomains,
        "raw_count": len(raw_lines),
        "valid_count": len(valid_subdomains),
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "sources_summary": sources_summary,
    }


def run_standalone_subfinder(
    domain: str,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Runs Subfinder independently against a target domain inside Docker,
    writing isolated artifacts and returning the standalone Subfinder payload.
    """
    run_id, work_dir = resolve_standalone_work_dir(
        "subfinder",
        session_dir=session_dir,
        scan_id=scan_id,
    )
    safe_target = redact_target_string(domain)
    try:
        exec_ctx: Dict[str, Any] = {}
        if session_dir or os.path.exists(os.path.join(work_dir, "status.json")):
            exec_ctx = get_session_execution_context(work_dir)
        parsed_t = parse_and_normalize_target(domain)
    except TargetValidationError as ve:
        status_str = (
            "unsupported"
            if ve.code
            in (
                TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
                TargetErrorCode.UNSUPPORTED_TARGET_SCHEME,
                TargetErrorCode.UNSUPPORTED_TARGET_TYPE,
            )
            else "blocked"
        )
        return {
            "tool": "subfinder",
            "status": status_str,
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "target_domain": safe_target,
            "subdomains_count": 0,
            "subdomains": [],
        }

    if (
        parsed_t.target_kind in ("ipv4", "ipv6", "localhost", "lab_host")
        or exec_ctx.get("authorization_mode") == "local_lab"
    ):
        return {
            "tool": "subfinder",
            "status": "not_applicable",
            "error_code": TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
            "reason": (
                f"Subfinder applies only to public domain names "
                f"(got target_kind={parsed_t.target_kind})."
            ),
            "scan_id": run_id,
            "target_domain": safe_target,
            "subdomains_count": 0,
            "subdomains": [],
        }

    clean_domain = _clean_root_domain(domain)

    update_standalone_status(
        scan_id,
        "subfinder",
        status="running",
        progress=25,
        log_message=f"بدء استكشاف النطاقات الفرعية المستقل (Subfinder) للنطاق: {clean_domain}...",
    )

    raw_file = os.path.join(work_dir, "subfinder_raw.jsonl")
    old_raw_txt = os.path.join(work_dir, "subfinder_raw.txt")
    subdomains_file = os.path.join(work_dir, "subdomains.txt")
    meta_file = os.path.join(work_dir, "subfinder_metadata.json")

    for stale in (raw_file, old_raw_txt, subdomains_file, meta_file):
        if os.path.exists(stale):
            try:
                os.remove(stale)
            except Exception:
                pass

    args = [
        "-d", clean_domain,
        "-all",
        "-silent",
        "-duc",
        "-timeout", "15",
        "-max-time", "5",
        "-cs",
        "-json",
        "-o", "/data/subfinder_raw.jsonl",
    ]

    ok, output = run_docker_tool(
        image=SUBFINDER_DOCKER_IMAGE,
        args=args,
        volume_dir=work_dir,
        timeout=330,
        scan_id=scan_id,
    )

    if not ok:
        err_msg = output.strip() if output else "Subfinder tool execution failed"
        logger.warning("[Standalone Subfinder] Execution failed for %s: %s", clean_domain, err_msg)
        metadata = {
            "tool": "subfinder",
            "mode": "standalone",
            "status": "failed",
            "target_domain": clean_domain,
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "error": err_msg,
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as mf:
                json.dump(metadata, mf, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_standalone_status(
            scan_id,
            "subfinder",
            progress=85,
            log_message=f"فشل تشغيل Subfinder المستقل: {err_msg}",
            stats_update={"subdomains_count": 0},
        )
        return {
            "tool": "subfinder",
            "status": "failed",
            "scan_id": run_id,
            "target_domain": clean_domain,
            "subdomains_count": 0,
            "subdomains": [],
            "sources_summary": {},
            "error": err_msg,
        }

    # Ensure raw evidence file exists (fallback to stdout if container wrote there)
    if not os.path.exists(raw_file) or (os.path.getsize(raw_file) == 0 and output and output.strip()):
        with open(raw_file, "w", encoding="utf-8", newline="\n") as rf:
            if output and output.strip():
                rf.write(output.strip() + "\n")
            else:
                rf.write("")

    raw_lines: List[str] = []
    if os.path.exists(raw_file):
        with open(raw_file, "r", encoding="utf-8", errors="replace") as rf:
            raw_lines = [line.strip() for line in rf if line.strip()]

    parsed = parse_subfinder_output(raw_lines, clean_domain)
    valid_subdomains: List[str] = parsed["subdomains"]
    valid_count: int = parsed["valid_count"]

    with open(subdomains_file, "w", encoding="utf-8", newline="\n") as sf:
        for sub in valid_subdomains:
            sf.write(f"{sub}\n")

    metadata = {
        "tool": "subfinder",
        "mode": "standalone",
        "status": "completed",
        "target_domain": clean_domain,
        "raw_count": parsed["raw_count"],
        "valid_count": valid_count,
        "invalid_count": parsed["invalid_count"],
        "duplicate_count": parsed["duplicate_count"],
        "sources_summary": parsed["sources_summary"],
    }
    try:
        with open(meta_file, "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
    except Exception:
        pass

    update_standalone_status(
        scan_id,
        "subfinder",
        status="running",
        progress=85,
        log_message=f"اكتمل Subfinder المستقل: تم العثور على {valid_count} نطاق فرعي.",
        stats_update={"subdomains_count": valid_count},
    )

    return {
        "tool": "subfinder",
        "status": "success",
        "scan_id": run_id,
        "target_domain": clean_domain,
        "subdomains_count": valid_count,
        "subdomains": valid_subdomains,
        "sources_summary": parsed["sources_summary"],
    }
