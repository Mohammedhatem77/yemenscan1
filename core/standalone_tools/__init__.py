"""
Isolated Standalone Security Tools Package for YemenScan.

Exports shared standalone infrastructure and (progressively across phases)
each independent tool execution engine without pulling in sequential pipeline
modules (stage1_discovery, stage2_web_probing, stage3_vulnerabilities,
pipeline, sequential_execution_planner, or execution_engine).
"""

from typing import Any, Dict, Optional
import uuid

from core.standalone_tools.common import (
    HTTPX_DOCKER_IMAGE,
    KITERUNNER_DOCKER_IMAGE,
    NAABU_DOCKER_IMAGE,
    NUCLEI_DOCKER_IMAGE,
    STANDALONE_DIR,
    STANDALONE_TOOL_SPECS,
    SUBFINDER_DOCKER_IMAGE,
    WAPITI_DOCKER_IMAGE,
    clear_readiness_cache,
    get_tools_readiness_status,
    is_docker_image_present,
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.standalone_tools.subfinder_standalone import (
    normalize_and_validate_subdomain,
    parse_subfinder_output,
    run_standalone_subfinder,
)
from core.standalone_tools.naabu_standalone import (
    DEFAULT_STANDALONE_NAABU_PORTS,
    MAX_STANDALONE_PORTS_COUNT,
    parse_naabu_output,
    run_standalone_naabu,
    validate_and_normalize_ports,
)
from core.standalone_tools.httpx_standalone import (
    normalize_httpx_targets,
    normalize_web_url,
    parse_httpx_output,
    run_standalone_httpx,
)
from core.standalone_tools.kiterunner_standalone import (
    filter_spurious_api_endpoints,
    normalize_endpoint_url,
    normalize_kiterunner_input,
    parse_kiterunner_output,
    run_standalone_kiterunner,
)
from core.standalone_tools.wapiti_standalone import (
    ALLOWED_WAPITI_MODULES,
    deduplicate_wapiti_findings,
    parse_wapiti_json_output,
    run_standalone_wapiti,
    validate_and_normalize_wapiti_modules,
)
from core.standalone_tools.origin_standalone import (
    detect_waf_presence,
    is_ip_in_cdn,
    run_standalone_origin_recon,
    verify_origin_ip,
)


def _status_from_validation_error(ve: Any) -> str:
    """Classify validation/compatibility failure cleanly into `unsupported` vs `blocked`."""
    from core.target_validator import TargetErrorCode

    if ve.code in (
        TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
        TargetErrorCode.UNSUPPORTED_TARGET_SCHEME,
        TargetErrorCode.UNSUPPORTED_TARGET_TYPE,
    ):
        return "unsupported"
    return "blocked"


def run_standalone_nuclei_task(
    target_url: str,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    tags: Optional[str] = None,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
    options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Isolated standalone Nuclei task entrypoint.
    Delegates directly to `core.nuclei_standalone` without touching
    `core.execution_engine` or `core.stage3_vulnerabilities`.
    """
    from core.session import get_session_execution_context
    from core.target_validator import (
        TargetErrorCode,
        TargetValidationError,
        parse_and_normalize_target,
        redact_target_string,
    )

    run_id = scan_id or f"nuclei_{uuid.uuid4().hex[:8]}"
    safe_target = redact_target_string(target_url)
    network_mode: Optional[str] = None

    try:
        if session_dir:
            exec_ctx = get_session_execution_context(session_dir)
            network_mode = exec_ctx.get("network_mode")
        parsed_t = parse_and_normalize_target(target_url)
        if parsed_t.target_kind == "ipv6":
            return {
                "tool": "nuclei",
                "status": "unsupported",
                "error_code": TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
                "reason": (
                    f"أداة Nuclei مقيدة حالياً بعناوين IPv4/النطاقات (-iv 4) "
                    f"ولا تدعم IPv6 ({parsed_t.normalized_host})."
                ),
                "scan_id": run_id,
                "target_url": safe_target,
                "total_findings": 0,
                "findings": [],
            }
    except TargetValidationError as ve:
        return {
            "tool": "nuclei",
            "status": _status_from_validation_error(ve),
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "target_url": safe_target,
            "total_findings": 0,
            "findings": [],
        }

    if (options or {}).get("profile") == "independent_catalog" and session_dir:
        from core.nuclei_standalone import run_catalog_nuclei_scan
        return run_catalog_nuclei_scan(session_dir=session_dir, scan_id=run_id)

    from core.nuclei_standalone import (
        StandaloneNucleiExecutionError,
        _LEGACY_RAISE_ON_ERROR_CTX,
        _LEGACY_SCAN_ID_CTX,
        run_standalone_nuclei as _run_legacy_nuclei,
    )
    from core.runner import ScanCancelledException, is_scan_cancelled

    if is_scan_cancelled(run_id):
        return {
            "tool": "nuclei",
            "status": "stopped",
            "scan_id": run_id,
            "target_url": safe_target,
            "total_findings": 0,
            "findings": [],
            "error_message": "تم إيقاف الفحص بواسطة المستخدم.",
        }

    backend_status: Dict[str, Any] = {}
    tok_scan = _LEGACY_SCAN_ID_CTX.set(run_id)
    tok_err = _LEGACY_RAISE_ON_ERROR_CTX.set(True)
    try:
        findings = _run_legacy_nuclei(
            target_url=target_url,
            category=category,
            severity=severity,
            tags=tags,
            network_mode=network_mode,
            execution_status_out=backend_status,
        )
    except ScanCancelledException:
        return {
            "tool": "nuclei",
            "status": "stopped",
            "scan_id": run_id,
            "target_url": safe_target,
            "total_findings": 0,
            "findings": [],
            "error_message": "تم إيقاف الفحص بواسطة المستخدم.",
        }
    except TargetValidationError as ve:
        return {
            "tool": "nuclei",
            "status": _status_from_validation_error(ve),
            "error_code": ve.code,
            "reason": ve.message,
            "error_message": ve.message,
            "scan_id": run_id,
            "target_url": safe_target,
            "total_findings": 0,
            "findings": [],
        }
    except (StandaloneNucleiExecutionError, ValueError) as exc:
        return {
            "tool": "nuclei",
            "status": "failed",
            "scan_id": run_id,
            "target_url": safe_target,
            "total_findings": 0,
            "findings": [],
            "error_message": str(exc),
        }
    finally:
        _LEGACY_SCAN_ID_CTX.reset(tok_scan)
        _LEGACY_RAISE_ON_ERROR_CTX.reset(tok_err)

    if is_scan_cancelled(run_id):
        return {
            "tool": "nuclei",
            "status": "stopped",
            "scan_id": run_id,
            "target_url": safe_target,
            "total_findings": len(findings),
            "findings": findings,
            "error_message": "تم إيقاف الفحص بواسطة المستخدم.",
        }

    status_str = backend_status.get("status") or "success"
    resp: Dict[str, Any] = {
        "tool": "nuclei",
        "status": status_str,
        "scan_id": run_id,
        "target_url": safe_target,
        "total_findings": len(findings),
        "findings": findings,
    }
    if backend_status.get("error"):
        resp["reason"] = backend_status["error"]
    return resp


__all__ = [
    "STANDALONE_DIR",
    "STANDALONE_TOOL_SPECS",
    "SUBFINDER_DOCKER_IMAGE",
    "NAABU_DOCKER_IMAGE",
    "HTTPX_DOCKER_IMAGE",
    "KITERUNNER_DOCKER_IMAGE",
    "NUCLEI_DOCKER_IMAGE",
    "WAPITI_DOCKER_IMAGE",
    "resolve_standalone_work_dir",
    "update_standalone_status",
    "clear_readiness_cache",
    "is_docker_image_present",
    "get_tools_readiness_status",
    "normalize_and_validate_subdomain",
    "parse_subfinder_output",
    "run_standalone_subfinder",
    "DEFAULT_STANDALONE_NAABU_PORTS",
    "MAX_STANDALONE_PORTS_COUNT",
    "validate_and_normalize_ports",
    "parse_naabu_output",
    "run_standalone_naabu",
    "normalize_httpx_targets",
    "normalize_web_url",
    "parse_httpx_output",
    "run_standalone_httpx",
    "normalize_kiterunner_input",
    "normalize_endpoint_url",
    "filter_spurious_api_endpoints",
    "parse_kiterunner_output",
    "run_standalone_kiterunner",
    "ALLOWED_WAPITI_MODULES",
    "validate_and_normalize_wapiti_modules",
    "parse_wapiti_json_output",
    "deduplicate_wapiti_findings",
    "run_standalone_wapiti",
    "is_ip_in_cdn",
    "detect_waf_presence",
    "verify_origin_ip",
    "run_standalone_origin_recon",
    "run_standalone_nuclei_task",
]
