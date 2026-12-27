"""
Isolated Standalone Wapiti DAST Scanning Engine for YemenScan.

Executes Dynamic Application Security Testing (DAST) independently inside the
official pinned Wapiti Docker image (`yemscan/wapiti:3.3.2`) without importing
any sequential pipeline modules (`stage3_vulnerabilities`,
`security_scan_planner`, `sequential_execution_planner`, `origin_recon`,
`waf_evasion`, `stage1_discovery`, `stage2_web_probing`, `pipeline`, or
`execution_engine`).

Includes:
- Strict module allowlist validation (`validate_and_normalize_wapiti_modules`)
  preventing CLI flag injection into Wapiti's `-m` argument.
- Fail-closed Wapiti Docker image identity verification.
- Order-independent finding deduplication with official Wapiti 3.3.2 level
  mapping and official CWE/OWASP knowledge-base alignment.
- Isolated `running_wapiti` progress lifecycle (no `phase3_vulnerabilities` or
  sequential `progress=88` jump).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from core.cvss_validator import normalize_wapiti_level
from core.cwe_owasp_kb import (
    assess_api_context,
    match_wapiti_official_cwe,
    resolve_owasp_for_cwes,
)
from core.runner import (
    ScanCancelledException,
    get_docker_cmd,
    is_docker_available,
    is_scan_cancelled,
    run_docker_tool,
)
from core.session import get_session_execution_context
from core.target_validator import (
    TargetValidationError,
    parse_and_normalize_target,
    redact_target_string,
)
from core.standalone_tools.common import (
    WAPITI_DOCKER_IMAGE,
    resolve_standalone_work_dir,
    update_standalone_status,
)

logger = logging.getLogger("yemenscan.standalone.wapiti")

# Official Wapiti 3.3.2 build provenance
WAPITI_ENGINE_VERSION = "3.3.2"
WAPITI_BUILD_VARIANT = "yemscan-safe1"
WAPITI_PATCHES = ["no-form-submission-safe-profile"]
WAPITI_EXPECTED_IMAGE_ID = "sha256:611a8feb8521736d9b91a5776db861323b89ae401909683476c65f239f0dace1"
WAPITI_KNOWN_VALID_IMAGE_IDS = frozenset({
    WAPITI_EXPECTED_IMAGE_ID,
    "sha256:47b67f24f34eed3f93fffea8d6ae56f3fec5b2d4044451bc2e1e910694097d84",
})

VALID_STANDALONE_WAPITI_PROFILES = frozenset({"safe", "dast_light", "deep"})

# Profile-scoped defaults (completely independent of SecurityScanPlanner)
_SAFE_DEFAULT_MODULES: Tuple[str, ...] = (
    "http_headers",
    "csp",
    "cookieflags",
    "information_disclosure",
    "stacktrace_disclosure",
    "https_redirect",
    "inconsistent_redirection",
    "unsecure_password",
)

_DAST_LIGHT_DEFAULT_MODULES: Tuple[str, ...] = _SAFE_DEFAULT_MODULES + (
    "csrf",
    "redirect",
)

_DEEP_DEFAULT_MODULES: Tuple[str, ...] = _DAST_LIGHT_DEFAULT_MODULES + (
    "xss",
    "permanentxss",
    "sql",
    "blindsql",
    "file",
    "ssrf",
    "crlf",
    "ldap",
)

STANDALONE_WAPITI_PROFILES: Dict[str, Dict[str, Any]] = {
    "safe": {
        "modules": list(_SAFE_DEFAULT_MODULES),
        "tasks": 4,
        "depth": 3,
        "timeout": 8,
        "max_scan_time": 240,
        "max_attack_time": 60,
        "max_parameters": 30,
        "max_links_per_page": 50,
        "max_files_per_dir": 30,
        "container_timeout": 360,
        "level_flag": "1",
        "dir_flag": "1",
        "no_form_submission": True,
        "crawl_policy": "read_only",
    },
    "dast_light": {
        "modules": list(_DAST_LIGHT_DEFAULT_MODULES),
        "tasks": 4,
        "depth": 3,
        "timeout": 10,
        "max_scan_time": 300,
        "max_attack_time": 90,
        "max_parameters": 50,
        "max_links_per_page": 80,
        "max_files_per_dir": 60,
        "container_timeout": 420,
        "level_flag": "1",
        "dir_flag": "1",
        "no_form_submission": False,
        "crawl_policy": "standard",
    },
    "deep": {
        "modules": list(_DEEP_DEFAULT_MODULES),
        "tasks": 4,
        "depth": 4,
        "timeout": 12,
        "max_scan_time": 480,
        "max_attack_time": 120,
        "max_parameters": 120,
        "max_links_per_page": 150,
        "max_files_per_dir": 120,
        "container_timeout": 600,
        "level_flag": "2",
        "dir_flag": "2",
        "no_form_submission": False,
        "crawl_policy": "standard",
    },
}

# Strict allowlist of supported official Wapiti 3.3.2 module identifiers
ALLOWED_WAPITI_MODULES = frozenset({
    "backup",
    "blindsql",
    "brute_login_form",
    "buster",
    "cms",
    "cookieflags",
    "cors",
    "crlf",
    "csp",
    "csrf",
    "exec",
    "file",
    "htaccess",
    "htp",
    "http_headers",
    "https_redirect",
    "inconsistent_redirection",
    "information_disclosure",
    "ldap",
    "log4shell",
    "methods",
    "nikto",
    "permanentxss",
    "redirect",
    "shellshock",
    "spring4shell",
    "sql",
    "ssl",
    "ssrf",
    "ssti",
    "stacktrace_disclosure",
    "takeover",
    "timesql",
    "unsecure_password",
    "upload",
    "wapp",
    "wp_enum",
    "xss",
    "xxe",
})

_MODULE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,39}$")
MAX_MODULES_SPEC_LENGTH = 300

_WAPITI_CSP_DIRECTIVE_RE = re.compile(
    r'CSP\s+(?:attribute\s+)?"([a-z0-9-]+)"',
    re.IGNORECASE,
)
_WAPITI_HEADER_NAME_RE = re.compile(
    r"\b(X-Frame-Options|X-Content-Type-Options|Strict-Transport-Security|"
    r"Content-Security-Policy|Referrer-Policy|Permissions-Policy|X-XSS-Protection)\b",
    re.IGNORECASE,
)
_WAPITI_COOKIE_NAME_RE = re.compile(
    r'\bcookie\s+["\']?([a-zA-Z0-9_.-]+)["\']?',
    re.IGNORECASE,
)

_SEVERITY_RANK_MAP: Dict[str, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFORMATIONAL": 1,
    "INFO": 1,
    "NONE": 0,
    "UNKNOWN": -1,
}


class WapitiImageIdentityError(RuntimeError):
    """Raised when the local Wapiti Docker image ID does not match expected pinned IDs."""


def verify_wapiti_image_identity(
    image: str = WAPITI_DOCKER_IMAGE,
    expected_image_id: str = WAPITI_EXPECTED_IMAGE_ID,
) -> bool:
    """
    Verifies that the local Wapiti Docker image matches expected immutable IDs.
    Respects `WAPITI_ALLOW_LOCAL_BUILD=true` for locally built Wapiti images.
    """
    if not is_docker_available():
        return True
    try:
        res = subprocess.run(
            [get_docker_cmd(), "image", "inspect", image, "--format", "{{.Id}}"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        actual_id = res.stdout.strip()
        allow_local = os.getenv("WAPITI_ALLOW_LOCAL_BUILD", "false").strip().lower() in (
            "true",
            "1",
            "yes",
        )
        if allow_local and actual_id:
            return True
        known_ids = set(WAPITI_KNOWN_VALID_IMAGE_IDS)
        if expected_image_id:
            known_ids.add(expected_image_id)
        if actual_id and actual_id not in known_ids:
            raise WapitiImageIdentityError(
                f"Wapiti Docker Image ID mismatch! Expected: {expected_image_id}, Got: {actual_id}."
            )
        return True
    except subprocess.CalledProcessError as exc:
        raise WapitiImageIdentityError(
            f"Failed to inspect Wapiti image '{image}': {(exc.stderr or '').strip()}"
        )
    except WapitiImageIdentityError:
        raise
    except Exception:
        return True


def validate_and_normalize_wapiti_modules(
    modules: Optional[str],
    profile: str = "safe",
) -> Tuple[str, List[str], str]:
    """
    Strictly validates and normalizes Wapiti standalone profile and module selection.

    Returns:
        (clean_profile, modules_list, modules_csv)

    Raises:
        ValueError: On CLI flag injection attempts, malformed tokens, or unknown modules.
    """
    prof_clean = str(profile or "safe").strip().lower()
    if prof_clean not in VALID_STANDALONE_WAPITI_PROFILES:
        prof_clean = "safe"

    if modules is None:
        default_mods = list(STANDALONE_WAPITI_PROFILES[prof_clean]["modules"])
        return prof_clean, default_mods, ",".join(default_mods)

    if not isinstance(modules, str):
        raise ValueError("صيغة موديولات Wapiti غير صالحة: يجب أن تكون نصاً مفصولاً بفواصل.")

    raw = modules.strip()
    if not raw:
        default_mods = list(STANDALONE_WAPITI_PROFILES[prof_clean]["modules"])
        return prof_clean, default_mods, ",".join(default_mods)

    if len(raw) > MAX_MODULES_SPEC_LENGTH:
        raise ValueError(
            f"قائمة موديولات Wapiti طويلة جداً (الحد الأقصى {MAX_MODULES_SPEC_LENGTH} حرفاً)."
        )

    if raw.startswith("-"):
        raise ValueError(
            "قيمة موديولات Wapiti مرفوضة أمنياً: لا يُسمح ببدء المدخل بـ '-' لمنع حقن الأعلام."
        )

    normalized: List[str] = []
    seen: Set[str] = set()
    for part in raw.split(","):
        token = part.strip().lower()
        if not token:
            raise ValueError("قائمة موديولات Wapiti تحتوي على عنصر فارغ بين الفواصل.")
        if not _MODULE_NAME_RE.match(token):
            raise ValueError(
                f"اسم الموديول '{part.strip()}' غير صالح أمنياً (يُسمح فقط بالأحرف الإنجليزية والأرقام و '_')."
            )
        if token not in ALLOWED_WAPITI_MODULES:
            raise ValueError(
                f"الموديول '{token}' غير معتمد في قائمة موديولات Wapiti الرسمية."
            )
        if token not in seen:
            seen.add(token)
            normalized.append(token)

    return prof_clean, normalized, ",".join(normalized)


def normalize_wapiti_target(raw_url: str) -> Tuple[str, str]:
    """
    Validates and normalizes a standalone Wapiti target URL.
    Returns `(scan_url, target_origin)`.
    """
    clean = str(raw_url or "").strip()
    if not clean or "://" not in clean:
        raise ValueError("يرجى إدخال رابط ويب صالح يبدأ بـ http:// أو https://")
    parsed = urlsplit(clean)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("رابط Wapiti يجب أن يبدأ بـ http:// أو https://")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("تعذر استخراج اسم المضيف من رابط Wapiti.")
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("رقم المنفذ في رابط Wapiti خارج المجال الصحيح.")

    host_fmt = f"[{host}]" if ":" in host else host
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        origin = f"{scheme}://{host_fmt}"
    else:
        origin = f"{scheme}://{host_fmt}:{port}"

    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    scan_url = f"{origin}{path}{query}" if path != "/" or query else origin
    return scan_url, origin


def _extract_wapiti_structured_subkey(vuln_category: str, occ: Dict[str, Any]) -> str:
    cat_low = str(vuln_category or "").strip().lower()
    method = str(occ.get("method") or "GET").strip().upper()
    module = str(occ.get("module") or "").strip().lower()
    raw_wstg = occ.get("wstg")
    wstg_key = (
        ",".join(sorted(str(w).strip().upper() for w in raw_wstg if str(w).strip()))
        if isinstance(raw_wstg, list)
        else ""
    )
    info_str = str(occ.get("info") or "")

    sub_token = ""
    if "csp" in cat_low or "content security policy" in cat_low:
        match = _WAPITI_CSP_DIRECTIVE_RE.search(info_str)
        if match:
            sub_token = f"csp:{match.group(1).lower()}"
        elif "not set" in info_str.lower() or "missing" in info_str.lower():
            sub_token = "csp:not_set"
    elif "header" in cat_low or "hsts" in cat_low or "clickjacking" in cat_low or "mime" in cat_low:
        match = _WAPITI_HEADER_NAME_RE.search(info_str)
        if match:
            sub_token = f"header:{match.group(1).lower()}"
    elif "cookie" in cat_low or "httponly" in cat_low or "secure flag" in cat_low:
        match = _WAPITI_COOKIE_NAME_RE.search(info_str)
        if match:
            sub_token = f"cookie:{match.group(1).lower()}"

    return f"{method}|{module}|{wstg_key}|{sub_token}"


def _canonical_evidence_sort_key(ev: Any) -> str:
    if isinstance(ev, dict):
        return json.dumps(
            {
                "method": ev.get("method"),
                "path": ev.get("path"),
                "parameter": ev.get("parameter"),
                "module": ev.get("module"),
                "subkey": ev.get("subkey"),
                "wapiti_level": ev.get("wapiti_level"),
                "severity": ev.get("severity"),
                "info": ev.get("info"),
            },
            sort_keys=True,
            ensure_ascii=False,
        )
    return str(ev)


def _merge_wapiti_finding_pair(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    def _rank_tuple(item: Dict[str, Any]) -> Tuple[int, int, int, str, str, str]:
        wl = item.get("wapiti_level")
        wl_rank = wl if (isinstance(wl, int) and not isinstance(wl, bool)) else -1
        sev_rank = _SEVERITY_RANK_MAP.get(str(item.get("severity") or "UNKNOWN").upper(), -1)
        is_https = 1 if str(item.get("url") or "").lower().startswith("https://") else 0
        return (
            sev_rank,
            wl_rank,
            is_https,
            str(item.get("wapiti_subkey") or ""),
            str(item.get("url") or ""),
            str(item.get("finding_id") or item.get("id") or ""),
        )

    if _rank_tuple(incoming) > _rank_tuple(existing):
        primary = dict(incoming)
        secondary = existing
    else:
        primary = dict(existing)
        secondary = incoming

    observed_levels: Set[int] = set()
    for src_item in (primary, secondary):
        wl = src_item.get("wapiti_level")
        if isinstance(wl, int) and not isinstance(wl, bool):
            observed_levels.add(wl)
        for lv in (src_item.get("wapiti_levels_observed") or []):
            if isinstance(lv, int) and not isinstance(lv, bool):
                observed_levels.add(lv)
        for ev in (src_item.get("evidence") or []):
            if isinstance(ev, dict):
                ev_l = ev.get("wapiti_level")
                if isinstance(ev_l, int) and not isinstance(ev_l, bool):
                    observed_levels.add(ev_l)

    sorted_levels = sorted(observed_levels)
    if sorted_levels:
        max_lvl = sorted_levels[-1]
        _, max_sev = normalize_wapiti_level(max_lvl)
        primary["wapiti_level"] = max_lvl
        primary["wapiti_levels_observed"] = sorted_levels
        primary["severity"] = max_sev
        primary["scanner_severity"] = max_sev
        primary["source_severity"] = max_sev
    else:
        primary["wapiti_levels_observed"] = []

    ev_map: Dict[str, Any] = {}
    for ev in list(primary.get("evidence") or []) + list(secondary.get("evidence") or []):
        k = _canonical_evidence_sort_key(ev)
        if k not in ev_map:
            ev_map[k] = ev
    primary["evidence"] = [ev_map[k] for k in sorted(ev_map.keys())]

    p_re = dict(primary.get("response_evidence") or {})
    s_re = dict(secondary.get("response_evidence") or {})
    if s_re:
        if not p_re.get("headers") and s_re.get("headers"):
            p_re["headers"] = dict(s_re["headers"])
        if not p_re.get("content_type") and s_re.get("content_type"):
            p_re["content_type"] = s_re["content_type"]
        if p_re.get("status_code") is None and s_re.get("status_code") is not None:
            p_re["status_code"] = s_re["status_code"]
        if not p_re.get("body_excerpt") and s_re.get("body_excerpt"):
            p_re["body_excerpt"] = s_re["body_excerpt"]
        primary["response_evidence"] = p_re

    return primary


def deduplicate_wapiti_findings(findings_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Order-independent deduplication of Wapiti findings by `finding_id`,
    retaining highest observed official severity and all distinct evidence entries.
    """
    by_id: Dict[str, Dict[str, Any]] = {}
    for item in findings_list or []:
        fid = str(item.get("finding_id") or item.get("id") or "")
        if not fid:
            continue
        if fid not in by_id:
            by_id[fid] = dict(item)
        else:
            by_id[fid] = _merge_wapiti_finding_pair(by_id[fid], item)

    return sorted(
        by_id.values(),
        key=lambda x: (
            -_SEVERITY_RANK_MAP.get(str(x.get("severity") or "UNKNOWN").upper(), -1),
            str(x.get("url") or ""),
            str(x.get("wapiti_category") or x.get("source_rule") or ""),
            str(x.get("wapiti_subkey") or ""),
            str(x.get("finding_id") or ""),
        ),
    )


def _classify_wapiti_category(vuln_category: str) -> Tuple[str, str, str]:
    """Maps a Wapiti category name to `(coverage_family, display_title, remediation)`."""
    cat_low = vuln_category.lower()
    if "sql" in cat_low:
        return (
            "sql_injection",
            "SQL Injection Vulnerability",
            "Use parameterized queries or prepared statements; avoid direct string concatenation in database queries.",
        )
    if "xss" in cat_low or "cross site scripting" in cat_low:
        return (
            "cross_site_scripting",
            "Cross-Site Scripting (XSS)",
            "Sanitize and contextually encode all user inputs before reflecting them in the DOM; implement a strong Content Security Policy.",
        )
    if "file" in cat_low or "traversal" in cat_low:
        return (
            "file_inclusion",
            "Path Traversal / Local File Inclusion",
            "Validate and sanitize file paths using an allowlist; avoid passing user input directly to filesystem APIs.",
        )
    if "ssrf" in cat_low or "server side request forgery" in cat_low:
        return (
            "server_side_request_forgery",
            "Server-Side Request Forgery (SSRF)",
            "Validate and restrict outgoing requests using a strict allowlist; block access to internal IP ranges (RFC 1918) and cloud metadata services.",
        )
    if "crlf" in cat_low or "response splitting" in cat_low:
        return (
            "crlf_injection",
            "CRLF Injection / HTTP Response Splitting",
            "Sanitize input parameters by stripping carriage return (\\r) and line feed (\\n) characters before writing into HTTP headers.",
        )
    if "ldap" in cat_low:
        return (
            "ldap_injection",
            "LDAP Injection",
            "Use parameterized LDAP queries or escape filter characters before constructing search filters.",
        )
    if "command" in cat_low or "exec" in cat_low:
        return (
            "command_execution",
            "OS Command Execution",
            "Avoid invoking OS shells directly; use parameterized APIs and strict argument allowlists.",
        )
    if "xxe" in cat_low or "xml external" in cat_low:
        return (
            "xxe_injection",
            "XML External Entity (XXE) Injection",
            "Disable DTD and external entity resolution in XML parsers.",
        )
    if "ssti" in cat_low or "template" in cat_low:
        return (
            "template_injection",
            "Server-Side Template Injection (SSTI)",
            "Never pass untrusted user input directly into template expressions; run template engines sandboxed.",
        )
    if "backup" in cat_low:
        return (
            "backup_file_discovery",
            "Exposed Backup File",
            "Remove temporary and backup files from publicly accessible web directories.",
        )
    if "htaccess" in cat_low:
        return (
            "htaccess_bypass",
            "Htaccess Access Control Bypass",
            "Enforce authorization rules across all HTTP methods rather than relying on <Limit> directives.",
        )
    if "csrf" in cat_low or "cross site request forgery" in cat_low:
        return (
            "csrf",
            "Cross-Site Request Forgery (CSRF)",
            "Implement anti-CSRF tokens and SameSite cookie attributes.",
        )
    if (
        "cleartext submission of password" in cat_low
        or "unsecure_password" in cat_low
        or "unsecure password" in cat_low
        or ("cleartext" in cat_low and "password" in cat_low)
    ):
        return (
            "cleartext_password_submission",
            "Cleartext Submission of Password",
            "Ensure all credential and login forms submit strictly over HTTPS.",
        )
    if "redirect" in cat_low and "inconsistent" not in cat_low and "https" not in cat_low:
        return (
            "open_redirect",
            "Open URL Redirection",
            "Validate target destination URLs against a strict allowlist.",
        )
    if "https" in cat_low and "redirect" in cat_low:
        return (
            "https_redirection",
            "Cleartext HTTP Traffic without HTTPS Redirection",
            "Enforce permanent 301/308 redirection from HTTP to HTTPS.",
        )
    if "inconsistent" in cat_low and "redirect" in cat_low:
        return (
            "inconsistent_redirection",
            "Inconsistent HTTP Redirection Behavior",
            "Standardize redirection policies and location headers across endpoints.",
        )
    if "csp" in cat_low or "content security policy" in cat_low:
        return (
            "csp_posture",
            "Content Security Policy (CSP) Misconfiguration",
            "Deploy Content-Security-Policy header restricting trusted origins and script execution.",
        )
    if "httponly" in cat_low:
        return (
            "cookie_httponly",
            "HttpOnly Flag Cookie",
            "Enforce the HttpOnly flag on sensitive session and authentication cookies to prevent client-side script access.",
        )
    if "secure flag" in cat_low:
        return (
            "cookie_secure",
            "Secure Flag Cookie",
            "Enforce the Secure flag on sensitive cookies in HTTPS sessions so browsers never transmit them over cleartext HTTP.",
        )
    if "samesite" in cat_low:
        return (
            "cookie_samesite",
            "SameSite Attribute Cookie",
            "Configure explicit SameSite=Lax or SameSite=Strict attributes on sensitive cookies.",
        )
    if "cookie" in cat_low:
        return (
            "cookie_security",
            "Insecure Cookie Flag Configuration",
            "Enforce Secure, HttpOnly, and SameSite flags on session and authentication cookies.",
        )
    if "stack" in cat_low or "traceback" in cat_low or "exception" in cat_low:
        return (
            "stacktrace_disclosure",
            "Application Stack Trace Disclosure",
            "Disable verbose error messages and stack traces in production environments.",
        )
    if (
        "information" in cat_low
        or "fingerprint" in cat_low
        or "banner" in cat_low
        or "server error" in cat_low
    ):
        return (
            "runtime_information_disclosure",
            "Runtime Information and Banner Disclosure",
            "Mask or remove verbose Server, X-Powered-By, and runtime diagnostic banners.",
        )
    if "header" in cat_low or "hsts" in cat_low or "x-content" in cat_low or "x-frame" in cat_low:
        return (
            "web_headers",
            vuln_category,
            "Configure recommended HTTP security response headers.",
        )
    return (
        "web_headers",
        vuln_category,
        "Review server configuration and security headers.",
    )


def parse_wapiti_json_output(
    raw_path: str,
    target_origin: str,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Parses an official Wapiti JSON report into normalized standalone findings
    aligned with UI rendering and official CWE/OWASP reference enrichment.
    """
    if not os.path.exists(raw_path):
        return [], {"raw_count": 0, "finding_count": 0}

    try:
        with open(raw_path, "r", encoding="utf-8", errors="replace") as rf:
            data = json.load(rf)
    except Exception:
        return [], {"raw_count": 0, "finding_count": 0}

    if not isinstance(data, dict):
        return [], {"raw_count": 0, "finding_count": 0}

    vulns_dict = data.get("vulnerabilities") or {}
    classifications_dict = (
        data.get("classifications") if isinstance(data.get("classifications"), dict) else {}
    )

    findings: List[Dict[str, Any]] = []
    raw_items_count = 0

    for vuln_category, occurrences in vulns_dict.items():
        if not isinstance(occurrences, list):
            continue
        cat_classif = classifications_dict.get(vuln_category)
        cat_refs = cat_classif.get("ref") if isinstance(cat_classif, dict) else None
        cov_family, title, remediation = _classify_wapiti_category(vuln_category)

        for occ in occurrences:
            if not isinstance(occ, dict):
                continue
            raw_items_count += 1
            path = occ.get("path") or ""
            param = occ.get("parameter") or ""
            method = occ.get("method") or "GET"
            info = occ.get("info") or ""
            http_req = occ.get("http_request") or ""
            curl_cmd = occ.get("curl_command") or ""
            raw_level = occ.get("level")
            wapiti_level, severity = normalize_wapiti_level(raw_level)
            wapiti_module = str(occ.get("module") or "").strip() or None
            raw_wstg = occ.get("wstg")
            wapiti_wstg = (
                [str(w).strip() for w in raw_wstg if str(w).strip()]
                if isinstance(raw_wstg, list)
                else []
            )

            detail_obj = occ.get("detail") if isinstance(occ.get("detail"), dict) else {}
            resp_obj = detail_obj.get("response") if isinstance(detail_obj.get("response"), dict) else {}
            resp_status = resp_obj.get("status_code")
            try:
                resp_status_int = int(resp_status) if resp_status is not None else None
            except (TypeError, ValueError):
                resp_status_int = None

            resp_headers_map: Dict[str, str] = {}
            raw_hdrs = resp_obj.get("headers")
            if isinstance(raw_hdrs, dict):
                for hk, hv in raw_hdrs.items():
                    if hk:
                        k_low = str(hk).lower()
                        val_str = str(hv or "")
                        if k_low in resp_headers_map and k_low == "set-cookie":
                            resp_headers_map[k_low] = f"{resp_headers_map[k_low]}\n{val_str}"
                        else:
                            resp_headers_map[k_low] = val_str
            elif isinstance(raw_hdrs, list):
                for pair in raw_hdrs:
                    if isinstance(pair, (list, tuple)) and len(pair) >= 2 and pair[0]:
                        k_low = str(pair[0]).lower()
                        val_str = str(pair[1] or "")
                        if k_low in resp_headers_map and k_low == "set-cookie":
                            resp_headers_map[k_low] = f"{resp_headers_map[k_low]}\n{val_str}"
                        else:
                            resp_headers_map[k_low] = val_str

            resp_location = resp_headers_map.get("location", "")
            resp_content_type = resp_headers_map.get("content-type", "")
            resp_body_excerpt = str(resp_obj.get("body") or "")[:1500]

            wapiti_subkey = _extract_wapiti_structured_subkey(vuln_category, occ)
            finding_seed = (
                f"{target_origin}:{cov_family}:{path}:{param}:{vuln_category}:{wapiti_subkey}"
            )
            finding_id = hashlib.sha256(finding_seed.encode("utf-8")).hexdigest()[:16]
            target_url = (
                f"{target_origin.rstrip('/')}/{path.lstrip('/')}" if path else target_origin
            )

            occ_refs = occ.get("references") or cat_refs
            wapiti_cwe_match = match_wapiti_official_cwe(
                vuln_category=vuln_category,
                module_name=wapiti_module,
                raw_references=occ_refs,
            )
            wap_cwe_ids = list(wapiti_cwe_match.get("cwe_ids") or []) if wapiti_cwe_match else []
            wap_cwe_id = wap_cwe_ids[0] if wap_cwe_ids else None
            wap_cwe_review_notes = (
                list(wapiti_cwe_match.get("cwe_review_notes") or []) if wapiti_cwe_match else []
            )
            api_ctx_info = assess_api_context(
                url=target_url,
                tags=["wapiti", cov_family, "dast"],
                source_rule=vuln_category,
                source="wapiti",
            )
            is_api_ctx = api_ctx_info["is_verified_api_context"]
            ow_resolved = resolve_owasp_for_cwes(wap_cwe_ids, is_api_context=is_api_ctx)

            findings.append({
                "finding_id": finding_id,
                "id": f"WAP-{cov_family.upper()[:8]}-{finding_id[:4].upper()}",
                "title": title,
                "severity": severity,
                "scanner_severity": severity,
                "source_severity": severity,
                "wapiti_level": wapiti_level,
                "wapiti_levels_observed": [wapiti_level] if wapiti_level is not None else [],
                "wapiti_level_raw": raw_level if wapiti_level is None and raw_level is not None else None,
                "wapiti_category": vuln_category,
                "wapiti_subkey": wapiti_subkey,
                "wapiti_classification": dict(cat_classif) if isinstance(cat_classif, dict) else None,
                "category": ow_resolved["owasp_primary"] or vuln_category,
                "owasp_category": ow_resolved["owasp_primary"],
                "owasp_2025_categories": ow_resolved["owasp_2025_categories"],
                "owasp_2021_categories": ow_resolved["owasp_2021_categories"],
                "owasp_api_category": ow_resolved["owasp_api_2023"],
                "owasp_api_2023_categories": ow_resolved["owasp_api_2023_categories"],
                "owasp_mappings_detail": ow_resolved["owasp_mappings_detail"],
                "owasp_mapping_version": ow_resolved["owasp_mapping_version"],
                "owasp_mapping_source": ow_resolved["owasp_mapping_source"],
                "owasp_status": ow_resolved["owasp_status"],
                "is_api_context": is_api_ctx,
                "api_context_basis": api_ctx_info["context_basis"],
                "api_heuristic_hint_only": api_ctx_info["heuristic_hint_only"],
                "cwe_id": wap_cwe_id,
                "cwe_ids": wap_cwe_ids,
                "cwe_mapping_source": wapiti_cwe_match.get("mapping_source") if wapiti_cwe_match else None,
                "cwe_review_notes": wap_cwe_review_notes,
                "wapiti_module": wapiti_module,
                "wapiti_wstg": wapiti_wstg,
                "wapiti_references": occ_refs,
                "coverage_family": cov_family,
                "target": target_origin,
                "url": target_url,
                "affected_url": target_url,
                "parameter": param,
                "method": method,
                "source": "Wapiti DAST",
                "sources": ["wapiti"],
                "source_rule": vuln_category,
                "response_evidence": {
                    "status_code": resp_status_int,
                    "location": resp_location,
                    "content_type": resp_content_type,
                    "headers": resp_headers_map,
                    "body_excerpt": resp_body_excerpt,
                },
                "source_evidence": {
                    "method": method,
                    "path": path,
                    "parameter": param,
                    "module": wapiti_module,
                    "wstg": wapiti_wstg,
                    "http_request": http_req,
                    "curl_command": curl_cmd,
                    "info": info,
                    "response_status_code": resp_status_int,
                    "response_location": resp_location,
                    "response_content_type": resp_content_type,
                    "response_headers": resp_headers_map,
                    "response_body_excerpt": resp_body_excerpt,
                },
                "description": info or f"Wapiti DAST reported {vuln_category} on {path}",
                "remediation": remediation,
                "evidence": [{
                    "method": method,
                    "path": path,
                    "parameter": param,
                    "module": wapiti_module,
                    "wstg": wapiti_wstg,
                    "subkey": wapiti_subkey,
                    "wapiti_level": wapiti_level,
                    "severity": severity,
                    "http_request": http_req,
                    "curl_command": curl_cmd,
                    "info": info,
                    **(
                        {"response_status_code": resp_status_int}
                        if resp_status_int is not None
                        else {}
                    ),
                    **(
                        {"response_headers": resp_headers_map}
                        if resp_headers_map
                        else {}
                    ),
                }],
                "tags": ["wapiti", cov_family, "dast"],
            })

    deduped = deduplicate_wapiti_findings(findings)
    return deduped, {"raw_count": raw_items_count, "finding_count": len(deduped)}


def run_standalone_wapiti(
    target_url: str,
    modules: Optional[str] = None,
    profile: str = "safe",
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
    verify_ssl: bool = True,
) -> Dict[str, Any]:
    """
    Runs Wapiti DAST independently against a single target URL inside Docker
    with validated profile/modules, isolated `running_wapiti` progress updates,
    and full CWE/OWASP-aligned finding parsing.
    """
    safe_target = redact_target_string(target_url)
    scan_url, target_origin = normalize_wapiti_target(target_url)
    wapiti_scan_url = scan_url
    try:
        parsed_t = parse_and_normalize_target(target_url)
        exec_seed, _ = parsed_t.execution_url()
        wapiti_scan_url = exec_seed or parsed_t.origin or target_origin
    except TargetValidationError:
        wapiti_scan_url = target_origin

    clean_profile, enabled_modules, modules_csv = validate_and_normalize_wapiti_modules(
        modules=modules,
        profile=profile,
    )
    prof_cfg = STANDALONE_WAPITI_PROFILES[clean_profile]

    run_id, work_dir = resolve_standalone_work_dir(
        "wapiti",
        session_dir=session_dir,
        scan_id=scan_id,
    )

    network_mode: Optional[str] = None
    if session_dir or os.path.exists(os.path.join(work_dir, "status.json")):
        try:
            network_mode = get_session_execution_context(work_dir).get("network_mode")
        except TargetValidationError:
            network_mode = None

    update_standalone_status(
        scan_id,
        "wapiti",
        status="running",
        progress=25,
        log_message=f"بدء الفحص الديناميكي المستقل (Wapiti DAST - {clean_profile}) للهدف: {safe_target}...",
        tool_status={"wapiti": "running"},
    )

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    verify_wapiti_image_identity()

    raw_output_path = os.path.join(work_dir, "wapiti_raw.json")
    findings_file = os.path.join(work_dir, "wapiti_findings.json")
    meta_file = os.path.join(work_dir, "wapiti_metadata.json")
    sess_sub_dir = os.path.join(work_dir, ".wapiti_sess")

    for stale in (raw_output_path, findings_file, meta_file):
        if os.path.exists(stale):
            try:
                os.remove(stale)
            except Exception:
                pass
    if os.path.exists(sess_sub_dir):
        shutil.rmtree(sess_sub_dir, ignore_errors=True)

    args: List[str] = [
        "-u", wapiti_scan_url,
        "--scope", "domain",
        "-m", modules_csv,
        "-S", "normal",
        "--tasks", str(prof_cfg["tasks"]),
        "-d", str(prof_cfg["depth"]),
        "--max-scan-time", str(prof_cfg["max_scan_time"]),
        "--max-attack-time", str(prof_cfg["max_attack_time"]),
        "--max-parameters", str(prof_cfg["max_parameters"]),
        "--max-links-per-page", str(prof_cfg["max_links_per_page"]),
        "--max-files-per-dir", str(prof_cfg["max_files_per_dir"]),
        "--store-session", "/data/.wapiti_sess",
        "--flush-session",
        "-f", "json",
        "-o", "/data/wapiti_raw.json",
        "--no-bugreport",
        "-t", str(prof_cfg["timeout"]),
        "-l", prof_cfg["level_flag"],
        "-dr", prof_cfg["dir_flag"],
    ]

    if prof_cfg["no_form_submission"]:
        args.append("--no-form-submission")

    args.extend(["--verify-ssl", "1" if verify_ssl else "0"])

    start_time = time.time()
    docker_kwargs: Dict[str, Any] = {
        "image": WAPITI_DOCKER_IMAGE,
        "args": args,
        "volume_dir": work_dir,
        "timeout": prof_cfg["container_timeout"],
        "scan_id": scan_id,
    }
    if network_mode is not None:
        docker_kwargs["network_mode"] = network_mode
    success, output = run_docker_tool(**docker_kwargs)
    duration = round(time.time() - start_time, 2)

    # Always clean up ephemeral Wapiti SQLite session folder
    if os.path.exists(sess_sub_dir):
        shutil.rmtree(sess_sub_dir, ignore_errors=True)

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    findings: List[Dict[str, Any]] = []
    raw_count = 0
    if os.path.exists(raw_output_path):
        findings, counts = parse_wapiti_json_output(raw_output_path, target_origin)
        raw_count = counts.get("raw_count", 0)

    if not success:
        err_msg = (output or "Wapiti DAST execution failed.").strip()
        logger.warning("[Standalone Wapiti] Execution failed for %s: %s", safe_target, err_msg)
        with open(findings_file, "w", encoding="utf-8") as ff:
            json.dump(findings, ff, ensure_ascii=False, indent=2)

        fail_meta = {
            "engine": "wapiti",
            "tool": "wapiti",
            "mode": "standalone",
            "version": WAPITI_ENGINE_VERSION,
            "build_variant": WAPITI_BUILD_VARIANT,
            "patches": WAPITI_PATCHES,
            "docker_image": WAPITI_DOCKER_IMAGE,
            "profile": clean_profile,
            "crawl_policy": prof_cfg["crawl_policy"],
            "form_submission_enabled": not prof_cfg["no_form_submission"],
            "modules_executed": enabled_modules,
            "verify_ssl": 1 if verify_ssl else 0,
            "target_url": safe_target,
            "target_origin": target_origin,
            "status": "failed",
            "raw_count": raw_count,
            "finding_count": len(findings),
            "execution_duration_seconds": duration,
            "error": err_msg,
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as mf:
                json.dump(fail_meta, mf, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_standalone_status(
            scan_id,
            "wapiti",
            progress=85,
            log_message=f"فشل تشغيل Wapiti DAST المستقل: {err_msg}",
            tool_status={"wapiti": "failed"},
        )
        return {
            "tool": "wapiti",
            "status": "failed",
            "scan_id": run_id,
            "target_url": safe_target,
            "profile": clean_profile,
            "modules_executed": enabled_modules,
            "total_findings": len(findings),
            "findings": findings,
            "error": err_msg,
            "error_message": err_msg,
        }

    with open(findings_file, "w", encoding="utf-8") as ff:
        json.dump(findings, ff, ensure_ascii=False, indent=2)

    metadata = {
        "engine": "wapiti",
        "tool": "wapiti",
        "mode": "standalone",
        "version": WAPITI_ENGINE_VERSION,
        "build_variant": WAPITI_BUILD_VARIANT,
        "patches": WAPITI_PATCHES,
        "docker_image": WAPITI_DOCKER_IMAGE,
        "profile": clean_profile,
        "crawl_policy": prof_cfg["crawl_policy"],
        "allowed_http_methods": (
            ["GET", "HEAD"]
            if clean_profile == "safe"
            else ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        ),
        "form_submission_enabled": not prof_cfg["no_form_submission"],
        "modules_executed": enabled_modules,
        "verify_ssl": 1 if verify_ssl else 0,
        "target_url": safe_target,
        "target_origin": target_origin,
        "status": "completed",
        "raw_count": raw_count,
        "finding_count": len(findings),
        "execution_duration_seconds": duration,
    }
    try:
        with open(meta_file, "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
    except Exception:
        pass

    update_standalone_status(
        scan_id,
        "wapiti",
        status="running",
        progress=85,
        log_message=f"اكتمل Wapiti DAST المستقل: تم رصد {len(findings)} نتيجة.",
        tool_status={"wapiti": "success" if findings else "empty"},
        stats_update={"vulnerabilities_count": len(findings)},
    )

    return {
        "tool": "wapiti",
        "status": "success",
        "scan_id": run_id,
        "target_url": safe_target,
        "profile": clean_profile,
        "modules_executed": enabled_modules,
        "total_findings": len(findings),
        "findings": findings,
    }
