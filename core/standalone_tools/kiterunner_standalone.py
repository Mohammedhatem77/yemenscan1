"""
Isolated Standalone Kiterunner API Discovery Engine for YemenScan.

Executes official Assetnote Kiterunner (`kr scan`) independently inside Docker
with multi-layer spurious-endpoint filtering (root path, SPA wildcard, fuzzy
Anti-Bot challenge clustering, mass redirect filtering, and SSRF-validated
negative canary probing) without importing any sequential pipeline modules
(`stage2_web_probing`, `scope_classifier`, `security_scan_planner`,
`waf_evasion`, `origin_recon`, `stage1_discovery`, `stage3_vulnerabilities`,
`pipeline`, `sequential_execution_planner`, or `execution_engine`).
"""

from __future__ import annotations

from collections import Counter
import concurrent.futures
import hashlib
import ipaddress
import json
import logging
import os
import secrets
import shutil
import socket
import ssl
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from core.runner import ScanCancelledException, is_scan_cancelled, run_docker_tool
from core.standalone_tools.common import (
    KITERUNNER_DOCKER_IMAGE,
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.target_prioritizer import prioritize_dict_records
from core.target_validator import is_safe_host_or_ip

logger = logging.getLogger("yemenscan.standalone.kiterunner")

# Official pinned Assetnote Kiterunner image & wordlist provenance
KITERUNNER_WORDLIST_NAME = "routes-small.kite"
KITERUNNER_WORDLIST_SHA256 = "2b1bcac8666580c15cc763dd41a2360553439b729b6234679f5f05bdd10cb514"
KITERUNNER_UPSTREAM_VERSION = "v1.0.2"
KITERUNNER_UPSTREAM_COMMIT = "e7a7fa6"
KITERUNNER_BUILD_VARIANT = "yemscan1"
KITERUNNER_PATCHES = ["remove-default-x-forwarded-for"]

_PRESERVED_REAL_API_HINTS = (
    "/wp-json",
    "/graphql",
    "/graphiql",
    "/swagger",
    "/openapi",
    "/api-docs",
    "/v2/api-docs",
    "/actuator/health",
    "/actuator/info",
)

_CHALLENGE_BODY_MARKERS = (
    "one moment, please",
    "just a moment",
    "checking your browser",
    "cf-browser-verification",
    "__cf_chl_",
    "enable javascript and cookies",
    "ddos-guard",
    "attention required!",
)

_RISK_RANK: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

_SWAGGER_DOC_TOKENS = (
    "/swagger",
    "/openapi",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/redoc",
    "/graphiql",
    "/playground",
    "/api/docs",
    "/docs/api",
)

_ACTUATOR_OPS_TOKENS = (
    "/actuator",
    "/metrics",
    "/prometheus",
    "/heapdump",
    "/threaddump",
    "/jolokia",
    "/hystrix",
    "/debug",
    "/pprof",
    "/trace",
    "/phpinfo",
    "/server-status",
    "/server-info",
)

_AUTH_ENDPOINT_TOKENS = (
    "/login",
    "/signin",
    "/sign-in",
    "/auth",
    "/oauth",
    "/token",
    "/jwt",
    "/session",
    "/register",
    "/signup",
    "/password",
    "/reset-password",
    "/forgot-password",
    "/sso",
    "/saml",
    "/users",
    "/account",
)

def _has_path_segment(path_lower: str, segment: str) -> bool:
    """Matches an exact path segment (e.g. 'me' in '/users/me') without substring false positives like '/metrics' or '/media'."""
    if not path_lower:
        return False
    return segment in (seg for seg in path_lower.split("/") if seg)

_CRITICAL_EXPOSURE_TOKENS = (
    "/.env",
    "/.git",
    "/actuator/env",
    "/actuator/heapdump",
    "/actuator/shutdown",
    "/actuator/gateway",
    "/debug/pprof",
    "/phpinfo",
    "/console",
    "/backup",
    "/dump",
    "/credentials",
    "/config.json",
    "/secrets",
)

_ADMIN_INTERNAL_TOKENS = (
    "/admin",
    "/internal",
    "/private",
    "/management",
    "/manager",
    "/superuser",
    "/wp-json/wp/v2/users",
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents negative canary requests from following redirects to internal/metadata IPs (SSRF guard)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def classify_api_endpoint(
    path: str,
    method: str = "GET",
    status_code: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Classifies a discovered API route into security categories, DB persistence flags
    (`is_swagger_or_doc`, `is_auth_endpoint`, `is_actuator`), and risk level.
    """
    p_low = str(path or "").strip().lower()
    m_up = str(method or "GET").strip().upper()
    sc = status_code if isinstance(status_code, int) else 0

    is_swagger_or_doc = (
        any(tok in p_low for tok in _SWAGGER_DOC_TOKENS)
        or p_low.rstrip("/") == "/docs"
    )
    is_actuator = any(tok in p_low for tok in _ACTUATOR_OPS_TOKENS)
    is_auth_endpoint = (
        any(tok in p_low for tok in _AUTH_ENDPOINT_TOKENS)
        or _has_path_segment(p_low, "me")
    )
    is_critical_path = any(tok in p_low for tok in _CRITICAL_EXPOSURE_TOKENS)
    is_admin_path = any(tok in p_low for tok in _ADMIN_INTERNAL_TOKENS)
    is_graphql = "/graphql" in p_low or "/graphiql" in p_low
    is_mutating = m_up in ("POST", "PUT", "DELETE", "PATCH")
    is_protected = sc in (401, 403)

    if is_critical_path and not is_protected:
        category = "secrets_debug"
        category_label = "تسريب / تصحيح حرج"
        risk_level = "critical"
        security_note = "مسار حساس جداً (بيئة/تصحيح/نسخ احتياطي) — تحقق فوراً من عدم كشف أسرار أو بيانات داخلية"
    elif is_swagger_or_doc:
        category = "swagger_docs"
        category_label = "توثيق API (Swagger/OpenAPI)"
        risk_level = "high" if not is_protected else "medium"
        security_note = "توثيق API مكشوف — يكشف خريطة المسارات والمعاملات للمهاجمين ويفضّل تقييده في الإنتاج"
    elif is_actuator:
        category = "actuator_ops"
        category_label = "تشغيل ومراقبة (Actuator/Metrics)"
        risk_level = "high" if not is_protected else "medium"
        security_note = "نقطة مراقبة/Actuator — قد تكشف متغيرات البيئة أو الذاكرة أو المقاييس الداخلية"
    elif is_graphql:
        category = "graphql"
        category_label = "واجهة GraphQL"
        risk_level = "high" if not is_protected else "medium"
        security_note = "واجهة GraphQL — تحقق من تعطيل Introspection وتطبيق صلاحيات الحقول"
    elif is_admin_path:
        category = "admin_internal"
        category_label = "إدارة / داخلي"
        risk_level = "high" if not is_protected else "medium"
        security_note = "مسار إداري أو داخلي — يجب عزله عن الوصول العام وتشديد المصادقة عليه"
    elif is_auth_endpoint:
        category = "auth_accounts"
        category_label = "مصادقة وحسابات (Auth)"
        risk_level = "medium"
        security_note = "نقطة مصادقة/حسابات — تحقق من الحماية ضد التخمين (Rate Limiting) واختبارات التفويض"
    elif is_mutating and (200 <= sc < 300):
        category = "api_mutation"
        category_label = f"تعديل بيانات ({m_up})"
        risk_level = "high"
        security_note = f"مسار يقبل طلب {m_up} باستجابة {sc} — تحقق من فرض المصادقة وCSRF وBOLA"
    elif any(tok in p_low for tok in ("/api", "/v1", "/v2", "/v3", "/rest", "/rpc", "/wp-json", "/upload", "/export", "/webhook")):
        category = "api_data"
        category_label = "واجهة بيانات API"
        risk_level = "medium" if (200 <= sc < 300 or sc >= 500) else "low"
        security_note = (
            "خطأ خادم 5xx على مسار API — قد يكشف تفاصيل داخلية أو خطأ معالجة"
            if sc >= 500
            else ("مسار API محمي بمصادقة — مؤكد الوجود" if is_protected else "نقطة API برمجية — راجع الصلاحيات والتحقق من المدخلات")
        )
    elif any(tok in p_low for tok in ("/health", "/ping", "/status", "/version", "/robots.txt", "/sitemap")):
        category = "health_general"
        category_label = "صحة / عام"
        risk_level = "low"
        security_note = "مسار تشغيلي/معلوماتي عام — تأكد أنه لا يسرب إصدارات أو بيانات داخلية حساسة"
    else:
        category = "api_route"
        category_label = "مسار API"
        risk_level = "medium" if sc >= 500 else "low"
        security_note = (
            "خطأ خادم 5xx — يوصى بفحص السبب وعدم كشف Stack Trace"
            if sc >= 500
            else ("مسار موجود ومحمي برمز 401/403" if is_protected else "مسار مكتشف عبر Kiterunner — راجع الصلاحيات والتعرض")
        )

    return {
        "is_swagger_or_doc": is_swagger_or_doc,
        "is_auth_endpoint": is_auth_endpoint,
        "is_actuator": is_actuator,
        "category": category,
        "category_label": category_label,
        "risk_level": risk_level,
        "security_note": security_note,
    }


def normalize_kiterunner_input(
    raw_url: str,
) -> Optional[Tuple[str, Tuple[str, str, int]]]:
    """
    Normalizes an active target URL for Kiterunner input.
    Validates scheme (http/https), resolves lowercase hostname and effective port.
    Returns `(clean_target_url, (scheme, host, effective_port))` or None if invalid.
    """
    if not raw_url or not isinstance(raw_url, str):
        return None
    clean = raw_url.strip(" ")
    if (
        not clean
        or clean.startswith("-")
        or any(ch.isspace() or ch == "\\" or ord(ch) < 32 or ord(ch) == 127 for ch in clean)
    ):
        return None
    if "://" not in clean:
        clean = f"https://{clean}"
    try:
        parsed = urlsplit(clean)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None
        if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
            return None
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return None
        effective_port = parsed.port or (443 if scheme == "https" else 80)
        if not (1 <= effective_port <= 65535):
            return None
        host_fmt = f"[{host}]" if ":" in host else host
        if (scheme == "http" and effective_port == 80) or (
            scheme == "https" and effective_port == 443
        ):
            netloc = host_fmt
        else:
            netloc = f"{host_fmt}:{effective_port}"
        return f"{scheme}://{netloc}", (scheme, host, effective_port)
    except Exception:
        return None


def normalize_endpoint_url(
    raw_url: str,
) -> Optional[Tuple[str, str, Tuple[str, str, int]]]:
    """
    Normalizes a discovered endpoint URL candidate.
    Returns `(normalized_full_url, clean_path, (scheme, host, effective_port))` or None.
    """
    if not raw_url or not isinstance(raw_url, str):
        return None
    clean = raw_url.strip(" ")
    if not clean or any(ch == "\\" or ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        return None
    if "://" not in clean:
        clean = f"https://{clean}"
    try:
        parsed = urlsplit(clean)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None
        if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
            return None
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return None
        effective_port = parsed.port or (443 if scheme == "https" else 80)
        if not (1 <= effective_port <= 65535):
            return None
        host_fmt = f"[{host}]" if ":" in host else host
        if (scheme == "http" and effective_port == 80) or (
            scheme == "https" and effective_port == 443
        ):
            netloc = host_fmt
        else:
            netloc = f"{host_fmt}:{effective_port}"

        raw_path = parsed.path or "/"
        parts = [seg for seg in raw_path.split("/") if seg]
        clean_path = "/" + "/".join(parts)
        if raw_path.endswith("/") and clean_path != "/":
            clean_path += "/"

        query = f"?{parsed.query}" if parsed.query else ""
        norm_url = f"{scheme}://{netloc}{clean_path}{query}"
        return norm_url, clean_path, (scheme, host, effective_port)
    except Exception:
        return None


def _is_preserved_api_path(path_str: str) -> bool:
    p_low = (path_str or "").lower()
    return any(hint in p_low for hint in _PRESERVED_REAL_API_HINTS)


def _find_fuzzy_cluster_indices(
    eps: List[Dict[str, Any]],
) -> Tuple[Set[int], Set[int]]:
    """
    Detects dynamic-token Anti-Bot / Soft-404 wildcard clusters where content_length
    jitters slightly across >= 8 diverse endpoints of length >= 300 bytes on the same
    (origin, status_code), as well as reflected-path Soft-404 responses whose length
    shifts strictly by len(path).
    """
    drop_indices: Set[int] = set()
    canary_suspects: Set[int] = set()
    if len(eps) < 8:
        return drop_indices, canary_suspects

    by_status: Dict[int, List[Tuple[int, int, str]]] = {}
    for idx, ep in enumerate(eps):
        clen = ep.get("content_length")
        sc = ep.get("status_code")
        path = (ep.get("path") or "").strip()
        if isinstance(clen, int) and clen >= 300 and isinstance(sc, int):
            by_status.setdefault(sc, []).append((idx, clen, path))

    for _sc, items in by_status.items():
        if len(items) < 8:
            continue

        # 1. Tolerance-window clustering on raw content_length
        items_sorted = sorted(items, key=lambda x: x[1])
        n = len(items_sorted)
        best_blocks: List[List[Tuple[int, int, str]]] = []
        i = 0
        while i < n:
            base_len = items_sorted[i][1]
            tol = max(160, int(0.025 * base_len)) if base_len >= 1500 else max(80, int(0.02 * base_len))
            j = i
            while j + 1 < n and (items_sorted[j + 1][1] - base_len) <= tol:
                j += 1
            block = items_sorted[i : j + 1]
            distinct_paths = {b[2] for b in block}
            if len(block) >= 8 and len(distinct_paths) >= 8:
                best_blocks.append(block)
                i = j + 1
            else:
                i += 1

        for block in best_blocks:
            for idx, _, path in block:
                canary_suspects.add(idx)
                if not _is_preserved_api_path(path):
                    drop_indices.add(idx)

        # 2. Normalized-length clustering for reflected-path Soft-404 pages
        norm_sorted = sorted(items, key=lambda x: max(0, x[1] - len(x[2])))
        k = 0
        while k < len(norm_sorted):
            base_adj = max(0, norm_sorted[k][1] - len(norm_sorted[k][2]))
            m = k
            while m + 1 < len(norm_sorted) and (
                max(0, norm_sorted[m + 1][1] - len(norm_sorted[m + 1][2])) - base_adj
            ) <= 80:
                m += 1
            block = norm_sorted[k : m + 1]
            distinct_paths = {b[2] for b in block}
            distinct_raw_lens = {b[1] for b in block}
            if len(block) >= 8 and len(distinct_paths) >= 8 and len(distinct_raw_lens) >= 3:
                for idx, _, path in block:
                    canary_suspects.add(idx)
                    if not _is_preserved_api_path(path):
                        drop_indices.add(idx)
                k = m + 1
            else:
                k += 1

    return drop_indices, canary_suspects


def _check_origin_negative_canary_baseline(
    origin: str,
    candidate_status_codes: Set[int],
    len_bounds_by_sc: Dict[int, Tuple[int, int]],
) -> Dict[str, Any]:
    """
    Sends ONE SSRF-validated GET request to an impossible random canary path to
    prove whether an origin's candidates are generated by an Anti-Bot JS Challenge
    or Dynamic Soft-404 Wildcard gateway. Safe offline.
    """
    result: Dict[str, Any] = {
        "confirmed_spurious": False,
        "is_challenge": False,
        "is_wildcard": False,
        "status_code": None,
        "body_length": None,
        "matched_status_codes": set(),
    }
    try:
        parsed = urlsplit(origin)
        host = (parsed.hostname or "").strip().lower()
        scheme = (parsed.scheme or "").lower()
        if not host or scheme not in ("http", "https"):
            return result

        is_safe, _ = is_safe_host_or_ip(host)
        if not is_safe:
            return result

        canary_url = f"{origin.rstrip('/')}/__ys_api_canary_{secrets.token_hex(6)}__"
        req = urllib.request.Request(
            canary_url,
            method="GET",
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                "Accept": "text/html,application/json,*/*;q=0.8",
            },
        )
        ctx = ssl._create_unverified_context()
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )
        sc: Optional[int] = None
        body_bytes = b""
        hdr_len: Optional[int] = None
        try:
            with opener.open(req, timeout=3) as resp:
                sc = getattr(resp, "status", None) or resp.getcode()
                body_bytes = resp.read(32768) or b""
                cl_hdr = resp.headers.get("Content-Length") if resp.headers else None
                if cl_hdr and str(cl_hdr).isdigit():
                    hdr_len = int(cl_hdr)
        except urllib.error.HTTPError as herr:
            sc = herr.code
            try:
                body_bytes = herr.read(32768) or b""
            except Exception:
                body_bytes = b""
            try:
                cl_hdr = herr.headers.get("Content-Length") if herr.headers else None
                if cl_hdr and str(cl_hdr).isdigit():
                    hdr_len = int(cl_hdr)
            except Exception:
                pass
        except Exception:
            return result

        if not isinstance(sc, int):
            return result

        resp_len = hdr_len if hdr_len is not None else len(body_bytes)
        body_low = body_bytes.decode("utf-8", errors="ignore").lower()
        result["status_code"] = sc
        result["body_length"] = resp_len

        is_challenge = any(marker in body_low for marker in _CHALLENGE_BODY_MARKERS)
        is_wildcard = False
        if sc in candidate_status_codes:
            min_l, max_l = len_bounds_by_sc.get(sc, (0, 0))
            lo = max(0, min_l - max(400, int(0.08 * min_l)))
            hi = max_l + max(400, int(0.08 * max_l))
            if lo <= resp_len <= hi:
                is_wildcard = True

        if is_challenge or is_wildcard:
            result["confirmed_spurious"] = True
            result["is_challenge"] = is_challenge
            result["is_wildcard"] = is_wildcard
            if sc in candidate_status_codes:
                result["matched_status_codes"] = {sc}
            elif is_challenge:
                result["matched_status_codes"] = set(candidate_status_codes)
    except Exception:
        return result

    return result


def _resolve_host_dns_bounded(host: str, timeout: float = 2.0) -> Tuple[bool, List[str]]:
    """
    Fast, bounded DNS resolution helper (IPv4 + IPv6) used for diagnostic clarity
    when Kiterunner returns 0 raw events (distinguishing NXDOMAIN from a protected target).
    Never raises.
    """
    clean_h = str(host or "").strip().strip("[]").rstrip(".")
    if not clean_h:
        return False, []
    try:
        ip_obj = ipaddress.ip_address(clean_h)
        return True, [str(ip_obj)]
    except ValueError:
        pass

    def _lookup() -> List[str]:
        infos = socket.getaddrinfo(clean_h, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips: List[str] = []
        for entry in infos:
            ip_s = str(entry[4][0]).strip()
            if ip_s and ip_s not in ips:
                ips.append(ip_s)
        return ips

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_lookup)
    try:
        ips = future.result(timeout=timeout)
        return bool(ips), ips
    except Exception:
        return False, []
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def filter_spurious_api_endpoints(
    valid_endpoints: List[Dict[str, Any]],
    confirmed_canary_origins: Optional[Dict[Tuple[str, int], Any]] = None,
) -> Tuple[List[Dict[str, Any]], str, Dict[str, Any]]:
    """
    Heuristically purifies Kiterunner API candidate endpoints by removing:
    1. Root paths (`/` or empty).
    2. Exact-length SPA fallback / WAF (403/503) / Rate-Limit (429) uniform clusters (>= 8).
    3. Dynamic-token Anti-Bot / Soft-404 fuzzy length clusters (>= 8).
    4. Mass generic 301/302/307/308 redirects (>= 5).
    5. Canary-confirmed spurious origin/status buckets (length-band aware so genuine
       distinct-size API routes like `/api/v1/health` are preserved).
    """
    if not valid_endpoints:
        return (
            [],
            "لم يستجب السيرفر لأي من مسارات الـ APIs في القاموس، أو أن الموقع محمي ولا يتيح واجهات برمجية عامة.",
            {
                "initial_count": 0,
                "root_path_filtered": 0,
                "wildcard_filtered": 0,
                "waf_block_filtered": 0,
                "rate_limit_filtered": 0,
                "fuzzy_wildcard_filtered": 0,
                "canary_filtered": 0,
                "redirect_filtered": 0,
                "kept_count": 0,
                "diagnosis_category": "no_hits",
            },
        )

    root_filtered = 0
    redirect_filtered = 0
    wildcard_filtered = 0
    waf_block_filtered = 0
    rate_limit_filtered = 0
    fuzzy_wildcard_filtered = 0
    canary_filtered = 0
    non_root_candidates: List[Dict[str, Any]] = []

    for ep in valid_endpoints:
        p = (ep.get("path") or "").strip()
        if p in ("/", ""):
            root_filtered += 1
            continue
        non_root_candidates.append(ep)

    if not non_root_candidates:
        diagnostic = (
            "تم فحص النطاقات وتصفية استجابات لوحة الاستضافة الافتراضية "
            "(cPanel Default Landing Pages) على مسار الجذر /. لا توجد مسارات APIs برمجية مكشوفة."
        )
        return [], diagnostic, {
            "initial_count": len(valid_endpoints),
            "root_path_filtered": root_filtered,
            "wildcard_filtered": 0,
            "waf_block_filtered": 0,
            "rate_limit_filtered": 0,
            "fuzzy_wildcard_filtered": 0,
            "canary_filtered": 0,
            "redirect_filtered": 0,
            "kept_count": 0,
            "diagnosis_category": "root_only",
        }

    origin_groups: Dict[str, List[Dict[str, Any]]] = {}
    for ep in non_root_candidates:
        orig = ep.get("origin") or "default"
        origin_groups.setdefault(orig, []).append(ep)

    final_kept: List[Dict[str, Any]] = []
    spa_detected = False
    waf_block_detected = False
    rate_limit_detected = False
    challenge_detected = False
    redirect_detected = False
    canary_map = confirmed_canary_origins or {}

    for orig, eps in origin_groups.items():
        total_for_orig = len(eps)
        exact_wildcard_keys: Set[Tuple[Any, Any]] = set()
        mass_redirect: Set[Any] = set()
        fuzzy_drop_indices: Set[int] = set()

        if total_for_orig >= 5:
            redirect_counts = Counter(e.get("status_code") for e in eps)
            mass_redirect = {
                sc for sc, count in redirect_counts.items()
                if sc in (301, 302, 307, 308) and count >= 5
            }

        if total_for_orig >= 8:
            cluster_counts = Counter((e.get("content_length"), e.get("status_code")) for e in eps)
            exact_wildcard_keys = {k for k, count in cluster_counts.items() if count >= 8}
            fuzzy_drop_indices, _ = _find_fuzzy_cluster_indices(eps)

        for idx, e in enumerate(eps):
            sc = e.get("status_code")
            clen = e.get("content_length")
            k = (clen, sc)
            canary_entry = canary_map.get((orig, sc))

            canary_matched = False
            canary_reason = ""
            if canary_entry:
                if isinstance(canary_entry, dict):
                    canary_reason = str(canary_entry.get("reason") or "wildcard")
                    canary_len = canary_entry.get("body_length")
                else:
                    canary_reason = str(canary_entry)
                    canary_len = None

                if (
                    isinstance(canary_len, int)
                    and not isinstance(canary_len, bool)
                    and canary_len >= 0
                    and isinstance(clen, int)
                    and not isinstance(clen, bool)
                ):
                    tol = max(400, int(0.08 * canary_len))
                    lo = max(0, canary_len - tol)
                    hi = canary_len + tol
                    if lo <= clen <= hi:
                        canary_matched = True
                else:
                    canary_matched = True

            if sc == 429:
                # HTTP 429 (Too Many Requests) is always a rate-limiter rejection,
                # never a confirmed API endpoint — drop even if body length jitters by a few bytes.
                wildcard_filtered += 1
                rate_limit_filtered += 1
                rate_limit_detected = True
            elif canary_matched:
                wildcard_filtered += 1
                canary_filtered += 1
                if canary_reason == "challenge":
                    challenge_detected = True
                    if sc in (403, 406, 503):
                        waf_block_filtered += 1
                elif sc in (403, 406, 503):
                    waf_block_filtered += 1
                    waf_block_detected = True
                else:
                    spa_detected = True
            elif k in exact_wildcard_keys:
                wildcard_filtered += 1
                if sc in (403, 406, 503):
                    waf_block_filtered += 1
                    waf_block_detected = True
                else:
                    spa_detected = True
            elif idx in fuzzy_drop_indices:
                wildcard_filtered += 1
                fuzzy_wildcard_filtered += 1
                if sc in (403, 406, 503):
                    waf_block_filtered += 1
                    challenge_detected = True
                else:
                    challenge_detected = True
            elif sc in mass_redirect:
                redirect_filtered += 1
                redirect_detected = True
            else:
                final_kept.append(e)

    diagnostic_reason = ""
    diagnosis_category = "endpoints_found" if final_kept else "no_hits"
    if not final_kept:
        if rate_limit_detected:
            diagnosis_category = "rate_limited"
            diagnostic_reason = (
                "رُصد تقييد معدل الطلبات (Rate Limiting - HTTP 429) من السيرفر؛ تمت تصفية "
                "الاستجابات المتكررة (429) لتجنب الإيجابيات الكاذبة. يُنصح بتقليل سرعة الفحص "
                "أو استثناء عنوان الفاحص عند اختبار هذا الهدف."
            )
        elif challenge_detected:
            diagnosis_category = "anti_bot"
            diagnostic_reason = (
                "الموقع محمي ببوابة تحدي مضادة للبوتات (Anti-Bot / JS Challenge) أو صفحة حظر "
                "ديناميكية تعيد استجابات متقاربة الطول للمسارات العشوائية؛ تم تصفية الاستجابات "
                "الوهمية لتجنب الإيجابيات الكاذبة."
            )
        elif waf_block_detected:
            diagnosis_category = "waf_blocked"
            diagnostic_reason = (
                "الموقع محمي بجدار حماية تطبيقات الويب (WAF / CloudFront / Cloudflare) وأعاد "
                "استجابات حظر متطابقة (403/503) لجميع المسارات؛ تمت تصفية الاستجابات المحجوبة "
                "لمنع الإيجابيات الكاذبة."
            )
        elif spa_detected or wildcard_filtered > 0:
            diagnosis_category = "spa_fallback"
            diagnostic_reason = (
                "الموقع يعتمد معمارية Single Page Application (SPA / Serverless)؛ تم الكشف "
                "الاستباقي عن آلية (SPA Fallback) وتصفية كافة الاستجابات الوهمية المتطابقة مع "
                "صفحة الواجهة. تم التأكد من عدم وجود أي واجهات API مكشوفة."
            )
        elif redirect_detected or redirect_filtered > 0:
            diagnosis_category = "redirects_only"
            diagnostic_reason = (
                "تم فحص النطاقات وتصفية عمليات إعادة التوجيه العامة (301/302/307/308 Redirects) "
                "لعدم احتوائها على مسارات برمجية."
            )
        elif root_filtered > 0:
            diagnosis_category = "root_only"
            diagnostic_reason = (
                "تم فحص النطاقات وتصفية استجابات لوحة الاستضافة الافتراضية "
                "(cPanel Default Landing Pages) على مسار الجذر /. لا توجد مسارات APIs برمجية مكشوفة."
            )
        else:
            diagnosis_category = "no_hits"
            diagnostic_reason = "لم يتم العثور على أي واجهات API معلنة أو مكشوفة."

    stats = {
        "initial_count": len(valid_endpoints),
        "root_path_filtered": root_filtered,
        "wildcard_filtered": wildcard_filtered,
        "waf_block_filtered": waf_block_filtered,
        "rate_limit_filtered": rate_limit_filtered,
        "fuzzy_wildcard_filtered": fuzzy_wildcard_filtered,
        "canary_filtered": canary_filtered,
        "redirect_filtered": redirect_filtered,
        "kept_count": len(final_kept),
        "diagnosis_category": diagnosis_category,
    }

    return final_kept, diagnostic_reason, stats


def parse_kiterunner_output(
    raw_lines: List[str],
    valid_input_origins: Set[Tuple[str, str, int]],
) -> Dict[str, Any]:
    """
    Parses raw Kiterunner JSONL events, enforces origin provenance and canonical
    `(method, url)` deduplication, and returns structured endpoint records & counts.
    """
    raw_event_count = len(raw_lines)
    parsed_event_count = 0
    invalid_event_count = 0

    response_record_count = 0
    valid_endpoints: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str]] = set()
    invalid_response_count = 0
    duplicate_count = 0

    methods_count: Dict[str, int] = {}
    status_code_counts: Dict[str, int] = {}

    for line in raw_lines:
        try:
            record = json.loads(line)
        except Exception:
            invalid_event_count += 1
            continue

        if not isinstance(record, dict):
            invalid_event_count += 1
            continue

        method = record.get("method")
        if not method or not isinstance(method, str) or not method.strip():
            invalid_event_count += 1
            continue
        method = method.strip().upper()
        parsed_event_count += 1

        responses = record.get("responses")
        if isinstance(responses, list) and len(responses) > 0:
            candidate_resps = responses
        else:
            fallback_uri = record.get("url")
            if not fallback_uri:
                target_base = record.get("target") or record.get("host") or ""
                path_val = record.get("path") or ""
                if target_base and path_val:
                    fallback_uri = f"{target_base.rstrip('/')}/{path_val.lstrip('/')}"

            fb_len = record.get("len")
            if fb_len is None:
                fb_len = record.get("length")
            if fb_len is None:
                fb_len = record.get("content_length")

            candidate_resps = [{
                "uri": fallback_uri,
                "sc": record.get("status_code") or record.get("sc"),
                "len": fb_len,
            }]

        for resp in candidate_resps:
            response_record_count += 1
            if not isinstance(resp, dict):
                invalid_response_count += 1
                continue

            cand_url = resp.get("uri")
            status_code = resp.get("sc")
            if status_code is None:
                status_code = resp.get("status_code") or resp.get("status")

            content_length = resp.get("len")
            if content_length is None:
                content_length = resp.get("length")
            if content_length is None:
                content_length = resp.get("content_length")

            if not cand_url:
                target_base = record.get("target") or record.get("host") or ""
                path_val = record.get("path") or ""
                if target_base and path_val:
                    cand_url = f"{target_base.rstrip('/')}/{path_val.lstrip('/')}"
                elif record.get("url"):
                    cand_url = record.get("url")

            if status_code is None:
                status_code = record.get("status_code") or record.get("sc") or record.get("status")
            if content_length is None:
                content_length = record.get("len")
            if content_length is None:
                content_length = record.get("length")
            if content_length is None:
                content_length = record.get("content_length")

            if isinstance(content_length, bool) or not isinstance(content_length, int) or content_length < 0:
                content_length = None

            if not cand_url or not isinstance(cand_url, str):
                invalid_response_count += 1
                continue

            try:
                sc_int = int(status_code)
                if not (100 <= sc_int <= 599):
                    invalid_response_count += 1
                    continue
            except (ValueError, TypeError):
                invalid_response_count += 1
                continue

            norm_info = normalize_endpoint_url(cand_url)
            if not norm_info:
                invalid_response_count += 1
                continue

            norm_url, clean_path, cand_origin = norm_info

            if valid_input_origins and cand_origin not in valid_input_origins:
                invalid_response_count += 1
                continue

            if record.get("target") and isinstance(record.get("target"), str):
                target_info = normalize_kiterunner_input(record.get("target"))
                if target_info and valid_input_origins and target_info[1] not in valid_input_origins:
                    invalid_response_count += 1
                    continue

            canon_key = (method, norm_url)
            if canon_key in seen_keys:
                duplicate_count += 1
                continue

            seen_keys.add(canon_key)

            scheme, host, port = cand_origin
            host_fmt = f"[{host}]" if ":" in host else host
            if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
                origin_str = f"{scheme}://{host_fmt}"
            else:
                origin_str = f"{scheme}://{host_fmt}:{port}"

            intel = classify_api_endpoint(clean_path, method=method, status_code=sc_int)
            valid_endpoints.append({
                "url": norm_url,
                "origin": origin_str,
                "method": method,
                "path": clean_path,
                "status_code": sc_int,
                "content_length": content_length,
                "length": content_length,
                "is_swagger_or_doc": intel["is_swagger_or_doc"],
                "is_auth_endpoint": intel["is_auth_endpoint"],
                "is_actuator": intel["is_actuator"],
                "category": intel["category"],
                "category_label": intel["category_label"],
                "risk_level": intel["risk_level"],
                "security_note": intel["security_note"],
                "source": "kiterunner",
            })

            methods_count[method] = methods_count.get(method, 0) + 1
            sc_str = str(sc_int)
            status_code_counts[sc_str] = status_code_counts.get(sc_str, 0) + 1

    valid_count = len(valid_endpoints)
    if raw_event_count != parsed_event_count + invalid_event_count:
        logger.warning(
            "[Standalone Kiterunner] Event accounting mismatch: raw=%d parsed=%d invalid=%d",
            raw_event_count,
            parsed_event_count,
            invalid_event_count,
        )
    if response_record_count != valid_count + invalid_response_count + duplicate_count:
        logger.warning(
            "[Standalone Kiterunner] Response accounting mismatch: total=%d valid=%d invalid=%d dup=%d",
            response_record_count,
            valid_count,
            invalid_response_count,
            duplicate_count,
        )

    return {
        "valid_endpoints": valid_endpoints,
        "raw_event_count": raw_event_count,
        "parsed_event_count": parsed_event_count,
        "invalid_event_count": invalid_event_count,
        "response_record_count": response_record_count,
        "valid_count": valid_count,
        "invalid_response_count": invalid_response_count,
        "duplicate_count": duplicate_count,
        "unique_origin_count": len({ep["origin"] for ep in valid_endpoints}),
        "methods": methods_count,
        "status_code_counts": status_code_counts,
    }


def run_standalone_kiterunner(
    target_url: str,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
    custom_wordlist: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Runs Assetnote Kiterunner independently against a single target URL inside Docker,
    purifies false-positive endpoints, writes isolated artifacts, and returns the
    standalone Kiterunner payload.
    """
    raw_target = str(target_url or "").strip()
    norm_res = normalize_kiterunner_input(raw_target)
    if not norm_res:
        raise ValueError("يرجى إدخال رابط ويب صالح لـ Kiterunner (يبدأ بـ http:// أو https://).")

    clean_target_url, origin_tuple = norm_res
    primary_host = origin_tuple[1]
    is_safe_target, unsafe_reason = is_safe_host_or_ip(primary_host)
    if not is_safe_target:
        raise ValueError(f"الرابط المستهدف غير مسموح به أمنياً: {unsafe_reason}")
    valid_input_origins: Set[Tuple[str, str, int]] = {origin_tuple}

    run_id, work_dir = resolve_standalone_work_dir(
        "kiterunner",
        session_dir=session_dir,
        scan_id=scan_id,
    )

    kiterunner_input_file = os.path.join(work_dir, "kiterunner_input.txt")
    kiterunner_raw_file = os.path.join(work_dir, "kiterunner_raw.jsonl")
    kiterunner_stderr_file = os.path.join(work_dir, "kiterunner_stderr.log")
    kiterunner_metadata_file = os.path.join(work_dir, "kiterunner_metadata.json")
    api_endpoints_file = os.path.join(work_dir, "api_endpoints.txt")
    api_endpoints_json = os.path.join(work_dir, "api_endpoints.json")

    for stale in (
        kiterunner_input_file,
        kiterunner_raw_file,
        os.path.join(work_dir, "kiterunner_raw.json"),
        kiterunner_stderr_file,
        kiterunner_metadata_file,
        api_endpoints_file,
        api_endpoints_json,
    ):
        if os.path.exists(stale):
            try:
                os.remove(stale)
            except Exception:
                pass

    wordlist_param = f"/opt/kiterunner/{KITERUNNER_WORDLIST_NAME}"
    used_wordlist_sha256 = KITERUNNER_WORDLIST_SHA256
    if custom_wordlist and os.path.exists(custom_wordlist):
        dest_wordlist = os.path.join(work_dir, "custom_wordlist.kite")
        try:
            shutil.copyfile(custom_wordlist, dest_wordlist)
            wordlist_param = "/data/custom_wordlist.kite"
            with open(custom_wordlist, "rb") as wf:
                used_wordlist_sha256 = hashlib.sha256(wf.read()).hexdigest()
        except Exception as exc:
            logger.warning("[Standalone Kiterunner] Custom wordlist copy warning: %s", exc)
            wordlist_param = f"/opt/kiterunner/{KITERUNNER_WORDLIST_NAME}"
            used_wordlist_sha256 = KITERUNNER_WORDLIST_SHA256

    with open(kiterunner_input_file, "w", encoding="utf-8", newline="\n") as inp_f:
        inp_f.write(f"{clean_target_url}\n")

    update_standalone_status(
        scan_id,
        "kiterunner",
        status="running",
        progress=25,
        log_message=f"بدء استكشاف مسارات الـ APIs المستقل (Kiterunner) للهدف: {clean_target_url}...",
        tool_status={"kiterunner": "running"},
        stats_update={"api_endpoints_count": 0},
    )

    if scan_id and is_scan_cancelled(scan_id):
        logger.info("[Standalone Kiterunner] Scan %s cancelled before start.", scan_id)
        update_standalone_status(
            scan_id,
            "kiterunner",
            status="stopped",
            progress=100,
            is_completed=True,
            tool_status={"kiterunner": "stopped"},
            log_message="تم إيقاف فحص مسارات الـ APIs المستقل (Kiterunner) قبل التنفيذ بناءً على طلب المستخدم.",
        )
        return {
            "tool": "kiterunner",
            "status": "stopped",
            "scan_id": run_id,
            "target_url": clean_target_url,
            "total_api_endpoints": 0,
            "api_endpoints": [],
            "diagnostic_reason": "تم إيقاف الفحص بناءً على طلب المستخدم.",
            "diagnosis_status": "stopped",
            "filter_diagnosis_category": "stopped",
            "summary": "تم إيقاف فحص Kiterunner قبل التنفيذ.",
            "raw_event_count": 0,
            "duplicate_count": 0,
            "filter_stats": {},
            "wordlist": os.path.basename(wordlist_param),
        }

    args = [
        "scan",
        "/data/kiterunner_input.txt",
        "-w", wordlist_param,
        "-x", "5",
        "-j", "5",
        "--max-redirects", "0",
        "-d", "1",
        "--quarantine-threshold", "10",
        "--disable-precheck",
        "--fail-status-codes", "404",
        "--progress=false",
        "-t", "3s",
        "-o", "json",
        "-q",
    ]

    cancelled_mid_run = False
    try:
        success, output = run_docker_tool(
            image=KITERUNNER_DOCKER_IMAGE,
            args=args,
            volume_dir=work_dir,
            timeout=300,
            scan_id=scan_id,
            retries=0,
        )
    except ScanCancelledException:
        cancelled_mid_run = True
        success, output = False, ""

    if cancelled_mid_run or (scan_id and is_scan_cancelled(scan_id)):
        logger.info("[Standalone Kiterunner] Scan %s cancelled during execution.", scan_id)
        update_standalone_status(
            scan_id,
            "kiterunner",
            status="stopped",
            progress=100,
            is_completed=True,
            tool_status={"kiterunner": "stopped"},
            log_message="تم إيقاف فحص مسارات الـ APIs المستقل (Kiterunner) أثناء التنفيذ.",
        )
        return {
            "tool": "kiterunner",
            "status": "stopped",
            "scan_id": run_id,
            "target_url": clean_target_url,
            "total_api_endpoints": 0,
            "api_endpoints": [],
            "diagnostic_reason": "تم إيقاف الفحص أثناء التنفيذ بناءً على طلب المستخدم.",
            "diagnosis_status": "stopped",
            "filter_diagnosis_category": "stopped",
            "summary": "تم إيقاف فحص Kiterunner أثناء التنفيذ.",
            "raw_event_count": 0,
            "duplicate_count": 0,
            "filter_stats": {},
            "wordlist": os.path.basename(wordlist_param),
        }

    if not success:
        err_msg = (output or "Kiterunner execution failed.").strip()
        logger.warning("[Standalone Kiterunner] Execution failed for %s: %s", clean_target_url, err_msg)
        try:
            with open(kiterunner_stderr_file, "w", encoding="utf-8") as ef:
                ef.write(err_msg)
            with open(api_endpoints_json, "w", encoding="utf-8") as jf:
                json.dump([], jf, ensure_ascii=False, indent=2)
            with open(api_endpoints_file, "w", encoding="utf-8"):
                pass
        except Exception:
            pass

        fail_metadata = {
            "tool": "kiterunner",
            "mode": "standalone",
            "status": "failed",
            "target_url": clean_target_url,
            "input_count": 1,
            "raw_event_count": 0,
            "parsed_event_count": 0,
            "invalid_event_count": 0,
            "response_record_count": 0,
            "valid_count": 0,
            "invalid_response_count": 0,
            "duplicate_count": 0,
            "candidate_count": 0,
            "unique_origin_count": 0,
            "methods": {},
            "status_code_counts": {},
            "engine": "kiterunner",
            "docker_image": KITERUNNER_DOCKER_IMAGE,
            "upstream_version": KITERUNNER_UPSTREAM_VERSION,
            "upstream_commit": KITERUNNER_UPSTREAM_COMMIT,
            "build_variant": KITERUNNER_BUILD_VARIANT,
            "patches": KITERUNNER_PATCHES,
            "wordlist": os.path.basename(wordlist_param),
            "wordlist_sha256": used_wordlist_sha256,
            "error": err_msg,
        }
        try:
            with open(kiterunner_metadata_file, "w", encoding="utf-8") as mf:
                json.dump(fail_metadata, mf, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_standalone_status(
            scan_id,
            "kiterunner",
            status="failed",
            progress=85,
            has_error=True,
            error=err_msg,
            log_message=f"فشل تشغيل Kiterunner المستقل: {err_msg}",
            tool_status={"kiterunner": "failed"},
            stats_update={"api_endpoints_count": 0},
        )
        return {
            "tool": "kiterunner",
            "status": "failed",
            "scan_id": run_id,
            "target_url": clean_target_url,
            "total_api_endpoints": 0,
            "api_endpoints": [],
            "diagnostic_reason": err_msg,
            "diagnosis_status": "failed",
            "filter_diagnosis_category": "failed",
            "summary": f"فشل تنفيذ فحص Kiterunner: {err_msg}",
            "raw_event_count": 0,
            "duplicate_count": 0,
            "filter_stats": {},
            "wordlist": os.path.basename(wordlist_param),
            "error": err_msg,
            "error_message": err_msg,
        }

    raw_content = output or ""
    with open(kiterunner_raw_file, "w", encoding="utf-8", newline="\n") as rf:
        rf.write(raw_content)
    with open(kiterunner_stderr_file, "w", encoding="utf-8"):
        pass

    raw_lines = [line.strip() for line in raw_content.splitlines() if line.strip()]
    parsed = parse_kiterunner_output(raw_lines, valid_input_origins)
    valid_endpoints: List[Dict[str, Any]] = parsed["valid_endpoints"]

    filtered_endpoints, diagnostic_reason, filter_stats = filter_spurious_api_endpoints(
        valid_endpoints
    )

    # Layer 3 (Negative Canary Probe) for dense uniform clusters (>= 3 endpoints >= 300B)
    if filtered_endpoints:
        suspects_by_origin_sc: Dict[Tuple[str, int], List[int]] = {}
        for ep in filtered_endpoints:
            orig = ep.get("origin")
            sc = ep.get("status_code")
            clen = ep.get("content_length")
            if orig and isinstance(sc, int) and isinstance(clen, int) and clen >= 300:
                suspects_by_origin_sc.setdefault((orig, sc), []).append(clen)

        by_orig_codes: Dict[str, Tuple[Set[int], Dict[int, Tuple[int, int]]]] = {}
        for (orig, sc), lens in suspects_by_origin_sc.items():
            if len(lens) >= 3:
                min_l, max_l = min(lens), max(lens)
                avg_l = sum(lens) / len(lens)
                if (max_l - min_l) <= max(500, int(0.05 * avg_l)):
                    sc_set, bounds = by_orig_codes.setdefault(orig, (set(), {}))
                    sc_set.add(sc)
                    bounds[sc] = (min_l, max_l)

        if by_orig_codes:
            confirmed_canary_map: Dict[Tuple[str, int], Dict[str, Any]] = {}
            for orig, (sc_set, bounds) in by_orig_codes.items():
                canary_res = _check_origin_negative_canary_baseline(orig, sc_set, bounds)
                if canary_res.get("confirmed_spurious"):
                    reason_tag = "challenge" if canary_res.get("is_challenge") else "wildcard"
                    canary_len = canary_res.get("body_length")
                    for m_sc in canary_res.get("matched_status_codes") or sc_set:
                        confirmed_canary_map[(orig, m_sc)] = {
                            "reason": reason_tag,
                            "body_length": canary_len if isinstance(canary_len, int) else None,
                        }
            if confirmed_canary_map:
                filtered_endpoints, diagnostic_reason, filter_stats = filter_spurious_api_endpoints(
                    valid_endpoints,
                    confirmed_canary_origins=confirmed_canary_map,
                )

    dns_resolved: Optional[bool] = None
    resolved_ips: List[str] = []
    if parsed["raw_event_count"] == 0 and not filtered_endpoints:
        dns_resolved, resolved_ips = _resolve_host_dns_bounded(primary_host, timeout=2.0)
        if not dns_resolved:
            filter_stats["diagnosis_category"] = "dns_unresolved"
            diagnostic_reason = (
                f"تعذر حل اسم النطاق '{primary_host}' عبر DNS (NXDOMAIN أو غير قابل للوصول)؛ "
                "تحقق من صحة الرابط أو توفر الخدمة قبل إعادة الفحص."
            )
    else:
        dns_resolved = True

    # Ensure every kept endpoint carries API sensitivity classification (supports direct calls/mocks)
    for ep in filtered_endpoints:
        if "risk_level" not in ep or "is_swagger_or_doc" not in ep:
            ep.update(
                classify_api_endpoint(
                    ep.get("path") or "",
                    method=ep.get("method") or "GET",
                    status_code=ep.get("status_code"),
                )
            )

    filtered_endpoints = prioritize_dict_records(filtered_endpoints, primary_host, key="url")
    filtered_endpoints.sort(
        key=lambda ep: (
            _RISK_RANK.get(str(ep.get("risk_level") or "low"), 9),
            0 if 200 <= int(ep.get("status_code") or 0) < 300 else (
                1 if int(ep.get("status_code") or 0) >= 500 else (
                    2 if int(ep.get("status_code") or 0) in (401, 403) else 3
                )
            ),
            str(ep.get("path") or ""),
            str(ep.get("method") or ""),
        )
    )
    candidate_count = len(filtered_endpoints)

    kept_methods: Dict[str, int] = {}
    kept_status_codes: Dict[str, int] = {}
    for ep in filtered_endpoints:
        m_val = str(ep.get("method") or "GET").upper()
        kept_methods[m_val] = kept_methods.get(m_val, 0) + 1
        sc_val = ep.get("status_code")
        if sc_val is not None:
            kept_status_codes[str(sc_val)] = kept_status_codes.get(str(sc_val), 0) + 1

    sensitive_endpoints_count = sum(
        1 for ep in filtered_endpoints if ep.get("risk_level") in ("critical", "high")
    )
    swagger_count = sum(1 for ep in filtered_endpoints if ep.get("is_swagger_or_doc"))
    auth_count = sum(1 for ep in filtered_endpoints if ep.get("is_auth_endpoint"))
    actuator_count = sum(1 for ep in filtered_endpoints if ep.get("is_actuator"))
    protected_401_403_count = sum(
        1 for ep in filtered_endpoints if int(ep.get("status_code") or 0) in (401, 403)
    )
    diagnosis_status = "endpoints_found" if candidate_count > 0 else "no_endpoints_found"
    filter_diagnosis_category = str(
        filter_stats.get("diagnosis_category")
        or ("endpoints_found" if candidate_count > 0 else "no_hits")
    )
    if candidate_count > 0:
        sens_part = (
            f" منها {sensitive_endpoints_count} مساراً حساساً/عالي الخطورة"
            if sensitive_endpoints_count > 0
            else ""
        )
        summary_text = (
            f"اكتمل فحص Kiterunner للهدف {clean_target_url} بقاموس {os.path.basename(wordlist_param)}: "
            f"تم كشف {candidate_count} مسار API مرشح{sens_part} (من أصل {parsed['raw_event_count']} حدث خام)."
        )
    else:
        summary_text = diagnostic_reason or (
            f"اكتمل فحص Kiterunner للهدف {clean_target_url} بقاموس {os.path.basename(wordlist_param)} "
            f"ولم تُكتشف مسارات APIs مكشوفة (0 مسارات)."
        )

    with open(api_endpoints_json, "w", encoding="utf-8") as jf:
        json.dump(filtered_endpoints, jf, ensure_ascii=False, indent=2)

    with open(api_endpoints_file, "w", encoding="utf-8", newline="\n") as af:
        for ep in filtered_endpoints:
            af.write(f"{ep['url']}\n")

    metadata = {
        "tool": "kiterunner",
        "mode": "standalone",
        "status": "completed",
        "target_url": clean_target_url,
        "input_count": 1,
        "raw_event_count": parsed["raw_event_count"],
        "parsed_event_count": parsed["parsed_event_count"],
        "invalid_event_count": parsed["invalid_event_count"],
        "response_record_count": parsed["response_record_count"],
        "valid_count": parsed["valid_count"],
        "invalid_response_count": parsed["invalid_response_count"],
        "duplicate_count": parsed["duplicate_count"],
        "candidate_count": candidate_count,
        "diagnostic_reason": diagnostic_reason,
        "filter_stats": filter_stats,
        "unique_origin_count": parsed["unique_origin_count"],
        "methods": parsed["methods"],
        "status_code_counts": parsed["status_code_counts"],
        "engine": "kiterunner",
        "docker_image": KITERUNNER_DOCKER_IMAGE,
        "upstream_version": KITERUNNER_UPSTREAM_VERSION,
        "upstream_commit": KITERUNNER_UPSTREAM_COMMIT,
        "build_variant": KITERUNNER_BUILD_VARIANT,
        "patches": KITERUNNER_PATCHES,
        "wordlist": os.path.basename(wordlist_param),
        "wordlist_sha256": used_wordlist_sha256,
    }
    try:
        with open(kiterunner_metadata_file, "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
    except Exception:
        pass

    if candidate_count > 0:
        log_msg = f"اكتمل Kiterunner المستقل: تم اكتشاف {candidate_count} مسار API مرشح."
        tool_res = "success"
    else:
        log_msg = (
            f"اكتمل Kiterunner المستقل: 0 مسارات ({diagnostic_reason})"
            if diagnostic_reason
            else "اكتمل Kiterunner المستقل: لم يتم العثور على أي مسار API (0 مسارات)."
        )
        tool_res = "empty"

    update_standalone_status(
        scan_id,
        "kiterunner",
        status="running",
        progress=85,
        log_message=log_msg,
        tool_status={"kiterunner": tool_res},
        stats_update={"api_endpoints_count": candidate_count},
    )

    return {
        "tool": "kiterunner",
        "status": "success",
        "scan_id": run_id,
        "target_url": clean_target_url,
        "total_api_endpoints": candidate_count,
        "api_endpoints": filtered_endpoints,
        "diagnostic_reason": diagnostic_reason,
        "diagnosis_status": diagnosis_status,
        "filter_diagnosis_category": filter_diagnosis_category,
        "summary": summary_text,
        "raw_event_count": parsed["raw_event_count"],
        "duplicate_count": parsed["duplicate_count"],
        "filter_stats": filter_stats,
        "dns_resolved": dns_resolved,
        "resolved_ips": resolved_ips,
        "methods": kept_methods,
        "status_code_counts": kept_status_codes,
        "sensitive_endpoints_count": sensitive_endpoints_count,
        "swagger_count": swagger_count,
        "auth_count": auth_count,
        "actuator_count": actuator_count,
        "protected_401_403_count": protected_401_403_count,
        "wordlist": os.path.basename(wordlist_param),
    }
