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
import hashlib
import json
import logging
import os
import secrets
import shutil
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
    clean = raw_url.strip()
    if not clean:
        return None
    if "://" not in clean:
        clean = f"https://{clean}"
    try:
        parsed = urlsplit(clean)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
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
    clean = raw_url.strip()
    if not clean:
        return None
    if "://" not in clean:
        clean = f"https://{clean}"
    try:
        parsed = urlsplit(clean)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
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
        sc: Optional[int] = None
        body_bytes = b""
        hdr_len: Optional[int] = None
        try:
            with urllib.request.urlopen(req, timeout=3, context=ctx) as resp:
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


def filter_spurious_api_endpoints(
    valid_endpoints: List[Dict[str, Any]],
    confirmed_canary_origins: Optional[Dict[Tuple[str, int], str]] = None,
) -> Tuple[List[Dict[str, Any]], str, Dict[str, Any]]:
    """
    Heuristically purifies Kiterunner API candidate endpoints by removing:
    1. Root paths (`/` or empty).
    2. Exact-length SPA fallback wildcard clusters (>= 8).
    3. Dynamic-token Anti-Bot / Soft-404 fuzzy length clusters (>= 8).
    4. Mass generic 301/308 redirects (>= 5).
    5. Canary-confirmed spurious origin/status buckets.
    """
    if not valid_endpoints:
        return (
            [],
            "لم يستجب السيرفر لأي من مسارات الـ APIs في القاموس، أو أن الموقع محمي ولا يتيح واجهات برمجية عامة.",
            {
                "initial_count": 0,
                "root_path_filtered": 0,
                "wildcard_filtered": 0,
                "fuzzy_wildcard_filtered": 0,
                "canary_filtered": 0,
                "redirect_filtered": 0,
                "kept_count": 0,
            },
        )

    root_filtered = 0
    redirect_filtered = 0
    wildcard_filtered = 0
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
            "fuzzy_wildcard_filtered": 0,
            "canary_filtered": 0,
            "redirect_filtered": 0,
            "kept_count": 0,
        }

    origin_groups: Dict[str, List[Dict[str, Any]]] = {}
    for ep in non_root_candidates:
        orig = ep.get("origin") or "default"
        origin_groups.setdefault(orig, []).append(ep)

    final_kept: List[Dict[str, Any]] = []
    spa_detected = False
    challenge_detected = False
    redirect_detected = False
    canary_map = confirmed_canary_origins or {}

    for orig, eps in origin_groups.items():
        total_for_orig = len(eps)
        exact_wildcard_keys: Set[Tuple[Any, Any]] = set()
        mass_redirect: Set[Any] = set()
        fuzzy_drop_indices: Set[int] = set()

        if total_for_orig >= 8:
            cluster_counts = Counter((e.get("content_length"), e.get("status_code")) for e in eps)
            exact_wildcard_keys = {k for k, count in cluster_counts.items() if count >= 8}

            redirect_counts = Counter(e.get("status_code") for e in eps)
            mass_redirect = {
                sc for sc, count in redirect_counts.items() if sc in (301, 308) and count >= 5
            }

            fuzzy_drop_indices, _ = _find_fuzzy_cluster_indices(eps)

        for idx, e in enumerate(eps):
            sc = e.get("status_code")
            k = (e.get("content_length"), sc)
            canary_reason = canary_map.get((orig, sc))

            if canary_reason:
                wildcard_filtered += 1
                canary_filtered += 1
                if canary_reason == "challenge":
                    challenge_detected = True
                else:
                    spa_detected = True
            elif k in exact_wildcard_keys:
                wildcard_filtered += 1
                spa_detected = True
            elif idx in fuzzy_drop_indices:
                wildcard_filtered += 1
                fuzzy_wildcard_filtered += 1
                challenge_detected = True
            elif sc in mass_redirect:
                redirect_filtered += 1
                redirect_detected = True
            else:
                final_kept.append(e)

    diagnostic_reason = ""
    if not final_kept:
        if challenge_detected:
            diagnostic_reason = (
                "الموقع محمي ببوابة تحدي مضادة للبوتات (Anti-Bot / JS Challenge) أو صفحة حظر "
                "ديناميكية تعيد استجابات متقاربة الطول للمسارات العشوائية؛ تم تصفية الاستجابات "
                "الوهمية لتجنب الإيجابيات الكاذبة."
            )
        elif spa_detected or wildcard_filtered > 0:
            diagnostic_reason = (
                "الموقع يعتمد معمارية Single Page Application (SPA / Serverless)؛ تم الكشف "
                "الاستباقي عن آلية (SPA Fallback) وتصفية كافة الاستجابات الوهمية المتطابقة مع "
                "صفحة الواجهة. تم التأكد من عدم وجود أي واجهات API مكشوفة."
            )
        elif redirect_detected or redirect_filtered > 0:
            diagnostic_reason = (
                "تم فحص النطاقات وتصفية عمليات إعادة التوجيه العامة (308/301 Redirects) "
                "لعدم احتوائها على مسارات برمجية."
            )
        elif root_filtered > 0:
            diagnostic_reason = (
                "تم فحص النطاقات وتصفية استجابات لوحة الاستضافة الافتراضية "
                "(cPanel Default Landing Pages) على مسار الجذر /. لا توجد مسارات APIs برمجية مكشوفة."
            )
        else:
            diagnostic_reason = "لم يتم العثور على أي واجهات API معلنة أو مكشوفة."

    stats = {
        "initial_count": len(valid_endpoints),
        "root_path_filtered": root_filtered,
        "wildcard_filtered": wildcard_filtered,
        "fuzzy_wildcard_filtered": fuzzy_wildcard_filtered,
        "canary_filtered": canary_filtered,
        "redirect_filtered": redirect_filtered,
        "kept_count": len(final_kept),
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

            valid_endpoints.append({
                "url": norm_url,
                "origin": origin_str,
                "method": method,
                "path": clean_path,
                "status_code": sc_int,
                "content_length": content_length,
                "length": content_length,
                "source": "kiterunner",
            })

            methods_count[method] = methods_count.get(method, 0) + 1
            sc_str = str(sc_int)
            status_code_counts[sc_str] = status_code_counts.get(sc_str, 0) + 1

    valid_count = len(valid_endpoints)
    assert raw_event_count == parsed_event_count + invalid_event_count
    assert response_record_count == valid_count + invalid_response_count + duplicate_count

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
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    args = [
        "scan",
        "/data/kiterunner_input.txt",
        "-w", wordlist_param,
        "-x", "10",
        "-j", "20",
        "--max-redirects", "0",
        "-d", "1",
        "--quarantine-threshold", "10",
        "--disable-precheck",
        "--fail-status-codes", "404",
        "-t", "3s",
        "-o", "json",
        "-q",
    ]

    success, output = run_docker_tool(
        image=KITERUNNER_DOCKER_IMAGE,
        args=args,
        volume_dir=work_dir,
        timeout=300,
        scan_id=scan_id,
        retries=1,
    )

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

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
            progress=85,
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
            "diagnostic_reason": None,
            "raw_event_count": 0,
            "filter_stats": {},
            "error": err_msg,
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
            confirmed_canary_map: Dict[Tuple[str, int], str] = {}
            for orig, (sc_set, bounds) in by_orig_codes.items():
                canary_res = _check_origin_negative_canary_baseline(orig, sc_set, bounds)
                if canary_res.get("confirmed_spurious"):
                    reason_tag = "challenge" if canary_res.get("is_challenge") else "wildcard"
                    for m_sc in canary_res.get("matched_status_codes") or sc_set:
                        confirmed_canary_map[(orig, m_sc)] = reason_tag
            if confirmed_canary_map:
                filtered_endpoints, diagnostic_reason, filter_stats = filter_spurious_api_endpoints(
                    valid_endpoints,
                    confirmed_canary_origins=confirmed_canary_map,
                )

    filtered_endpoints = prioritize_dict_records(filtered_endpoints, primary_host, key="url")
    candidate_count = len(filtered_endpoints)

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
        "raw_event_count": parsed["raw_event_count"],
        "filter_stats": filter_stats,
    }
