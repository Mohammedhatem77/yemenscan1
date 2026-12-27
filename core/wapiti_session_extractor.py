"""
YemScan — Wapiti Session Data Extractor & Same-Origin OpenAPI Discovery Helper.

Focused internal integration helper for Wapiti 3.3.2:
  1. Discovers verified, same-origin OpenAPI/Swagger specifications for Wapiti `--swagger`
     without adding any external crawler or breaching Scope Guard boundaries.
  2. Extracts strictly original (`evil == 0` and not referenced in `payloads.evil_path_id`)
     discovered application requests (URLs, HTTP methods, query parameters, forms, JSON/form
     bodies) from Wapiti's ephemeral SQLite session database BEFORE cleanup.
  3. Never deserializes Python `pickle` blobs (`paths.headers`, `responses.headers`, etc.),
     redacts sensitive parameters before persistence, deduplicates cleanly, and computes
     structured telemetry statistics.
"""

from __future__ import annotations

import glob
import json
import logging
import os
import re
import sqlite3
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import requests
import yaml

from core.target_validator import (
    TargetValidationError,
    extract_normalized_host,
    is_host_authorized_for_session_assets,
    is_safe_host_or_ip,
)

logger = logging.getLogger("yemenscan.wapiti_extractor")

SENSITIVE_PARAM_NAME_RE = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|auth|jwt|session|cookie|csrf|credit|ssn)",
    re.IGNORECASE,
)
REDACTED_SENSITIVE_VALUE = "REDACTED_SENSITIVE_VALUE"

WELL_KNOWN_OPENAPI_PATHS: Tuple[str, ...] = (
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/swagger.yaml",
    "/v3/api-docs",
    "/v2/api-docs",
    "/api-docs/swagger.json",
    "/api-docs/swagger.yaml",
    "/api-docs/swagger-ui-init.js",
    "/swagger/swagger-ui-init.js",
    "/api-docs/",
)

_HTTP_METHODS_LOWER: frozenset[str] = frozenset({
    "get", "post", "put", "patch", "delete", "head", "options",
})

_STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|avi|mov|zip|gz|tar|pdf)$",
    re.IGNORECASE,
)


def is_static_asset_url(url: str, method: str = "GET", has_body: bool = False) -> bool:
    """
    Returns True only for plain parameterless GET/HEAD static browser asset paths.
    Dynamic endpoints or API routes with static-looking suffixes (e.g. `/api/export.js?format=json`
    or `POST /api/report.js`) remain actionable DAST inputs.
    """
    if str(method or "GET").strip().upper() not in ("GET", "HEAD") or has_body:
        return False
    try:
        parsed = urlsplit((url or "").strip())
        if parsed.query:
            return False
        return bool(_STATIC_ASSET_EXT_RE.search(parsed.path or ""))
    except Exception:
        return False


def _same_origin(url_a: str, url_b: str) -> bool:
    try:
        pa = urlsplit((url_a or "").strip())
        pb = urlsplit((url_b or "").strip())
        ha = (pa.hostname or "").lower().rstrip(".")
        hb = (pb.hostname or "").lower().rstrip(".")
        if not ha or ha != hb:
            return False
        sa = (pa.scheme or "http").lower()
        sb = (pb.scheme or "http").lower()
        if sa != sb:
            return False
        porta = pa.port or (443 if sa == "https" else 80)
        portb = pb.port or (443 if sb == "https" else 80)
        return porta == portb
    except Exception:
        return False


def _extract_balanced_json_object(text: str, start_brace_idx: int) -> Optional[str]:
    """Extract a balanced `{ ... }` JSON object string starting at `start_brace_idx`."""
    if start_brace_idx < 0 or start_brace_idx >= len(text) or text[start_brace_idx] != "{":
        return None
    depth = 0
    in_string = False
    escaped = False
    for idx in range(start_brace_idx, len(text)):
        ch = text[idx]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace_idx : idx + 1]
    return None


def _extract_swagger_doc_from_js(js_text: str) -> Optional[Dict[str, Any]]:
    """Parse embedded `swaggerDoc: { ... }` from Swagger UI initialization JS."""
    for marker in ('"swaggerDoc"', "'swaggerDoc'", "swaggerDoc"):
        pos = 0
        while True:
            idx = js_text.find(marker, pos)
            if idx < 0:
                break
            after = idx + len(marker)
            colon_idx = js_text.find(":", after)
            if colon_idx >= 0 and colon_idx - after < 16:
                brace_idx = js_text.find("{", colon_idx)
                if brace_idx >= 0 and brace_idx - colon_idx < 32:
                    raw_obj = _extract_balanced_json_object(js_text, brace_idx)
                    if raw_obj:
                        try:
                            parsed = json.loads(raw_obj)
                            if isinstance(parsed, dict) and (parsed.get("openapi") or parsed.get("swagger")) and isinstance(parsed.get("paths"), dict):
                                return parsed
                        except Exception:
                            pass
            pos = after
    return None


def _parse_openapi_payload(body_text: str, content_type: str = "") -> Optional[Dict[str, Any]]:
    """Parse direct JSON/YAML OpenAPI or embedded Swagger UI `swaggerDoc`."""
    txt = (body_text or "").strip()
    if not txt:
        return None

    ct_low = (content_type or "").lower()
    if "javascript" in ct_low or "swaggerDoc" in txt:
        embedded = _extract_swagger_doc_from_js(txt)
        if embedded is not None:
            return embedded

    doc: Any = None
    if txt.startswith("{"):
        try:
            doc = json.loads(txt)
        except Exception:
            doc = None
    if doc is None and ("<html" not in txt[:300].lower()):
        try:
            doc = yaml.safe_load(txt)
        except Exception:
            doc = None

    if not isinstance(doc, dict):
        return None
    if not (doc.get("openapi") or doc.get("swagger")):
        return None
    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        return None
    return doc


def _extract_swagger_ui_referenced_urls(html_text: str, base_url: str, origin: str) -> List[str]:
    """Extract same-origin spec/init JS URLs referenced by Swagger UI HTML."""
    found: List[str] = []
    # <script src="...swagger-ui-init.js..."> or url: "..."
    for m in re.finditer(r"""(?:src|href)\s*=\s*["']([^"']*(?:swagger|openapi|api-docs)[^"']*)["']""", html_text, re.IGNORECASE):
        cand = urljoin(base_url, m.group(1).strip())
        if _same_origin(cand, origin) and cand not in found:
            found.append(cand)
    for m in re.finditer(r"""\burl\s*:\s*["']([^"']+\.(?:json|ya?ml)[^"']*)["']""", html_text, re.IGNORECASE):
        cand = urljoin(base_url, m.group(1).strip())
        if _same_origin(cand, origin) and cand not in found:
            found.append(cand)
    return found


def _collect_openapi_full_paths(doc: Dict[str, Any], origin: str) -> Tuple[Set[str], int]:
    """Return `(normalized_paths_set, operations_count)` for provenance tagging and stats."""
    base_prefixes: List[str] = []
    base_path = str(doc.get("basePath") or "").strip()
    if base_path.startswith("/"):
        base_prefixes.append(base_path.rstrip("/"))
    servers = doc.get("servers")
    if isinstance(servers, list):
        safe_servers = []
        for srv in servers:
            if not isinstance(srv, dict):
                continue
            surl = str(srv.get("url") or "").strip()
            if not surl:
                continue
            if surl.startswith("/"):
                base_prefixes.append(surl.rstrip("/"))
                safe_servers.append(srv)
            elif "://" in surl and _same_origin(surl, origin):
                sp = urlsplit(surl).path.rstrip("/")
                base_prefixes.append(sp)
                safe_servers.append(srv)
        # Drop any out-of-scope server entries so Wapiti --swagger stays strictly same-origin
        if len(safe_servers) != len(servers):
            doc["servers"] = safe_servers or [{"url": "/"}]
    if not base_prefixes:
        base_prefixes = [""]

    full_paths: Set[str] = set()
    ops_count = 0
    paths_obj = doc.get("paths") or {}
    if isinstance(paths_obj, dict):
        for raw_p, path_item in paths_obj.items():
            p_str = "/" + str(raw_p or "").lstrip("/")
            if isinstance(path_item, dict):
                ops_count += sum(1 for k in path_item.keys() if str(k).lower() in _HTTP_METHODS_LOWER)
            for pref in base_prefixes:
                joined = (pref.rstrip("/") + p_str) if pref else p_str
                full_paths.add(joined or "/")
    return full_paths, ops_count


def _default_http_get(url: str, timeout: float = 5.0, verify_ssl: bool = False) -> Optional[Tuple[int, Dict[str, str], str]]:
    """Backward-compatible wrapper around direct authorized HTTP GET helper."""
    from core.authorized_http_helper import _default_direct_http_get
    return _default_direct_http_get(url, timeout=timeout, verify_ssl=verify_ssl)


def _looks_like_unparsed_spec_candidate(probe_url: str, content_type: str, body: str) -> bool:
    ct_low = (content_type or "").lower()
    txt = (body or "").lstrip()
    if "html" in ct_low or txt[:400].lower().startswith(("<!doctype html", "<html")):
        return False
    low_u = (probe_url or "").lower().split("?", 1)[0]
    if low_u.endswith((".json", ".yaml", ".yml")):
        return True
    if any(tok in ct_low for tok in ("json", "yaml", "openapi")):
        return True
    low_b = txt[:512].lower()
    return any(tok in low_b for tok in ('"openapi"', '"swagger"', "openapi:", "swagger:", "swaggerdoc"))


def discover_in_scope_openapi_spec_for_origin(
    origin: str,
    candidate_urls: Sequence[str] = (),
    output_path: Optional[str] = None,
    authorized_scopes: Sequence[str] = (),
    allow_loopback_for_tests: bool = False,
    target_domain: str = "",
    session_dir: Optional[str] = None,
    exec_ctx: Optional[Dict[str, Any]] = None,
    verify_ssl: bool = False,
    timeout: float = 5.0,
    http_get_fn: Optional[Callable[[str, float, bool], Optional[Tuple[int, Dict[str, str], str]]]] = None,
    scan_id: Optional[str] = None,
    diagnostics_out: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Probe same-origin OpenAPI/Swagger endpoints for `origin`, validate authorization,
    extract JSON OpenAPI 2.0/3.0 documents (including Swagger UI embedded `swaggerDoc`),
    and save to `output_path` for `wapiti --swagger`.

    HTTP transport is delegated to `core.authorized_http_helper.AuthorizedHttpFetcher`
    so isolated local_lab targets execute strictly inside the verified isolated lab
    Docker network rather than failing silently from the Worker process.
    """
    from core.authorized_http_helper import AuthorizedHttpFetcher

    def _emit_diag(diag: Dict[str, Any]) -> None:
        if isinstance(diagnostics_out, dict):
            diagnostics_out.clear()
            diagnostics_out.update(diag)
        outcome = diag.get("outcome")
        if outcome in ("spec_discovered", "not_found"):
            logger.info(
                "OpenAPI helper origin=%s outcome=%s transport=%s probes=%d http_responses=%d errors=%d",
                diag.get("origin"),
                outcome,
                diag.get("transport"),
                diag.get("probes_attempted", 0),
                diag.get("http_responses_received", 0),
                diag.get("network_errors_count", 0),
            )
        else:
            logger.warning(
                "OpenAPI helper origin=%s outcome=%s transport=%s categories=%s reasons=%s",
                diag.get("origin"),
                outcome,
                diag.get("transport"),
                diag.get("error_categories"),
                diag.get("error_reasons"),
            )

    norm_origin = (origin or "").strip().rstrip("/")
    if not norm_origin:
        _emit_diag({
            "origin": origin,
            "outcome": "authorization_blocked",
            "transport": "blocked",
            "probes_attempted": 0,
            "http_responses_received": 0,
            "network_errors_count": 0,
            "parse_failures_count": 0,
            "error_categories": ["egress_policy_denial"],
            "error_reasons": ["empty_origin"],
            "egress_controller_active": False,
        })
        return None
    sp_orig = urlsplit(norm_origin)
    orig_host = (sp_orig.hostname or "").lower().rstrip(".")
    if not orig_host:
        _emit_diag({
            "origin": norm_origin,
            "outcome": "authorization_blocked",
            "transport": "blocked",
            "probes_attempted": 0,
            "http_responses_received": 0,
            "network_errors_count": 0,
            "parse_failures_count": 0,
            "error_categories": ["egress_policy_denial"],
            "error_reasons": ["missing_origin_host"],
            "egress_controller_active": False,
        })
        return None

    fetcher = AuthorizedHttpFetcher(
        origin=norm_origin,
        authorized_scopes=authorized_scopes,
        allow_loopback_for_tests=allow_loopback_for_tests,
        target_domain=target_domain,
        session_dir=session_dir,
        exec_ctx=exec_ctx,
        verify_ssl=verify_ssl,
        timeout=timeout,
        scan_id=scan_id,
        custom_http_get_fn=http_get_fn,
    )

    if not fetcher.origin_authorized:
        _emit_diag({
            "origin": norm_origin,
            "outcome": "authorization_blocked",
            "transport": fetcher.transport_mode,
            "probes_attempted": 0,
            "http_responses_received": 0,
            "network_errors_count": 0,
            "parse_failures_count": 0,
            "error_categories": ["egress_policy_denial"],
            "error_reasons": [fetcher.auth_block_reason or "target_policy_rejected"],
            "egress_controller_active": fetcher.egress_controller_active,
        })
        return None

    queue: List[str] = []
    seen: Set[str] = set()

    def _enqueue(u: str) -> None:
        cu = (u or "").strip()
        if not cu or cu in seen or not _same_origin(cu, norm_origin):
            return
        seen.add(cu)
        queue.append(cu)

    for cu in candidate_urls or ():
        s = str(cu or "").strip()
        if s and any(tok in s.lower() for tok in ("swagger", "openapi", "api-docs", "apidocs")):
            _enqueue(s)
    for rel_path in WELL_KNOWN_OPENAPI_PATHS:
        _enqueue(f"{norm_origin}{rel_path}")

    max_probes = 16
    probes = 0
    if fetcher.transport_mode == "isolated_lab_docker" and queue:
        fetcher.prefetch(queue[:max_probes])

    http_responses = 0
    network_errors = 0
    parse_failures = 0
    isolation_blocked = False
    err_categories: Set[str] = set()
    err_reasons: List[str] = []

    while queue and probes < max_probes:
        probe_url = queue.pop(0)
        probes += 1
        fres = fetcher.fetch(probe_url)
        if not fres.ok or fres.status_code is None:
            network_errors += 1
            if fres.error_category:
                err_categories.add(fres.error_category)
            if fres.error_reason and len(err_reasons) < 5 and fres.error_reason not in err_reasons:
                err_reasons.append(fres.error_reason)
            if fres.error_category == "egress_policy_denial" or fres.transport == "blocked":
                isolation_blocked = True
                break
            continue

        http_responses += 1
        status_code, hdrs, body = int(fres.status_code), dict(fres.headers or {}), str(fres.body or "")

        if status_code in (301, 302, 303, 307, 308):
            loc = hdrs.get("location") or ""
            if loc:
                next_u = urljoin(probe_url, loc.strip())
                if _same_origin(next_u, norm_origin):
                    _enqueue(next_u)
            continue

        if status_code != 200 or not body:
            continue

        ct = hdrs.get("content-type", "")
        doc = _parse_openapi_payload(body, content_type=ct)
        if doc is not None:
            full_paths, ops_count = _collect_openapi_full_paths(doc, norm_origin)
            out_file = output_path
            if out_file:
                os.makedirs(os.path.dirname(os.path.abspath(out_file)), exist_ok=True)
                with open(out_file, "w", encoding="utf-8", newline="\n") as fh:
                    json.dump(doc, fh, ensure_ascii=False, indent=2)
            _emit_diag({
                "origin": norm_origin,
                "outcome": "spec_discovered",
                "source_url": probe_url,
                "transport": fres.transport or fetcher.transport_mode,
                "probes_attempted": probes,
                "http_responses_received": http_responses,
                "network_errors_count": network_errors,
                "parse_failures_count": parse_failures,
                "error_categories": sorted(err_categories),
                "error_reasons": err_reasons,
                "egress_controller_active": fetcher.egress_controller_active,
            })
            return {
                "spec_path": out_file,
                "source_url": probe_url,
                "openapi_version": str(doc.get("openapi") or doc.get("swagger") or ""),
                "paths_count": len(doc.get("paths") or {}),
                "operations_count": ops_count,
                "swagger_paths": sorted(full_paths),
            }

        if "html" in ct.lower() or "<html" in body[:400].lower():
            for ref_url in _extract_swagger_ui_referenced_urls(body, probe_url, norm_origin):
                if ref_url not in seen:
                    seen.add(ref_url)
                    queue.insert(0, ref_url)
        elif _looks_like_unparsed_spec_candidate(probe_url, ct, body):
            parse_failures += 1

    if isolation_blocked:
        outcome = "isolation_blocked"
    elif parse_failures > 0:
        outcome = "parse_failed"
    elif http_responses == 0 and network_errors > 0:
        outcome = "unreachable"
    else:
        outcome = "not_found"

    _emit_diag({
        "origin": norm_origin,
        "outcome": outcome,
        "transport": fetcher.transport_mode,
        "probes_attempted": probes,
        "http_responses_received": http_responses,
        "network_errors_count": network_errors,
        "parse_failures_count": parse_failures,
        "error_categories": sorted(err_categories),
        "error_reasons": err_reasons,
        "egress_controller_active": fetcher.egress_controller_active,
    })
    return None


def _is_sensitive_param_name(name: str) -> bool:
    return bool(name and SENSITIVE_PARAM_NAME_RE.search(str(name)))


def _canonical_swagger_path_match(url_path: str, swagger_paths: Set[str]) -> bool:
    if not swagger_paths:
        return False
    norm_p = "/" + (url_path or "/").lstrip("/")
    if norm_p in swagger_paths:
        return True
    for sp in swagger_paths:
        if "{" not in sp:
            continue
        segs = []
        for part in sp.split("/"):
            if part.startswith("{") and part.endswith("}"):
                segs.append(r"[^/]+")
            else:
                segs.append(re.escape(part))
        seg_pat = "^" + "/".join(segs) + "$"
        if re.match(seg_pat, norm_p):
            return True
    return False


def _connect_sqlite_readonly(db_path: str) -> sqlite3.Connection:
    try:
        uri = f"file:{db_path}?mode=ro"
        return sqlite3.connect(uri, uri=True, timeout=5.0)
    except Exception:
        return sqlite3.connect(db_path, timeout=5.0)


def extract_original_wapiti_inputs(
    sess_sub_dir: str,
    target_origin: str,
    authorized_scopes: Sequence[str] = (),
    allow_loopback_for_tests: bool = False,
    target_domain: str = "",
    session_dir: Optional[str] = None,
    exec_ctx: Optional[Dict[str, Any]] = None,
    swagger_paths: Optional[Iterable[str]] = None,
    verify_lab_network: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Extract strictly original discovered application requests (`evil == 0` and not in
    `payloads.evil_path_id`) from Wapiti's SQLite session DB(s) before cleanup.
    NEVER calls `pickle.loads` and redacts sensitive parameter values prior to return.
    """
    stats: Dict[str, Any] = {
        "db_files_inspected": 0,
        "total_paths_in_db": 0,
        "evil_attack_paths_excluded": 0,
        "original_requests_extracted": 0,
        "unique_urls_count": 0,
        "parameterized_requests_count": 0,
        "forms_discovered_count": 0,
        "body_requests_count": 0,
        "api_json_requests_count": 0,
        "methods_breakdown": {},
        "param_types_breakdown": {},
        "duplicate_records_skipped": 0,
        "incomplete_records_skipped": 0,
        "out_of_scope_skipped": 0,
        "sensitive_values_redacted": 0,
        "static_assets_skipped": 0,
    }

    if not sess_sub_dir or not os.path.isdir(sess_sub_dir):
        return [], stats

    db_files = sorted(glob.glob(os.path.join(sess_sub_dir, "*.db")))
    if not db_files:
        return [], stats

    orig_sp = urlsplit((target_origin or "").strip())
    orig_host = (orig_sp.hostname or "").lower().rstrip(".")
    scopes = [str(s).strip() for s in authorized_scopes if str(s).strip()] or ([orig_host] if orig_host else [])
    eff_target_domain = target_domain or orig_host
    swagger_path_set = {"/" + str(p).lstrip("/") for p in (swagger_paths or ()) if str(p).strip()}

    extracted: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str, str]] = set()
    unique_urls: Set[str] = set()

    for db_path in db_files:
        stats["db_files_inspected"] += 1
        conn = _connect_sqlite_readonly(db_path)
        try:
            cur = conn.cursor()
            tables = {
                str(r[0])
                for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "paths" not in tables:
                continue

            evil_payload_path_ids: Set[int] = set()
            if "payloads" in tables:
                try:
                    for row in cur.execute("SELECT DISTINCT evil_path_id FROM payloads WHERE evil_path_id IS NOT NULL"):
                        evil_payload_path_ids.add(int(row[0]))
                except Exception:
                    pass

            has_params = "params" in tables
            has_responses = "responses" in tables
            path_cols = {str(r[1]) for r in cur.execute("PRAGMA table_info(paths)").fetchall()}
            has_resp_fk = has_responses and ("response_id" in path_cols)

            if has_resp_fk:
                query = (
                    "SELECT p.path_id, p.path, p.method, p.enctype, p.depth, p.referer, p.evil, r.status_code "
                    "FROM paths p LEFT JOIN responses r ON p.response_id = r.response_id "
                    "ORDER BY p.path_id ASC"
                )
            else:
                query = (
                    "SELECT path_id, path, method, enctype, depth, referer, evil, NULL "
                    "FROM paths ORDER BY path_id ASC"
                )

            path_rows = cur.execute(query).fetchall()
            params_by_path: Dict[int, List[Tuple[str, str, str, str]]] = {}
            if has_params:
                for p_row in cur.execute(
                    "SELECT path_id, type, name, value1, meta FROM params ORDER BY path_id ASC, position ASC, param_id ASC"
                ).fetchall():
                    pid = int(p_row[0])
                    params_by_path.setdefault(pid, []).append((
                        str(p_row[1] or "").upper(),
                        str(p_row[2] or ""),
                        "" if p_row[3] is None else str(p_row[3]),
                        "" if p_row[4] is None else str(p_row[4]),
                    ))

            for row in path_rows:
                stats["total_paths_in_db"] += 1
                pid = int(row[0])
                raw_url = str(row[1] or "").strip()
                method = str(row[2] or "GET").strip().upper()
                enctype = str(row[3] or "").strip()
                depth = int(row[4] or 0)
                evil_flag = bool(row[6])
                status_code = int(row[7]) if row[7] is not None else None

                if evil_flag or (pid in evil_payload_path_ids):
                    stats["evil_attack_paths_excluded"] += 1
                    continue

                if not raw_url or "://" not in raw_url:
                    stats["incomplete_records_skipped"] += 1
                    continue

                try:
                    parsed = urlsplit(raw_url)
                    parsed_host = (parsed.hostname or "").lower().rstrip(".")
                    parsed_port = parsed.port
                except Exception:
                    stats["incomplete_records_skipped"] += 1
                    continue

                scheme = (parsed.scheme or "").lower()
                if scheme not in ("http", "https") or not parsed_host:
                    stats["incomplete_records_skipped"] += 1
                    continue

                ok_auth, _ = is_host_authorized_for_session_assets(
                    parsed_host,
                    target_domain=eff_target_domain,
                    authorized_scopes=scopes,
                    session_dir=session_dir,
                    exec_ctx=exec_ctx,
                    allow_loopback_for_tests=allow_loopback_for_tests,
                    verify_lab_network=verify_lab_network,
                    ssrf_check_fn=is_safe_host_or_ip,
                )
                if not ok_auth or (orig_host and not _same_origin(raw_url, target_origin)):
                    stats["out_of_scope_skipped"] += 1
                    continue

                row_params = params_by_path.get(pid, [])
                get_pairs: List[Tuple[str, str]] = []
                post_pairs: List[Tuple[str, str]] = []
                file_params: List[str] = []
                raw_body: Optional[str] = None
                param_names_set: List[str] = []

                existing_qs = parse_qsl(parsed.query, keep_blank_values=True)
                redacted_existing_qs: List[Tuple[str, str]] = []
                for qk, qv in existing_qs:
                    if _is_sensitive_param_name(qk) and qv:
                        redacted_existing_qs.append((qk, REDACTED_SENSITIVE_VALUE))
                        stats["sensitive_values_redacted"] += 1
                    else:
                        redacted_existing_qs.append((qk, qv))
                    if qk and qk not in param_names_set:
                        param_names_set.append(qk)

                for p_type, p_name, p_val, _p_meta in row_params:
                    stats["param_types_breakdown"][p_type or "UNKNOWN"] = (
                        stats["param_types_breakdown"].get(p_type or "UNKNOWN", 0) + 1
                    )
                    if p_type == "GET":
                        val = p_val
                        if _is_sensitive_param_name(p_name) and val:
                            val = REDACTED_SENSITIVE_VALUE
                            stats["sensitive_values_redacted"] += 1
                        get_pairs.append((p_name, val))
                        if p_name and p_name not in param_names_set:
                            param_names_set.append(p_name)
                    elif p_type == "FILE":
                        if p_name:
                            file_params.append(p_name)
                            if p_name not in param_names_set:
                                param_names_set.append(p_name)
                    elif p_type in ("POST", "PUT", "PATCH", "DELETE"):
                        if p_name == "__RAW__":
                            raw_body = p_val
                        else:
                            val = p_val
                            if _is_sensitive_param_name(p_name) and val:
                                val = REDACTED_SENSITIVE_VALUE
                                stats["sensitive_values_redacted"] += 1
                            post_pairs.append((p_name, val))
                            if p_name and p_name not in param_names_set:
                                param_names_set.append(p_name)

                # Redact sensitive keys inside raw JSON body when present
                if raw_body is not None and raw_body.strip().startswith(("{", "[")):
                    try:
                        parsed_json_body = json.loads(raw_body)
                        def _redact_json_obj(obj: Any) -> Any:
                            if isinstance(obj, dict):
                                out_d = {}
                                for jk, jv in obj.items():
                                    if _is_sensitive_param_name(str(jk)) and jv not in ("", None):
                                        out_d[jk] = REDACTED_SENSITIVE_VALUE
                                        stats["sensitive_values_redacted"] += 1
                                    else:
                                        out_d[jk] = _redact_json_obj(jv)
                                return out_d
                            if isinstance(obj, list):
                                return [_redact_json_obj(x) for x in obj]
                            return obj
                        raw_body = json.dumps(_redact_json_obj(parsed_json_body), ensure_ascii=False)
                    except Exception:
                        pass

                final_qs_pairs = list(redacted_existing_qs)
                existing_q_names = {k for k, _ in final_qs_pairs}
                for gk, gv in get_pairs:
                    if gk and gk not in existing_q_names:
                        final_qs_pairs.append((gk, gv))
                        existing_q_names.add(gk)

                final_query = urlencode(final_qs_pairs, doseq=True) if final_qs_pairs else ""
                port_eff = parsed_port
                host_fmt = f"[{parsed_host}]" if ":" in parsed_host else parsed_host
                if port_eff and not ((scheme == "http" and port_eff == 80) or (scheme == "https" and port_eff == 443)):
                    netloc_norm = f"{host_fmt}:{port_eff}"
                else:
                    netloc_norm = host_fmt
                norm_path = parsed.path or "/"
                norm_url = urlunsplit((scheme, netloc_norm, norm_path, final_query, ""))

                has_request_body = bool(raw_body or post_pairs or file_params)
                if is_static_asset_url(norm_url, method=method, has_body=has_request_body):
                    stats["static_assets_skipped"] += 1
                    continue

                body_str = ""
                hdrs: Dict[str, str] = {}
                if raw_body is not None:
                    body_str = raw_body
                    hdrs["Content-Type"] = enctype or "application/json"
                elif post_pairs:
                    body_str = urlencode(post_pairs, doseq=True)
                    hdrs["Content-Type"] = enctype or "application/x-www-form-urlencoded"
                elif enctype and method in ("POST", "PUT", "PATCH"):
                    hdrs["Content-Type"] = enctype

                dedup_key = (method, norm_url, body_str)
                if dedup_key in seen_keys:
                    stats["duplicate_records_skipped"] += 1
                    continue
                seen_keys.add(dedup_key)

                is_swagger = _canonical_swagger_path_match(norm_path, swagger_path_set)
                disc_source = "wapiti_swagger" if is_swagger else "wapiti_crawl"
                is_form = bool(post_pairs or file_params or ("form" in enctype.lower()))
                has_query = bool(final_query)
                has_body = bool(body_str.strip())
                is_json_api = bool("json" in enctype.lower() or (raw_body or "").strip().startswith(("{", "[")))
                if is_swagger:
                    input_kind = "swagger_operation"
                elif is_json_api:
                    input_kind = "json_body"
                elif is_form:
                    input_kind = "html_form"
                elif has_query:
                    input_kind = "query_url"
                elif has_body:
                    input_kind = "body_request"
                elif method != "GET":
                    input_kind = "api_route"
                else:
                    input_kind = "page"

                rec = {
                    "url": norm_url,
                    "method": method,
                    "origin": target_origin.rstrip("/"),
                    "path": norm_path,
                    "headers": hdrs,
                    "body": body_str,
                    "enctype": enctype,
                    "depth": depth,
                    "status_code": status_code,
                    "has_query_params": has_query,
                    "has_body": has_body,
                    "has_form": is_form,
                    "has_file_upload": bool(file_params),
                    "param_names": param_names_set,
                    "discovery_source": disc_source,
                    "input_kind": input_kind,
                    "classification": "Confirmed",
                    "confidence": 0.9 if is_swagger else 0.85,
                    "evil": False,
                }
                extracted.append(rec)
                unique_urls.add(norm_url)
                stats["original_requests_extracted"] += 1
                stats["methods_breakdown"][method] = stats["methods_breakdown"].get(method, 0) + 1
                if has_query or has_body or param_names_set:
                    stats["parameterized_requests_count"] += 1
                if is_form:
                    stats["forms_discovered_count"] += 1
                if has_body:
                    stats["body_requests_count"] += 1
                if is_json_api:
                    stats["api_json_requests_count"] += 1
        finally:
            conn.close()

    stats["unique_urls_count"] = len(unique_urls)
    return extracted, stats


# ---------------------------------------------------------------------------
# OpenAPI 2.0 / 3.x Spec -> Unified DAST Input Inventory Extractor (Task 3.1)
# ---------------------------------------------------------------------------

_OPENAPI_DAST_METHODS: Tuple[str, ...] = ("get", "post", "put", "patch", "delete")
_SKIP_OPENAPI_HEADERS: frozenset[str] = frozenset({
    "host", "content-length", "connection", "accept-encoding", "user-agent",
    "authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token",
    "x-csrf-token", "private-token",
})


def _resolve_json_ref(
    node: Any,
    spec_doc: Dict[str, Any],
    visited: Optional[Set[str]] = None,
    depth: int = 0,
) -> Any:
    """Resolve local JSON Pointer `$ref` (`#/...`) safely with cycle & depth guards."""
    if not isinstance(node, dict) or "$ref" not in node or depth >= 6:
        return node
    ref = str(node.get("$ref") or "").strip()
    if not ref.startswith("#/"):
        return node
    seen = set(visited or ())
    if ref in seen:
        return {}
    seen.add(ref)
    cur: Any = spec_doc
    for seg in ref[2:].split("/"):
        seg_dec = seg.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and seg_dec in cur:
            cur = cur[seg_dec]
        elif isinstance(cur, list):
            try:
                cur = cur[int(seg_dec)]
            except Exception:
                return {}
        else:
            return {}
    if isinstance(cur, dict) and "$ref" in cur:
        return _resolve_json_ref(cur, spec_doc, visited=seen, depth=depth + 1)
    return cur


def _sample_value_for_schema(
    schema: Any,
    param_name: str,
    spec_doc: Dict[str, Any],
    origin: str = "",
    depth: int = 0,
    visited: Optional[Set[str]] = None,
) -> Any:
    """Generate a benign, realistic, type-matched sample value for OpenAPI 2.0/3.x schemas."""
    if depth >= 5:
        return "test"
    if _is_sensitive_param_name(param_name):
        return REDACTED_SENSITIVE_VALUE
    sch = _resolve_json_ref(schema, spec_doc, visited=visited, depth=depth) if isinstance(schema, dict) else {}
    if not isinstance(sch, dict):
        return "test"

    # Prefer non-empty explicit example / default / enum when safe
    for k in ("example", "default"):
        if k in sch and sch[k] is not None:
            return sch[k]
    enum_vals = sch.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        return enum_vals[0]

    # Combine allOf / oneOf / anyOf conservatively
    for comb_key in ("oneOf", "anyOf"):
        branches = sch.get(comb_key)
        if isinstance(branches, list) and branches:
            return _sample_value_for_schema(branches[0], param_name, spec_doc, origin=origin, depth=depth + 1, visited=visited)
    if isinstance(sch.get("allOf"), list) and sch["allOf"]:
        merged_obj: Dict[str, Any] = {}
        for sub in sch["allOf"]:
            sub_r = _resolve_json_ref(sub, spec_doc, visited=visited, depth=depth + 1)
            if isinstance(sub_r, dict) and isinstance(sub_r.get("properties"), dict):
                for pk, pv in sub_r["properties"].items():
                    merged_obj[str(pk)] = _sample_value_for_schema(pv, str(pk), spec_doc, origin=origin, depth=depth + 1, visited=visited)
        if merged_obj:
            return merged_obj
        return _sample_value_for_schema(sch["allOf"][0], param_name, spec_doc, origin=origin, depth=depth + 1, visited=visited)

    s_type = str(sch.get("type") or "").strip().lower()
    if isinstance(sch.get("type"), list):
        non_null = [str(t).strip().lower() for t in sch["type"] if str(t).strip().lower() != "null"]
        s_type = non_null[0] if non_null else "string"
    if not s_type and isinstance(sch.get("properties"), dict):
        s_type = "object"
    s_fmt = str(sch.get("format") or "").strip().lower()
    low_name = (param_name or "").strip().lower()

    if s_type == "integer":
        return 1
    if s_type == "number":
        return 1.5
    if s_type == "boolean":
        return True
    if s_type == "array":
        items = sch.get("items") or {"type": "string"}
        return [_sample_value_for_schema(items, param_name, spec_doc, origin=origin, depth=depth + 1, visited=visited)]
    if s_type == "object":
        props = sch.get("properties")
        if isinstance(props, dict) and props:
            out_obj: Dict[str, Any] = {}
            for pk, pv in props.items():
                out_obj[str(pk)] = _sample_value_for_schema(pv, str(pk), spec_doc, origin=origin, depth=depth + 1, visited=visited)
            return out_obj
        return {"id": 1}

    # String (or untyped fallback)
    if s_fmt == "email" or "email" in low_name:
        return "test@example.invalid"
    if s_fmt == "uuid" or low_name.endswith("uuid"):
        return "00000000-0000-4000-8000-000000000001"
    if s_fmt == "date":
        return "2026-01-01"
    if s_fmt in ("date-time", "datetime"):
        return "2026-01-01T00:00:00Z"
    if s_fmt in ("uri", "url"):
        return origin or "https://example.invalid/"
    if low_name == "id" or low_name.endswith("_id") or low_name.endswith("id"):
        return "1"
    return "test"


def _stringify_scalar(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (dict, list)):
        return json.dumps(val, ensure_ascii=False)
    return str(val)


def extract_dast_inputs_from_openapi_spec(
    spec_doc: Dict[str, Any],
    origin: str,
    authorized_scopes: Sequence[str] = (),
    allow_loopback_for_tests: bool = False,
    target_domain: str = "",
    session_dir: Optional[str] = None,
    exec_ctx: Optional[Dict[str, Any]] = None,
    verify_lab_network: bool = True,
    allow_mutating_methods: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Convert an OpenAPI 2.0 (Swagger) or 3.x document into strictly in-scope DAST
    input records (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`, `query`, `path`, `header`,
    and JSON/form `requestBody`).

    Enforces SSRF + Scope Guard strictly against `origin` and drops any
    out-of-scope `servers[]` entries. Sensitive parameters/headers are redacted.
    """
    stats: Dict[str, Any] = {
        "openapi_version": "",
        "operations_inspected": 0,
        "records_extracted": 0,
        "parameterized_records": 0,
        "body_records": 0,
        "json_body_records": 0,
        "form_body_records": 0,
        "methods_breakdown": {},
        "out_of_scope_servers_skipped": 0,
        "mutating_methods_skipped": 0,
        "sensitive_values_redacted": 0,
        "duplicates_skipped": 0,
    }
    if not isinstance(spec_doc, dict):
        return [], stats
    paths_obj = spec_doc.get("paths")
    if not isinstance(paths_obj, dict) or not paths_obj:
        return [], stats
    norm_origin = (origin or "").strip().rstrip("/")
    if not norm_origin:
        return [], stats

    try:
        sp_orig = urlsplit(norm_origin)
        orig_scheme = (sp_orig.scheme or "http").lower()
        orig_host = (sp_orig.hostname or "").lower().rstrip(".")
        orig_port = sp_orig.port
    except Exception:
        return [], stats
    if orig_scheme not in ("http", "https") or not orig_host:
        return [], stats

    scopes = [str(s).strip() for s in authorized_scopes if str(s).strip()] or [orig_host]
    eff_target_domain = target_domain or orig_host
    ok_auth, _ = is_host_authorized_for_session_assets(
        orig_host,
        target_domain=eff_target_domain,
        authorized_scopes=scopes,
        session_dir=session_dir,
        exec_ctx=exec_ctx,
        allow_loopback_for_tests=allow_loopback_for_tests,
        verify_lab_network=verify_lab_network,
        ssrf_check_fn=is_safe_host_or_ip,
    )
    if not ok_auth:
        return [], stats

    stats["openapi_version"] = str(spec_doc.get("openapi") or spec_doc.get("swagger") or "")
    host_fmt = f"[{orig_host}]" if ":" in orig_host else orig_host
    if orig_port and not ((orig_scheme == "http" and orig_port == 80) or (orig_scheme == "https" and orig_port == 443)):
        netloc_norm = f"{host_fmt}:{orig_port}"
    else:
        netloc_norm = host_fmt
    canon_origin = f"{orig_scheme}://{netloc_norm}"

    # Determine strictly same-origin base path prefixes
    base_prefixes: List[str] = []
    raw_base_path = str(spec_doc.get("basePath") or "").strip()
    if raw_base_path.startswith("/"):
        bp_clean = raw_base_path.rstrip("/")
        if bp_clean not in base_prefixes:
            base_prefixes.append(bp_clean)

    servers = spec_doc.get("servers")
    if isinstance(servers, list):
        for srv in servers:
            if not isinstance(srv, dict):
                continue
            surl = str(srv.get("url") or "").strip()
            if not surl:
                continue
            if surl.startswith("/"):
                sp_clean = surl.rstrip("/")
                if sp_clean not in base_prefixes:
                    base_prefixes.append(sp_clean)
            elif "://" in surl:
                if _same_origin(surl, canon_origin):
                    sp_clean = urlsplit(surl).path.rstrip("/")
                    if sp_clean not in base_prefixes:
                        base_prefixes.append(sp_clean)
                else:
                    stats["out_of_scope_servers_skipped"] += 1
            # ignore template/non-same-origin servers
    if not base_prefixes:
        base_prefixes = [""]

    mutating_set = {"PUT", "PATCH", "DELETE"}
    records: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str, str]] = set()

    for raw_path, raw_path_item in paths_obj.items():
        path_item = _resolve_json_ref(raw_path_item, spec_doc)
        if not isinstance(path_item, dict):
            continue
        path_level_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
        p_norm = "/" + str(raw_path or "").lstrip("/")

        for m_low in _OPENAPI_DAST_METHODS:
            op_raw = path_item.get(m_low)
            if not isinstance(op_raw, dict):
                continue
            op = _resolve_json_ref(op_raw, spec_doc)
            if not isinstance(op, dict):
                continue
            method = m_low.upper()
            stats["operations_inspected"] += 1
            if (not allow_mutating_methods) and method in mutating_set:
                stats["mutating_methods_skipped"] += 1
                continue

            # Merge path-level and operation-level parameters; operation overrides same (name, in)
            merged_params: Dict[Tuple[str, str], Dict[str, Any]] = {}
            for p_list in (path_level_params, op.get("parameters") if isinstance(op.get("parameters"), list) else []):
                for p_raw in p_list:
                    p_obj = _resolve_json_ref(p_raw, spec_doc)
                    if not isinstance(p_obj, dict):
                        continue
                    pname = str(p_obj.get("name") or "").strip()
                    p_in = str(p_obj.get("in") or "").strip().lower()
                    if pname and p_in:
                        merged_params[(pname, p_in)] = p_obj

            path_subs: Dict[str, str] = {}
            query_pairs: List[Tuple[str, str]] = []
            headers_out: Dict[str, str] = {}
            form_pairs: List[Tuple[str, str]] = []
            body_str = ""
            enctype = ""
            param_names: List[str] = []

            for (pname, p_in), p_obj in merged_params.items():
                if pname not in param_names:
                    param_names.append(pname)
                p_schema = p_obj.get("schema") if isinstance(p_obj.get("schema"), dict) else p_obj
                if p_in == "path":
                    val = _sample_value_for_schema(p_schema, pname, spec_doc, origin=canon_origin)
                    if val == REDACTED_SENSITIVE_VALUE:
                        stats["sensitive_values_redacted"] += 1
                        val = "1"
                    path_subs[pname] = _stringify_scalar(val)
                elif p_in == "query":
                    val = _sample_value_for_schema(p_schema, pname, spec_doc, origin=canon_origin)
                    if val == REDACTED_SENSITIVE_VALUE:
                        stats["sensitive_values_redacted"] += 1
                    query_pairs.append((pname, _stringify_scalar(val)))
                elif p_in == "header":
                    if pname.lower() in _SKIP_OPENAPI_HEADERS or _is_sensitive_param_name(pname):
                        if _is_sensitive_param_name(pname):
                            stats["sensitive_values_redacted"] += 1
                        continue
                    val = _sample_value_for_schema(p_schema, pname, spec_doc, origin=canon_origin)
                    headers_out[pname] = _stringify_scalar(val)
                elif p_in == "body":
                    # OpenAPI 2.0 body parameter
                    b_val = _sample_value_for_schema(p_schema, pname, spec_doc, origin=canon_origin)
                    body_str = json.dumps(b_val, ensure_ascii=False)
                    enctype = "application/json"
                    headers_out.setdefault("Content-Type", enctype)
                elif p_in == "formdata":
                    # OpenAPI 2.0 formData parameter
                    val = _sample_value_for_schema(p_schema, pname, spec_doc, origin=canon_origin)
                    if val == REDACTED_SENSITIVE_VALUE:
                        stats["sensitive_values_redacted"] += 1
                    form_pairs.append((pname, _stringify_scalar(val)))

            # OpenAPI 3.x requestBody
            req_body_raw = op.get("requestBody")
            if not body_str and isinstance(req_body_raw, dict):
                req_body = _resolve_json_ref(req_body_raw, spec_doc)
                content = req_body.get("content") if isinstance(req_body, dict) and isinstance(req_body.get("content"), dict) else {}
                if content:
                    json_ct = next((k for k in content.keys() if "json" in str(k).lower()), None)
                    form_ct = next((k for k in content.keys() if "x-www-form-urlencoded" in str(k).lower()), None)
                    mp_ct = next((k for k in content.keys() if "multipart/form-data" in str(k).lower()), None)
                    if json_ct:
                        media = content.get(json_ct) if isinstance(content.get(json_ct), dict) else {}
                        if "example" in media and media["example"] is not None:
                            raw_ex = media["example"]
                            if isinstance(raw_ex, dict):
                                sanitized_ex = {}
                                for ek, ev in raw_ex.items():
                                    if _is_sensitive_param_name(str(ek)) and ev not in ("", None):
                                        sanitized_ex[str(ek)] = REDACTED_SENSITIVE_VALUE
                                        stats["sensitive_values_redacted"] += 1
                                    else:
                                        sanitized_ex[str(ek)] = ev
                                    if str(ek) not in param_names:
                                        param_names.append(str(ek))
                                body_str = json.dumps(sanitized_ex, ensure_ascii=False)
                            else:
                                body_str = _stringify_scalar(raw_ex)
                        else:
                            m_schema = media.get("schema") or {"type": "object"}
                            m_val = _sample_value_for_schema(m_schema, "body", spec_doc, origin=canon_origin)
                            if isinstance(m_val, dict):
                                for mk in m_val.keys():
                                    if str(mk) not in param_names:
                                        param_names.append(str(mk))
                            body_str = json.dumps(m_val, ensure_ascii=False)
                        enctype = "application/json"
                        headers_out.setdefault("Content-Type", enctype)
                    elif form_ct or mp_ct:
                        chosen_ct = form_ct or mp_ct
                        media = content.get(chosen_ct) if isinstance(content.get(chosen_ct), dict) else {}
                        m_schema = _resolve_json_ref(media.get("schema") or {}, spec_doc)
                        props = m_schema.get("properties") if isinstance(m_schema, dict) and isinstance(m_schema.get("properties"), dict) else {}
                        for pk, pv in props.items():
                            if str(pk) not in param_names:
                                param_names.append(str(pk))
                            val = _sample_value_for_schema(pv, str(pk), spec_doc, origin=canon_origin)
                            if val == REDACTED_SENSITIVE_VALUE:
                                stats["sensitive_values_redacted"] += 1
                            form_pairs.append((str(pk), _stringify_scalar(val)))
                        enctype = "application/x-www-form-urlencoded" if form_ct else "multipart/form-data"

            if not body_str and form_pairs:
                body_str = urlencode(form_pairs, doseq=True)
                enctype = enctype or "application/x-www-form-urlencoded"
                headers_out.setdefault("Content-Type", enctype)

            expanded_path = p_norm
            for pk, pv in path_subs.items():
                expanded_path = expanded_path.replace("{" + pk + "}", pv)
            # Replace any remaining undeclared `{param}` placeholders safely
            expanded_path = re.sub(r"\{[^/}]+\}", "1", expanded_path)

            final_query = urlencode(query_pairs, doseq=True) if query_pairs else ""
            has_query = bool(final_query)
            has_body = bool(body_str.strip())
            has_form = bool(form_pairs)
            if is_static_asset_url(f"{canon_origin}{expanded_path}", method=method, has_body=has_body):
                continue

            for pref in base_prefixes:
                joined_path = (pref.rstrip("/") + expanded_path) if pref else expanded_path
                norm_url = urlunsplit((orig_scheme, netloc_norm, joined_path, final_query, ""))
                dk = (method, norm_url, body_str)
                if dk in seen_keys:
                    stats["duplicates_skipped"] += 1
                    continue
                seen_keys.add(dk)

                rec = {
                    "url": norm_url,
                    "method": method,
                    "origin": canon_origin,
                    "path": joined_path,
                    "headers": dict(headers_out),
                    "body": body_str,
                    "enctype": enctype,
                    "depth": 0,
                    "status_code": None,
                    "has_query_params": has_query,
                    "has_body": has_body,
                    "has_form": has_form,
                    "has_file_upload": False,
                    "param_names": list(param_names),
                    "discovery_source": "openapi_spec",
                    "input_kind": "openapi_operation",
                    "classification": "Confirmed",
                    "confidence": 0.95,
                    "evil": False,
                }
                records.append(rec)
                stats["records_extracted"] += 1
                stats["methods_breakdown"][method] = stats["methods_breakdown"].get(method, 0) + 1
                if has_query or has_body or param_names:
                    stats["parameterized_records"] += 1
                if has_body:
                    stats["body_records"] += 1
                    if "json" in enctype.lower():
                        stats["json_body_records"] += 1
                    elif has_form:
                        stats["form_body_records"] += 1

    return records, stats


# ---------------------------------------------------------------------------
# Axis 3A: Safe In-Scope SPA / JS Bundle Endpoint & Parameter Analyzer
# ---------------------------------------------------------------------------

_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_SPA_BUNDLE_PRIORITY_HINTS: Tuple[Tuple[str, int], ...] = (
    ("main", 0),
    ("app", 1),
    ("bundle", 2),
    ("index", 3),
    ("chunk", 4),
    ("runtime", 5),
    ("vendor", 8),
    ("polyfill", 9),
)
_JS_HTTP_CALL_RE = re.compile(
    r"""(?:\.(?:get|post|put|patch|delete)\s*(?:<[^>]{0,60}>)?\s*\(\s*[`'"]([^`'"]{2,180})[`'"]"""
    r"""|\bfetch\s*\(\s*[`'"]([^`'"]{2,180})[`'"])""",
    re.IGNORECASE,
)
_JS_HTTP_METHOD_PREFIX_RE = re.compile(
    r"""\.(get|post|put|patch|delete)\s*(?:<[^>]{0,60}>)?\s*\(\s*[`'"]([^`'"]{2,180})[`'"](?:\s*,\s*\{([^}]{0,260})\})?""",
    re.IGNORECASE,
)
_JS_API_PATH_LIT_RE = re.compile(
    r"""[`'"](/(?:api|rest|b2b|graphql|v[0-9]+|auth|oauth|admin|ftp|encryptionkeys|metrics|profile|redirect|file-server|assets/public)(?:[/?][A-Za-z0-9._\-~:/?#\[\]@!$&'()*+,;=%${}]{0,120})?)[`'"]""",
    re.IGNORECASE,
)
_JS_TEMPLATE_API_PATH_RE = re.compile(
    r"""\$\{[^}]{1,40}\}(/(?:api|rest|b2b|graphql|v[0-9]+|auth|oauth|admin|ftp|encryptionkeys|metrics|profile|redirect|file-server)[A-Za-z0-9._\-~:/?#\[\]@!$&'()*+,;=%${}]{0,120})""",
    re.IGNORECASE,
)
_JS_NG_ROUTE_RE = re.compile(
    r"""\bpath\s*:\s*["']([A-Za-z0-9][A-Za-z0-9_\-/:]{0,60})["']"""
)
_JS_HASH_ROUTE_RE = re.compile(r"""#/([A-Za-z0-9][A-Za-z0-9_\-/]{0,60})""")
_JS_OBJ_KEY_RE = re.compile(r"""(?:^|[,{\s])["']?([A-Za-z_][A-Za-z0-9_]{1,32})["']?\s*:""")
_JS_HTTP_PARAMS_SET_RE = re.compile(r"""\.set\s*\(\s*["']([A-Za-z_][A-Za-z0-9_\-]{0,32})["']""")
_SAFE_JS_PATH_CHARS_RE = re.compile(r"""^/[A-Za-z0-9._\-~/%{}:]+$""")


def _rank_js_bundle_url(url: str) -> Tuple[int, str]:
    name = os.path.basename(urlsplit(url).path or "").lower()
    for hint, score in _SPA_BUNDLE_PRIORITY_HINTS:
        if hint in name:
            return (score, url)
    return (6, url)


def _clean_js_endpoint_path(raw_path: str) -> Tuple[Optional[str], List[str]]:
    """
    Normalize a raw JS-extracted path or template literal into `(clean_path, query_keys)`.
    Rejects fragments containing JS syntax noise, whitespace, or static assets.
    """
    s = (raw_path or "").strip()
    if not s:
        return None, []
    if s.startswith(("http://", "https://", "//")):
        return None, []
    if s.startswith("${"):
        idx = s.find("/")
        if idx < 0:
            return None, []
        s = s[idx:]
    if not s.startswith("/"):
        return None, []
    # Drop trailing fragment and split query BEFORE checking for `://` in path
    s = s.split("#", 1)[0]
    query_part = ""
    if "?" in s:
        s, query_part = s.split("?", 1)
    if "://" in s:
        return None, []
    # Replace `${expr}` path interpolations with benign id placeholder
    s = re.sub(r"\$\{[^}]{0,60}\}", "1", s)
    # Remove trailing slash noise except root
    s = re.sub(r"/{2,}", "/", s)
    if len(s) > 1:
        s = s.rstrip("/")
    if not s or s == "/" or not _SAFE_JS_PATH_CHARS_RE.match(s):
        return None, []
    # Reject obvious non-route placeholders or wildcards
    if any(tok in s for tok in ("/*", "{{", "}}", "<", ">", "\\")):
        return None, []
    # Normalize `:id` style route params
    s = re.sub(r"/:[A-Za-z_][A-Za-z0-9_]*", "/1", s)
    s = re.sub(r"/\{[A-Za-z_][A-Za-z0-9_]*\}", "/1", s)
    if _STATIC_ASSET_EXT_RE.search(s):
        return None, []

    q_keys: List[str] = []
    if query_part:
        for pair in query_part.split("&"):
            if not pair:
                continue
            k = pair.split("=", 1)[0].strip()
            k = re.sub(r"\$\{[^}]*\}", "", k).strip()
            if k and re.match(r"^[A-Za-z_][A-Za-z0-9_\-\[\]]{0,32}$", k) and k not in q_keys:
                q_keys.append(k)
    return s, q_keys


def _sample_query_value_for_key(key: str, origin: str) -> str:
    low = (key or "").strip().lower()
    if low in ("to", "url", "redirect", "next", "return", "returnurl", "dest", "target"):
        return f"{origin.rstrip('/')}/" if origin else "https://example.invalid/"
    if low in ("id", "uid", "pid", "user_id", "userid", "productid", "basketid", "page", "limit", "offset"):
        return "1"
    if "email" in low:
        return "test@example.invalid"
    return "test"


def _sample_json_body_for_keys(keys: Sequence[str], path: str = "") -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    for k in keys:
        kl = k.strip().lower()
        if not kl or len(body) >= 10:
            continue
        if "email" in kl:
            body[k] = "test@example.invalid"
        elif "pass" in kl or "pwd" in kl:
            body[k] = "test"
        elif kl in ("id", "uid", "pid", "rating", "quantity", "amount", "price", "user_id", "productid"):
            body[k] = 1
        elif kl in ("url", "to", "redirect"):
            body[k] = "https://example.invalid/"
        else:
            body[k] = "test"
    if not body:
        p_low = (path or "").lower()
        if any(tok in p_low for tok in ("login", "signin", "auth")):
            return {"email": "test@example.invalid", "password": "test"}
        return {"test": "1"}
    return body


def _infer_known_spa_query_keys(path: str) -> List[str]:
    p_low = (path or "").lower()
    if p_low.endswith("/search") or "/search/" in p_low:
        return ["q"]
    if p_low == "/redirect" or p_low.endswith("/redirect"):
        return ["to"]
    return []


def discover_spa_inputs_from_js_bundles(
    origin: str,
    *,
    authorized_scopes: Sequence[str] = (),
    target_domain: str = "",
    session_dir: Optional[str] = None,
    exec_ctx: Optional[Dict[str, Any]] = None,
    verify_ssl: bool = False,
    timeout: float = 8.0,
    allow_loopback_for_tests: bool = False,
    http_get_fn: Optional[Callable[[str, float, bool], Optional[Tuple[int, Dict[str, str], str]]]] = None,
    scan_id: Optional[str] = None,
    allow_mutating_methods: bool = False,
    max_js_files: int = 6,
    max_bytes_per_js: int = 3_000_000,
    max_records: int = 80,
    max_spa_routes: int = 25,
) -> Tuple[List[Dict[str, Any]], List[str], Dict[str, Any]]:
    """
    Safely fetch same-origin root HTML and core JS bundles (bounded count/size)
    via `AuthorizedHttpFetcher`, extracting SPA/API paths, HTTP methods, query
    parameters, benign JSON POST body shapes, and client hash routes (`#/...`).

    Strict safety guarantees:
      - In-scope & same-origin only; zero cross-origin or third-party fetches.
      - Uses isolated lab Docker transport when `authorization_mode == "local_lab"`.
      - Drops PUT/PATCH/DELETE unless `allow_mutating_methods=True` (always False on public).
      - Uses benign placeholder values; never stores or fabricates real credentials.
    """
    from core.authorized_http_helper import AuthorizedHttpFetcher

    stats: Dict[str, Any] = {
        "origin": origin,
        "root_fetched": False,
        "script_urls_discovered": 0,
        "js_bundles_fetched": 0,
        "js_bytes_inspected": 0,
        "endpoints_extracted": 0,
        "parameterized_endpoints": 0,
        "post_json_endpoints": 0,
        "spa_routes_extracted": 0,
        "mutating_methods_dropped": 0,
        "transport": "blocked",
    }
    norm_origin = (origin or "").strip().rstrip("/")
    if not norm_origin:
        return [], [], stats
    sp_orig = urlsplit(norm_origin)
    orig_scheme = (sp_orig.scheme or "http").lower()
    orig_host = (sp_orig.hostname or "").lower().rstrip(".")
    orig_port = sp_orig.port
    if orig_scheme not in ("http", "https") or not orig_host:
        return [], [], stats

    fetcher = AuthorizedHttpFetcher(
        origin=norm_origin,
        authorized_scopes=authorized_scopes,
        allow_loopback_for_tests=allow_loopback_for_tests,
        target_domain=target_domain or orig_host,
        session_dir=session_dir,
        exec_ctx=exec_ctx,
        verify_ssl=verify_ssl,
        timeout=timeout,
        scan_id=scan_id,
        custom_http_get_fn=http_get_fn,
        max_body_bytes=max(65536, min(4_194_304, int(max_bytes_per_js))),
    )
    stats["transport"] = fetcher.transport_mode
    if not fetcher.origin_authorized:
        stats["blocked_reason"] = fetcher.auth_block_reason or "target_policy_rejected"
        return [], [], stats

    root_url = f"{norm_origin}/"
    root_res = fetcher.fetch(root_url)
    if not root_res.ok or not root_res.body:
        stats["root_error"] = root_res.error_reason or "root_fetch_failed"
        return [], [], stats
    stats["root_fetched"] = True

    script_urls: List[str] = []
    seen_scripts: Set[str] = set()
    for m in _SCRIPT_SRC_RE.finditer(root_res.body):
        raw_src = m.group(1).strip()
        if not raw_src or raw_src.startswith(("data:", "javascript:")):
            continue
        abs_src = urljoin(root_url, raw_src)
        if not _same_origin(abs_src, norm_origin):
            continue
        if abs_src not in seen_scripts:
            seen_scripts.add(abs_src)
            script_urls.append(abs_src)

    stats["script_urls_discovered"] = len(script_urls)
    script_urls.sort(key=_rank_js_bundle_url)
    selected_scripts = script_urls[: max(1, int(max_js_files))]

    if fetcher.transport_mode == "isolated_lab_docker" and selected_scripts:
        fetcher.prefetch(selected_scripts)

    host_fmt = f"[{orig_host}]" if ":" in orig_host else orig_host
    if orig_port and not ((orig_scheme == "http" and orig_port == 80) or (orig_scheme == "https" and orig_port == 443)):
        netloc_norm = f"{host_fmt}:{orig_port}"
    else:
        netloc_norm = host_fmt
    canon_origin = f"{orig_scheme}://{netloc_norm}"

    mutating_methods = {"PUT", "PATCH", "DELETE"}
    # (method, path) -> {"query_keys": set, "body_keys": list}
    discovered_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    mutating_call_paths: Set[str] = set()
    explicit_get_paths: Set[str] = set()
    spa_routes: List[str] = []
    seen_routes: Set[str] = set()

    def _record_endpoint(method: str, raw_path: str, extra_q: Sequence[str] = (), body_keys: Sequence[str] = (), explicit_call: bool = False) -> None:
        m_up = (method or "GET").strip().upper()
        if m_up not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            return
        clean_p, q_keys = _clean_js_endpoint_path(raw_path)
        if not clean_p:
            return
        if explicit_call and m_up in mutating_methods:
            mutating_call_paths.add(clean_p)
        if explicit_call and m_up == "GET":
            explicit_get_paths.add(clean_p)
        if (not allow_mutating_methods) and m_up in mutating_methods:
            stats["mutating_methods_dropped"] += 1
            return
        ek = (m_up, clean_p)
        if ek not in discovered_map and len(discovered_map) >= max_records:
            return
        entry = discovered_map.setdefault(ek, {"query_keys": [], "body_keys": []})
        for qk in list(q_keys) + list(extra_q):
            if qk and qk not in entry["query_keys"]:
                entry["query_keys"].append(qk)
        for bk in body_keys:
            if bk and bk not in entry["body_keys"]:
                entry["body_keys"].append(bk)

    def _record_route(raw_route: str) -> None:
        rt = (raw_route or "").strip().lstrip("/#")
        if not rt or len(rt) > 60 or any(ch in rt for ch in ("*", ":", "{", "}", "?", " ", "<", ">")):
            return
        if _STATIC_ASSET_EXT_RE.search(rt):
            return
        if rt not in seen_routes and len(spa_routes) < max_spa_routes:
            seen_routes.add(rt)
            spa_routes.append(rt)

    # Extract any direct inline links/routes from root HTML too
    for m_hr in _JS_HASH_ROUTE_RE.finditer(root_res.body[:200_000]):
        _record_route(m_hr.group(1))

    for s_url in selected_scripts:
        s_res = fetcher.fetch(s_url)
        if not s_res.ok or not s_res.body:
            continue
        js_text = s_res.body[:max_bytes_per_js]
        stats["js_bundles_fetched"] += 1
        stats["js_bytes_inspected"] += len(js_text.encode("utf-8", errors="ignore"))

        # 1. Explicit HTTP client calls (`.get`/`.post`/`.put`/`.patch`/`.delete`)
        for m_call in _JS_HTTP_METHOD_PREFIX_RE.finditer(js_text):
            m_name = m_call.group(1).upper()
            raw_p = m_call.group(2)
            obj_snip = m_call.group(3) or ""
            b_keys: List[str] = []
            if m_name in ("POST", "PUT", "PATCH") and obj_snip:
                for mk in _JS_OBJ_KEY_RE.findall(obj_snip):
                    if mk not in b_keys and mk not in ("headers", "params", "withCredentials", "responseType"):
                        b_keys.append(mk)
            _record_endpoint(m_name, raw_p, body_keys=b_keys, explicit_call=True)

        # 2. Fetch calls (default GET)
        for m_fc in _JS_HTTP_CALL_RE.finditer(js_text):
            raw_p = m_fc.group(2)
            if raw_p:
                _record_endpoint("GET", raw_p)

        # 3. API/resource path literals & template literals
        for m_lit in _JS_API_PATH_LIT_RE.finditer(js_text):
            raw_p = m_lit.group(1)
            q_hint = _infer_known_spa_query_keys(raw_p.split("?", 1)[0])
            _record_endpoint("GET", raw_p, extra_q=q_hint)

        for m_tl in _JS_TEMPLATE_API_PATH_RE.finditer(js_text):
            raw_p = m_tl.group(1)
            q_hint = _infer_known_spa_query_keys(raw_p.split("?", 1)[0])
            _record_endpoint("GET", raw_p, extra_q=q_hint)

        # 4. Angular/SPA route definitions & hash links
        for m_rt in _JS_NG_ROUTE_RE.finditer(js_text):
            _record_route(m_rt.group(1))
        for m_hr in _JS_HASH_ROUTE_RE.finditer(js_text):
            _record_route(m_hr.group(1))

    # Build normalized records aligned with `wapiti_discovered_inputs.json`
    records: List[Dict[str, Any]] = []
    for (method, clean_p), meta in sorted(discovered_map.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        if method == "GET" and clean_p in mutating_call_paths and clean_p not in explicit_get_paths:
            continue
        q_keys = list(meta["query_keys"]) or (_infer_known_spa_query_keys(clean_p) if method == "GET" else [])
        q_pairs = [(qk, _sample_query_value_for_key(qk, canon_origin)) for qk in q_keys]
        query_str = urlencode(q_pairs, doseq=True) if q_pairs else ""
        has_query = bool(query_str)

        body_str = ""
        enctype = ""
        headers_out: Dict[str, str] = {}
        param_names: List[str] = list(q_keys)
        if method in ("POST", "PUT", "PATCH"):
            sample_obj = _sample_json_body_for_keys(meta["body_keys"], path=clean_p)
            body_str = json.dumps(sample_obj, ensure_ascii=False)
            enctype = "application/json"
            headers_out["Content-Type"] = enctype
            for bk in sample_obj.keys():
                if bk not in param_names:
                    param_names.append(bk)

        has_body = bool(body_str)
        norm_url = urlunsplit((orig_scheme, netloc_norm, clean_p, query_str, ""))
        rec = {
            "url": norm_url,
            "method": method,
            "origin": canon_origin,
            "path": clean_p,
            "headers": headers_out,
            "body": body_str,
            "enctype": enctype,
            "depth": 0,
            "status_code": None,
            "has_query_params": has_query,
            "has_body": has_body,
            "has_form": False,
            "has_file_upload": False,
            "param_names": param_names,
            "discovery_source": "spa_js_analyzer",
            "input_kind": "spa_js_endpoint",
            "classification": "Uncertain",
            "confidence": 0.72 if (has_query or has_body) else 0.55,
            "evil": False,
        }
        records.append(rec)
        if has_query or has_body:
            stats["parameterized_endpoints"] += 1
        if method == "POST" and has_body:
            stats["post_json_endpoints"] += 1

    stats["endpoints_extracted"] = len(records)
    stats["spa_routes_extracted"] = len(spa_routes)
    return records, spa_routes, stats


# ---------------------------------------------------------------------------
# Axis 3B: Synthetic Merged OpenAPI 3.0 Spec Builder (Kiterunner + JS -> Wapiti)
# ---------------------------------------------------------------------------

def build_synthetic_openapi_spec(
    origin: str,
    *,
    base_openapi_doc: Optional[Dict[str, Any]] = None,
    kiterunner_endpoints: Sequence[Dict[str, Any]] = (),
    spa_js_inputs: Sequence[Dict[str, Any]] = (),
    allow_mutating_methods: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Merge any discovered real OpenAPI spec with confirmed/POST Kiterunner routes
    and JS-extracted SPA/API endpoints into a single same-origin OpenAPI 3.0.0
    document for `wapiti --swagger`, preserving HTTP methods (`POST`), query
    parameters, and JSON request bodies.

    Strictly respects `allow_mutating_methods=False` (always False on public targets).
    """
    norm_origin = (origin or "").strip().rstrip("/")
    if not norm_origin:
        return None

    doc: Dict[str, Any] = {}
    if isinstance(base_openapi_doc, dict) and isinstance(base_openapi_doc.get("paths"), dict):
        doc = json.loads(json.dumps(base_openapi_doc))
    else:
        doc = {
            "openapi": "3.0.0",
            "info": {"title": "YemScan Discovered API Inventory", "version": "1.0.0"},
            "servers": [{"url": "/"}],
            "paths": {},
        }

    paths_obj: Dict[str, Any] = doc.setdefault("paths", {})
    mutating_methods = {"put", "patch", "delete"}
    added_ops = 0

    def _ensure_operation(
        raw_url_or_path: str,
        method: str,
        query_pairs: Sequence[Tuple[str, str]] = (),
        body_obj: Optional[Dict[str, Any]] = None,
    ) -> None:
        nonlocal added_ops
        m_low = (method or "GET").strip().lower()
        if m_low not in _OPENAPI_DAST_METHODS:
            return
        if (not allow_mutating_methods) and m_low in mutating_methods:
            return
        s = (raw_url_or_path or "").strip()
        if "://" in s:
            if not _same_origin(s, norm_origin):
                return
            sp = urlsplit(s)
            path = sp.path or "/"
            if not query_pairs and sp.query:
                query_pairs = parse_qsl(sp.query, keep_blank_values=True)
        else:
            path = "/" + s.lstrip("/")
        if not path or path == "/" or _STATIC_ASSET_EXT_RE.search(path):
            return
        if any(tok in path for tok in (" ", "<", ">", "\\")):
            return

        path_item = paths_obj.setdefault(path, {})
        if not isinstance(path_item, dict):
            return
        if m_low in path_item:
            # Merge query params if missing on existing operation
            existing_op = path_item[m_low]
            if isinstance(existing_op, dict) and query_pairs:
                existing_params = existing_op.setdefault("parameters", [])
                known_q = {
                    str(p.get("name") or "")
                    for p in existing_params
                    if isinstance(p, dict) and str(p.get("in") or "").lower() == "query"
                }
                for qk, qv in query_pairs:
                    if qk and qk not in known_q:
                        existing_params.append({
                            "name": qk,
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string", "example": str(qv or "test")},
                        })
                        known_q.add(qk)
            return

        op: Dict[str, Any] = {
            "summary": f"Discovered {m_low.upper()} {path}",
            "responses": {"200": {"description": "OK"}},
        }
        if query_pairs:
            op["parameters"] = [
                {
                    "name": qk,
                    "in": "query",
                    "required": False,
                    "schema": {"type": "string", "example": str(qv or "test")},
                }
                for qk, qv in query_pairs
                if qk
            ]
        if m_low in ("post", "put", "patch"):
            eff_body = body_obj if isinstance(body_obj, dict) and body_obj else _sample_json_body_for_keys((), path=path)
            props = {
                str(k): {
                    "type": "integer" if isinstance(v, int) and not isinstance(v, bool) else ("boolean" if isinstance(v, bool) else "string"),
                    "example": v,
                }
                for k, v in eff_body.items()
            }
            op["requestBody"] = {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": {"type": "object", "properties": props},
                        "example": eff_body,
                    }
                },
            }
        path_item[m_low] = op
        added_ops += 1

    # Index JS-extracted body/query hints by (method, path) so Kiterunner POST routes inherit exact schemas
    js_hints: Dict[Tuple[str, str], Tuple[List[Tuple[str, str]], Optional[Dict[str, Any]]]] = {}
    for s_item in spa_js_inputs or ():
        if not isinstance(s_item, dict):
            continue
        s_url = str(s_item.get("url") or "").strip()
        if not s_url or not _same_origin(s_url, norm_origin):
            continue
        s_method = str(s_item.get("method") or "GET").strip().upper()
        sp = urlsplit(s_url)
        q_list = parse_qsl(sp.query, keep_blank_values=True) if sp.query else []
        b_obj: Optional[Dict[str, Any]] = None
        raw_b = str(s_item.get("body") or "").strip()
        if raw_b.startswith("{"):
            try:
                parsed_b = json.loads(raw_b)
                if isinstance(parsed_b, dict):
                    b_obj = parsed_b
            except Exception:
                b_obj = None
        js_hints[(s_method, sp.path or "/")] = (q_list, b_obj)
        _ensure_operation(s_url, s_method, query_pairs=q_list, body_obj=b_obj)

    for kr_ep in kiterunner_endpoints or ():
        if not isinstance(kr_ep, dict):
            continue
        cls_val = str(kr_ep.get("classification") or "").strip().lower()
        if cls_val == "rejected":
            continue
        kr_url = str(kr_ep.get("url") or "").strip()
        if not kr_url or not _same_origin(kr_url, norm_origin):
            continue
        kr_method = str(kr_ep.get("method") or "GET").strip().upper()
        sp = urlsplit(kr_url)
        hint_q, hint_b = js_hints.get((kr_method, sp.path or "/"), ([], None))
        q_list = parse_qsl(sp.query, keep_blank_values=True) if sp.query else list(hint_q)
        if not q_list and kr_method == "GET":
            inferred_q = _infer_known_spa_query_keys(sp.path or "/")
            if inferred_q:
                q_list = [(qk, _sample_query_value_for_key(qk, norm_origin)) for qk in inferred_q]
        b_obj = hint_b
        raw_kr_b = kr_ep.get("body")
        if b_obj is None and raw_kr_b:
            try:
                pb = raw_kr_b if isinstance(raw_kr_b, dict) else json.loads(str(raw_kr_b))
                if isinstance(pb, dict):
                    b_obj = pb
            except Exception:
                b_obj = None
        _ensure_operation(kr_url, kr_method, query_pairs=q_list, body_obj=b_obj)

    if not paths_obj or (added_ops == 0 and base_openapi_doc is None):
        return None
    return doc
