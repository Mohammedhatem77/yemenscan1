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
