import os
import json
import math
import time
import re
import ssl
import secrets
import shutil
import hashlib
import inspect
import concurrent.futures
import urllib.request
import urllib.error
from urllib.parse import urlsplit, urljoin
from typing import List, Dict, Any, Tuple, Optional, Set
import requests
from core.runner import (
    run_docker_tool,
    run_local_tool,
    is_scan_cancelled,
    ScanCancelledException,
    get_last_docker_execution,
    clear_thread_docker_execution,
    check_active_lifecycle,
    is_lifecycle_abort_exception,
    report_lifecycle_liveness,
    report_lifecycle_progress,
)
from core.session import update_status, get_status
from core.target_prioritizer import prioritize_urls, prioritize_dict_records
from core.scope_classifier import classify_scope

# Kiterunner official constants
KITERUNNER_WORDLIST_NAME = "routes-small.kite"
KITERUNNER_WORDLIST_SHA256 = "2b1bcac8666580c15cc763dd41a2360553439b729b6234679f5f05bdd10cb514"
KITERUNNER_UPSTREAM_VERSION = "v1.0.2"
KITERUNNER_UPSTREAM_COMMIT = "e7a7fa6"
KITERUNNER_BUILD_VARIANT = "yemscan6"
KITERUNNER_PATCHES = [
    "remove-default-x-forwarded-for",
    "headless-prompt-elimination",
    "yemscan3-wildcard-validator-fixes",
    "yemscan4-phase2-depth-and-original-evidence",
    "yemscan5-quarantine-diversity-and-build-provenance",
    "yemscan6-deterministic-kb-convert",
]
KITERUNNER_DOCKER_IMAGE = "yemscan/kiterunner:v1.0.2-yemscan6"

def normalize_host_port(entry: str) -> Optional[str]:
    """
    Normalizes a host:port string, `[ipv6]:port`, or URL via the central parser:
    - Validates port 1..65535
    - Preserves IPv6 square brackets
    Returns normalized 'host:port' or None if malformed.
    """
    from core.target_validator import normalize_host_port_value
    return normalize_host_port_value(entry, allow_scheme_default_port=True)


def normalize_web_url(raw_url: str) -> Optional[str]:
    """
    Normalizes a web service URL via central parser:
    - Scheme must be http or https
    - Preserves IPv6 square brackets, non-default ports, paths, and queries
    """
    from core.target_validator import normalize_web_url_value
    return normalize_web_url_value(raw_url)


_HTTPX_PROTOCOL_MISMATCH_PHRASES: Tuple[str, ...] = (
    "plain http request was sent to https port",
    "sent to https port",
    "speaking plain http to an ssl-enabled server port",
    "client sent an http request to an https server",
)


def parse_httpx_output(
    raw_lines: List[str],
    valid_input_endpoints: Set[Tuple[str, int]],
    dom: str = "",
) -> Dict[str, Any]:
    """
    Parses HTTPX JSONL records with strict provenance validation and Apache/Nginx/custom-TLS
    plain-HTTP-on-TLS-port (`protocol_mismatch`) filtering before downstream planning.
    """
    verified_https_endpoints: Set[Tuple[str, int]] = set()
    parsed_records: List[Dict[str, Any]] = []
    invalid_count = 0

    # Pre-pass: parse JSONL lines and collect endpoints where HTTPS/TLS was verified
    for line in raw_lines:
        try:
            data = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            invalid_count += 1
            continue
        if not isinstance(data, dict):
            invalid_count += 1
            continue

        raw_url = data.get("url")
        norm_url = normalize_web_url(raw_url)
        if not norm_url:
            invalid_count += 1
            continue

        parsed = urlsplit(norm_url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host or scheme not in ("http", "https"):
            invalid_count += 1
            continue

        port = parsed.port or (443 if scheme == "https" else 80)
        url_endpoint = (host, port)
        if url_endpoint not in valid_input_endpoints:
            invalid_count += 1
            continue

        raw_input = data.get("input")
        if raw_input:
            norm_inp = normalize_host_port(str(raw_input))
            if norm_inp:
                inp_h, inp_p_str = norm_inp.rsplit(":", 1)
                inp_endpoint = (inp_h.lower().rstrip("."), int(inp_p_str))
                if inp_endpoint not in valid_input_endpoints or inp_endpoint != url_endpoint:
                    invalid_count += 1
                    continue
            else:
                from core.target_validator import extract_normalized_host
                clean_inp_h = extract_normalized_host(str(raw_input))
                if clean_inp_h != host:
                    invalid_count += 1
                    continue

        if scheme == "https":
            tls_val = data.get("tls")
            sc_val = data.get("status_code")
            title_low = str(data.get("title") or "").strip().lower()
            has_valid_tls = isinstance(tls_val, dict) and (tls_val.get("probe_status") is not False)
            has_valid_https_status = (
                isinstance(sc_val, int)
                and ((200 <= sc_val <= 399) or sc_val in (401, 403, 404, 405))
                and ("invalid sni" not in title_low)
            )
            if has_valid_tls or has_valid_https_status:
                verified_https_endpoints.add((host, port))

        parsed_records.append({
            "data": data,
            "norm_url": norm_url,
            "scheme": scheme,
            "host": host,
            "port": port,
        })

    seen_urls: Set[str] = set()
    web_targets: List[Dict[str, Any]] = []
    active_urls: List[str] = []
    duplicate_count = 0
    protocol_mismatch_count = 0
    scheme_counts = {"http": 0, "https": 0}
    status_code_counts: Dict[str, int] = {}
    unique_hosts: Set[str] = set()

    for rec_item in parsed_records:
        data = rec_item["data"]
        norm_url = rec_item["norm_url"]
        scheme = rec_item["scheme"]
        host = rec_item["host"]
        port = rec_item["port"]

        status_code = data.get("status_code")
        title = str(data.get("title") or "").strip().lower()
        body_low = str(data.get("body") or "").lower()
        tls_val = data.get("tls")

        has_mismatch_phrase = any(
            phrase in title or phrase in body_low
            for phrase in _HTTPX_PROTOCOL_MISMATCH_PHRASES
        )
        is_plain_http_400_on_tls_port = (
            not isinstance(tls_val, dict)
            and (port in (443, 8443) or (host, port) in verified_https_endpoints)
            and (
                title in ("", "400 bad request", "bad request")
                or any(tok in title for tok in ("400 bad request", "ssl", "https", "tls", "invalid sni"))
            )
        )
        chain_codes = data.get("chain_status_codes")
        first_chain_sc = (
            chain_codes[0]
            if isinstance(chain_codes, list) and chain_codes and isinstance(chain_codes[0], int)
            else status_code
        )
        redir_dest_low = str(data.get("final_url") or data.get("location") or "").strip().lower()
        is_plain_http_upgrade_on_tls_port = (
            scheme == "http"
            and port in (443, 8443)
            and (host, port) in verified_https_endpoints
            and first_chain_sc in (301, 302, 303, 307, 308)
            and redir_dest_low.startswith("https://")
        )
        if (
            (scheme == "http" and status_code == 400 and (has_mismatch_phrase or is_plain_http_400_on_tls_port))
            or is_plain_http_upgrade_on_tls_port
        ):
            protocol_mismatch_count += 1
            continue

        if norm_url in seen_urls:
            duplicate_count += 1
            continue

        seen_urls.add(norm_url)
        unique_hosts.add(host)
        scheme_counts[scheme] = scheme_counts.get(scheme, 0) + 1
        if status_code is not None:
            sc_str = str(status_code)
            status_code_counts[sc_str] = status_code_counts.get(sc_str, 0) + 1

        active_urls.append(norm_url)
        raw_cname = data.get("cname")
        cname_list: List[str] = []
        if isinstance(raw_cname, list):
            cname_list = [str(c).strip().rstrip(".") for c in raw_cname if str(c).strip()]
        elif isinstance(raw_cname, str) and raw_cname.strip():
            cname_list = [raw_cname.strip().rstrip(".")]

        raw_asn = data.get("asn") or {}
        asn_dict: Dict[str, Any] = {}
        if isinstance(raw_asn, dict):
            asn_dict = {
                "as_number": raw_asn.get("as_number"),
                "as_name": str(raw_asn.get("as_name") or "").strip(),
                "as_country": str(raw_asn.get("as_country") or "").strip(),
            }

        cdn_val = bool(data.get("cdn"))
        cdn_name_val = str(data.get("cdn_name") or "").strip()
        location_val = data.get("location") or None
        final_url_val = data.get("final_url")

        scope_info = classify_scope(
            url=norm_url,
            host=host,
            root_domain=dom,
            cname_list=cname_list,
            asn_info=asn_dict,
            cdn_name=cdn_name_val,
            status_code=status_code,
            location=location_val,
            origin_ip=None,
            tls_info=tls_val if isinstance(tls_val, dict) else None,
            final_url=final_url_val,
        )

        favicon_val = data.get("favicon") or data.get("favicon_hash") or data.get("favicon_md5")
        if favicon_val is not None:
            favicon_val = str(favicon_val).strip()
        favicon_url_val = data.get("favicon_url")
        method_val = data.get("method")
        chain_codes_val = data.get("chain_status_codes")

        web_targets.append({
            "url": norm_url,
            "input": data.get("input") or f"{host}:{port}",
            "scheme": scheme,
            "host": host,
            "port": port,
            "status_code": status_code,
            "title": data.get("title") or "",
            "webserver": data.get("webserver") or "",
            "tech": data.get("tech") or [],
            "technologies": data.get("tech") or data.get("technologies") or [],
            "content_length": data.get("content_length"),
            "location": location_val,
            "cname": cname_list,
            "asn": asn_dict,
            "cdn": cdn_val,
            "cdn_name": cdn_name_val,
            "favicon_hash": favicon_val,
            "favicon_url": favicon_url_val,
            "tls": tls_val,
            "method": method_val,
            "final_url": final_url_val,
            "chain_status_codes": chain_codes_val,
            "is_origin": False,
            "origin_ip": None,
            "is_third_party": scope_info["is_third_party"],
            "provider": scope_info["provider"],
            "hosting_type": scope_info["hosting_type"],
            "has_redirect": scope_info["has_redirect"],
            "redirect_type": scope_info["redirect_type"],
            "redirect_url": scope_info["redirect_url"],
            "scope_tag": scope_info["scope_tag"],
            "source": "httpx",
        })

    return {
        "web_targets": web_targets,
        "active_urls": active_urls,
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "protocol_mismatch_count": protocol_mismatch_count,
        "scheme_counts": scheme_counts,
        "status_code_counts": status_code_counts,
        "unique_hosts": unique_hosts,
    }

def run_httpx(session_dir: str, scan_id: str) -> Tuple[bool, List[Dict[str, Any]], List[str]]:
    """
    Runs HTTPX on discovered ports (from ports.txt) to identify live HTTP/HTTPS servers.
    Does not invent default URLs, synthetic status codes, or use Python requests fallbacks.
    Outputs: httpx_input.txt, httpx_raw.jsonl, active_urls.json, active_urls.txt, httpx_metadata.json.
    """
    print("[3/4] Probing live web services (HTTPX)...", flush=True)
    update_status(
        scan_id,
        stage="phase2_web_probing",
        tool="httpx",
        progress=22,
        tool_status={"httpx": "running"},
        log_message="التحقق من خدمات الويب النشطة وبصمات التقنيات (HTTPX)...",
        stats_update={"live_urls_count": 0}
    )

    ports_file = os.path.join(session_dir, "ports.txt")
    httpx_input_file = os.path.join(session_dir, "httpx_input.txt")
    httpx_raw_file = os.path.join(session_dir, "httpx_raw.jsonl")
    active_urls_json = os.path.join(session_dir, "active_urls.json")
    active_urls_txt = os.path.join(session_dir, "active_urls.txt")
    meta_file = os.path.join(session_dir, "httpx_metadata.json")

    # Clean slate: clear prior execution artifacts for httpx only
    for f_path in (httpx_input_file, httpx_raw_file, active_urls_json, active_urls_txt, meta_file):
        if os.path.exists(f_path):
            try:
                os.remove(f_path)
            except Exception:
                pass

    # Read and normalize host:port targets strictly from ports.txt
    raw_ports: List[str] = []
    if os.path.exists(ports_file):
        with open(ports_file, "r", encoding="utf-8", errors="replace") as pf:
            raw_ports = [line.strip() for line in pf if line.strip()]

    # Load session execution context (direct unmodified routing; no raw origin IP override)
    from core.session import get_session_execution_context
    exec_ctx = get_session_execution_context(session_dir)
    is_lab = exec_ctx.get("authorization_mode") == "local_lab"
    eff_network_mode = exec_ctx.get("network_mode")

    seen_inputs: Set[str] = set()
    valid_inputs: List[str] = []
    valid_input_endpoints: Set[Tuple[str, int]] = set()
    for p in raw_ports:
        norm = normalize_host_port(p)
        if norm and norm not in seen_inputs:
            seen_inputs.add(norm)
            valid_inputs.append(norm)
            h_part, p_part = norm.rsplit(":", 1)
            valid_input_endpoints.add((h_part.strip("[]").lower().rstrip("."), int(p_part)))

    if not valid_inputs:
        metadata = {
            "tool": "httpx",
            "status": "completed",
            "input_count": 0,
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "protocol_mismatch_count": 0,
            "live_service_count": 0,
            "unique_host_count": 0,
            "scheme_counts": {"http": 0, "https": 0},
            "status_code_counts": {},
            "engine": "httpx",
            "version": "v1.12.0"
        }
        with open(meta_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)

        with open(active_urls_json, "w", encoding="utf-8") as f:
            pass
        with open(active_urls_txt, "w", encoding="utf-8") as f:
            pass

        update_status(
            scan_id,
            progress=32,
            log_message="اكتمل فحص خدمات الويب: لم يتم العثور على منافذ مفتوحة لفحصها (0 عناوين).",
            tool_status={"httpx": "empty"},
            stage_output_counts={"httpx": 0},
            stats_update={"live_urls_count": 0}
        )
        return True, [], []

    # Write httpx_input.txt strictly from valid_inputs (using newline="\n" for Linux Docker compatibility)
    with open(httpx_input_file, "w", encoding="utf-8", newline="\n") as f:
        for inp in valid_inputs:
            f.write(f"{inp}\n")

    calc_timeout = max(180, len(valid_inputs) * 3)

    args = [
        "-l", "/data/httpx_input.txt",
        "-silent",
        "-title",
        "-tech-detect",
        "-status-code",
        "-content-length",
        "-web-server",
        "-location",
        "-cname",
        "-asn",
        "-cdn",
        "-duc",
        "-favicon",
        "-tls-grab",
        "-method",
        "-fhr",
        "-timeout", "5",
        "-retries", "1",
        "-nf",
        "-json",
        "-o", "/data/httpx_raw.jsonl"
    ]

    from core.waf_evasion import WAFEvasionEngine
    evasion_cfg = WAFEvasionEngine.resolve_evasion_config(session_dir)
    httpx_evasion_args = WAFEvasionEngine.build_httpx_args(evasion_cfg)
    if httpx_evasion_args:
        args.extend(httpx_evasion_args)

    docker_kwargs: Dict[str, Any] = {
        "image": "projectdiscovery/httpx:v1.12.0",
        "args": args,
        "volume_dir": session_dir,
        "timeout": calc_timeout,
        "scan_id": scan_id,
    }
    if eff_network_mode is not None:
        docker_kwargs["network_mode"] = eff_network_mode

    ok, output = run_docker_tool(**docker_kwargs)

    if not ok:
        err_msg = output.strip() if output else "HTTPX tool execution failed"
        print(f"[!] HTTPX execution failed: {err_msg}", flush=True)
        metadata = {
            "tool": "httpx",
            "status": "failed",
            "input_count": len(valid_inputs),
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "protocol_mismatch_count": 0,
            "live_service_count": 0,
            "unique_host_count": 0,
            "scheme_counts": {"http": 0, "https": 0},
            "status_code_counts": {},
            "engine": "httpx",
            "version": "v1.12.0",
            "error": err_msg
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as f:
                json.dump(metadata, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_status(
            scan_id,
            progress=32,
            log_message=f"فشل فحص خدمات الويب بواسطة HTTPX: {err_msg}",
            tool_status={"httpx": "failed"},
            stage_output_counts={"httpx": 0},
            stats_update={"live_urls_count": 0}
        )
        return False, [], []

    # Ensure raw output file exists as evidence
    if not os.path.exists(httpx_raw_file):
        with open(httpx_raw_file, "w", encoding="utf-8") as f:
            if output and output.strip():
                f.write(output.strip() + "\n")
            else:
                f.write("")
    elif os.path.getsize(httpx_raw_file) == 0 and output and output.strip():
        with open(httpx_raw_file, "w", encoding="utf-8") as f:
            f.write(output.strip() + "\n")

    # Read and parse raw JSONL output line by line
    raw_lines: List[str] = []
    if os.path.exists(httpx_raw_file):
        with open(httpx_raw_file, "r", encoding="utf-8", errors="replace") as f:
            raw_lines = [line.strip() for line in f if line.strip()]

    raw_count = len(raw_lines)
    stat = get_status(scan_id) or {}
    dom = stat.get("target_domain", "")
    parsed_httpx = parse_httpx_output(raw_lines, valid_input_endpoints, dom=dom)
    web_targets = parsed_httpx["web_targets"]
    active_urls = parsed_httpx["active_urls"]
    invalid_count = parsed_httpx["invalid_count"]
    duplicate_count = parsed_httpx["duplicate_count"]
    protocol_mismatch_count = parsed_httpx["protocol_mismatch_count"]
    scheme_counts = parsed_httpx["scheme_counts"]
    status_code_counts = parsed_httpx["status_code_counts"]
    unique_hosts = parsed_httpx["unique_hosts"]

    # Prioritize primary entered target at top of output lists without fabricating new URLs
    active_urls = prioritize_urls(active_urls, dom)
    web_targets = prioritize_dict_records(web_targets, dom, key="url")

    valid_count = len(active_urls)
    live_service_count = valid_count

    # Save active_urls.json (one JSON record per line)
    with open(active_urls_json, "w", encoding="utf-8") as f:
        for wt in web_targets:
            f.write(json.dumps(wt, ensure_ascii=False) + "\n")

    # Save active_urls.txt (one URL per line)
    with open(active_urls_txt, "w", encoding="utf-8") as f:
        for u in active_urls:
            f.write(f"{u}\n")

    # Preserve original explicit URL path/query seed safely (only when matching live origin verified by HTTPX)
    # Strip sensitive query parameters completely so neither raw secrets nor literal '***REDACTED***'
    # are ever injected into live HTTP tool inputs.
    seed_url = exec_ctx.get("executable_seed_url") or exec_ctx.get("seed_url")
    if seed_url and active_urls:
        from core.target_validator import normalize_origin_value, strip_sensitive_query_for_execution
        seed_origin = normalize_origin_value(seed_url)
        active_origins = {normalize_origin_value(au) for au in active_urls}
        if seed_origin and seed_origin in active_origins:
            seed_to_save = seed_url
            if "?" in seed_url:
                base_s, q_s = seed_url.split("?", 1)
                clean_q, _ = strip_sensitive_query_for_execution(q_s)
                if clean_q and "***REDACTED***" in clean_q:
                    clean_q = "&".join(part for part in clean_q.split("&") if "***REDACTED***" not in part)
                seed_to_save = f"{base_s}?{clean_q}" if clean_q else base_s
            try:
                with open(os.path.join(session_dir, "seed_urls.json"), "w", encoding="utf-8") as sf:
                    json.dump({"seed_urls": [seed_to_save]}, sf, ensure_ascii=False, indent=2)
            except Exception:
                pass

    if (not is_lab) and web_targets:
        try:
            from core.origin_recon import enrich_waf_info_from_httpx
            enrich_waf_info_from_httpx(session_dir, web_targets)
        except Exception:
            pass

    metadata = {
        "tool": "httpx",
        "status": "completed",
        "input_count": len(valid_inputs),
        "raw_count": raw_count,
        "valid_count": valid_count,
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "protocol_mismatch_count": protocol_mismatch_count,
        "live_service_count": live_service_count,
        "unique_host_count": len(unique_hosts),
        "scheme_counts": scheme_counts,
        "status_code_counts": status_code_counts,
        "favicon_extracted_count": sum(1 for wt in web_targets if wt.get("favicon_hash")),
        "tls_grabbed_count": sum(1 for wt in web_targets if wt.get("tls")),
        "origin_ip": None,
        "origin_live_services": [],
        "waf_routing_policy": "direct_unmodified",
        "engine": "httpx",
        "version": "v1.12.0"
    }
    try:
        with open(meta_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

    # Print discovered URLs directly to stdout
    for u in active_urls:
        print(u, flush=True)
    if active_urls:
        print("", flush=True)

    if live_service_count > 0:
        log_msg = f"اكتمل فحص خدمات الويب: تم العثور على {live_service_count} خدمة ويب نشطة بواسطة HTTPX."
        tool_status = "success"
    else:
        log_msg = "اكتمل فحص خدمات الويب: لم يتم العثور على خدمات ويب نشطة بواسطة HTTPX (0 عناوين)."
        tool_status = "empty"

    update_status(
        scan_id,
        progress=32,
        log_message=log_msg,
        tool_status={"httpx": tool_status},
        stage_output_counts={"httpx": live_service_count},
        stats_update={"live_urls_count": live_service_count}
    )

    return True, web_targets, active_urls

def normalize_kiterunner_input(raw_url: str) -> Optional[Tuple[str, Tuple[str, str, int]]]:
    """
    Normalizes an active URL for Kiterunner input via central target parser
    (preserves IPv6 brackets and explicit non-default ports cleanly).
    """
    if not raw_url or not isinstance(raw_url, str):
        return None
    clean = raw_url.strip()
    if not clean:
        return None
    if "://" not in clean:
        clean = f"https://{clean}"
    from core.target_validator import parse_and_normalize_target, TargetValidationError
    try:
        parsed = parse_and_normalize_target(clean)
    except TargetValidationError:
        return None
    if not parsed.scheme or parsed.scheme not in ("http", "https") or not parsed.origin:
        return None
    eff_port = parsed.effective_port or (443 if parsed.scheme == "https" else 80)
    return parsed.origin, (parsed.scheme, parsed.normalized_host, eff_port)


def normalize_endpoint_url(raw_url: str) -> Optional[Tuple[str, str, Tuple[str, str, int]]]:
    """
    Normalizes a discovered endpoint URL candidate via central target parser.
    Returns (normalized_full_url, clean_path, (scheme, host, effective_port)) or None.
    """
    if not raw_url or not isinstance(raw_url, str):
        return None
    clean = raw_url.strip()
    if not clean:
        return None
    if "://" not in clean:
        clean = f"https://{clean}"
    from core.target_validator import parse_and_normalize_target, TargetValidationError
    try:
        parsed = parse_and_normalize_target(clean)
    except TargetValidationError:
        return None
    if not parsed.scheme or parsed.scheme not in ("http", "https") or not parsed.origin:
        return None
    eff_port = parsed.effective_port or (443 if parsed.scheme == "https" else 80)
    p = urlsplit(clean)
    raw_path = p.path or "/"
    parts = [seg for seg in raw_path.split("/") if seg]
    clean_path = "/" + "/".join(parts)
    if raw_path.endswith("/") and clean_path != "/":
        clean_path += "/"
    query = f"?{p.query}" if p.query else ""
    norm_url = f"{parsed.origin}{clean_path}{query}"
    return norm_url, clean_path, (parsed.scheme, parsed.normalized_host, eff_port)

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

_API_DOC_UI_MARKERS = (
    "swagger-ui",
    "swaggerui",
    "graphiql",
    "redoc",
    "\"openapi\":",
    "\"swagger\":",
    "openapi:",
    "swagger:",
)

_SOFT_404_BODY_MARKERS = (
    "404 not found",
    "page not found",
    "not found</title>",
    "the requested url was not found",
    "no route found",
    "no route matched",
    "cannot get /",
    "error 404",
)

_RFC2606_DOC_HOSTS = ("example.com", "example.org", "example.net", "localhost.localdomain")
_RFC2606_DOC_SUFFIXES = (".example", ".invalid", ".test", ".example.com", ".example.org", ".example.net")


_GENERIC_JSON_ERROR_KEYS = frozenset({"error", "err", "message", "msg", "detail", "details", "code", "status", "statuscode", "path", "timestamp"})

_SENSITIVE_QUOTED_KV_RE = re.compile(
    r"""(?i)(["']?\b(?:authorization|bearer|basic|token|access_token|refresh_token|id_token|auth_token|api_key|apikey|client_secret|private_key|secret|password|passwd|pwd|set-cookie|cookie|x-api-key|session_id|sid|csrf(?:_token)?|jwt)\b["']?\s*[:=]\s*)(["'])[^"'\r\n]*\2"""
)
_SENSITIVE_KV_RE = re.compile(
    r"""(?i)(["']?\b(?:authorization|bearer|basic|token|access_token|refresh_token|id_token|auth_token|api_key|apikey|client_secret|private_key|secret|password|passwd|pwd|set-cookie|cookie|x-api-key|session_id|sid|csrf(?:_token)?|jwt)\b["']?\s*[:=]\s*)([^\s"'&,;}\]]+)"""
)
_USERINFO_URL_RE = re.compile(r"(?i)(https?://)([^/@\s:]+:[^/@\s]+)@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")


def _redact_sensitive_text(raw: Optional[str]) -> str:
    """Masks tokens, JWTs, cookies, passwords, JSON secrets, and URL credentials in logs/metadata."""
    if not raw:
        return ""
    txt = _JWT_RE.sub("[REDACTED_JWT]", str(raw))
    txt = _USERINFO_URL_RE.sub(r"\1[REDACTED]@", txt)
    txt = re.sub(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{4,}", r"\1 [REDACTED]", txt)
    txt = _SENSITIVE_QUOTED_KV_RE.sub(r"\1\2[REDACTED]\2", txt)
    txt = _SENSITIVE_KV_RE.sub(r"\1[REDACTED]", txt)
    return txt


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents automatic redirect following during read-only Kiterunner evidence verification."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _is_rfc2606_doc_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    return h in _RFC2606_DOC_HOSTS or any(h.endswith(sfx) for sfx in _RFC2606_DOC_SUFFIXES)


def _host_matches_authorized_scope(host: str, authorized_hosts: Optional[List[str]]) -> bool:
    if not authorized_hosts:
        return True
    h = (host or "").strip().lower().rstrip(".")
    for raw_a in authorized_hosts:
        a = (urlsplit(str(raw_a)).hostname or str(raw_a)).strip().lower().rstrip(".")
        if not a:
            continue
        if h == a or (not any(c.isdigit() for c in a.replace(".", "")) and h.endswith(f".{a}")):
            return True
    return False


def _validate_probe_scope_and_isolation(
    origin: str,
    exec_ctx: Optional[Dict[str, Any]] = None,
    authorized_hosts_fallback: Optional[List[str]] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Verifies target origin is strictly authorized and reachable within real network isolation:
    - Enforces http/https only
    - Skips RFC2606 offline test hosts
    - Blocks metadata IPs unconditionally
    - Enforces session authorized_hosts & authorized_ports
    - Enforces network_mode == 'none' and local_lab Docker network boundaries without trusting
      target_validator mocks to bypass network namespace reality.
    """
    try:
        parsed = urlsplit(origin)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        scheme = (parsed.scheme or "").lower()
        if not host or scheme not in ("http", "https"):
            return False, "invalid_scheme_or_host"
        if _is_rfc2606_doc_host(host):
            return False, "offline_rfc2606_doc_host"
        if host in ("169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"):
            return False, "blocked_metadata_endpoint"

        eff_port = parsed.port or (443 if scheme == "https" else 80)
        ctx = exec_ctx or {}
        auth_hosts = ctx.get("authorized_hosts") or authorized_hosts_fallback or []
        if auth_hosts and not _host_matches_authorized_scope(host, auth_hosts):
            return False, "outside_session_authorized_hosts"

        auth_ports = ctx.get("authorized_ports") or []
        if auth_ports:
            try:
                allowed_p = {int(p) for p in auth_ports}
                if eff_port not in allowed_p:
                    return False, "outside_session_authorized_ports"
            except Exception:
                return False, "invalid_authorized_ports_policy"

        net_mode = str(ctx.get("network_mode") or "").strip().lower()
        if net_mode == "none":
            return False, "verification_blocked_network_none"

        if ctx.get("authorization_mode") == "local_lab":
            if net_mode:
                from core.target_validator import verify_lab_network_isolation
                ok_net, _, _ = verify_lab_network_isolation(net_mode)
                if not ok_net:
                    return False, "lab_network_isolation_unverified"
                # Host Python process cannot cross into non-loopback container-only lab bridge network safely
                if host not in ("127.0.0.1", "localhost", "::1"):
                    return False, "verification_unavailable_isolated_docker_network"
            from core.target_validator import validate_target_decision, TargetValidationError
            try:
                validate_target_decision(origin, check_dns=False, verify_lab_network=True)
                return True, None
            except TargetValidationError:
                return False, "target_policy_rejected"

        from core.target_validator import is_safe_host_or_ip
        is_safe, _ = is_safe_host_or_ip(host)
        if not is_safe:
            return False, "ssrf_private_or_unsafe_host"
        return True, None
    except Exception:
        return False, "probe_scope_validation_error"


def _is_probe_origin_allowed(origin: str, exec_ctx: Optional[Dict[str, Any]] = None) -> bool:
    ok, _ = _validate_probe_scope_and_isolation(origin, exec_ctx=exec_ctx)
    return ok


def _is_redirect_within_authorized_scope(
    location: str,
    origin: str,
    exec_ctx: Optional[Dict[str, Any]] = None,
    authorized_hosts_fallback: Optional[List[str]] = None,
) -> Tuple[bool, Optional[str]]:
    """Checks whether a redirect Location stays inside the authorized origin/scope."""
    loc = (location or "").strip()
    if not loc:
        return True, None
    try:
        resolved = urljoin(origin.rstrip("/") + "/", loc)
        rp = urlsplit(resolved)
        r_host = (rp.hostname or "").strip().lower().rstrip(".")
        r_scheme = (rp.scheme or "").lower()
        op = urlsplit(origin)
        o_host = (op.hostname or "").strip().lower().rstrip(".")
        o_port = op.port or (443 if (op.scheme or "").lower() == "https" else 80)
        r_port = rp.port or (443 if r_scheme == "https" else 80)

        if r_scheme not in ("http", "https") or not r_host:
            return False, "unauthorized_redirect_scheme_or_host"
        if r_host in ("169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"):
            return False, "unauthorized_redirect_metadata"
        if r_host != o_host or r_port != o_port:
            ctx_hosts = (exec_ctx or {}).get("authorized_hosts") or authorized_hosts_fallback or [o_host]
            if not _host_matches_authorized_scope(r_host, ctx_hosts):
                return False, "unauthorized_external_redirect"
        return True, None
    except Exception:
        return False, "invalid_redirect_location"


def _is_generic_json_error_payload(parsed_obj: Any) -> bool:
    """Detects generic error-only JSON bodies (e.g. {'error':'Not Found'}) vs real API resources."""
    if not isinstance(parsed_obj, dict) or not parsed_obj:
        return False
    keys_low = {str(k).strip().lower() for k in parsed_obj.keys()}
    if not keys_low.issubset(_GENERIC_JSON_ERROR_KEYS):
        return False
    combined = " ".join(str(v).lower() for v in parsed_obj.values() if isinstance(v, (str, int, float)))
    if any(tok in combined for tok in ("not found", "no route", "cannot get", "does not exist", "page not found", "404")):
        return True
    if keys_low & {"error", "err", "detail", "message"} and not (keys_low - _GENERIC_JSON_ERROR_KEYS):
        return True
    return False


def _compute_normalized_body_hash(body_bytes: bytes, url: str) -> str:
    """
    Hashes HTTP response body after normalizing reflected request path occurrences in memory.
    Used only for structural template matching; zero raw body text is ever persisted.
    """
    req_path = urlsplit(url or "").path or "/"
    if len(req_path) <= 1:
        return hashlib.sha256(body_bytes).hexdigest()[:16]
    norm_text = body_bytes.decode("utf-8", errors="replace")
    variants = {req_path, req_path.rstrip("/"), req_path.lstrip("/")}
    for variant in sorted((v for v in variants if len(v) > 1), key=len, reverse=True):
        norm_text = re.sub(re.escape(variant), "/__YS_PATH__", norm_text, flags=re.IGNORECASE)
    return hashlib.sha256(norm_text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _extract_top_path_prefix(path_val: str) -> str:
    """Returns canonical depth-1 prefix (e.g. '/api') or '' for root."""
    stripped = (path_val or "").strip().strip("/")
    if not stripped:
        return ""
    return "/" + stripped.split("/", 1)[0].lower()


def _extract_two_segment_prefix(path_val: str) -> str:
    """Returns canonical resource prefix ('/api/users', or '/api/v1/users' for versioned paths) when >=2 segments, else ''."""
    stripped = (path_val or "").strip().strip("/")
    parts = [seg for seg in stripped.split("/") if seg]
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and re.match(r"^v\d+$", parts[1], flags=re.IGNORECASE):
        return "/" + "/".join(parts[:3]).lower()
    return "/" + "/".join(parts[:2]).lower()


def _analyze_http_probe_payload(
    sc: int,
    hdrs: Dict[str, str],
    body_bytes: bytes,
    url: str,
    exec_ctx: Optional[Dict[str, Any]] = None,
    authorized_hosts_fallback: Optional[List[str]] = None,
    verified_via: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Analyzes HTTP response metadata/structure in memory without persisting body snippets.
    Only structural flags, hashed fingerprints, length, content-type, and redacted headers remain.
    """
    raw_ct = (hdrs.get("content-type") or "").split(";", 1)[0].strip().lower()
    location_raw = (hdrs.get("location") or "").strip()
    redir_in_scope, redir_err = _is_redirect_within_authorized_scope(
        location_raw, url, exec_ctx=exec_ctx, authorized_hosts_fallback=authorized_hosts_fallback
    )
    location_safe = _redact_sensitive_text(location_raw) if location_raw else None
    allow_hdr = (hdrs.get("allow") or "").strip()
    www_auth_safe = _redact_sensitive_text((hdrs.get("www-authenticate") or "").strip()) or None
    cl_hdr = hdrs.get("content-length")
    body_len = int(cl_hdr) if (cl_hdr and str(cl_hdr).isdigit()) else len(body_bytes)
    text_body = body_bytes.decode("utf-8", errors="replace")
    text_stripped = text_body.lstrip()
    text_low = text_body.lower()
    body_hash = hashlib.sha256(body_bytes).hexdigest()[:16]
    normalized_body_hash = _compute_normalized_body_hash(body_bytes, url)

    is_json = False
    is_generic_json_error = False
    if "json" in raw_ct or (text_stripped.startswith("{") or text_stripped.startswith("[")):
        try:
            parsed_json = json.loads(text_body)
            if isinstance(parsed_json, (dict, list)):
                is_json = True
                is_generic_json_error = _is_generic_json_error_payload(parsed_json)
        except Exception:
            is_json = False

    is_xml_api = False
    is_generic_xml_error = False
    if not is_json and (
        raw_ct in ("application/xml", "text/xml", "application/soap+xml")
        or (text_stripped.startswith("<") and not text_stripped[:32].lower().startswith(("<!doctype html", "<html")))
    ):
        if not ("<html" in text_low[:200] or "<body" in text_low[:400]):
            is_xml_api = bool(re.search(r"<[A-Za-z_][\w:.-]*[\s>]", text_stripped))
            if is_xml_api and any(tok in text_low for tok in ("<error>", "<fault>", "not found", "404")):
                is_generic_xml_error = True

    is_api_doc_ui = any(m in text_low for m in _API_DOC_UI_MARKERS)
    is_html = (
        ("html" in raw_ct or text_stripped[:32].lower().startswith(("<!doctype html", "<html")))
        and not is_json
        and not is_xml_api
    )
    is_spa_shell = is_html and not is_api_doc_ui and any(
        m in text_low for m in (
            "<div id=\"root\"", "<div id='root'", "<div id=root",
            "<div id=\"app\"", "<div id='app'", "<div id=app",
            "<app-root", "ng-version=", "<div id=\"__next\"", "__next_data__",
            "loading spa", "please enable javascript",
        )
    )
    is_challenge = any(m in text_low for m in _CHALLENGE_BODY_MARKERS)
    is_soft_404 = any(m in text_low for m in _SOFT_404_BODY_MARKERS)
    is_auth_error = sc in (401, 403) and any(
        m in text_low for m in (
            "unauthorizederror",
            "no authorization header",
            "authorization header",
            "invalid token",
            "jwt",
            "token expired",
            "missing authentication",
            "authentication required",
            "unauthenticated",
        )
    )
    is_yaml_openapi = (
        raw_ct in ("application/yaml", "text/yaml", "application/x-yaml", "application/openapi+yaml")
        or ("openapi:" in text_low and "paths:" in text_low)
        or ("swagger:" in text_low and "paths:" in text_low)
    )

    out: Dict[str, Any] = {
        "probe_performed": True,
        "probe_status_code": sc,
        "probe_content_type": raw_ct or None,
        "probe_location": location_safe,
        "redirect_out_of_scope": not redir_in_scope,
        "redirect_scope_reason": redir_err,
        "probe_allow": allow_hdr or None,
        "probe_www_authenticate": www_auth_safe,
        "probe_body_length": body_len,
        "probe_body_hash": body_hash,
        "probe_normalized_body_hash": normalized_body_hash,
        "is_json": is_json,
        "is_generic_json_error": is_generic_json_error,
        "is_xml_api": is_xml_api,
        "is_generic_xml_error": is_generic_xml_error,
        "is_yaml_openapi": is_yaml_openapi,
        "is_api_doc_ui": is_api_doc_ui,
        "is_html": is_html,
        "is_spa_shell": is_spa_shell,
        "is_challenge": is_challenge,
        "is_soft_404": is_soft_404,
        "is_auth_error": is_auth_error,
    }
    if verified_via:
        out["verified_via"] = verified_via
    return out


_DOCKER_LAB_GET_VERIFIER_PY = r'''
import hashlib, json, re, ssl, sys, urllib.error, urllib.request
from urllib.parse import urlsplit

class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

cfg = json.load(open(sys.argv[1], "r", encoding="utf-8"))
allowed_hosts = {str(h).strip().lower().rstrip(".") for h in (cfg.get("authorized_hosts") or []) if str(h).strip()}
allowed_ports = {int(p) for p in (cfg.get("authorized_ports") or [])}
blocked_meta = {"169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"}
ctx = ssl._create_unverified_context()
opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), NoRedir())

def allowed_target(u):
    p = urlsplit(u)
    h = (p.hostname or "").strip().lower().rstrip(".")
    sch = (p.scheme or "").lower()
    port = p.port or (443 if sch == "https" else 80)
    if sch not in ("http", "https") or not h or h in blocked_meta:
        return False, "invalid_or_blocked_target"
    if allowed_hosts and h not in allowed_hosts and not any(h.endswith("." + ah) for ah in allowed_hosts if not any(c.isdigit() for c in ah)):
        return False, "outside_session_authorized_hosts"
    if allowed_ports and port not in allowed_ports:
        return False, "outside_session_authorized_ports"
    return True, None

def norm_body_hash(body, u):
    rp = urlsplit(u or "").path or "/"
    if len(rp) <= 1:
        return hashlib.sha256(body).hexdigest()[:16]
    nt = body.decode("utf-8", errors="replace")
    variants = sorted({v for v in (rp, rp.rstrip("/"), rp.lstrip("/")) if len(v) > 1}, key=len, reverse=True)
    for v in variants:
        nt = re.sub(re.escape(v), "/__YS_PATH__", nt, flags=re.IGNORECASE)
    return hashlib.sha256(nt.encode("utf-8", errors="replace")).hexdigest()[:16]

def fetch_get(u):
    ok, err = allowed_target(u)
    if not ok:
        return {"ok": False, "skip_reason": err}
    req = urllib.request.Request(
        u, method="GET",
        headers={"User-Agent": "Mozilla/5.0 (compatible; YemScan-Verify/1.0)", "Accept": "application/json, application/xml, text/plain, text/html;q=0.5, */*;q=0.1"}
    )
    sc = None; hdrs = {}; body = b""
    try:
        with opener.open(req, timeout=3.0) as r:
            sc = getattr(r, "status", None) or r.getcode()
            if r.headers: hdrs = {k.lower(): v for k, v in r.headers.items()}
            body = r.read(131072) or b""
    except urllib.error.HTTPError as he:
        sc = he.code
        if he.headers: hdrs = {k.lower(): v for k, v in he.headers.items()}
        try: body = he.read(131072) or b""
        except Exception: body = b""
    except Exception as exc:
        return {"ok": False, "skip_reason": f"docker_lab_io_error:{type(exc).__name__}"}
    if not isinstance(sc, int):
        return {"ok": False, "skip_reason": "no_status_code"}
    text_body = body.decode("utf-8", errors="replace")
    text_stripped = text_body.lstrip()
    text_low = text_body.lower()
    raw_ct = (hdrs.get("content-type") or "").split(";", 1)[0].strip().lower()
    cl_hdr = hdrs.get("content-length")
    body_len = int(cl_hdr) if (cl_hdr and str(cl_hdr).isdigit()) else len(body)
    body_hash = hashlib.sha256(body).hexdigest()[:16]
    normalized_body_hash = norm_body_hash(body, u)
    gen_keys = {"error", "err", "message", "msg", "detail", "details", "code", "status", "statuscode", "path", "timestamp"}
    is_json = False; is_generic_json_error = False
    if "json" in raw_ct or text_stripped.startswith("{") or text_stripped.startswith("["):
        try:
            pj = json.loads(text_body)
            if isinstance(pj, (dict, list)):
                is_json = True
                if isinstance(pj, dict) and pj:
                    kl = {str(k).strip().lower() for k in pj.keys()}
                    if kl.issubset(gen_keys) and (kl & {"error", "err", "detail", "message"} or any(tok in " ".join(str(v).lower() for v in pj.values()) for tok in ("not found", "no route", "cannot get"))):
                        is_generic_json_error = True
        except Exception:
            is_json = False
    is_xml_api = False; is_generic_xml_error = False
    if not is_json and (raw_ct in ("application/xml", "text/xml", "application/soap+xml") or (text_stripped.startswith("<") and not text_stripped[:32].lower().startswith(("<!doctype html", "<html")))):
        if not ("<html" in text_low[:200] or "<body" in text_low[:400]):
            is_xml_api = bool(re.search(r"<[A-Za-z_][\w:.-]*[\s>]", text_stripped))
            if is_xml_api and any(tok in text_low for tok in ("<error>", "<fault>", "not found", "404")):
                is_generic_xml_error = True
    is_api_doc_ui = any(m in text_low for m in ("swagger-ui", "swaggerui", "graphiql", "redoc", "\"openapi\":", "\"swagger\":", "openapi:", "swagger:"))
    is_html = ("html" in raw_ct or text_stripped[:32].lower().startswith(("<!doctype html", "<html"))) and not is_json and not is_xml_api
    is_spa_shell = is_html and not is_api_doc_ui and any(m in text_low for m in ("<div id=\"root\"", "<div id='root'", "<div id=root", "<div id=\"app\"", "<div id='app'", "<div id=app", "<app-root", "ng-version=", "<div id=\"__next\"", "__next_data__", "loading spa", "please enable javascript"))
    is_challenge = any(m in text_low for m in ("cf-browser-verification", "just a moment...", "attention required! | cloudflare", "enable javascript and cookies to continue", "g-recaptcha", "h-captcha"))
    is_soft_404 = any(m in text_low for m in ("404 not found", "page not found", "not found</title>", "the requested url was not found", "no route found", "no route matched", "cannot get /", "error 404"))
    is_auth_error = sc in (401, 403) and any(m in text_low for m in ("unauthorizederror", "no authorization header", "authorization header", "invalid token", "jwt", "token expired", "missing authentication", "authentication required", "unauthenticated"))
    is_yaml_openapi = raw_ct in ("application/yaml", "text/yaml", "application/x-yaml", "application/openapi+yaml") or ("openapi:" in text_low and "paths:" in text_low) or ("swagger:" in text_low and "paths:" in text_low)
    return {
        "ok": True,
        "status_code": sc,
        "content_type": raw_ct or None,
        "location": (hdrs.get("location") or "").strip(),
        "allow": (hdrs.get("allow") or "").strip(),
        "www_authenticate": (hdrs.get("www-authenticate") or "").strip(),
        "body_length": body_len,
        "body_hash": body_hash,
        "normalized_body_hash": normalized_body_hash,
        "is_json": is_json,
        "is_generic_json_error": is_generic_json_error,
        "is_xml_api": is_xml_api,
        "is_generic_xml_error": is_generic_xml_error,
        "is_yaml_openapi": is_yaml_openapi,
        "is_api_doc_ui": is_api_doc_ui,
        "is_html": is_html,
        "is_spa_shell": is_spa_shell,
        "is_challenge": is_challenge,
        "is_soft_404": is_soft_404,
        "is_auth_error": is_auth_error,
    }

for item in (cfg.get("canaries") or []):
    res = fetch_get(item["canary_url"])
    res.update({"kind": "canary", "origin": item["origin"], "key": item.get("key"), "prefix": item.get("prefix")})
    print(json.dumps(res, ensure_ascii=False))
for item in (cfg.get("probes") or []):
    res = fetch_get(item["url"])
    res.update({"kind": "probe", "method": "GET", "url": item["url"]})
    print(json.dumps(res, ensure_ascii=False))
'''


def _run_docker_lab_verification_batch(
    session_dir: str,
    scan_id: str,
    network_mode: str,
    canary_requests: List[Dict[str, Any]],
    probe_urls: List[str],
    exec_ctx: Dict[str, Any],
    authorized_hosts_fallback: Optional[List[str]],
    budget_seconds: float,
    orig_sc_bounds: Dict[str, Tuple[Set[int], Dict[int, List[int]]]],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[Tuple[str, str], Dict[str, Any]], Optional[str]]:
    """
    Executes read-only GET canary & verification probes inside the verified isolated
    Docker Lab network (`network_mode`) without modifying state or leaking body snippets.
    """
    from core.runner import is_docker_available, run_docker_tool
    from core.target_validator import verify_lab_network_isolation

    canary_out: Dict[str, Dict[str, Any]] = {}
    probe_out: Dict[Tuple[str, str], Dict[str, Any]] = {}

    if not canary_requests and not probe_urls:
        return canary_out, probe_out, None
    if not network_mode or network_mode == "none":
        return canary_out, probe_out, "verification_blocked_network_none"

    ok_net, _, _ = verify_lab_network_isolation(network_mode)
    if not ok_net:
        return canary_out, probe_out, "lab_network_isolation_unverified"
    if not is_docker_available():
        return canary_out, probe_out, "docker_unavailable_for_lab_verification"

    verify_image = os.getenv("YEMENSCAN_LAB_VERIFY_IMAGE", "yemenscan1-web:latest").strip() or "yemenscan1-web:latest"
    auth_hosts = list(exec_ctx.get("authorized_hosts") or authorized_hosts_fallback or [])
    auth_ports = list(exec_ctx.get("authorized_ports") or [])

    req_name = f"_kr_lab_verify_{secrets.token_hex(4)}.json"
    req_path = os.path.join(session_dir, req_name)
    try:
        with open(req_path, "w", encoding="utf-8") as rf:
            json.dump(
                {
                    "authorized_hosts": auth_hosts,
                    "authorized_ports": auth_ports,
                    "canaries": canary_requests,
                    "probes": [{"url": u, "method": "GET"} for u in probe_urls],
                },
                rf,
                ensure_ascii=False,
            )

        timeout_s = max(10, min(60, int(max(5.0, budget_seconds))))
        ok_run, out_run = run_docker_tool(
            verify_image,
            ["python", "-c", _DOCKER_LAB_GET_VERIFIER_PY, f"/data/{req_name}"],
            session_dir,
            timeout=timeout_s,
            scan_id=scan_id,
            retries=0,
            network_mode=network_mode,
        )
        if not ok_run:
            return canary_out, probe_out, "docker_lab_verification_execution_failed"

        parsed_rows = 0
        for line in (out_run or "").splitlines():
            ls = line.strip()
            if not ls.startswith("{"):
                continue
            try:
                row = json.loads(ls)
            except Exception:
                continue
            parsed_rows += 1
            kind = row.get("kind")
            if kind == "canary":
                orig = str(row.get("origin") or "")
                ckey = str(row.get("key") or orig)
                if not ckey:
                    continue
                if not row.get("ok"):
                    canary_out[ckey] = {"performed": False, "skip_reason": row.get("skip_reason") or "docker_lab_canary_failed"}
                    continue
                sc = row.get("status_code")
                resp_len = row.get("body_length") or 0
                is_challenge = bool(row.get("is_challenge"))
                sc_s, len_map = orig_sc_bounds.get(orig, (set(), {}))
                bounds = {k_sc: (min(vs), max(vs)) for k_sc, vs in len_map.items() if vs}
                is_wildcard = False
                if isinstance(sc, int) and sc in sc_s:
                    # Compare against actual observed lengths for this status code (avoid min..max bracketing gap)
                    len_candidates = (len_map.get(sc) if isinstance(len_map, dict) else None) or []
                    if len_candidates:
                        is_wildcard = any(
                            max(0, l_val - max(60, int(0.10 * l_val))) <= resp_len <= (l_val + max(60, int(0.10 * l_val)))
                            for l_val in len_candidates
                        )
                    else:
                        min_l, max_l = bounds.get(sc, (resp_len, resp_len))
                        lo = max(0, min_l - max(60, int(0.10 * min_l)))
                        hi = max_l + max(60, int(0.10 * max_l))
                        if lo <= resp_len <= hi:
                            is_wildcard = True
                c_res: Dict[str, Any] = {
                    "performed": True,
                    "skip_reason": None,
                    "confirmed_spurious": bool(is_challenge or is_wildcard),
                    "is_challenge": is_challenge,
                    "is_wildcard": is_wildcard,
                    "status_code": sc,
                    "body_length": resp_len,
                    "content_type": row.get("content_type"),
                    "body_hash": row.get("body_hash"),
                    "normalized_body_hash": row.get("normalized_body_hash"),
                    "is_html": bool(row.get("is_html")),
                    "is_spa_shell": bool(row.get("is_spa_shell")),
                    "is_soft_404": bool(row.get("is_soft_404")),
                    "is_api_doc_ui": bool(row.get("is_api_doc_ui")),
                    "is_generic_json_error": bool(row.get("is_generic_json_error")),
                    "is_generic_xml_error": bool(row.get("is_generic_xml_error")),
                    "prefix": row.get("prefix"),
                    "matched_status_codes": set(),
                    "verified_via": "docker_lab_network",
                }
                if c_res["confirmed_spurious"]:
                    if isinstance(sc, int) and sc in sc_s:
                        c_res["matched_status_codes"] = {sc}
                    elif is_challenge:
                        c_res["matched_status_codes"] = set(sc_s)
                canary_out[ckey] = c_res
            elif kind == "probe":
                u = str(row.get("url") or "")
                if not u:
                    continue
                if not row.get("ok"):
                    probe_out[("GET", u)] = {"probe_performed": False, "probe_skipped_reason": row.get("skip_reason") or "docker_lab_probe_failed"}
                    continue
                loc_raw = str(row.get("location") or "").strip()
                redir_ok, redir_err = _is_redirect_within_authorized_scope(
                    loc_raw, u, exec_ctx=exec_ctx, authorized_hosts_fallback=authorized_hosts_fallback
                )
                probe_out[("GET", u)] = {
                    "probe_performed": True,
                    "probe_status_code": row.get("status_code"),
                    "probe_content_type": row.get("content_type"),
                    "probe_location": _redact_sensitive_text(loc_raw) if loc_raw else None,
                    "redirect_out_of_scope": not redir_ok,
                    "redirect_scope_reason": redir_err,
                    "probe_allow": (row.get("allow") or "").strip() or None,
                    "probe_www_authenticate": _redact_sensitive_text(row.get("www_authenticate") or "") or None,
                    "probe_body_length": row.get("body_length"),
                    "probe_body_hash": row.get("body_hash"),
                    "probe_normalized_body_hash": row.get("normalized_body_hash"),
                    "is_json": bool(row.get("is_json")),
                    "is_generic_json_error": bool(row.get("is_generic_json_error")),
                    "is_xml_api": bool(row.get("is_xml_api")),
                    "is_generic_xml_error": bool(row.get("is_generic_xml_error")),
                    "is_yaml_openapi": bool(row.get("is_yaml_openapi")),
                    "is_api_doc_ui": bool(row.get("is_api_doc_ui")),
                    "is_html": bool(row.get("is_html")),
                    "is_spa_shell": bool(row.get("is_spa_shell")),
                    "is_challenge": bool(row.get("is_challenge")),
                    "is_soft_404": bool(row.get("is_soft_404")),
                    "is_auth_error": bool(row.get("is_auth_error")),
                    "verified_via": "docker_lab_network",
                }
        if parsed_rows == 0:
            return canary_out, probe_out, "docker_lab_verification_no_structured_output"
        return canary_out, probe_out, None
    except Exception as exc:
        if is_lifecycle_abort_exception(exc):
            raise
        return canary_out, probe_out, f"docker_lab_verification_error:{type(exc).__name__}"
    finally:
        if os.path.exists(req_path):
            try:
                os.remove(req_path)
            except Exception:
                pass


def _probe_endpoint_evidence(
    url: str,
    method: str,
    exec_ctx: Optional[Dict[str, Any]] = None,
    authorized_hosts_fallback: Optional[List[str]] = None,
    timeout: float = 2.5,
) -> Dict[str, Any]:
    """
    Performs a single read-only, non-redirect-following GET verification probe
    to corroborate content_type, redirect location, and response structure.
    NEVER replays state-mutating methods (POST/PUT/DELETE/PATCH).
    """
    m_up = (method or "GET").strip().upper()
    if m_up != "GET":
        return {
            "probe_performed": False,
            "probe_skipped_reason": "non_get_mutating_safety",
        }
    allowed, skip_reason = _validate_probe_scope_and_isolation(
        url, exec_ctx=exec_ctx, authorized_hosts_fallback=authorized_hosts_fallback
    )
    if not allowed:
        return {
            "probe_performed": False,
            "probe_skipped_reason": skip_reason or "origin_blocked_or_isolated",
        }

    ctx = ssl._create_unverified_context()
    probe_host = (urlsplit(url).hostname or "").strip().lower()
    opener_handlers = [
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    ]
    if probe_host in ("127.0.0.1", "localhost", "::1") or (exec_ctx or {}).get("authorization_mode") == "local_lab":
        opener_handlers.insert(0, urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*opener_handlers)
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; YemScan-Verify/1.0)",
            "Accept": "application/json, application/xml, text/plain, text/html;q=0.5, */*;q=0.1",
        },
    )
    sc: Optional[int] = None
    hdrs: Dict[str, str] = {}
    body_bytes = b""
    try:
        with opener.open(req, timeout=timeout) as resp:
            sc = getattr(resp, "status", None) or resp.getcode()
            if resp.headers:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body_bytes = resp.read(131072) or b""
    except urllib.error.HTTPError as herr:
        sc = herr.code
        if herr.headers:
            hdrs = {k.lower(): v for k, v in herr.headers.items()}
        try:
            body_bytes = herr.read(131072) or b""
        except Exception:
            body_bytes = b""
    except Exception as exc:
        return {
            "probe_performed": False,
            "probe_skipped_reason": f"probe_io_error:{type(exc).__name__}",
        }

    if not isinstance(sc, int):
        return {"probe_performed": False, "probe_skipped_reason": "no_status_code"}

    return _analyze_http_probe_payload(
        sc=sc,
        hdrs=hdrs,
        body_bytes=body_bytes,
        url=url,
        exec_ctx=exec_ctx,
        authorized_hosts_fallback=authorized_hosts_fallback,
    )


_PROGRESS_FRACTION_RE = re.compile(r"\((\d+)\s*/\s*(\d+)(?:,|\))")
_QUICK_SCAN_ROUTES_RE = re.compile(r'"routes"\s*:\s*(\d+).*?"finished quick scan"', re.IGNORECASE)
_SCAN_COMPLETE_RESULTS_RE = re.compile(r'"results"\s*:\s*(\d+).*?"scan complete"', re.IGNORECASE)
_QUARANTINED_TRUE_RE = re.compile(r'"quarantined"\s*:\s*true\b', re.IGNORECASE)
_QUARANTINED_FALSE_RE = re.compile(r'"quarantined"\s*:\s*false\b', re.IGNORECASE)
_EMBEDDED_JSON_OBJ_RE = re.compile(r"\{[^{}]*\}")
_TLS_ERR_RE = re.compile(r"\btls\b", re.IGNORECASE)


def _extract_kiterunner_json_records(segment: str) -> List[Dict[str, Any]]:
    """Extracts JSON log objects from a stderr chunk (handles progress bar text glued before JSON)."""
    records: List[Dict[str, Any]] = []
    s = segment.strip()
    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                return [obj]
        except Exception:
            pass
    for match in _EMBEDDED_JSON_OBJ_RE.finditer(s):
        try:
            obj = json.loads(match.group(0))
            if isinstance(obj, dict):
                records.append(obj)
        except Exception:
            continue
    return records


def _parse_kiterunner_stderr_summary(stderr_text: str) -> Dict[str, Any]:
    """
    Extracts sanitized operational telemetry and request accounting from Kiterunner stderr logs.
    - Never treats missing/empty stderr or standalone 'scan complete' messages as proof of completeness.
    - Distinguishes explicit `"quarantined": true` vs `"quarantined": false` and config echoes.
    - Accounts for planned, executed, skipped, and failed requests across phases.
    """
    txt = _redact_sensitive_text(stderr_text or "")
    telemetry_present = bool(txt.strip())

    quarantined_targets: List[str] = []
    quarantine_causes: Set[str] = set()
    connection_error_entries: List[str] = []
    seen_conn_err_entries: Set[str] = set()
    timeout_warnings = 0
    connection_errors = 0
    failed_request_logs = 0
    failed_requests = 0

    def _record_conn_err(entry: str) -> None:
        s_entry = (entry or "").strip()[:240]
        if s_entry and s_entry not in seen_conn_err_entries and len(connection_error_entries) < 200:
            seen_conn_err_entries.add(s_entry)
            connection_error_entries.append(s_entry)
    prompt_blocked = False
    failed_preflight = False
    has_kr_structured_log = False
    finished_quick_scan = False
    quick_scan_routes: Optional[int] = None
    phase2_scan_depth: Optional[int] = None
    no_results_quick_scan = False
    scan_complete = False
    scan_complete_results: Optional[int] = None
    phase1_results: Optional[int] = None
    phase2_results: Optional[int] = None

    phases: List[Dict[str, Any]] = []
    cur_done: Optional[int] = None
    cur_total: Optional[int] = None

    def _flush_phase(phase_name: str):
        nonlocal cur_done, cur_total
        if cur_total is not None and cur_total > 0 and cur_done is not None:
            bounded_done = min(cur_done, cur_total)
            pct = round(min(100.0, (100.0 * bounded_done) / cur_total), 2)
            phases.append({
                "phase": phase_name,
                "done": cur_done,
                "total": cur_total,
                "progress_pct": pct,
                "complete": cur_done >= cur_total,
            })
        cur_done, cur_total = None, None

    # Split on both \r and \n because progressbar uses \r updates
    raw_chunks = txt.replace("\r", "\n").splitlines()
    for line in raw_chunks:
        ls = line.strip()
        if not ls:
            continue

        # Progress bar snapshots e.g. "(1578/2090, 17 it/s)" (even when JSON log is glued on the same line)
        if "% |" in ls or "it/s)" in ls.lower():
            m_prog = _PROGRESS_FRACTION_RE.search(ls)
            if m_prog:
                d_val, t_val = int(m_prog.group(1)), int(m_prog.group(2))
                if t_val > 0 and 0 <= d_val <= t_val:
                    cur_done, cur_total = d_val, t_val

        # Evaluate embedded/whole JSON records cleanly (handles whitespace & progress-bar concatenation)
        json_recs = _extract_kiterunner_json_records(ls)
        non_json_text = _EMBEDDED_JSON_OBJ_RE.sub(" ", ls).strip() if json_recs else ls

        for rec in json_recs:
            has_kr_structured_log = True
            msg_val = str(rec.get("message") or rec.get("msg") or "").strip().lower()
            err_val = str(rec.get("error") or "").strip().lower()
            lvl_val = str(rec.get("level") or "").strip().lower()

            rec_is_config = (
                msg_val == "scan options"
                or "quarantine-threshold" in rec
                or "max-timeout" in rec
            )
            if msg_val == "finished quick scan":
                finished_quick_scan = True
                if isinstance(rec.get("routes"), int):
                    quick_scan_routes = rec["routes"]
                if isinstance(rec.get("phase2-scan-depth"), int):
                    phase2_scan_depth = rec["phase2-scan-depth"]
                _flush_phase("phase1_quick_scan")
            elif "no results found; quick scan complete" in msg_val:
                no_results_quick_scan = True
                finished_quick_scan = True
                _flush_phase("phase1_quick_scan")
            elif msg_val == "scan complete":
                scan_complete = True
                if isinstance(rec.get("results"), int):
                    scan_complete_results = rec["results"]
                if isinstance(rec.get("phase1_results"), int):
                    phase1_results = rec["phase1_results"]
                if isinstance(rec.get("phase2_results"), int):
                    phase2_results = rec["phase2_results"]
                _flush_phase("phase2_or_full_scan")

            if "errfailedpreflight" in err_val or ("failed preflight" in msg_val and lvl_val != "debug"):
                failed_preflight = True

            if rec_is_config:
                continue

            q_flag = rec.get("quarantined")
            if q_flag is True:
                quarantined_targets.append(json.dumps(rec, ensure_ascii=False)[:240])
                if rec.get("cause"):
                    quarantine_causes.add(str(rec.get("cause")).strip())
            elif q_flag is False:
                # Explicit quarantined=false is NOT a quarantine stop unless message separately confirms quarantine
                if msg_val in ("target quarantined", "quarantining host", "quarantining target"):
                    quarantined_targets.append(json.dumps(rec, ensure_ascii=False)[:240])
                    if rec.get("cause"):
                        quarantine_causes.add(str(rec.get("cause")).strip())
            elif (
                msg_val in ("target quarantined", "quarantining host", "quarantining target")
                or "target quarantined" in msg_val
                or "quarantining" in msg_val
                or "errtargetquarantined" in err_val
            ):
                quarantined_targets.append(json.dumps(rec, ensure_ascii=False)[:240])
                if rec.get("cause"):
                    quarantine_causes.add(str(rec.get("cause")).strip())
                elif str(rec.get("reason") or "").strip().lower() == "request_failures":
                    quarantine_causes.add("transport_errors")
                elif str(rec.get("reason") or "").strip().lower() == "consecutive_hits":
                    quarantine_causes.add("repetitive_or_generic_responses")

            combined_err = f"{msg_val} {err_val}".strip()
            is_discard = msg_val == "request was not valid. discarding"
            rec_failed = False
            if msg_val == "failed request":
                failed_request_logs += 1
                rec_failed = True
            if not is_discard and ("timeout" in combined_err or "deadline exceeded" in combined_err or "i/o timeout" in combined_err):
                timeout_warnings += 1
                rec_failed = True
            if not is_discard and (
                "connection refused" in combined_err
                or "connection reset" in combined_err
                or "unexpected eof" in combined_err
                or re.search(r"\beof\b", combined_err)
                or _TLS_ERR_RE.search(combined_err)
                or "dial tcp" in combined_err
            ):
                connection_errors += 1
                _record_conn_err(json.dumps(rec, ensure_ascii=False)[:240])
                rec_failed = True
            if rec_failed:
                failed_requests += 1

        if non_json_text:
            low = non_json_text.lower()
            is_config_echo = (
                '"message":"scan options"' in low
                or '"message": "scan options"' in low
                or '"quarantine-threshold"' in low
                or '"max-timeout"' in low
                or "options loaded:" in low
            )
            if is_config_echo:
                has_kr_structured_log = True

            if "beginning quick scan" in low or "beginning scan" in low or "performing preflight" in low:
                has_kr_structured_log = True

            if "finished quick scan" in low and not json_recs:
                has_kr_structured_log = True
                finished_quick_scan = True
                mq = _QUICK_SCAN_ROUTES_RE.search(non_json_text)
                if mq:
                    quick_scan_routes = int(mq.group(1))
                _flush_phase("phase1_quick_scan")

            if "no results found; quick scan complete" in low and not json_recs:
                has_kr_structured_log = True
                no_results_quick_scan = True
                finished_quick_scan = True
                _flush_phase("phase1_quick_scan")

            if ('"message":"scan complete"' in low or '"message": "scan complete"' in low or re.search(r"\bscan complete\b", low)) and not json_recs:
                has_kr_structured_log = True
                scan_complete = True
                ms = _SCAN_COMPLETE_RESULTS_RE.search(non_json_text)
                if ms:
                    scan_complete_results = int(ms.group(1))
                _flush_phase("phase2_or_full_scan")

            if "continue scanning with full wordlist" in low:
                prompt_blocked = True

            if "errfailedpreflight" in low or ("failed preflight" in low and '"level":"debug"' not in low):
                failed_preflight = True

            if not is_config_echo:
                has_explicit_q_true = bool(_QUARANTINED_TRUE_RE.search(non_json_text))
                has_explicit_q_false = bool(_QUARANTINED_FALSE_RE.search(non_json_text))
                if (
                    has_explicit_q_true
                    or "target quarantined" in low
                    or "quarantining" in low
                    or ("quarantin" in low and not has_explicit_q_false)
                ):
                    quarantined_targets.append(ls[:240])
                line_failed = False
                if (
                    "timeout" in low
                    or "deadline exceeded" in low
                    or "i/o timeout" in low
                ) and '"message":"request was not valid. discarding"' not in low:
                    timeout_warnings += 1
                    line_failed = True
                if (
                    "connection refused" in low
                    or "connection reset" in low
                    or "unexpected eof" in low
                    or re.search(r"\beof\b", low)
                    or _TLS_ERR_RE.search(low)
                    or "dial tcp" in low
                ):
                    connection_errors += 1
                    _record_conn_err(ls[:240])
                    line_failed = True
                if line_failed:
                    failed_requests += 1

    # Flush any unclosed phase progress (e.g. abrupt timeout or crash mid-phase)
    _flush_phase("phase_active_or_aborted")

    planned_requests = sum(int(p["total"]) for p in phases)
    executed_requests = sum(int(min(p["done"], p["total"])) for p in phases)
    skipped_requests = sum(int(max(0, p["total"] - p["done"])) for p in phases)
    request_accounting_available = bool(phases)

    incomplete_reasons: List[str] = []
    if not telemetry_present:
        incomplete_reasons.append("missing_execution_logs")
    else:
        if quarantined_targets:
            incomplete_reasons.append("target_quarantined")
        if prompt_blocked:
            incomplete_reasons.append("interactive_prompt_blocked")
        if failed_preflight:
            incomplete_reasons.append("preflight_failed")
        if connection_errors > 0:
            incomplete_reasons.append("connection_errors")
        if not has_kr_structured_log:
            incomplete_reasons.append("missing_structured_telemetry")
        else:
            if not phases:
                incomplete_reasons.append("missing_phase_progress")
            elif any(not p["complete"] for p in phases) or skipped_requests > 0:
                incomplete_reasons.append("phase_progress_incomplete")
            if finished_quick_scan and not no_results_quick_scan and len(phases) < 2 and "phase_progress_incomplete" not in incomplete_reasons:
                incomplete_reasons.append("phase2_not_completed")
            if not (scan_complete or no_results_quick_scan):
                incomplete_reasons.append("missing_completion_marker")

    execution_incomplete = bool(incomplete_reasons)
    completion_evidence_sufficient = bool(
        telemetry_present
        and has_kr_structured_log
        and bool(phases)
        and planned_requests > 0
        and executed_requests >= planned_requests
        and skipped_requests == 0
        and (scan_complete or no_results_quick_scan)
        and not execution_incomplete
    )
    last_phase_pct = phases[-1]["progress_pct"] if phases else None

    request_accounting = {
        "planned_requests": planned_requests,
        "executed_requests": executed_requests,
        "skipped_requests": skipped_requests,
        "failed_requests": failed_requests,
        "available": request_accounting_available,
    }

    return {
        "telemetry_present": telemetry_present,
        "has_structured_logs": has_kr_structured_log,
        "completion_evidence_sufficient": completion_evidence_sufficient,
        "quarantined_targets": quarantined_targets,
        "quarantined_count": len(quarantined_targets),
        "quarantine_causes": sorted(quarantine_causes),
        "connection_error_entries": connection_error_entries,
        "timeout_warnings": timeout_warnings,
        "connection_errors": connection_errors,
        "failed_request_logs": failed_request_logs,
        "prompt_blocked_phase2": prompt_blocked,
        "failed_preflight": failed_preflight,
        "finished_quick_scan": finished_quick_scan,
        "quick_scan_routes": quick_scan_routes,
        "phase2_scan_depth": phase2_scan_depth,
        "no_results_quick_scan": no_results_quick_scan,
        "scan_complete": scan_complete,
        "scan_complete_results": scan_complete_results,
        "phase1_results": phase1_results,
        "phase2_results": phase2_results,
        "progress_phases": phases,
        "last_phase_progress_pct": last_phase_pct,
        "planned_requests": planned_requests,
        "executed_requests": executed_requests,
        "skipped_requests": skipped_requests,
        "failed_requests": failed_requests,
        "request_accounting": request_accounting,
        "execution_incomplete": execution_incomplete,
        "incomplete_reasons": incomplete_reasons,
    }


def _is_preserved_api_path(path_str: str) -> bool:
    p_low = (path_str or "").lower()
    return any(hint in p_low for hint in _PRESERVED_REAL_API_HINTS)


def _dedup_followed_http_redirects(
    targets: List[str],
    active_recs: Optional[List[Dict[str, Any]]],
) -> List[str]:
    """
    Eliminates http:// origins that HTTPX (-fhr) already observed redirecting onto
    an https:// target on the same host when the https:// origin is present in targets.
    """
    if not targets or not active_recs or len(targets) <= 1:
        return targets

    target_set = {t.rstrip("/") for t in targets}
    recs_by_url: Dict[str, Dict[str, Any]] = {}
    for rec in active_recs:
        if isinstance(rec, dict) and rec.get("url"):
            recs_by_url[str(rec["url"]).strip().rstrip("/")] = rec

    kept: List[str] = []
    for u in targets:
        p = urlsplit(u)
        if (p.scheme or "").lower() == "http":
            rec = recs_by_url.get(u.rstrip("/")) or {}
            final_u = str(rec.get("final_url") or rec.get("redirect_url") or rec.get("location") or "").strip().rstrip("/")
            chain = rec.get("chain_status_codes") or []
            started_with_redirect = (
                isinstance(chain, list) and len(chain) >= 2 and chain[0] in (301, 302, 303, 307, 308)
            )
            if final_u.startswith("https://"):
                fp = urlsplit(final_u)
                cand_https = f"https://{fp.netloc}".rstrip("/")
                if (fp.hostname or "").lower() == (p.hostname or "").lower() and cand_https in target_set:
                    continue
            if started_with_redirect:
                cand_https_same = f"https://{p.hostname}".rstrip("/")
                if cand_https_same in target_set:
                    continue
        kept.append(u)

    return kept or targets


def _find_fuzzy_cluster_indices(
    eps: List[Dict[str, Any]],
    refutable_html_paths: Optional[Set[str]] = None,
    verified_api_paths: Optional[Set[str]] = None,
) -> Tuple[Set[int], Set[int]]:
    """
    Detects dynamic-token Anti-Bot / Soft-404 wildcard clusters where content_length
    jitters slightly across >= 8 diverse endpoints of length >= 300 bytes on the same
    (origin, status_code), as well as reflected-path Soft-404 responses whose length
    shifts strictly by len(path). Never drops paths verified with distinct API evidence.
    """
    drop_indices: Set[int] = set()
    canary_suspects: Set[int] = set()
    if len(eps) < 8:
        return drop_indices, canary_suspects

    verified_ok = verified_api_paths or set()
    by_status: Dict[int, List[Tuple[int, int, str]]] = {}
    for idx, ep in enumerate(eps):
        clen = ep.get("content_length")
        sc = ep.get("status_code")
        path = (ep.get("path") or "").strip()
        if isinstance(clen, int) and clen >= 300 and isinstance(sc, int):
            by_status.setdefault(sc, []).append((idx, clen, path))

    for sc, items in by_status.items():
        if len(items) < 8:
            continue

        # 1. Tolerance-window clustering on raw content_length
        items_sorted = sorted(items, key=lambda x: x[1])
        n = len(items_sorted)
        best_blocks: List[List[Tuple[int, int, str]]] = []
        i = 0
        while i < n:
            base_len = items_sorted[i][1]
            if base_len >= 1500:
                tol = max(160, int(0.025 * base_len))
            else:
                tol = max(80, int(0.02 * base_len))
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
                if path not in verified_ok:
                    drop_indices.add(idx)

        # 2. Normalized-length clustering for Reflected-Path Soft-404 pages
        norm_sorted = sorted(items, key=lambda x: max(0, x[1] - len(x[2])))
        k = 0
        while k < len(norm_sorted):
            base_adj = max(0, norm_sorted[k][1] - len(norm_sorted[k][2]))
            m = k
            while m + 1 < len(norm_sorted) and (max(0, norm_sorted[m + 1][1] - len(norm_sorted[m + 1][2])) - base_adj) <= 80:
                m += 1
            block = norm_sorted[k : m + 1]
            distinct_paths = {b[2] for b in block}
            distinct_raw_lens = {b[1] for b in block}
            if len(block) >= 8 and len(distinct_paths) >= 8 and len(distinct_raw_lens) >= 3:
                for idx, _, path in block:
                    canary_suspects.add(idx)
                    if path not in verified_ok:
                        drop_indices.add(idx)
                k = m + 1
            else:
                k += 1

    return drop_indices, canary_suspects


def _check_origin_negative_canary_baseline(
    origin: str,
    candidate_status_codes: Set[int],
    len_bounds_by_sc: Dict[int, Tuple[int, int]],
    exec_ctx: Optional[Dict[str, Any]] = None,
    authorized_hosts_fallback: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Sends ONE scope- and isolation-validated GET request to an impossible random canary path
    to establish a negative baseline for Anti-Bot challenges and wildcard responses.
    """
    result: Dict[str, Any] = {
        "performed": False,
        "skip_reason": None,
        "confirmed_spurious": False,
        "is_challenge": False,
        "is_wildcard": False,
        "status_code": None,
        "body_length": None,
        "content_type": None,
        "body_hash": None,
        "matched_status_codes": set(),
    }
    try:
        allowed, skip_reason = _validate_probe_scope_and_isolation(
            origin, exec_ctx=exec_ctx, authorized_hosts_fallback=authorized_hosts_fallback
        )
        if not allowed:
            result["skip_reason"] = skip_reason
            return result

        canary_url = f"{origin.rstrip('/')}/__ys_api_canary_{secrets.token_hex(6)}__"
        ctx = ssl._create_unverified_context()
        canary_host = (urlsplit(origin).hostname or "").strip().lower()
        canary_handlers = [
            urllib.request.HTTPSHandler(context=ctx),
            _NoRedirectHandler(),
        ]
        if canary_host in ("127.0.0.1", "localhost", "::1") or (exec_ctx or {}).get("authorization_mode") == "local_lab":
            canary_handlers.insert(0, urllib.request.ProxyHandler({}))
        opener = urllib.request.build_opener(*canary_handlers)
        req = urllib.request.Request(
            canary_url,
            method="GET",
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; YemScan-Verify/1.0)",
                "Accept": "application/json, text/html, */*;q=0.8",
            },
        )
        sc = None
        body_bytes = b""
        hdr_len: Optional[int] = None
        canary_ct = None
        try:
            with opener.open(req, timeout=3) as resp:
                sc = getattr(resp, "status", None) or resp.getcode()
                body_bytes = resp.read(32768) or b""
                if resp.headers:
                    canary_ct = (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower() or None
                    cl_hdr = resp.headers.get("Content-Length")
                    if cl_hdr and str(cl_hdr).isdigit():
                        hdr_len = int(cl_hdr)
        except urllib.error.HTTPError as herr:
            sc = herr.code
            if herr.headers:
                canary_ct = (herr.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower() or None
                cl_hdr = herr.headers.get("Content-Length")
                if cl_hdr and str(cl_hdr).isdigit():
                    hdr_len = int(cl_hdr)
            try:
                body_bytes = herr.read(32768) or b""
            except Exception:
                body_bytes = b""
        except Exception as exc:
            result["skip_reason"] = f"canary_io_error:{type(exc).__name__}"
            return result

        if not isinstance(sc, int):
            result["skip_reason"] = "no_status_code"
            return result

        resp_len = hdr_len if hdr_len is not None else len(body_bytes)
        body_low = body_bytes.decode("utf-8", errors="ignore").lower()
        result["performed"] = True
        result["status_code"] = sc
        result["body_length"] = resp_len
        result["content_type"] = canary_ct
        result["body_hash"] = hashlib.sha256(body_bytes[:16384]).hexdigest()[:16]

        is_challenge = any(marker in body_low for marker in _CHALLENGE_BODY_MARKERS)
        is_wildcard = False
        if sc in candidate_status_codes:
            min_l, max_l = len_bounds_by_sc.get(sc, (resp_len, resp_len))
            lo = max(0, min_l - max(60, int(0.10 * min_l)))
            hi = max_l + max(60, int(0.10 * max_l))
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
    except Exception as exc:
        result["skip_reason"] = f"canary_error:{type(exc).__name__}"
        return result

    return result


def _is_login_or_generic_redirect(location: str, origin: str) -> bool:
    loc = (location or "").strip()
    if not loc:
        return False
    lp = urlsplit(loc)
    loc_path = (lp.path or "/").lower()
    if loc_path in ("/", "/login", "/signin", "/auth/login", "/sso/login"):
        return True
    if any(tok in loc_path for tok in ("/login", "/signin", "/sign-in", "/account/login")):
        return True
    if lp.hostname:
        orig_host = (urlsplit(origin).hostname or "").lower()
        if lp.hostname.lower() != orig_host:
            return True
    return False


_CMS_CONTENT_REDIRECT_PREFIXES: Tuple[str, ...] = (
    "/ar/", "/en/", "/fr/", "/news/", "/blog/", "/post/", "/posts/",
    "/article/", "/articles/", "/category/", "/tag/", "/page/",
)
_CMS_API_KEEP_PREFIXES: Tuple[str, ...] = (
    "/api/", "/rest/", "/graphql", "/graphiql", "/wp-json/",
    "/v1/", "/v2/", "/v3/", "/oauth", "/swagger", "/openapi", "/api-docs", "/actuator",
)


def _is_cms_canonical_content_redirect(req_path: str, location: str, origin: str) -> bool:
    """
    Detects CMS canonical/slug auto-redirects (e.g. WordPress redirect_canonical
    mapping `/api/acc` -> `/ar/acceptance-of-a-research-project-.../`) while preserving
    genuine trailing-slash or API-prefix redirects (`/api/v1/users` -> `/api/v1/users/`).
    """
    loc = (location or "").strip()
    if not loc:
        return False
    _ = origin
    lp = urlsplit(loc)
    loc_path = (lp.path or "/").strip()
    loc_low = loc_path.lower()
    req_low = (req_path or "").strip().lower()
    if loc_low.rstrip("/") == req_low.rstrip("/"):
        return False
    if any(loc_low.startswith(p) for p in _CMS_API_KEEP_PREFIXES):
        return False
    if any(loc_low.startswith(p) for p in _CMS_CONTENT_REDIRECT_PREFIXES):
        return True
    segments = [seg for seg in loc_low.split("/") if seg]
    if segments:
        last_seg = segments[-1]
        hyphen_words = [w for w in last_seg.split("-") if any(c.isalpha() for c in w)]
        if len(last_seg) >= 18 and len(hyphen_words) >= 3 and last_seg not in req_low:
            return True
    return False


def _classify_endpoint_candidate(
    ep: Dict[str, Any],
    probe: Optional[Dict[str, Any]],
    canary_reason: Optional[str] = None,
    canary_info: Optional[Dict[str, Any]] = None,
    prefix_canary_info: Optional[Dict[str, Any]] = None,
    subprefix_canary_info: Optional[Dict[str, Any]] = None,
    in_exact_wildcard: bool = False,
    in_fuzzy_wildcard: bool = False,
    in_mass_redirect: bool = False,
) -> Dict[str, Any]:
    """
    Evidence-first classifier producing Confirmed / Uncertain / Rejected with explicit
    reasons, preserved sanitized evidence, and conflict/isolation awareness:
    - HTTP status code alone NEVER yields Confirmed.
    - Path name or raw JSON alone NEVER yields Confirmed without negative baseline corroboration.
    - Similarity in (status_code, content_length) alone never drops probed real APIs or compact (<300B) responses.
    - Uses safe original-response structural evidence when available (without replaying mutating methods).
    - Never rejects mutating HTTP operations based solely on GET probe behavior.
    - Evidence conflicts or unverified isolation boundaries always produce Uncertain.
    """
    sc = ep.get("status_code")
    clen = ep.get("content_length")
    method = str(ep.get("method") or "GET").upper()
    origin = str(ep.get("origin") or "")
    path = str(ep.get("path") or "").strip()

    orig_ev = ep.get("original_evidence") if isinstance(ep.get("original_evidence"), dict) else {}
    has_orig_ev = bool(orig_ev and (orig_ev.get("kind") or orig_ev.get("ct") or orig_ev.get("bh")))
    orig_ct = orig_ev.get("ct")
    orig_bh = orig_ev.get("bh")
    orig_nbh = orig_ev.get("nbh")
    orig_kind = str(orig_ev.get("kind") or "").lower()
    orig_allow = orig_ev.get("allow")
    orig_auth_scheme = str(orig_ev.get("auth_scheme") or "").lower()
    orig_loc = _redact_sensitive_text(str(orig_ev.get("loc") or "")) if orig_ev.get("loc") else ""

    probe_info = dict(probe) if isinstance(probe, dict) else {"probe_performed": False}
    probe_performed = bool(probe_info.get("probe_performed"))
    eff_sc = probe_info.get("probe_status_code") if probe_performed else sc
    eff_len = probe_info.get("probe_body_length") if probe_performed and probe_info.get("probe_body_length") is not None else clen
    ct = probe_info.get("probe_content_type") if probe_performed else orig_ct
    canary_dict = canary_info if isinstance(canary_info, dict) else {}
    canary_performed = bool(canary_dict.get("performed"))

    evidence_conflict = bool(
        probe_performed
        and isinstance(sc, int)
        and isinstance(eff_sc, int)
        and (sc // 100 != eff_sc // 100 or (sc != eff_sc and (sc >= 400 or eff_sc >= 400)))
    )

    evidence = {
        "kr_status_code": sc,
        "kr_content_length": clen,
        "kr_method": method,
        "kr_path": path,
        "kr_content_type": orig_ct,
        "kr_struct_kind": orig_kind or None,
        "kr_body_hash": orig_bh,
        "kr_normalized_body_hash": orig_nbh,
        "kr_allow": orig_allow,
        "kr_auth_scheme": orig_auth_scheme or None,
        "probe_performed": probe_performed,
        "probe_status_code": probe_info.get("probe_status_code"),
        "probe_content_type": probe_info.get("probe_content_type"),
        "probe_location": probe_info.get("probe_location") or (orig_loc if orig_loc else None),
        "probe_allow": probe_info.get("probe_allow") or orig_allow,
        "probe_www_authenticate": probe_info.get("probe_www_authenticate") or (orig_auth_scheme if orig_auth_scheme else None),
        "probe_body_length": probe_info.get("probe_body_length"),
        "probe_body_hash": probe_info.get("probe_body_hash"),
        "verified_via": probe_info.get("verified_via"),
        "canary_performed": canary_performed,
        "canary_status_code": canary_dict.get("status_code"),
        "canary_matched": bool(canary_reason),
        "canary_skip_reason": canary_dict.get("skip_reason"),
        "evidence_conflict": evidence_conflict,
        "probe_skipped_reason": probe_info.get("probe_skipped_reason"),
    }
    active_bh = probe_info.get("probe_body_hash") if probe_performed else orig_bh
    active_nbh = probe_info.get("probe_normalized_body_hash") if probe_performed else orig_nbh
    active_ct = probe_info.get("probe_content_type") if probe_performed else orig_ct
    probe_hash = probe_info.get("probe_body_hash")
    probe_norm_hash = probe_info.get("probe_normalized_body_hash")
    top_prefix = _extract_top_path_prefix(path)
    pcanary = prefix_canary_info if isinstance(prefix_canary_info, dict) else {}
    pcanary_performed = bool(pcanary.get("probe_performed") or pcanary.get("performed"))
    pcanary_sc = pcanary.get("probe_status_code") if pcanary.get("probe_status_code") is not None else pcanary.get("status_code")
    pcanary_len = pcanary.get("probe_body_length") if pcanary.get("probe_body_length") is not None else pcanary.get("body_length")
    pcanary_hash = pcanary.get("probe_body_hash") or pcanary.get("body_hash")
    pcanary_norm_hash = pcanary.get("probe_normalized_body_hash") or pcanary.get("normalized_body_hash")
    pcanary_challenge = bool(pcanary.get("is_challenge"))
    if pcanary_performed:
        evidence["prefix_canary_performed"] = True
        if pcanary_sc is not None:
            evidence["prefix_canary_status_code"] = pcanary_sc

    spcanary = subprefix_canary_info if isinstance(subprefix_canary_info, dict) else {}
    spcanary_performed = bool(spcanary.get("probe_performed") or spcanary.get("performed"))
    spcanary_sc = spcanary.get("probe_status_code") if spcanary.get("probe_status_code") is not None else spcanary.get("status_code")
    spcanary_hash = spcanary.get("probe_body_hash") or spcanary.get("body_hash")
    spcanary_norm_hash = spcanary.get("probe_normalized_body_hash") or spcanary.get("normalized_body_hash")
    if spcanary_performed:
        evidence["subprefix_auth_canary_performed"] = True
        if spcanary_sc is not None:
            evidence["subprefix_auth_canary_status_code"] = spcanary_sc

    evidence = {k: v for k, v in evidence.items() if v is not None}

    classification = "Uncertain"
    confidence = "medium"
    confidence_score = 0.5
    reason = "status_code_only_no_content_evidence"

    canary_hash = canary_dict.get("body_hash")
    canary_exact_hash_match = bool(
        canary_performed
        and canary_hash
        and active_bh
        and canary_hash == active_bh
        and canary_dict.get("status_code") == eff_sc
    )
    canary_differs_from_probe = bool(
        canary_performed
        and (
            canary_dict.get("status_code") != eff_sc
            or (canary_hash and active_bh and canary_hash != active_bh)
            or (canary_dict.get("content_type") and active_ct and canary_dict.get("content_type") != active_ct)
        )
    )

    is_json = bool(probe_info.get("is_json") or (orig_kind == "json" and "json" in str(eff_ct or "").lower())) if probe_performed else orig_kind in ("json", "json_err")
    is_generic_json_err = bool(probe_info.get("is_generic_json_error")) if probe_performed else orig_kind == "json_err"
    is_xml_api = bool(probe_info.get("is_xml_api")) if probe_performed else orig_kind in ("xml", "xml_err")
    is_generic_xml_err = bool(probe_info.get("is_generic_xml_error")) if probe_performed else orig_kind == "xml_err"
    is_yaml_openapi = bool(probe_info.get("is_yaml_openapi")) if probe_performed else orig_kind == "yaml_openapi"
    is_api_doc_ui = bool(probe_info.get("is_api_doc_ui")) if probe_performed else orig_kind == "doc_ui"
    is_html = bool(probe_info.get("is_html")) if probe_performed else orig_kind in ("html", "spa_shell", "doc_ui", "soft_404", "challenge")
    is_spa = bool(probe_info.get("is_spa_shell")) if probe_performed else orig_kind == "spa_shell"
    is_challenge = bool(probe_info.get("is_challenge")) if probe_performed else orig_kind == "challenge"
    is_soft_404 = bool(probe_info.get("is_soft_404")) if probe_performed else orig_kind == "soft_404"
    is_auth_error = bool(probe_info.get("is_auth_error")) if probe_performed else bool(eff_sc in (401, 403) and (orig_auth_scheme or is_json))
    probe_has_api_signal = bool(
        (((is_json and not is_generic_json_err) or (is_xml_api and not is_generic_xml_err) or is_yaml_openapi) and not is_html)
        or (is_api_doc_ui and not is_spa and not is_soft_404)
    )

    is_exact_doc_mount = bool(is_api_doc_ui and top_prefix and path.rstrip("/").lower() == top_prefix)
    has_content_evidence = probe_performed or has_orig_ev
    prefix_canary_exact_or_template_match = bool(
        has_content_evidence
        and pcanary_performed
        and not is_exact_doc_mount
        and pcanary_sc == eff_sc
        and (
            (pcanary_hash and active_bh and pcanary_hash == active_bh)
            or (
                pcanary_norm_hash
                and active_nbh
                and pcanary_norm_hash == active_nbh
                and (eff_len or 0) > 0
                and (is_html or is_soft_404 or is_spa or is_api_doc_ui or is_generic_json_err or is_generic_xml_err or (isinstance(eff_sc, int) and eff_sc >= 400))
            )
        )
    )
    if prefix_canary_exact_or_template_match or (has_content_evidence and pcanary_challenge and is_challenge):
        evidence["prefix_canary_matched"] = True

    blanket_auth_middleware_match = bool(
        eff_sc in (401, 403)
        and (
            (
                spcanary_performed
                and spcanary_sc == eff_sc
                and (
                    (spcanary_hash and active_bh and spcanary_hash == active_bh)
                    or (spcanary_norm_hash and active_nbh and spcanary_norm_hash == active_nbh)
                )
            )
            or (
                pcanary_performed
                and pcanary_sc == eff_sc
                and (
                    (pcanary_hash and active_bh and pcanary_hash == active_bh)
                    or (pcanary_norm_hash and active_nbh and pcanary_norm_hash == active_nbh)
                )
            )
        )
    )
    if blanket_auth_middleware_match:
        evidence["blanket_auth_middleware_matched"] = True

    # 1. Explicit status conflict between Kiterunner and GET probe MUST stay Uncertain
    if probe_performed and evidence_conflict:
        classification, confidence, confidence_score, reason = (
            "Uncertain", "low", 0.3, "conflicting_evidence_status_mismatch"
        )
    # 2. Exact byte-for-byte or normalized prefix-template baseline match with negative canary -> Rejected
    elif canary_exact_hash_match:
        classification, confidence, confidence_score, reason = (
            "Rejected",
            "high",
            0.05,
            "anti_bot_challenge_canary_match" if canary_reason == "challenge" else "canary_wildcard_baseline_match",
        )
    elif prefix_canary_exact_or_template_match:
        rej_r = (
            "anti_bot_challenge_canary_match"
            if pcanary_challenge
            else ("documentation_fallback_response" if (is_api_doc_ui and not probe_performed) else "prefix_canary_template_match")
        )
        classification, confidence, confidence_score, reason = (
            "Rejected",
            "high",
            0.05,
            rej_r,
        )
    # 3. Conflict or corroboration with coarse canary signals
    elif canary_reason:
        if has_content_evidence:
            if probe_has_api_signal or (
                canary_reason == "wildcard"
                and canary_differs_from_probe
                and not is_challenge
                and not is_html
                and not is_soft_404
            ):
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "low", 0.35, "conflicting_canary_and_probe_evidence"
                )
            else:
                classification, confidence, confidence_score, reason = (
                    "Rejected",
                    "high",
                    0.05,
                    "anti_bot_challenge_canary_match" if canary_reason == "challenge" else "canary_wildcard_baseline_match",
                )
        elif canary_reason == "challenge":
            classification, confidence, confidence_score, reason = (
                "Rejected", "high", 0.05, "anti_bot_challenge_canary_match"
            )
        else:
            # Generic wildcard canary bounds without probe verification MUST NOT issue a definitive rejection
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.35, "unverified_generic_canary_conflict"
            )
    elif has_content_evidence:
        loc = probe_info.get("probe_location") if probe_performed else orig_loc
        loc = loc or ""
        redir_oos = bool(probe_info.get("redirect_out_of_scope")) if probe_performed else bool(loc and _is_login_or_generic_redirect(loc, origin))
        redir_scope_reason = probe_info.get("redirect_scope_reason")
        www_auth = (probe_info.get("probe_www_authenticate") or "").lower() if probe_performed else orig_auth_scheme
        allow_hdr = probe_info.get("probe_allow") if probe_performed else orig_allow

        if is_challenge:
            classification, confidence, confidence_score, reason = (
                "Rejected", "high", 0.05, "anti_bot_challenge_body"
            )
        elif eff_sc in (301, 302, 303, 307, 308):
            if redir_oos and probe_performed and redir_scope_reason:
                classification, confidence, confidence_score, reason = (
                    "Rejected", "high", 0.05, redir_scope_reason or "unauthorized_external_redirect"
                )
            elif _is_login_or_generic_redirect(loc, origin):
                classification, confidence, confidence_score, reason = (
                    "Rejected", "high", 0.1, "login_or_generic_redirect"
                )
            elif _is_cms_canonical_content_redirect(path, loc, origin):
                classification, confidence, confidence_score, reason = (
                    "Rejected", "high", 0.08, "cms_canonical_slug_redirect"
                )
            else:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "low", 0.35, "in_scope_api_redirect"
                )
        elif eff_sc == 404 or (is_soft_404 and not (is_json and not is_generic_json_err)):
            classification, confidence, confidence_score, reason = (
                "Rejected", "high", 0.05, "soft_404_response"
            )
        elif isinstance(eff_sc, int) and eff_sc >= 500:
            if (is_json or is_xml_api) and not is_html:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "low", 0.3, "api_5xx_error_ambiguous"
                )
            else:
                classification, confidence, confidence_score, reason = (
                    "Rejected", "high", 0.05, "generic_5xx_error_page"
                )
        elif eff_sc in (400, 422):
            if (is_json or is_xml_api) and not is_html:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "medium", 0.45, "api_validation_error_400_422"
                )
            elif is_html:
                classification, confidence, confidence_score, reason = (
                    "Rejected", "high", 0.08, "generic_400_html_error"
                )
            else:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "low", 0.3, "ambiguous_400_422_response"
                )
        elif eff_sc == 405:
            if is_json or is_xml_api or allow_hdr:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "medium", 0.5, "method_not_allowed_405_alternate_method_hint"
                )
            else:
                classification, confidence, confidence_score, reason = (
                    "Rejected", "high", 0.1, "generic_html_405_error"
                )
        elif eff_sc in (401, 403):
            if blanket_auth_middleware_match:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "low", 0.25, "generic_auth_response_shared_middleware"
                )
            elif is_json or is_xml_api or "bearer" in www_auth or "basic" in www_auth or is_auth_error:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "medium", 0.6, "protected_api_auth_required"
                )
            elif eff_sc == 401:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "low", 0.45, "protected_api_auth_required"
                )
            elif is_html:
                classification, confidence, confidence_score, reason = (
                    "Rejected", "high", 0.1, "generic_html_401_403_or_waf_page"
                )
            else:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "low", 0.35, "status_401_403_ambiguous_content"
                )
        elif is_spa or (is_html and not is_api_doc_ui):
            classification, confidence, confidence_score, reason = (
                "Rejected",
                "high",
                0.05,
                "root_path_html_landing_page" if path in ("/", "") else "html_spa_or_non_api_page",
            )
        elif is_api_doc_ui and not is_exact_doc_mount and in_exact_wildcard:
            classification, confidence, confidence_score, reason = (
                "Rejected", "high", 0.08, "documentation_fallback_response"
            )
        elif is_api_doc_ui and not is_exact_doc_mount and not pcanary_performed:
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.25, "documentation_ui_subpath_unverified"
            )
        elif (is_json and is_generic_json_err) or (is_xml_api and is_generic_xml_err):
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.25, "generic_json_or_xml_error_ambiguous"
            )
        elif evidence_conflict:
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.3, "conflicting_evidence_status_mismatch"
            )
        elif eff_sc in (200, 201, 202, 204):
            has_structured_api = (
                ((is_json and not is_generic_json_err) or (is_xml_api and not is_generic_xml_err) or is_yaml_openapi)
                and (eff_len or 0) > 0
            )
            canary_distinct = bool(
                canary_performed
                and (
                    canary_dict.get("status_code") != eff_sc
                    or (canary_hash and active_bh and canary_hash != active_bh)
                    or (canary_dict.get("content_type") and active_ct and canary_dict.get("content_type") != active_ct)
                )
            )
            if has_structured_api or is_api_doc_ui:
                if canary_distinct:
                    conf_reason = (
                        ("verified_api_payload_and_negative_baseline" if probe_performed else "verified_original_api_payload_and_negative_baseline")
                        if has_structured_api
                        else "verified_api_documentation_ui"
                    )
                    classification, confidence, confidence_score, reason = (
                        "Confirmed",
                        "high",
                        0.92 if has_structured_api else 0.88,
                        conf_reason,
                    )
                else:
                    classification, confidence, confidence_score, reason = (
                        "Uncertain",
                        "medium",
                        0.65,
                        "structured_payload_canary_unverified",
                    )
            elif eff_sc == 204 or eff_len == 0:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "low", 0.4, "empty_response_body"
                )
            else:
                classification, confidence, confidence_score, reason = (
                    "Uncertain", "low", 0.35, "plaintext_or_ambiguous_2xx_response"
                )
        else:
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.3, "unclassified_probed_status"
            )
    else:
        skip_r = probe_info.get("probe_skipped_reason")
        legacy_prefix_fallback_cluster = bool(
            skip_r == "non_get_mutating_safety"
            and not is_exact_doc_mount
            and in_exact_wildcard
            and pcanary_performed
            and pcanary_sc == sc
            and isinstance(clen, int)
            and clen >= 300
            and isinstance(pcanary_len, int)
            and abs(clen - pcanary_len) <= max(60, int(0.05 * clen))
            and (pcanary.get("is_html") or pcanary.get("is_spa_shell") or pcanary.get("is_api_doc_ui") or pcanary.get("is_soft_404"))
        )
        if skip_r and skip_r != "non_get_mutating_safety":
            # Verification failed, timed out, or was isolated/skipped -> never issue definitive Rejected/Confirmed
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.35, f"unverified_verification_unavailable:{skip_r}"
            )
        elif legacy_prefix_fallback_cluster:
            classification, confidence, confidence_score, reason = (
                "Rejected",
                "high",
                0.08,
                "documentation_fallback_response" if pcanary.get("is_api_doc_ui") else "prefix_canary_fallback_cluster",
            )
        elif skip_r == "non_get_mutating_safety":
            classification, confidence, confidence_score, reason = (
                "Uncertain",
                "medium",
                0.5,
                "status_code_only_mutating_not_replayed",
            )
        elif in_fuzzy_wildcard:
            classification, confidence, confidence_score, reason = (
                "Rejected", "high", 0.08, "fuzzy_soft404_wildcard_cluster"
            )
        elif in_exact_wildcard:
            classification, confidence, confidence_score, reason = (
                "Rejected", "high", 0.08, "exact_wildcard_cluster"
            )
        elif in_mass_redirect:
            classification, confidence, confidence_score, reason = (
                "Rejected", "high", 0.1, "mass_redirect_noise"
            )
        elif path in ("/", ""):
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.3, "root_path_unverified"
            )
        elif isinstance(sc, int) and sc >= 500:
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.2, "unverified_5xx_status_only"
            )
        elif sc in (400, 422):
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.3, "unverified_400_422_status_only"
            )
        elif sc == 405:
            classification, confidence, confidence_score, reason = (
                "Uncertain", "medium", 0.45, "method_not_allowed_405_unprobed"
            )
        elif sc in (301, 302, 303, 307, 308):
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.3, "unverified_redirect_status_only"
            )
        elif sc in (401, 403):
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.35, "unverified_auth_status_code_only"
            )
        elif sc in (200, 201, 202, 204):
            skip_r = probe_info.get("probe_skipped_reason")
            reason_tag = (
                f"unverified_status_only:{skip_r}"
                if skip_r and skip_r not in ("non_get_mutating_safety",)
                else ("status_code_only_no_content_evidence" if clen != 0 else "empty_response_status_only")
            )
            classification, confidence, confidence_score, reason = (
                "Uncertain",
                "medium",
                0.55 if clen != 0 else 0.4,
                reason_tag,
            )
        else:
            classification, confidence, confidence_score, reason = (
                "Uncertain", "low", 0.25, "unverified_status_code_only"
            )

    if classification == "Confirmed":
        endpoint_kind = "documentation_ui" if reason == "verified_api_documentation_ui" else "confirmed_api"
        downstream_suitability = "medium_documentation_ui" if endpoint_kind == "documentation_ui" else "high_confirmed"
    elif classification == "Rejected":
        if "doc" in reason or ((is_api_doc_ui or pcanary.get("is_api_doc_ui")) and not is_exact_doc_mount):
            endpoint_kind = "documentation_fallback"
        elif "spa" in reason or reason == "root_path_html_landing_page":
            endpoint_kind = "spa_fallback"
        elif "challenge" in reason:
            endpoint_kind = "anti_bot_challenge"
        elif "redirect" in reason:
            endpoint_kind = "redirect_noise"
        else:
            endpoint_kind = "wildcard_or_error_fallback"
        downstream_suitability = "exclude_rejected"
    else:
        if reason == "generic_auth_response_shared_middleware":
            endpoint_kind = "generic_auth_response"
            downstream_suitability = "low_generic_auth_middleware"
        elif reason in ("protected_api_auth_required", "unverified_auth_status_code_only"):
            endpoint_kind = "protected_api_candidate"
            downstream_suitability = "medium_protected_auth"
        elif "documentation" in reason:
            endpoint_kind = "documentation_fallback"
            downstream_suitability = "low_unverified_doc_subpath"
        elif reason in ("api_validation_error_400_422", "method_not_allowed_405_alternate_method_hint", "api_5xx_error_ambiguous", "structured_payload_canary_unverified"):
            endpoint_kind = "api_candidate_needs_context"
            downstream_suitability = "medium_needs_context"
        else:
            endpoint_kind = "unverified_candidate"
            downstream_suitability = "low_unverified_status_only"

    if probe_performed and has_orig_ev:
        evidence_basis = "read_only_get_probe_and_original_response"
    elif probe_performed:
        evidence_basis = "read_only_get_probe_and_canary"
    elif has_orig_ev:
        evidence_basis = "original_kiterunner_response"
    else:
        evidence_basis = "status_code_only"

    annotated = dict(ep)
    annotated.pop("original_evidence", None)
    annotated["discovery_source"] = "kiterunner"
    annotated["classification"] = classification
    annotated["confidence"] = confidence
    annotated["confidence_score"] = confidence_score
    annotated["classification_reason"] = reason
    annotated["endpoint_kind"] = endpoint_kind
    annotated["downstream_suitability"] = downstream_suitability
    annotated["evidence_basis"] = evidence_basis
    annotated["content_type"] = ct
    annotated["evidence"] = evidence
    return annotated


def classify_and_filter_api_endpoints(
    valid_endpoints: List[Dict[str, Any]],
    confirmed_canary_origins: Optional[Dict[Tuple[str, int], str]] = None,
    probe_results: Optional[Dict[Tuple[str, str], Dict[str, Any]]] = None,
    canary_results_by_origin: Optional[Dict[str, Dict[str, Any]]] = None,
    prefix_canary_results: Optional[Dict[Tuple[str, str], Dict[str, Any]]] = None,
    subprefix_canary_results: Optional[Dict[Tuple[str, str], Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str, Dict[str, Any]]:
    """
    Evidence-first classifier for discovered Kiterunner API candidates into
    Confirmed / Uncertain / Rejected, preserving full sanitized evidence and reasons.
    Active output keeps Confirmed + Uncertain; Rejected items are returned separately.
    """
    empty_stats = {
        "initial_count": 0,
        "root_path_filtered": 0,
        "wildcard_filtered": 0,
        "fuzzy_wildcard_filtered": 0,
        "canary_filtered": 0,
        "redirect_filtered": 0,
        "html_spa_filtered": 0,
        "error_page_filtered": 0,
        "confirmed_count": 0,
        "uncertain_count": 0,
        "rejected_count": 0,
        "kept_count": 0,
    }
    if not valid_endpoints:
        return [], [], "لم يستجب السيرفر لمسارات الاختبار المرسلة ضمن مهلة الفحص وإعداداته الحالية؛ لا يُعدّ ذلك نفيًا قاطعًا لوجود واجهات API أخرى.", empty_stats

    from collections import Counter
    root_filtered = 0
    redirect_filtered = 0
    wildcard_filtered = 0
    fuzzy_wildcard_filtered = 0
    canary_filtered = 0
    html_spa_filtered = 0
    error_page_filtered = 0
    rejected_endpoints: List[Dict[str, Any]] = []
    probes_map = probe_results or {}
    canary_origins_meta = canary_results_by_origin or {}
    prefix_canary_map = prefix_canary_results or {}
    subprefix_canary_map = subprefix_canary_results or {}
    canary_map = confirmed_canary_origins or {}

    origin_groups: Dict[str, List[Dict[str, Any]]] = {}
    for ep in valid_endpoints:
        orig = ep.get("origin") or "default"
        origin_groups.setdefault(orig, []).append(ep)

    final_kept: List[Dict[str, Any]] = []
    spa_detected = False
    challenge_detected = False
    redirect_detected = False
    error_detected = False

    for orig, eps in origin_groups.items():
        exact_wildcard_keys: Set[Tuple[Any, Any]] = set()
        mass_redirect: Set[Any] = set()
        fuzzy_drop_indices: Set[int] = set()
        canary_info = canary_origins_meta.get(orig)

        unprobed_redirects = [
            e.get("status_code")
            for e in eps
            if e.get("status_code") in (301, 302, 303, 307, 308)
            and not (probes_map.get((str(e.get("method") or "GET").upper(), str(e.get("url") or ""))) or {}).get("probe_performed")
        ]
        if len(unprobed_redirects) >= 5:
            mass_redirect = set(unprobed_redirects)

        verified_api_paths: Set[str] = set()
        unprobed_large_eps: List[Tuple[int, Dict[str, Any]]] = []
        for idx, e in enumerate(eps):
            pkey = (str(e.get("method") or "GET").upper(), str(e.get("url") or ""))
            pr = probes_map.get(pkey)
            oe = e.get("original_evidence") if isinstance(e.get("original_evidence"), dict) else {}
            if isinstance(pr, dict) and pr.get("probe_performed"):
                if ((pr.get("is_json") and not pr.get("is_generic_json_error")) or (pr.get("is_xml_api") and not pr.get("is_generic_xml_error")) or pr.get("is_yaml_openapi") or pr.get("is_api_doc_ui")) and not pr.get("is_html"):
                    verified_api_paths.add((e.get("path") or "").strip())
            elif oe and oe.get("kind") in ("json", "xml", "yaml_openapi"):
                verified_api_paths.add((e.get("path") or "").strip())
            else:
                cl = e.get("content_length")
                if isinstance(cl, int) and cl >= 300:
                    unprobed_large_eps.append((idx, e))

        if len(unprobed_large_eps) >= 8:
            sub_eps = [pair[1] for pair in unprobed_large_eps]
            sub_counts = Counter((e.get("content_length"), e.get("status_code")) for e in sub_eps)
            exact_wildcard_keys = {k for k, count in sub_counts.items() if count >= 8}
            sub_fuzzy, _ = _find_fuzzy_cluster_indices(sub_eps, verified_api_paths=verified_api_paths)
            fuzzy_drop_indices = {unprobed_large_eps[s_idx][0] for s_idx in sub_fuzzy}

        for idx, e in enumerate(eps):
            sc = e.get("status_code")
            k = (e.get("content_length"), sc)
            pkey = (str(e.get("method") or "GET").upper(), str(e.get("url") or ""))
            pr = probes_map.get(pkey)
            is_probed = isinstance(pr, dict) and bool(pr.get("probe_performed"))
            canary_reason = canary_map.get((orig, sc))
            ep_top_prefix = _extract_top_path_prefix(str(e.get("path") or ""))
            ep_two_prefix = _extract_two_segment_prefix(str(e.get("path") or ""))
            pcanary_info = prefix_canary_map.get((orig, ep_top_prefix)) if ep_top_prefix else None
            spcanary_info = subprefix_canary_map.get((orig, ep_two_prefix)) if ep_two_prefix else None

            classified = _classify_endpoint_candidate(
                e,
                probe=pr,
                canary_reason=canary_reason,
                canary_info=canary_info,
                prefix_canary_info=pcanary_info,
                subprefix_canary_info=spcanary_info,
                in_exact_wildcard=(not is_probed and k in exact_wildcard_keys and isinstance(e.get("content_length"), int) and e.get("content_length") >= 300),
                in_fuzzy_wildcard=(not is_probed and idx in fuzzy_drop_indices),
                in_mass_redirect=(not is_probed and sc in mass_redirect),
            )

            cls_val = classified["classification"]
            cls_reason = classified["classification_reason"]
            if cls_val == "Rejected":
                rejected_endpoints.append(classified)
                if cls_reason == "root_path_html_landing_page":
                    root_filtered += 1
                    html_spa_filtered += 1
                elif canary_reason or cls_reason in (
                    "anti_bot_challenge_canary_match",
                    "anti_bot_challenge_body",
                    "canary_wildcard_baseline_match",
                    "prefix_canary_template_match",
                    "documentation_fallback_response",
                    "prefix_canary_fallback_cluster",
                ):
                    wildcard_filtered += 1
                    canary_filtered += 1
                    if "challenge" in cls_reason:
                        challenge_detected = True
                    else:
                        spa_detected = True
                elif cls_reason == "exact_wildcard_cluster":
                    wildcard_filtered += 1
                    spa_detected = True
                elif cls_reason == "fuzzy_soft404_wildcard_cluster":
                    wildcard_filtered += 1
                    fuzzy_wildcard_filtered += 1
                    challenge_detected = True
                elif cls_reason in ("mass_redirect_noise", "login_or_generic_redirect", "cms_canonical_slug_redirect", "unauthorized_external_redirect", "unauthorized_redirect_metadata", "unauthorized_redirect_scheme_or_host", "invalid_redirect_location"):
                    redirect_filtered += 1
                    redirect_detected = True
                elif cls_reason in ("html_spa_or_non_api_page", "soft_404_response"):
                    html_spa_filtered += 1
                    wildcard_filtered += 1
                    spa_detected = True
                else:
                    error_page_filtered += 1
                    error_detected = True
            else:
                final_kept.append(classified)

    confirmed_cnt = sum(1 for e in final_kept if e.get("classification") == "Confirmed")
    uncertain_cnt = sum(1 for e in final_kept if e.get("classification") == "Uncertain")

    diagnostic_reason = ""
    if not final_kept:
        if challenge_detected:
            diagnostic_reason = "تم استبعاد الاستجابات المرصودة لوجود مؤشرات بوابة تحدي مضادة للبوتات (Anti-Bot / JS Challenge) أو تطابق مع المسار العشوائي؛ تبقى احتمالية وجود واجهات خلف الحماية قائمة."
        elif spa_detected or wildcard_filtered > 0:
            diagnostic_reason = "الاستجابات المرصودة تطابق نمط صفحة تطبيق أحادية (SPA / Fallback) أو مسار الخطأ المرجعي دون دلائل API مميزة؛ لا يُعدّ ذلك نفيًا قاطعًا لوجود واجهات برمجية أخرى."
        elif redirect_detected or redirect_filtered > 0:
            diagnostic_reason = "تم استبعاد عمليات إعادة التوجيه العامة أو التحويل إلى صفحات الدخول/خارج النطاق المصرح لعدم احتوائها على دلائل API مؤكدة."
        elif error_detected or error_page_filtered > 0:
            diagnostic_reason = "تم استبعاد استجابات الأخطاء العامة (HTML/WAF/404) لعدم توفر دلائل API صالحة ضمن نطاق التحقق الحالي."
        else:
            diagnostic_reason = "لم يتم العثور على مرشحي APIs مستبقين ضمن النتائج المفحوصة الحالية."

    stats = {
        "initial_count": len(valid_endpoints),
        "root_path_filtered": root_filtered,
        "wildcard_filtered": wildcard_filtered,
        "fuzzy_wildcard_filtered": fuzzy_wildcard_filtered,
        "canary_filtered": canary_filtered,
        "redirect_filtered": redirect_filtered,
        "html_spa_filtered": html_spa_filtered,
        "error_page_filtered": error_page_filtered,
        "confirmed_count": confirmed_cnt,
        "uncertain_count": uncertain_cnt,
        "rejected_count": len(rejected_endpoints),
        "kept_count": len(final_kept),
    }
    return final_kept, rejected_endpoints, diagnostic_reason, stats


def filter_spurious_api_endpoints(
    valid_endpoints: List[Dict[str, Any]],
    confirmed_canary_origins: Optional[Dict[Tuple[str, int], str]] = None,
    probe_results: Optional[Dict[Tuple[str, str], Dict[str, Any]]] = None,
    canary_results_by_origin: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], str, Dict[str, Any]]:
    """
    Backward-compatible wrapper returning (filtered_endpoints, diagnostic_reason, filter_stats)
    over classify_and_filter_api_endpoints().
    """
    kept, _, diagnostic_reason, stats = classify_and_filter_api_endpoints(
        valid_endpoints,
        confirmed_canary_origins=confirmed_canary_origins,
        probe_results=probe_results,
        canary_results_by_origin=canary_results_by_origin,
    )
    return kept, diagnostic_reason, stats


_ALLOWED_KITERUNNER_IMAGES = frozenset({
    "yemscan/kiterunner:v1.0.2-yemscan1",
    "yemscan/kiterunner:v1.0.2-yemscan2",
    "yemscan/kiterunner:v1.0.2-yemscan3-candidate",
    "yemscan/kiterunner:v1.0.2-yemscan4-candidate",
    "yemscan/kiterunner:v1.0.2-yemscan5-candidate",
    "yemscan/kiterunner:v1.0.2-yemscan6",
})

_KITERUNNER_COMPANION_WORDLIST = "/opt/kiterunner/yemscan-modern-rest.kite"
_PINNED_KITERUNNER_PATCH_SHA256 = {
    "yemscan5-candidate": "55f2dbe12845e21074ac086d8142d26162dbf29ca55d5608f564f6ebcefe7a6d",
    "yemscan6": "9fbdae271716af6b92c7a86956c9777bbee0b92afce21d062d8bab569d5b4afc",
}


_PRIMARY_FULL_SCAN_EST_REQUESTS_PER_HOST = 35895
_GLOBAL_FAILURE_PATTERNS = (
    ("docker_daemon_unavailable", (
        "cannot connect to the docker daemon",
        "is the docker daemon running",
        "docker executable not found",
        "error during connect",
        "pipe/docker_engine",
        "docker.sock",
    )),
    ("docker_image_or_mount_error", (
        "unable to find image",
        "pull access denied",
        "no such image",
        "invalid mount config",
        "bind source path does not exist",
    )),
    ("network_isolation_or_scope_failure", (
        "isolation",
        "unauthorized",
        "scope violation",
        "egress policy",
        "local lab authorization",
        "network yemenscan",
        "not found in target_validator",
    )),
    ("docker_permission_denied", (
        "permission denied while trying to connect",
        "got permission denied",
    )),
)


class _StageBudgetTracker:
    """Enforces a strict stage-wide wall-clock budget across all passes, batches, and retries."""

    def __init__(
        self,
        total_budget_seconds: float,
        reserve_seconds: float = 15.0,
        start_monotonic: Optional[float] = None,
    ) -> None:
        self.total_budget_seconds = max(1.0, float(total_budget_seconds))
        self.reserve_seconds = min(max(0.0, float(reserve_seconds)), self.total_budget_seconds * 0.25)
        self.start_monotonic = float(start_monotonic) if start_monotonic is not None else time.monotonic()
        self.retries_attempted = 0
        self.retries_skipped_for_budget = 0
        self.budget_exhausted = False

    def elapsed(self, now_monotonic: Optional[float] = None) -> float:
        now = float(now_monotonic) if now_monotonic is not None else time.monotonic()
        return max(0.0, now - self.start_monotonic)

    def remaining_total(self, now_monotonic: Optional[float] = None) -> float:
        return max(0.0, self.total_budget_seconds - self.elapsed(now_monotonic))

    def remaining_usable(self, now_monotonic: Optional[float] = None) -> float:
        return max(0.0, self.remaining_total(now_monotonic) - self.reserve_seconds)

    def allocate_timeout(
        self,
        desired_timeout: int,
        *,
        min_required: int = 1,
        now_monotonic: Optional[float] = None,
    ) -> Optional[int]:
        usable = self.remaining_usable(now_monotonic)
        avail_int = int(math.floor(usable))
        if avail_int <= 0 or avail_int < max(1, int(min_required)):
            self.budget_exhausted = True
            return None
        return min(max(1, int(desired_timeout)), avail_int)

    def summary(
        self,
        *,
        unscanned_due_to_budget_count: int = 0,
        now_monotonic: Optional[float] = None,
    ) -> Dict[str, Any]:
        el = round(self.elapsed(now_monotonic), 3)
        rem_t = round(self.remaining_total(now_monotonic), 3)
        rem_u = round(self.remaining_usable(now_monotonic), 3)
        return {
            "total_budget_seconds": round(self.total_budget_seconds, 2),
            "reserve_seconds": round(self.reserve_seconds, 2),
            "elapsed_seconds": el,
            "remaining_total_seconds": rem_t,
            "remaining_usable_seconds": rem_u,
            "budget_exhausted": bool(self.budget_exhausted or rem_u <= 0.0),
            "retries_attempted": int(self.retries_attempted),
            "retries_skipped_for_budget": int(self.retries_skipped_for_budget),
            "unscanned_due_to_budget_count": int(unscanned_due_to_budget_count),
        }


def _normalize_origin_key(url: str) -> str:
    """Canonical lowercase scheme://host[:port] key matching scope and batch targets."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        sp = urlsplit(raw)
        scheme = (sp.scheme or "http").lower()
        host = (sp.hostname or "").lower()
        if not host:
            return raw.rstrip("/").lower()
        port = sp.port
        if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            return f"{scheme}://{host}"
        return f"{scheme}://{host}:{port}"
    except Exception:
        return raw.rstrip("/").lower()


def _extract_quarantined_origins(
    summary: Dict[str, Any],
    batch_targets: List[str],
) -> Tuple[Set[str], bool]:
    """Maps Kiterunner quarantine log entries back to exact batch origins, failing closed if unattributed."""
    q_count = int(summary.get("quarantined_count", 0) or 0)
    q_entries = summary.get("quarantined_targets") or []
    batch_keys = {_normalize_origin_key(u): u for u in batch_targets}
    matched: Set[str] = set()
    unattributed = False

    for entry in q_entries:
        candidate_urls: List[str] = []
        txt = str(entry or "").strip()
        if txt.startswith("{"):
            try:
                rec = json.loads(txt)
                if isinstance(rec, dict):
                    for k in ("target", "host", "url", "origin"):
                        v = rec.get(k)
                        if isinstance(v, str) and v.strip():
                            candidate_urls.append(v.strip())
            except Exception:
                pass
        if not candidate_urls:
            for m in re.findall(r"https?://[^\s\"'\}\],]+", txt):
                candidate_urls.append(m.strip())

        found_for_entry = False
        for cu in candidate_urls:
            nk = _normalize_origin_key(cu)
            if nk in batch_keys:
                matched.add(nk)
                found_for_entry = True
                break
            # Fallback match if scheme missing in log entry
            cu_host = (urlsplit(cu).hostname or cu.split("/")[0].split(":")[0]).lower()
            for bk in batch_keys:
                if (urlsplit(bk).hostname or "").lower() == cu_host:
                    matched.add(bk)
                    found_for_entry = True
                    break
            if found_for_entry:
                break
        if not found_for_entry:
            unattributed = True

    if q_count > 0 and (not matched or unattributed):
        unattributed = True
    return matched, unattributed


def _extract_connection_error_origins(
    summary: Dict[str, Any],
    batch_targets: List[str],
) -> Tuple[Set[str], bool]:
    """Maps Kiterunner connection error log entries back to exact batch origins, failing closed if unattributed."""
    ce_count = int(summary.get("connection_errors", 0) or 0)
    ce_entries = summary.get("connection_error_entries") or []
    batch_keys = {_normalize_origin_key(u): u for u in batch_targets}
    matched: Set[str] = set()
    unattributed = False

    for entry in ce_entries:
        candidate_urls: List[str] = []
        txt = str(entry or "").strip()
        if txt.startswith("{"):
            try:
                rec = json.loads(txt)
                if isinstance(rec, dict):
                    for k in ("request", "target", "host", "url", "origin"):
                        v = rec.get(k)
                        if isinstance(v, str) and v.strip():
                            candidate_urls.append(v.strip())
            except Exception:
                pass
        if not candidate_urls:
            for m in re.findall(r"https?://[^\s\"'\}\],]+", txt):
                candidate_urls.append(m.strip())

        found_for_entry = False
        for cu in candidate_urls:
            nk = _normalize_origin_key(cu)
            if nk in batch_keys:
                matched.add(nk)
                found_for_entry = True
                break
            cu_host = (urlsplit(cu).hostname or cu.split("/")[0].split(":")[0]).lower()
            for bk in batch_keys:
                if (urlsplit(bk).hostname or "").lower() == cu_host:
                    matched.add(bk)
                    found_for_entry = True
                    break
            if found_for_entry:
                break
        if not found_for_entry:
            unattributed = True

    if ce_count > 0 and (not matched or unattributed):
        unattributed = True
    return matched, unattributed


def _classify_kiterunner_batch_failure(
    b_ok: bool,
    b_out: str,
    b_stderr: str,
    b_meta: Dict[str, Any],
    b_summary: Dict[str, Any],
    build_verification_status: str,
    scan_id: str,
) -> Tuple[bool, str]:
    """Distinguishes systemic global failures (must abort stage) from batch-local failures."""
    if is_scan_cancelled(scan_id) or bool(b_meta.get("cancelled")) or ("cancelled" in (b_out or "").lower()):
        return True, "scan_cancelled"
    if (
        str(build_verification_status or "").startswith("verification_failed")
        or str(build_verification_status or "") == "runtime_mismatch_detected_prompt_active"
    ):
        return True, f"image_verification_failed:{build_verification_status}"

    blob = " ".join([
        str(b_out or ""),
        str(b_stderr or ""),
        str(b_meta.get("error") or ""),
    ]).lower()
    for reason, needles in _GLOBAL_FAILURE_PATTERNS:
        if any(tok in blob for tok in needles):
            return True, reason

    if re.search(r"network\s+\S+\s+not\s+found", blob):
        return True, "network_isolation_or_scope_failure"
    if b_ok:
        return False, "ok"
    if bool(b_meta.get("timed_out")) or ("timed out after" in (b_out or "").lower()):
        return False, "batch_timed_out"
    if b_summary.get("failed_preflight"):
        return False, "batch_preflight_failed"
    if int(b_summary.get("connection_errors", 0) or 0) > 0:
        return False, "batch_connection_error"
    return False, "batch_nonzero_exit"


def _fold_pass_into_stderr_summary(
    base_summary: Dict[str, Any],
    extra_summary: Dict[str, Any],
    *,
    extra_label: str,
    phase_prefix: str,
    extra_non_zero_exit: bool = False,
    extra_timed_out: bool = False,
) -> None:
    """Folds Companion or Coverage Extension telemetry into base_summary without hiding incomplete passes."""
    p1_ra = base_summary.get("request_accounting") or {}
    p2_ra = extra_summary.get("request_accounting") or {}
    p1_avail = bool(p1_ra.get("available"))
    p2_avail = bool(p2_ra.get("available"))
    all_avail = bool(p1_avail and p2_avail)
    missing_passes = list(p1_ra.get("missing_passes") or [])
    if not p1_avail and "primary" not in missing_passes:
        missing_passes.append("primary")
    if not p2_avail and extra_label not in missing_passes:
        missing_passes.append(extra_label)
    for mp in (p2_ra.get("missing_passes") or []):
        if mp and mp not in missing_passes:
            missing_passes.append(str(mp))

    merged_ra = {
        "planned_requests": int(p1_ra.get("planned_requests", 0) or 0) + int(p2_ra.get("planned_requests", 0) or 0),
        "executed_requests": int(p1_ra.get("executed_requests", 0) or 0) + int(p2_ra.get("executed_requests", 0) or 0),
        "skipped_requests": int(p1_ra.get("skipped_requests", 0) or 0) + int(p2_ra.get("skipped_requests", 0) or 0),
        "failed_requests": int(p1_ra.get("failed_requests", 0) or 0) + int(p2_ra.get("failed_requests", 0) or 0),
        "available": all_avail,
        "partial_available": bool(p1_ra.get("partial_available") or p2_ra.get("partial_available") or (not all_avail and (p1_avail or p2_avail))),
        "missing_passes": missing_passes,
    }
    base_summary["request_accounting"] = merged_ra
    base_summary["planned_requests"] = merged_ra["planned_requests"]
    base_summary["executed_requests"] = merged_ra["executed_requests"]
    base_summary["skipped_requests"] = merged_ra["skipped_requests"]
    base_summary["failed_requests"] = merged_ra["failed_requests"]
    base_summary["quarantined_targets"] = list(base_summary.get("quarantined_targets") or []) + list(extra_summary.get("quarantined_targets") or [])
    base_summary["quarantined_count"] = max(
        len(base_summary["quarantined_targets"]),
        int(base_summary.get("quarantined_count", 0) or 0) + int(extra_summary.get("quarantined_count", 0) or 0),
    )
    base_summary["quarantine_causes"] = sorted(
        set(base_summary.get("quarantine_causes") or []) | set(extra_summary.get("quarantine_causes") or [])
    )
    base_summary["timeout_warnings"] = int(base_summary.get("timeout_warnings", 0) or 0) + int(extra_summary.get("timeout_warnings", 0) or 0)
    base_summary["connection_errors"] = int(base_summary.get("connection_errors", 0) or 0) + int(extra_summary.get("connection_errors", 0) or 0)
    base_summary["failed_request_logs"] = int(base_summary.get("failed_request_logs", 0) or 0) + int(extra_summary.get("failed_request_logs", 0) or 0)
    base_summary["prompt_blocked_phase2"] = bool(base_summary.get("prompt_blocked_phase2") or extra_summary.get("prompt_blocked_phase2"))
    base_summary["failed_preflight"] = bool(base_summary.get("failed_preflight") or extra_summary.get("failed_preflight"))
    merged_reasons = list(dict.fromkeys(
        list(base_summary.get("incomplete_reasons") or []) + [f"{extra_label}:{r}" for r in (extra_summary.get("incomplete_reasons") or [])]
    ))
    if not all_avail and "missing_pass_request_accounting" not in merged_reasons:
        merged_reasons.append("missing_pass_request_accounting")
    base_summary["incomplete_reasons"] = merged_reasons
    base_summary["execution_incomplete"] = bool(
        base_summary.get("execution_incomplete")
        or extra_summary.get("execution_incomplete")
        or extra_non_zero_exit
        or extra_timed_out
        or not all_avail
    )
    base_summary["completion_evidence_sufficient"] = bool(
        base_summary.get("completion_evidence_sufficient")
        and extra_summary.get("completion_evidence_sufficient")
        and not extra_non_zero_exit
        and not extra_timed_out
        and all_avail
    )
    if isinstance(base_summary.get("scan_complete_results"), int) and isinstance(extra_summary.get("scan_complete_results"), int):
        base_summary["scan_complete_results"] = int(base_summary["scan_complete_results"]) + int(extra_summary["scan_complete_results"])
    if extra_summary.get("progress_phases"):
        base_summary["progress_phases"] = list(base_summary.get("progress_phases") or []) + [
            {**ph, "phase": f"{phase_prefix}{ph.get('phase', 'scan')}"}
            for ph in (extra_summary.get("progress_phases") or [])
        ]


def _build_execution_accounting(
    summary: Dict[str, Any],
    *,
    scan_passes: Optional[List[Dict[str, Any]]] = None,
    primary_scan_mode: str = "two_phase",
    estimated_overlap_operations: int = 0,
) -> Dict[str, Any]:
    """Builds granular transport and phase accounting without mutating request_accounting contract."""
    ra = summary.get("request_accounting") if isinstance(summary.get("request_accounting"), dict) else {}
    planned = int(ra.get("planned_requests", summary.get("planned_requests", 0)) or 0)
    attempted = int(ra.get("executed_requests", summary.get("executed_requests", 0)) or 0)
    skipped = int(ra.get("skipped_requests", summary.get("skipped_requests", 0)) or 0)
    failed = int(ra.get("failed_requests", summary.get("failed_requests", 0)) or 0)
    succeeded = max(0, attempted - failed)
    unattempted = max(0, planned - attempted)
    timeout_warnings = int(summary.get("timeout_warnings", 0) or 0)
    connection_errors = int(summary.get("connection_errors", 0) or 0)
    failed_logs = int(summary.get("failed_request_logs", 0) or 0)
    quarantined_cnt = int(summary.get("quarantined_count", 0) or 0)
    phases = summary.get("progress_phases") if isinstance(summary.get("progress_phases"), list) else []
    completed_phases = [str(ph.get("phase") or "unknown") for ph in phases if isinstance(ph, dict) and ph.get("complete")]
    incomplete_phases = [str(ph.get("phase") or "unknown") for ph in phases if isinstance(ph, dict) and not ph.get("complete")]
    if isinstance(scan_passes, list):
        for p_rec in scan_passes:
            if isinstance(p_rec, dict) and p_rec.get("execution_incomplete"):
                pname = f"pass:{p_rec.get('pass') or 'unknown'}"
                if pname not in incomplete_phases:
                    incomplete_phases.append(pname)
    overlap_ops = max(0, int(estimated_overlap_operations or 0))
    return {
        "primary_scan_mode": primary_scan_mode,
        "planned_operations": planned,
        "estimated_overlap_operations": overlap_ops,
        "unique_planned_operations_estimate": max(0, planned - overlap_ops),
        "attempted_operations": attempted,
        "successful_transport_responses": succeeded,
        "failed_transport_requests": failed,
        "failed_request_logs": failed_logs,
        "timeout_warnings": timeout_warnings,
        "connection_errors": connection_errors,
        "skipped_operations": skipped,
        "unattempted_operations": unattempted,
        "quarantined_targets_count": quarantined_cnt,
        "completed_phases": completed_phases,
        "incomplete_phases": incomplete_phases,
        "transport_degraded": bool(failed > 0 or timeout_warnings > 0 or connection_errors > 0),
        "available": bool(ra.get("available")),
        "partial_available": bool(ra.get("partial_available")),
        "missing_passes": list(ra.get("missing_passes") or []),
    }


def _merge_kr_run_telemetry(
    summaries: List[Dict[str, Any]],
    *,
    pass_labels: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Aggregates Kiterunner stderr/request accounting across multiple batches or passes without hiding partial telemetry."""
    if not summaries:
        return _parse_kiterunner_stderr_summary("")
    if len(summaries) == 1:
        single = dict(summaries[0])
        single["request_accounting"] = dict(summaries[0].get("request_accounting") or {})
        single["progress_phases"] = [dict(p) for p in (summaries[0].get("progress_phases") or []) if isinstance(p, dict)]
        single["quarantined_targets"] = list(summaries[0].get("quarantined_targets") or [])
        single["quarantine_causes"] = list(summaries[0].get("quarantine_causes") or [])
        single["connection_error_entries"] = list(summaries[0].get("connection_error_entries") or [])
        single["incomplete_reasons"] = list(summaries[0].get("incomplete_reasons") or [])
        return single

    planned_sum = 0
    executed_sum = 0
    skipped_sum = 0
    failed_sum = 0
    failed_logs_sum = 0
    timeout_warn_sum = 0
    conn_err_sum = 0
    quarantined_cnt_sum = 0
    any_avail = False
    all_avail = True
    any_partial = False
    all_telemetry_present = True
    any_telemetry_present = False
    any_structured_logs = False
    any_incomplete = False
    any_preflight_fail = False
    any_prompt_blocked = False
    any_finished_quick = False
    all_no_results_quick = True
    all_batches_complete = True
    scan_results_sum: Optional[int] = None
    phase1_results_sum: Optional[int] = None
    phase2_results_sum: Optional[int] = None
    quick_routes_sum: Optional[int] = None
    phase2_depth_val: Optional[int] = None
    missing_passes: List[str] = []
    quarantined_targets: List[str] = []
    quarantine_causes: List[str] = []
    connection_error_entries: List[str] = []
    incomplete_reasons: List[str] = []
    progress_phases: List[Dict[str, Any]] = []

    for idx, summ in enumerate(summaries):
        lbl = pass_labels[idx] if pass_labels and idx < len(pass_labels) else f"batch_{idx + 1}"
        if not isinstance(summ, dict):
            all_avail = False
            any_partial = True
            all_telemetry_present = False
            any_incomplete = True
            all_no_results_quick = False
            all_batches_complete = False
            if lbl not in missing_passes:
                missing_passes.append(lbl)
            if "missing_batch_summary" not in incomplete_reasons:
                incomplete_reasons.append("missing_batch_summary")
            continue

        ra = summ.get("request_accounting") if isinstance(summ.get("request_accounting"), dict) else {}
        ra_avail = bool(ra.get("available"))
        any_avail = any_avail or ra_avail
        if not ra_avail:
            all_avail = False
            if lbl not in missing_passes:
                missing_passes.append(lbl)
        if ra.get("partial_available"):
            any_partial = True
        for mp in (ra.get("missing_passes") or []):
            if mp and mp not in missing_passes:
                missing_passes.append(str(mp))

        t_pres = bool(summ.get("telemetry_present"))
        any_telemetry_present = any_telemetry_present or t_pres
        if not t_pres:
            all_telemetry_present = False
        if summ.get("has_structured_logs"):
            any_structured_logs = True
        if summ.get("finished_quick_scan"):
            any_finished_quick = True
        if not summ.get("no_results_quick_scan"):
            all_no_results_quick = False
        if not (summ.get("scan_complete") or summ.get("no_results_quick_scan")):
            all_batches_complete = False

        if isinstance(summ.get("scan_complete_results"), int):
            scan_results_sum = (scan_results_sum or 0) + summ["scan_complete_results"]
        if isinstance(summ.get("phase1_results"), int):
            phase1_results_sum = (phase1_results_sum or 0) + summ["phase1_results"]
        if isinstance(summ.get("phase2_results"), int):
            phase2_results_sum = (phase2_results_sum or 0) + summ["phase2_results"]
        if isinstance(summ.get("quick_scan_routes"), int):
            quick_routes_sum = (quick_routes_sum or 0) + summ["quick_scan_routes"]
        if phase2_depth_val is None and summ.get("phase2_scan_depth") is not None:
            phase2_depth_val = summ.get("phase2_scan_depth")

        planned_sum += int(ra.get("planned_requests", summ.get("planned_requests", 0)) or 0)
        executed_sum += int(ra.get("executed_requests", summ.get("executed_requests", 0)) or 0)
        skipped_sum += int(ra.get("skipped_requests", summ.get("skipped_requests", 0)) or 0)
        failed_sum += int(ra.get("failed_requests", summ.get("failed_requests", 0)) or 0)
        failed_logs_sum += int(summ.get("failed_request_logs", 0) or 0)
        timeout_warn_sum += int(summ.get("timeout_warnings", 0) or 0)
        conn_err_sum += int(summ.get("connection_errors", 0) or 0)
        quarantined_cnt_sum += int(summ.get("quarantined_count", 0) or 0)
        any_incomplete = any_incomplete or bool(summ.get("execution_incomplete"))
        any_preflight_fail = any_preflight_fail or bool(summ.get("failed_preflight"))
        any_prompt_blocked = any_prompt_blocked or bool(summ.get("prompt_blocked_phase2"))

        for qt in (summ.get("quarantined_targets") or []):
            if qt and qt not in quarantined_targets:
                quarantined_targets.append(qt)
        for qc in (summ.get("quarantine_causes") or []):
            if qc and qc not in quarantine_causes:
                quarantine_causes.append(qc)
        for ce_e in (summ.get("connection_error_entries") or []):
            if ce_e and ce_e not in connection_error_entries and len(connection_error_entries) < 200:
                connection_error_entries.append(ce_e)
        for ir in (summ.get("incomplete_reasons") or []):
            if ir and ir not in incomplete_reasons:
                incomplete_reasons.append(ir)
        for ph in (summ.get("progress_phases") or []):
            if isinstance(ph, dict):
                ph_copy = dict(ph)
                ph_name = str(ph_copy.get("phase") or "unknown")
                if lbl and not ph_name.startswith(f"{lbl}:"):
                    ph_copy["phase"] = f"{lbl}:{ph_name}"
                progress_phases.append(ph_copy)

    if any_avail and not all_avail:
        any_partial = True
    if any_telemetry_present and not all_telemetry_present and "partial_batch_missing_logs" not in incomplete_reasons:
        incomplete_reasons.append("partial_batch_missing_logs")
        any_incomplete = True

    last_phase_pct = progress_phases[-1]["progress_pct"] if progress_phases else None
    merged_ra = {
        "planned_requests": planned_sum if any_avail else None,
        "executed_requests": executed_sum if any_avail else None,
        "skipped_requests": skipped_sum if any_avail else None,
        "failed_requests": failed_sum if any_avail else None,
        "available": bool(all_avail and summaries),
        "partial_available": bool(any_partial),
        "missing_passes": missing_passes,
    }
    completion_sufficient = bool(
        all_telemetry_present
        and any_structured_logs
        and progress_phases
        and planned_sum > 0
        and executed_sum >= planned_sum
        and skipped_sum == 0
        and all_batches_complete
        and not any_incomplete
        and all(bool(isinstance(s, dict) and s.get("completion_evidence_sufficient")) for s in summaries)
    )
    return {
        "telemetry_present": all_telemetry_present,
        "has_structured_logs": any_structured_logs,
        "completion_evidence_sufficient": completion_sufficient,
        "quarantined_targets": quarantined_targets,
        "quarantined_count": max(len(quarantined_targets), quarantined_cnt_sum),
        "quarantine_causes": sorted(quarantine_causes),
        "connection_error_entries": connection_error_entries,
        "timeout_warnings": timeout_warn_sum,
        "connection_errors": conn_err_sum,
        "failed_request_logs": failed_logs_sum,
        "prompt_blocked_phase2": any_prompt_blocked,
        "failed_preflight": any_preflight_fail,
        "finished_quick_scan": any_finished_quick,
        "quick_scan_routes": quick_routes_sum,
        "phase2_scan_depth": phase2_depth_val,
        "no_results_quick_scan": all_no_results_quick,
        "scan_complete": bool(all_batches_complete and not any_incomplete),
        "scan_complete_results": scan_results_sum,
        "phase1_results": phase1_results_sum,
        "phase2_results": phase2_results_sum,
        "progress_phases": progress_phases,
        "last_phase_progress_pct": last_phase_pct,
        "planned_requests": planned_sum,
        "executed_requests": executed_sum,
        "skipped_requests": skipped_sum,
        "failed_requests": failed_sum,
        "request_accounting": merged_ra,
        "execution_incomplete": any_incomplete,
        "incomplete_reasons": incomplete_reasons,
    }


def _resolve_kiterunner_docker_image() -> str:
    """Returns final adopted yemscan6 image or explicitly allowlisted override/rollback tag."""
    override = (os.getenv("YEMENSCAN_KITERUNNER_IMAGE") or "").strip()
    if override:
        if override in _ALLOWED_KITERUNNER_IMAGES:
            return override
        print(f"[!] Warning: ignoring non-allowlisted YEMENSCAN_KITERUNNER_IMAGE='{override}'; using '{KITERUNNER_DOCKER_IMAGE}'.", flush=True)
    return KITERUNNER_DOCKER_IMAGE


def _verify_kiterunner_image_build(
    selected_image: str,
    stderr_summary: Dict[str, Any],
    docker_runner: Any = None,
) -> Dict[str, Any]:
    """
    Cryptographically verifies Kiterunner image identity, embedded build_manifest.json,
    binary sha256 (/usr/local/bin/kr), bundled wordlist sha256s, and tracked local
    patch sha256 without trusting the Docker image tag name alone.
    """
    import subprocess
    from unittest.mock import Mock

    prompt_blocked = bool(stderr_summary.get("prompt_blocked_phase2"))
    provenance: Dict[str, Any] = {
        "docker_image": selected_image,
        "image_id": None,
        "repo_digests": [],
        "manifest_present": False,
        "binary_hash_matched": False,
        "patch_hash_matched": None,
        "primary_wordlist_hash_matched": False,
        "companion_wordlist_verified": False,
        "companion_wordlist_sha256": None,
        "runtime_prompt_absent": not prompt_blocked,
        "verified_build_variant": None,
        "binary_sha256": None,
        "patch_sha256": None,
    }
    if docker_runner is not None and (
        isinstance(docker_runner, Mock)
        or getattr(docker_runner, "__module__", "") != "core.runner"
    ):
        provenance["runner_mocked"] = True
        status = "runtime_mismatch_detected_prompt_active" if prompt_blocked else "unverified_in_current_image"
        return {
            "verified_image_patches": [],
            "build_verification_status": status,
            "build_provenance": provenance,
            "companion_wordlist_verified": False,
        }

    try:
        insp = subprocess.run(
            ["docker", "image", "inspect", selected_image, "--format", "{{json .}}"],
            capture_output=True, text=True, timeout=6,
        )
        if insp.returncode != 0 or not insp.stdout.strip():
            return {
                "verified_image_patches": [],
                "build_verification_status": "runtime_mismatch_detected_prompt_active" if prompt_blocked else "unverified_image_inspect_failed",
                "build_provenance": provenance,
                "companion_wordlist_verified": False,
            }
        insp_obj = json.loads(insp.stdout.strip())
        image_id = insp_obj.get("Id")
        labels = ((insp_obj.get("Config") or {}).get("Labels") or {}) if isinstance(insp_obj, dict) else {}
        provenance["image_id"] = image_id
        provenance["repo_digests"] = list(insp_obj.get("RepoDigests") or [])[:4]

        probe_target = image_id or selected_image
        probe_cmd = (
            "if [ -f /opt/kiterunner/build_manifest.json ]; then "
            "cat /opt/kiterunner/build_manifest.json; echo __YS_BM_SEP__; "
            "sha256sum /usr/local/bin/kr /opt/kiterunner/*.kite 2>/dev/null; "
            "echo __YS_VER_SEP__; kr version 2>&1 || true; "
            "else echo __YS_NO_MANIFEST__; fi"
        )
        chk = subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", probe_target, "-c", probe_cmd],
            capture_output=True, text=True, timeout=12,
        )
        out = (chk.stdout or "").strip()
        if chk.returncode != 0 or not out or "__YS_NO_MANIFEST__" in out or "__YS_BM_SEP__" not in out:
            return {
                "verified_image_patches": [],
                "build_verification_status": "runtime_mismatch_detected_prompt_active" if prompt_blocked else "unverified_legacy_image_no_manifest",
                "build_provenance": provenance,
                "companion_wordlist_verified": False,
            }

        man_txt, rest_txt = out.split("__YS_BM_SEP__", 1)
        if "__YS_VER_SEP__" in rest_txt:
            sha_txt, ver_txt = rest_txt.split("__YS_VER_SEP__", 1)
        else:
            sha_txt, ver_txt = rest_txt, ""
        manifest = json.loads(man_txt.strip())
        if not isinstance(manifest, dict):
            return {
                "verified_image_patches": [],
                "build_verification_status": "verification_failed_invalid_manifest",
                "build_provenance": provenance,
                "companion_wordlist_verified": False,
            }
        provenance["manifest_present"] = True

        actual_hashes: Dict[str, str] = {}
        for line in sha_txt.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                actual_hashes[parts[1].strip()] = parts[0].strip().lower()

        exp_bin_sha = str(manifest.get("binary_sha256") or "").strip().lower()
        act_bin_sha = actual_hashes.get("/usr/local/bin/kr", "")
        provenance["binary_sha256"] = act_bin_sha or None
        provenance["binary_hash_matched"] = bool(exp_bin_sha and act_bin_sha and exp_bin_sha == act_bin_sha)

        wl_manifest = manifest.get("wordlists") if isinstance(manifest.get("wordlists"), dict) else {}
        act_primary_sha = actual_hashes.get(f"/opt/kiterunner/{KITERUNNER_WORDLIST_NAME}", "")
        provenance["primary_wordlist_hash_matched"] = bool(
            act_primary_sha
            and act_primary_sha == KITERUNNER_WORDLIST_SHA256
            and wl_manifest.get(KITERUNNER_WORDLIST_NAME) == act_primary_sha
        )

        act_comp_sha = actual_hashes.get(_KITERUNNER_COMPANION_WORDLIST, "")
        exp_comp_sha = str(wl_manifest.get("yemscan-modern-rest.kite") or "").strip().lower()
        comp_ok = bool(act_comp_sha and exp_comp_sha and act_comp_sha == exp_comp_sha)
        provenance["companion_wordlist_verified"] = comp_ok
        provenance["companion_wordlist_sha256"] = act_comp_sha if comp_ok else None

        man_variant = str(manifest.get("build_variant") or "").strip()
        exp_patch_sha = str(manifest.get("patch_sha256") or "").strip().lower()
        provenance["patch_sha256"] = exp_patch_sha or None
        provenance["verified_build_variant"] = man_variant or None

        runtime_patch_sha = ""
        for vline in ver_txt.splitlines():
            vm = re.search(r"Patch-SHA256:\s*([0-9a-fA-F]{64})", vline)
            if vm:
                runtime_patch_sha = vm.group(1).lower()
                break
        provenance["runtime_patch_sha256"] = runtime_patch_sha or None
        provenance["runtime_patch_hash_matched"] = (
            (runtime_patch_sha == exp_patch_sha) if (runtime_patch_sha and exp_patch_sha) else None
        )

        # Cross-check local tracked patch SHA256, pinned expected patch SHA256, and runtime ELF Patch-SHA256
        patch_checks: List[bool] = []
        if man_variant and exp_patch_sha:
            repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            cand_patch_file = os.path.join(repo_root, "patches", f"kiterunner-v1.0.2-{man_variant}.patch")
            if os.path.exists(cand_patch_file):
                with open(cand_patch_file, "rb") as pf:
                    norm_patch = pf.read().replace(b"\r\n", b"\n")
                local_patch_sha = hashlib.sha256(norm_patch).hexdigest().lower()
                patch_checks.append(local_patch_sha == exp_patch_sha)
            pinned_patch_sha = _PINNED_KITERUNNER_PATCH_SHA256.get(man_variant)
            if pinned_patch_sha:
                patch_checks.append(pinned_patch_sha.lower() == exp_patch_sha)
            if runtime_patch_sha:
                patch_checks.append(runtime_patch_sha == exp_patch_sha)
        patch_hash_ok: Optional[bool] = (all(patch_checks) if patch_checks else None)
        provenance["patch_hash_matched"] = patch_hash_ok

        # Cross-check OCI labels against manifest
        lbl_patches = [p.strip() for p in str(labels.get("org.yemscan.patches") or "").split(",") if p.strip()]
        man_patches = [str(p).strip() for p in (manifest.get("applied_patches") or []) if str(p).strip()]
        labels_consistent = bool(man_patches and (not lbl_patches or lbl_patches == man_patches))

        # Never accept prompt-active image or mismatched binary/wordlist/patch hashes
        if (
            prompt_blocked
            or not provenance["binary_hash_matched"]
            or not provenance["primary_wordlist_hash_matched"]
            or patch_hash_ok is False
            or not labels_consistent
        ):
            status = "runtime_mismatch_detected_prompt_active" if prompt_blocked else "verification_failed_hash_mismatch"
            return {
                "verified_image_patches": [],
                "build_verification_status": status,
                "build_provenance": provenance,
                "companion_wordlist_verified": False,
            }

        status = (
            "verified_manifest_binary_and_runtime"
            if stderr_summary.get("telemetry_present") and not prompt_blocked
            else "verified_manifest_and_binary"
        )
        return {
            "verified_image_patches": man_patches,
            "build_verification_status": status,
            "build_provenance": provenance,
            "companion_wordlist_verified": comp_ok and provenance["binary_hash_matched"],
        }
    except Exception:
        return {
            "verified_image_patches": [],
            "build_verification_status": "runtime_mismatch_detected_prompt_active" if prompt_blocked else "unverified_inspection_error",
            "build_provenance": provenance,
            "companion_wordlist_verified": False,
        }


def _should_apply_legacy_yemscan_404_guard(
    selected_image: str,
    targets_for_scan: List[str],
    exec_ctx: Dict[str, Any],
    authorized_hosts_for_probe: List[str],
    session_dir: str,
    scan_id: str,
    eff_network_mode: Optional[str],
) -> bool:
    """
    Workaround guard strictly for legacy yemscan1/yemscan2 images whose WildcardResponseValidator
    has the Go 404-vs-200 subtraction & compact single-word/line collision bugs:
    runs a single read-only GET negative canary per origin (max 3 origins, <=5s) and disables KR
    preflight ONLY if all checked origins definitively return HTTP 404 on random nonexistent paths.
    Never triggers on SPA/wildcard targets (200/3xx/403) or yemscan3-candidate.
    """
    if any(tag in (selected_image or "").lower() for tag in ("yemscan3", "yemscan4", "yemscan5", "yemscan6")) or not targets_for_scan:
        return False

    probe_origins = targets_for_scan[:3]
    direct_statuses: List[int] = []
    docker_canaries: List[Dict[str, Any]] = []

    for orig in probe_origins:
        allowed_o, skip_o = _validate_probe_scope_and_isolation(
            orig, exec_ctx=exec_ctx, authorized_hosts_fallback=authorized_hosts_for_probe
        )
        if allowed_o:
            pre_url = f"{orig.rstrip('/')}/__ys_kr_pre_{secrets.token_hex(5)}__"
            res = _probe_endpoint_evidence(
                pre_url, "GET", exec_ctx=exec_ctx, authorized_hosts_fallback=authorized_hosts_for_probe, timeout=2.0
            )
            if not res.get("probe_performed") or res.get("probe_status_code") != 404:
                return False
            direct_statuses.append(404)
        elif (
            skip_o == "verification_unavailable_isolated_docker_network"
            and exec_ctx.get("authorization_mode") == "local_lab"
            and eff_network_mode
            and eff_network_mode != "none"
        ):
            docker_canaries.append({
                "origin": orig,
                "key": orig,
                "canary_url": f"{orig.rstrip('/')}/__ys_kr_pre_{secrets.token_hex(5)}__",
            })
        else:
            return False

    if docker_canaries:
        if direct_statuses:
            return False
        dl_canaries, _, dl_err = _run_docker_lab_verification_batch(
            session_dir=session_dir,
            scan_id=scan_id,
            network_mode=eff_network_mode or "",
            canary_requests=docker_canaries,
            probe_urls=[],
            exec_ctx=exec_ctx,
            authorized_hosts_fallback=authorized_hosts_for_probe,
            budget_seconds=5.0,
            orig_sc_bounds={},
        )
        if dl_err or len(dl_canaries) != len(docker_canaries):
            return False
        return all(
            c.get("performed") and c.get("status_code") == 404 and not c.get("is_challenge")
            for c in dl_canaries.values()
        )

    return bool(direct_statuses) and all(sc == 404 for sc in direct_statuses)


_CDN_ALT_PORTS: Set[int] = {
    8080, 8443, 8880, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096
}

_WAF_BLOCK_TITLE_SUBSTRINGS = (
    "attention required! | cloudflare",
    "just a moment...",
    "access denied | ",
)

_CDN_WAF_SERVER_KEYWORDS = (
    "cloudflare",
    "akamai",
    "fastly",
    "imperva",
    "incapsula",
    "sucuri",
    "ddos-guard",
)


def _is_explicit_waf_block_record(rec: Dict[str, Any]) -> bool:
    """
    Returns True ONLY for explicit WAF/CDN block or challenge pages on HTTP 403.
    Never matches normal application 403 Forbidden responses (which may hide API routes).
    """
    if not isinstance(rec, dict):
        return False
    try:
        sc_int = int(rec.get("status_code")) if rec.get("status_code") is not None else 0
    except (TypeError, ValueError):
        sc_int = 0
    if sc_int != 403:
        return False
    title_low = str(rec.get("title") or "").strip().lower()
    if any(sub in title_low for sub in _WAF_BLOCK_TITLE_SUBSTRINGS):
        return True
    ws_low = str(rec.get("webserver") or "").lower()
    tech_raw = rec.get("tech") or rec.get("technologies") or []
    tech_low = [str(t).lower() for t in tech_raw] if isinstance(tech_raw, list) else []
    is_cf_or_cdn = ("cloudflare" in ws_low) or bool(rec.get("cdn")) or any("cloudflare" in t for t in tech_low)
    if title_low == "blocked" and is_cf_or_cdn:
        return True
    return False


def _filter_kiterunner_ineligible_targets(
    targets: List[str],
    active_recs: Optional[List[Dict[str, Any]]],
) -> Tuple[List[str], List[Dict[str, Any]]]:
    """
    Filters out clearly ineligible targets before Kiterunner regardless of target count:
      - Dead gateway/server error origins (502, 503, 504)
      - CDN/Cloudflare alternate ports returning WAF block pages or 403 when standard port is live
      - Explicit WAF block/challenge pages on HTTP 403 (keeps normal app 403 Forbidden)
    """
    if not targets or not active_recs:
        return list(targets), []

    recs_by_origin: Dict[str, Dict[str, Any]] = {}
    for rec in active_recs:
        if not isinstance(rec, dict):
            continue
        rec_u = str(rec.get("url") or "").strip()
        if not rec_u:
            continue
        nk = _normalize_origin_key(rec_u)
        if nk and nk not in recs_by_origin:
            recs_by_origin[nk] = rec

    live_standard_hosts: Set[str] = set()
    for u in targets:
        p = urlsplit(u)
        h = (p.hostname or "").lower().rstrip(".")
        sch = (p.scheme or "").lower()
        port = p.port or (443 if sch == "https" else 80)
        if port not in (80, 443) or not h:
            continue
        rec = recs_by_origin.get(_normalize_origin_key(u))
        if not rec:
            continue
        try:
            sc_int = int(rec.get("status_code")) if rec.get("status_code") is not None else 0
        except (TypeError, ValueError):
            sc_int = 0
        if sc_int not in (502, 503, 504) and not _is_explicit_waf_block_record(rec):
            live_standard_hosts.add(h)

    kept: List[str] = []
    excluded: List[Dict[str, Any]] = []
    for u in targets:
        p = urlsplit(u)
        h = (p.hostname or "").lower().rstrip(".")
        sch = (p.scheme or "").lower()
        port = p.port or (443 if sch == "https" else 80)
        rec = recs_by_origin.get(_normalize_origin_key(u))
        if not rec:
            kept.append(u)
            continue

        try:
            sc_int = int(rec.get("status_code")) if rec.get("status_code") is not None else 0
        except (TypeError, ValueError):
            sc_int = 0
        ws_low = str(rec.get("webserver") or "").lower()
        is_cf_or_cdn = ("cloudflare" in ws_low) or bool(rec.get("cdn"))

        if sc_int in (502, 503, 504):
            excluded.append({
                "url": u,
                "reason": f"dead_server_error_{sc_int}",
                "stage": "pre_scan_eligibility",
            })
        elif port in _CDN_ALT_PORTS and (
            _is_explicit_waf_block_record(rec)
            or (sc_int == 403 and h in live_standard_hosts and is_cf_or_cdn)
        ):
            excluded.append({
                "url": u,
                "reason": "cdn_alt_port_waf_blocked",
                "stage": "pre_scan_eligibility",
            })
        elif _is_explicit_waf_block_record(rec):
            excluded.append({
                "url": u,
                "reason": "explicit_waf_block_page",
                "stage": "pre_scan_eligibility",
            })
        else:
            kept.append(u)

    return kept, excluded


def _detect_cdn_or_waf_for_targets(
    targets: List[str],
    active_recs: Optional[List[Dict[str, Any]]],
    waf_info: Optional[Dict[str, Any]],
    exec_ctx: Optional[Dict[str, Any]],
) -> bool:
    """
    Returns True if non-local targets appear to sit behind a CDN or WAF so Kiterunner
    can adaptively reduce concurrency and relax timeouts/quarantine thresholds.
    """
    if isinstance(exec_ctx, dict) and exec_ctx.get("authorization_mode") == "local_lab":
        return False
    if isinstance(waf_info, dict) and bool(waf_info.get("is_behind_waf")):
        return True
    if not active_recs or not targets:
        return False
    target_keys = {_normalize_origin_key(u) for u in targets}
    for rec in active_recs:
        if not isinstance(rec, dict) or not rec.get("url"):
            continue
        if _normalize_origin_key(str(rec["url"])) not in target_keys:
            continue
        if bool(rec.get("cdn")) or str(rec.get("cdn_name") or "").strip():
            return True
        ws_low = str(rec.get("webserver") or "").lower()
        if any(kw in ws_low for kw in _CDN_WAF_SERVER_KEYWORDS):
            return True
        tech_raw = rec.get("tech") or rec.get("technologies") or []
        if isinstance(tech_raw, list) and any("cloudflare" in str(t).lower() for t in tech_raw):
            return True
    return False


def run_kiterunner_or_api_probing(
    active_urls: List[str],
    session_dir: str,
    scan_id: str,
    custom_wordlist: Optional[str] = None
) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Executes official Assetnote Kiterunner (kr scan) inside Docker across live web services.
    Finds real API route candidates using routes-small.kite without fake Python probing.
    Enforces strict provenance against verified active URLs and stores raw evidence.
    """
    kiterunner_input_file = os.path.join(session_dir, "kiterunner_input.txt")
    kiterunner_raw_file = os.path.join(session_dir, "kiterunner_raw.jsonl")
    kiterunner_stderr_file = os.path.join(session_dir, "kiterunner_stderr.log")
    kiterunner_metadata_file = os.path.join(session_dir, "kiterunner_metadata.json")
    api_endpoints_file = os.path.join(session_dir, "api_endpoints.txt")
    api_endpoints_json = os.path.join(session_dir, "api_endpoints.json")

    # Clean slate: remove old Kiterunner stage artifacts
    for old_file in [
        kiterunner_input_file,
        kiterunner_raw_file,
        os.path.join(session_dir, "kiterunner_raw.json"),
        kiterunner_stderr_file,
        kiterunner_metadata_file,
        api_endpoints_file,
        api_endpoints_json
    ]:
        if os.path.exists(old_file):
            try:
                os.remove(old_file)
            except Exception:
                pass

    wordlist_param = f"/opt/kiterunner/{KITERUNNER_WORDLIST_NAME}"
    used_wordlist_sha256 = KITERUNNER_WORDLIST_SHA256
    if custom_wordlist and os.path.exists(custom_wordlist):
        dest_wordlist = os.path.join(session_dir, "custom_wordlist.kite")
        try:
            os.makedirs(session_dir, exist_ok=True)
            shutil.copyfile(custom_wordlist, dest_wordlist)
            wordlist_param = "/data/custom_wordlist.kite"
            with open(custom_wordlist, "rb") as wf:
                used_wordlist_sha256 = hashlib.sha256(wf.read()).hexdigest()
        except Exception as e:
            print(f"[!] Warning copying custom wordlist: {e}", flush=True)
            wordlist_param = f"/opt/kiterunner/{KITERUNNER_WORDLIST_NAME}"
            used_wordlist_sha256 = KITERUNNER_WORDLIST_SHA256

    # Source active URLs from parameter or scoped in-scope URLs from session
    current_active = list(active_urls) if active_urls else []
    from core.scope_classifier import load_scoped_urls
    scoped_data = load_scoped_urls(session_dir)
    in_scope_set = set(scoped_data.get("in_scope_urls", []))
    third_party_set = set(scoped_data.get("third_party_urls", []))

    if not current_active:
        current_active = list(scoped_data.get("in_scope_urls", []))

    if not current_active and not (in_scope_set or third_party_set):
        active_urls_txt = os.path.join(session_dir, "active_urls.txt")
        if os.path.exists(active_urls_txt):
            try:
                with open(active_urls_txt, "r", encoding="utf-8", errors="replace") as f:
                    current_active = [line.strip() for line in f if line.strip()]
            except Exception:
                current_active = []

    excluded_targets: List[Dict[str, Any]] = []

    # Scope Guard: strictly exclude any third-party SaaS or external redirect URLs from Kiterunner
    if third_party_set and current_active:
        filtered_active = []
        for u in current_active:
            if u in third_party_set:
                excluded_targets.append({"url": u, "reason": "third_party_or_external_redirect", "stage": "scope_guard"})
            else:
                filtered_active.append(u)
        excluded_from_kr = len(current_active) - len(filtered_active)
        if excluded_from_kr > 0:
            print(f"[Scope Guard] Kiterunner Engine: excluded {excluded_from_kr} third-party/redirect URL(s) from API discovery.", flush=True)
        current_active = filtered_active

    # Target normalization, validation and deduplication (preserving order)
    valid_inputs: List[str] = []
    seen_inputs: Set[str] = set()
    valid_input_origins: Set[Tuple[str, str, int]] = set()

    for u in current_active:
        norm_res = normalize_kiterunner_input(u)
        if norm_res:
            target_url, origin_tuple = norm_res
            valid_input_origins.add(origin_tuple)
            if target_url not in seen_inputs:
                seen_inputs.add(target_url)
                valid_inputs.append(target_url)
            else:
                excluded_targets.append({"url": u, "reason": "duplicate_normalized_origin", "stage": "normalization"})
        else:
            excluded_targets.append({"url": str(u), "reason": "invalid_or_unsupported_target_url", "stage": "normalization"})

    # Empty Input Handling: If no verified active URLs, exit immediately without testing root domain fallback
    if not valid_inputs:
        with open(api_endpoints_json, "w", encoding="utf-8") as f:
            json.dump([], f, ensure_ascii=False, indent=2)
        with open(api_endpoints_file, "w", encoding="utf-8") as f:
            pass

        empty_metadata = {
            "tool": "kiterunner",
            "status": "completed",
            "execution_status": "empty_input",
            "asset_coverage_status": "none",
            "verification_status": "skipped",
            "partial_execution": False,
            "timed_out": False,
            "coverage_complete": False,
            "input_coverage": {
                "received_count": len(current_active) + sum(1 for x in excluded_targets if x.get("stage") == "scope_guard"),
                "normalized_valid_count": 0,
                "submitted_targets_count": 0,
                "submitted_targets": [],
                "scanned_targets_count": 0,
                "excluded_targets_count": len(excluded_targets),
                "excluded_targets": list(excluded_targets),
                "target_cap_applied": False,
            },
            "input_count": 0,
            "raw_event_count": 0,
            "parsed_event_count": 0,
            "invalid_event_count": 0,
            "response_record_count": 0,
            "valid_count": 0,
            "invalid_response_count": 0,
            "duplicate_count": 0,
            "candidate_count": 0,
            "classification_summary": {"Confirmed": 0, "Uncertain": 0, "Rejected": 0},
            "excluded_endpoints": [],
            "excluded_endpoints_total": 0,
            "exclusion_reasons_breakdown": {},
            "unique_origin_count": 0,
            "methods": {},
            "status_code_counts": {},
            "engine": "kiterunner",
            "upstream_version": KITERUNNER_UPSTREAM_VERSION,
            "upstream_commit": KITERUNNER_UPSTREAM_COMMIT,
            "build_variant": KITERUNNER_BUILD_VARIANT,
            "expected_source_patches": list(KITERUNNER_PATCHES),
            "verified_image_patches": [],
            "build_verification_status": "unverified_in_current_image",
            "wordlist": os.path.basename(wordlist_param),
            "wordlist_sha256": used_wordlist_sha256
        }
        try:
            with open(kiterunner_metadata_file, "w", encoding="utf-8") as f:
                json.dump(empty_metadata, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_status(
            scan_id,
            progress=48,
            log_message="اكتمل استكشاف الـ APIs: لم يتم العثور على عناوين ويب نشطة لفحصها (0 مسارات).",
            tool_status={"kiterunner": "empty"},
            stage_output_counts={"kiterunner": 0},
            stats_update={"api_endpoints_count": 0}
        )
        return True, []

    targets_for_scan = list(valid_inputs)

    # Layer 1: Pre-Scan Canonical Target Deduplication against Stage 2 HTTPX redirect telemetry
    active_recs: List[Dict[str, Any]] = []
    active_urls_json_path = os.path.join(session_dir, "active_urls.json")
    if os.path.exists(active_urls_json_path):
        try:
            with open(active_urls_json_path, "r", encoding="utf-8", errors="replace") as af:
                for line in af:
                    if line.strip():
                        try:
                            rec_obj = json.loads(line.strip())
                            if isinstance(rec_obj, list):
                                active_recs.extend([x for x in rec_obj if isinstance(x, dict)])
                            elif isinstance(rec_obj, dict):
                                active_recs.append(rec_obj)
                        except Exception:
                            pass
            if active_recs:
                from core.security_scan_planner import classify_canonical_vs_redirect_targets
                cls_res = classify_canonical_vs_redirect_targets(targets_for_scan, active_recs)
                live_only = cls_res.get("live_canonical_origins") or []
                unfollowed_set = set(cls_res.get("unfollowed_redirect_origins") or [])
                preferred = live_only if live_only else (cls_res.get("canonical_preferred_targets") or [])
                if preferred and len(preferred) < len(targets_for_scan):
                    pref_set = set(preferred)
                    for dropped_u in targets_for_scan:
                        if dropped_u not in pref_set:
                            drop_reason = (
                                "pure_redirect_gateway_excluded"
                                if (live_only and dropped_u in unfollowed_set)
                                else "canonical_redirect_duplicate"
                            )
                            excluded_targets.append({"url": dropped_u, "reason": drop_reason, "stage": "layer1_dedup"})
                    skipped_redirs = len(targets_for_scan) - len(preferred)
                    print(
                        f"[*] [Layer 1 Pre-Scan] Filtered {skipped_redirs} duplicate/redirect URL(s) before Kiterunner (focusing on {len(preferred)} canonical target(s)).",
                        flush=True,
                    )
                    targets_for_scan = preferred
                deduped_http = _dedup_followed_http_redirects(targets_for_scan, active_recs)
                if deduped_http and len(deduped_http) < len(targets_for_scan):
                    dh_set = set(deduped_http)
                    for dropped_u in targets_for_scan:
                        if dropped_u not in dh_set:
                            excluded_targets.append({"url": dropped_u, "reason": "http_redirected_to_https_origin", "stage": "layer1_http_dedup"})
                    skipped_http = len(targets_for_scan) - len(deduped_http)
                    print(
                        f"[*] [Layer 1 HTTP->HTTPS] Collapsed {skipped_http} HTTP URL(s) already redirecting to HTTPS before Kiterunner.",
                        flush=True,
                    )
                    targets_for_scan = deduped_http
        except Exception:
            pass

    # Pre-scan eligibility filter (unconditional, not gated by len > 12)
    if active_recs and targets_for_scan:
        eligible_targets, inelig_excluded = _filter_kiterunner_ineligible_targets(targets_for_scan, active_recs)
        if inelig_excluded:
            excluded_targets.extend(inelig_excluded)
            print(
                f"[*] [Pre-Scan Eligibility] Excluded {len(inelig_excluded)} ineligible target(s) (dead 502/503/504 or explicit WAF/CDN block) before Kiterunner.",
                flush=True,
            )
            targets_for_scan = eligible_targets

    if not targets_for_scan:
        with open(api_endpoints_json, "w", encoding="utf-8") as f:
            json.dump([], f, ensure_ascii=False, indent=2)
        with open(api_endpoints_file, "w", encoding="utf-8") as f:
            pass
        empty_elig_metadata = {
            "tool": "kiterunner",
            "status": "completed",
            "execution_status": "empty_input",
            "asset_coverage_status": "none",
            "verification_status": "skipped",
            "partial_execution": False,
            "timed_out": False,
            "coverage_complete": False,
            "input_coverage": {
                "received_count": len(current_active) + sum(1 for x in excluded_targets if x.get("stage") == "scope_guard"),
                "normalized_valid_count": len(valid_inputs),
                "submitted_targets_count": 0,
                "submitted_targets": [],
                "scanned_targets_count": 0,
                "excluded_targets_count": len(excluded_targets),
                "excluded_targets": list(excluded_targets),
                "target_cap_applied": False,
            },
            "input_count": len(valid_inputs),
            "raw_event_count": 0,
            "parsed_event_count": 0,
            "invalid_event_count": 0,
            "response_record_count": 0,
            "valid_count": 0,
            "invalid_response_count": 0,
            "duplicate_count": 0,
            "candidate_count": 0,
            "classification_summary": {"Confirmed": 0, "Uncertain": 0, "Rejected": 0},
            "excluded_endpoints": [],
            "excluded_endpoints_total": 0,
            "exclusion_reasons_breakdown": {},
            "unique_origin_count": 0,
            "methods": {},
            "status_code_counts": {},
            "engine": "kiterunner",
            "upstream_version": KITERUNNER_UPSTREAM_VERSION,
            "upstream_commit": KITERUNNER_UPSTREAM_COMMIT,
            "build_variant": KITERUNNER_BUILD_VARIANT,
            "expected_source_patches": list(KITERUNNER_PATCHES),
            "verified_image_patches": [],
            "build_verification_status": "unverified_in_current_image",
            "wordlist": os.path.basename(wordlist_param),
            "wordlist_sha256": used_wordlist_sha256,
        }
        try:
            with open(kiterunner_metadata_file, "w", encoding="utf-8") as f:
                json.dump(empty_elig_metadata, f, ensure_ascii=False, indent=2)
        except Exception:
            pass
        update_status(
            scan_id,
            progress=48,
            log_message="اكتمل استكشاف الـ APIs: تم استبعاد جميع الأهداف غير المؤهلة (صفحات حظر WAF أو أخطاء خادم ميتة) قبل الفحص (0 مسارات).",
            tool_status={"kiterunner": "empty"},
            stage_output_counts={"kiterunner": 0},
            stats_update={"api_endpoints_count": 0},
        )
        return True, []

    target_cap_applied = False
    # When target list is large (> 12 hosts), apply smart ASM prioritization and deduplication
    if len(targets_for_scan) > 12:
        dom = ""
        status_file = os.path.join(session_dir, "status.json")
        if os.path.exists(status_file):
            try:
                with open(status_file, "r", encoding="utf-8") as sf:
                    dom = json.load(sf).get("target_domain", "")
            except Exception:
                pass
        from core.target_validator import extract_normalized_host
        clean_dom = extract_normalized_host(dom)

        # 1. Deduplicate by hostname, preferring HTTPS on standard port 443 over redundant HTTP/alternate ports
        by_host: Dict[str, str] = {}
        for u in targets_for_scan:
            p = urlsplit(u)
            h = (p.hostname or "").lower()
            sch = (p.scheme or "").lower()
            port = p.port or (443 if sch == "https" else 80)
            if not h:
                continue
            if h not in by_host:
                by_host[h] = u
            else:
                curr_p = urlsplit(by_host[h])
                curr_sch = (curr_p.scheme or "").lower()
                curr_port = curr_p.port or (443 if curr_sch == "https" else 80)
                if sch == "https" and curr_sch == "http":
                    excluded_targets.append({"url": by_host[h], "reason": "superseded_by_https_same_host", "stage": "host_dedup"})
                    by_host[h] = u
                elif sch == curr_sch:
                    if (sch == "https" and port == 443 and curr_port != 443):
                        excluded_targets.append({"url": by_host[h], "reason": "superseded_by_standard_443_same_host", "stage": "host_dedup"})
                        by_host[h] = u
                    elif (sch == "http" and port == 80 and curr_port != 80):
                        excluded_targets.append({"url": by_host[h], "reason": "superseded_by_standard_80_same_host", "stage": "host_dedup"})
                        by_host[h] = u
                    else:
                        excluded_targets.append({"url": u, "reason": "duplicate_host_scheme", "stage": "host_dedup"})
                else:
                    excluded_targets.append({"url": u, "reason": "superseded_by_https_same_host", "stage": "host_dedup"})

        deduped = list(by_host.values())

        # 2. Score candidate relevance for API route fuzzing
        def _api_target_score(url_str: str) -> Tuple[int, int]:
            p = urlsplit(url_str)
            h = (p.hostname or "").lower()
            cdn_keys = ("cdn", "assets", "static", "images", "media", "storage", "analytics", "linkedin", "mail")
            api_keys = ("api", "rest", "graphql", "gateway", "backend", "v1", "v2", "auth", "oauth", "sso", "app")
            app_keys = ("portal", "admin", "dev", "stage", "service", "account", "profile", "labs", "academy")

            if any(k in h for k in cdn_keys) or (clean_dom and h.endswith("-cdn." + clean_dom)):
                tier = 99
            elif any(k in h.split(".") for k in api_keys) or any(k in h for k in ("api.", ".api", "gateway", "backend", "rest", "graphql")):
                tier = 0
            elif clean_dom and (h == clean_dom or h == f"www.{clean_dom}"):
                tier = 1
            elif any(k in h for k in app_keys):
                tier = 2
            else:
                tier = 3
            return (tier, len(url_str))

        pruned_sorted = sorted(deduped, key=_api_target_score)
        max_targets_env = (os.getenv("YEMENSCAN_KR_MAX_ELIGIBLE_TARGETS") or "0").strip()
        try:
            max_eligible_targets = max(0, int(max_targets_env))
        except ValueError:
            max_eligible_targets = 0
        if max_eligible_targets > 0 and len(pruned_sorted) > max_eligible_targets:
            for capped_u in pruned_sorted[max_eligible_targets:]:
                excluded_targets.append({
                    "url": capped_u,
                    "reason": f"explicit_target_cap_{max_eligible_targets}_applied",
                    "stage": "target_cap",
                })
                target_cap_applied = True
            targets_for_scan = pruned_sorted[:max_eligible_targets]
        else:
            targets_for_scan = pruned_sorted

    # Write normalized input file for Kiterunner (using newline="\n" for Linux Docker compatibility)
    with open(kiterunner_input_file, "w", encoding="utf-8", newline="\n") as f:
        for inp in targets_for_scan:
            f.write(f"{inp}\n")

    print("[*] Discovering API routes (Assetnote Kiterunner)...", flush=True)
    update_status(
        scan_id,
        stage="phase2_web_probing",
        tool="kiterunner",
        progress=36,
        log_message=f"بدء فحص مسارات الـ APIs عبر Kiterunner ضد {len(targets_for_scan)} عنوان ويب نشط...",
        tool_status={"kiterunner": "running"},
        stats_update={"api_endpoints_count": 0}
    )

    if is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    selected_kr_image = _resolve_kiterunner_docker_image()

    # Check execution context for isolated local lab network & WAF Bypass (never runs origin bypass in lab)
    from core.session import get_session_execution_context
    exec_ctx = get_session_execution_context(session_dir)
    eff_network_mode = exec_ctx.get("network_mode")

    # Load passive WAF telemetry before building args so CDN/WAF targets get gentler concurrency/timeouts
    origin_extra_hosts: Optional[Dict[str, str]] = None
    waf_info: Dict[str, Any] = {}
    origin_ip: Optional[str] = None
    if exec_ctx.get("authorization_mode") != "local_lab":
        from core.origin_recon import load_waf_bypass_info
        waf_info = load_waf_bypass_info(session_dir)

    cdn_waf_detected = _detect_cdn_or_waf_for_targets(targets_for_scan, active_recs, waf_info, exec_ctx)
    kr_x = "3" if cdn_waf_detected else "5"
    kr_j = "5" if cdn_waf_detected else "20"
    kr_q_thresh = "20" if cdn_waf_detected else "10"
    default_req_timeout = "12s" if cdn_waf_detected else "8s"
    env_req_timeout = (os.getenv("YEMENSCAN_KR_REQ_TIMEOUT") or "").strip()
    kr_req_timeout = env_req_timeout or default_req_timeout

    # Kiterunner CLI arguments inside Docker
    eligible_assets_count = len(targets_for_scan) + sum(1 for x in excluded_targets if x.get("stage") == "target_cap")
    scheduled_assets_count = len(targets_for_scan)
    explicit_primary_full_scan = (os.getenv("YEMENSCAN_KR_PRIMARY_FULL_SCAN") or "false").strip().lower() in ("1", "true", "yes", "on")
    auto_extension_enabled = (os.getenv("YEMENSCAN_KR_AUTO_FULL_SCAN_EXTENSION") or "true").strip().lower() in ("1", "true", "yes", "on")
    strategy_mode = "custom_wordlist" if custom_wordlist else ("explicit_primary_full_scan" if explicit_primary_full_scan else "auto_progressive")
    primary_scan_mode = "full_scan" if explicit_primary_full_scan else "two_phase"

    args = [
        "scan",
        "/data/kiterunner_input.txt",
        "-w", wordlist_param,
        "-x", kr_x,
        "-j", kr_j,
        "--max-redirects", "0",
        "-d", "0",
    ]
    if explicit_primary_full_scan:
        args.append("--kitebuilder-full-scan")
    args.extend([
        "--quarantine-threshold", kr_q_thresh,
        "--fail-status-codes", "404,500,502,503,504",
        "-t", kr_req_timeout,
        "-o", "json",
        "-q"
    ])

    authorized_hosts_for_probe = [urlsplit(u).hostname for u in targets_for_scan if urlsplit(u).hostname]
    legacy_precheck_guard_applied = _should_apply_legacy_yemscan_404_guard(
        selected_image=selected_kr_image,
        targets_for_scan=targets_for_scan,
        exec_ctx=exec_ctx,
        authorized_hosts_for_probe=authorized_hosts_for_probe,
        session_dir=session_dir,
        scan_id=scan_id,
        eff_network_mode=eff_network_mode,
    )
    if legacy_precheck_guard_applied:
        args.append("--disable-precheck")

    from core.waf_evasion import WAFEvasionEngine
    evasion_cfg = WAFEvasionEngine.resolve_evasion_config(session_dir)
    kr_evasion_args = WAFEvasionEngine.build_kiterunner_args(evasion_cfg)
    if kr_evasion_args:
        args.extend(kr_evasion_args)

    try:
        kr_batch_size = max(1, min(20, int((os.getenv("YEMENSCAN_KR_ASSET_BATCH_SIZE") or "5").strip())))
    except ValueError:
        kr_batch_size = 5
    try:
        kr_total_budget_seconds = max(1.0, float((os.getenv("YEMENSCAN_KR_TOTAL_BUDGET_SECONDS") or "3600").strip()))
    except ValueError:
        kr_total_budget_seconds = 3600.0
    try:
        kr_budget_reserve_seconds = max(0.0, float((os.getenv("YEMENSCAN_KR_BUDGET_RESERVE_SECONDS") or "15").strip()))
    except ValueError:
        kr_budget_reserve_seconds = 15.0
    try:
        ext_min_budget_seconds = max(1.0, float((os.getenv("YEMENSCAN_KR_EXT_MIN_BUDGET_SECONDS") or "120").strip()))
    except ValueError:
        ext_min_budget_seconds = 120.0
    try:
        ext_max_batch_seconds = max(1.0, float((os.getenv("YEMENSCAN_KR_EXT_MAX_BATCH_SECONDS") or "900").strip()))
    except ValueError:
        ext_max_batch_seconds = 900.0
    try:
        ext_safety_factor = min(0.95, max(0.1, float((os.getenv("YEMENSCAN_KR_EXT_SAFETY_FACTOR") or "0.75").strip())))
    except ValueError:
        ext_safety_factor = 0.75

    # Partition healthy standard-port (80/443) origins from degraded or non-standard-port origins
    # so slow/unresponsive custom ports never starve healthy primary domains inside shared batches.
    rec_by_norm_origin: Dict[str, Dict[str, Any]] = {}
    for rec in (active_recs or []):
        if not isinstance(rec, dict):
            continue
        ok_key = _normalize_origin_key(str(rec.get("url") or ""))
        if ok_key and ok_key not in rec_by_norm_origin:
            rec_by_norm_origin[ok_key] = rec

    healthy_std_targets: List[str] = []
    degraded_or_custom_targets: List[str] = []
    degraded_target_set: Set[str] = set()
    for t_u in targets_for_scan:
        t_parsed = urlsplit(t_u)
        t_sch = (t_parsed.scheme or "https").lower()
        t_port = t_parsed.port or (443 if t_sch == "https" else 80)
        rec = rec_by_norm_origin.get(_normalize_origin_key(t_u)) or {}
        t_sc = rec.get("status_code")
        sc_ok = (t_sc is None) or (isinstance(t_sc, int) and (t_sc < 400 or t_sc in (401, 403, 405)))
        if t_port in (80, 443) and sc_ok:
            healthy_std_targets.append(t_u)
        else:
            degraded_or_custom_targets.append(t_u)
            degraded_target_set.add(t_u)

    asset_batches: List[List[str]] = []
    for i in range(0, len(healthy_std_targets), kr_batch_size):
        asset_batches.append(healthy_std_targets[i:i + kr_batch_size])
    degraded_chunk_size = min(2, kr_batch_size)
    for i in range(0, len(degraded_or_custom_targets), degraded_chunk_size):
        asset_batches.append(degraded_or_custom_targets[i:i + degraded_chunk_size])
    if not asset_batches:
        asset_batches = [list(targets_for_scan)]
    targets_for_scan = [u for b in asset_batches for u in b]
    with open(kiterunner_input_file, "w", encoding="utf-8", newline="\n") as f:
        for inp in targets_for_scan:
            f.write(f"{inp}\n")

    # Calculate realistic timeout based on target count (min 360s, max 1200s for two-phase; up to 1800s for full_scan)
    exec_timeout = (
        max(600, min(1800, len(targets_for_scan) * 180))
        if explicit_primary_full_scan
        else max(360, min(1200, len(targets_for_scan) * 180))
    )

    kr_stage_start = time.monotonic()
    budget = _StageBudgetTracker(kr_total_budget_seconds, kr_budget_reserve_seconds, start_monotonic=kr_stage_start)
    supports_exec_meta = False
    supports_budget_kwargs = False
    try:
        sig_params = inspect.signature(run_docker_tool).parameters
        supports_exec_meta = "exec_meta" in sig_params
        supports_budget_kwargs = ("total_budget_seconds" in sig_params and "enforce_timeout" in sig_params)
    except (ValueError, TypeError):
        supports_exec_meta = False
        supports_budget_kwargs = False

    def _invoke_kr_docker(
        docker_args: List[str],
        desired_timeout: int,
        *,
        allow_retry: bool,
        min_required: int = 1,
        now_override: Optional[float] = None,
    ) -> Tuple[Optional[bool], str, Dict[str, Any], bool]:
        alloc_timeout = budget.allocate_timeout(desired_timeout, min_required=min_required, now_monotonic=now_override)
        if alloc_timeout is None:
            return None, "", {}, True

        def _call_once(t_sec: int) -> Tuple[bool, str, Dict[str, Any]]:
            c_meta: Dict[str, Any] = {}
            c_kwargs: Dict[str, Any] = {
                "image": selected_kr_image,
                "args": docker_args,
                "volume_dir": session_dir,
                "timeout": t_sec,
                "scan_id": scan_id,
                "extra_hosts": origin_extra_hosts,
                "retries": 0,
            }
            if eff_network_mode is not None:
                c_kwargs["network_mode"] = eff_network_mode
            if supports_exec_meta:
                c_kwargs["exec_meta"] = c_meta
            if supports_budget_kwargs:
                c_kwargs["total_budget_seconds"] = float(t_sec)
                c_kwargs["enforce_timeout"] = True
            clear_thread_docker_execution()
            ok_1, out_1 = run_docker_tool(**c_kwargs)
            meta_1 = dict(c_meta) if c_meta else dict(get_last_docker_execution(clear=True) or {})
            return ok_1, out_1, meta_1

        d_ok, d_out, d_meta = _call_once(alloc_timeout)
        d_out_low = (d_out or "").lower()
        d_cancelled = bool(d_meta.get("cancelled")) or is_scan_cancelled(scan_id) or (not d_ok and "cancelled" in d_out_low)
        d_timed_out = bool(d_meta.get("timed_out")) or (not d_ok and "timed out after" in d_out_low)

        if allow_retry and not d_ok and not d_cancelled and not d_timed_out and supports_budget_kwargs:
            is_glob, _ = _classify_kiterunner_batch_failure(
                d_ok, d_out or "", str(d_meta.get("stderr") or ""), d_meta, {}, "verified_manifest_binary_and_runtime", scan_id
            )
            if not is_glob:
                retry_alloc = budget.allocate_timeout(desired_timeout, min_required=max(5, min_required))
                if retry_alloc is None:
                    budget.retries_skipped_for_budget += 1
                else:
                    budget.retries_attempted += 1
                    e1 = d_meta.get("elapsed_seconds")
                    d_ok2, d_out2, d_meta2 = _call_once(retry_alloc)
                    e2 = d_meta2.get("elapsed_seconds")
                    if isinstance(e1, (int, float)) or isinstance(e2, (int, float)):
                        d_meta2["elapsed_seconds"] = round(
                            float(e1 if isinstance(e1, (int, float)) else 0.0)
                            + float(e2 if isinstance(e2, (int, float)) else 0.0),
                            3,
                        )
                    return d_ok2, d_out2, d_meta2, False

        return d_ok, d_out, d_meta, False

    scan_passes: List[Dict[str, Any]] = []
    batch_outputs: List[str] = []
    batch_outputs_raw: List[str] = []
    batch_stderrs: List[str] = []
    batch_summaries: List[Dict[str, Any]] = []
    batch_labels: List[str] = []
    batch_elapseds: List[float] = []
    healthy_primary_batches: List[Dict[str, Any]] = []
    quarantined_origins: Set[str] = set()
    connection_error_origins: Set[str] = set()
    batch_failures: List[Dict[str, Any]] = []
    unscanned_due_to_budget: List[str] = []
    global_failure = False
    global_failure_reason: Optional[str] = None
    batches_executed = 0
    any_batch_succeeded = False
    any_primary_non_zero_exit = False
    last_non_zero_rc: Optional[int] = None
    batch_partial = False
    batch_incomplete_reasons: List[str] = []
    cancelled_exec = False
    timed_out = False
    last_exec_meta: Dict[str, Any] = {}
    verified_image_patches: List[str] = []
    build_verification_status = "unverified_in_current_image"
    build_provenance: Dict[str, Any] = {}
    build_info: Dict[str, Any] = {}

    for batch_idx, batch_targets in enumerate(asset_batches, start=1):
        check_active_lifecycle(scan_id)
        if is_scan_cancelled(scan_id):
            cancelled_exec = True
            batch_partial = True
            batch_incomplete_reasons.append(f"cancelled_before_batch_{batch_idx}")
            break

        if len(asset_batches) == 1:
            batch_container_file = "/data/kiterunner_input.txt"
        else:
            batch_local_name = f"kiterunner_input_b{batch_idx}.txt"
            batch_local_path = os.path.join(session_dir, batch_local_name)
            with open(batch_local_path, "w", encoding="utf-8", newline="\n") as bf:
                for inp in batch_targets:
                    bf.write(f"{inp}\n")
            batch_container_file = f"/data/{batch_local_name}"

        batch_args = list(args)
        batch_args[1] = batch_container_file
        is_degraded_batch = any(t_u in degraded_target_set for t_u in batch_targets)
        if explicit_primary_full_scan:
            desired_batch_timeout = max(600, min(1800, len(batch_targets) * 240))
        elif is_degraded_batch:
            desired_batch_timeout = max(360, min(720, len(batch_targets) * 240))
        else:
            desired_batch_timeout = max(360, min(1500, len(batch_targets) * 270))

        b_ok_opt, b_out, b_meta, budget_exhausted_before_call = _invoke_kr_docker(
            batch_args,
            desired_batch_timeout,
            allow_retry=True,
            min_required=1,
            now_override=(kr_stage_start if batch_idx == 1 else None),
        )
        if budget_exhausted_before_call or b_ok_opt is None:
            batch_partial = True
            timed_out = True
            batch_incomplete_reasons.append(f"total_budget_exhausted_before_batch_{batch_idx}")
            for rem_batch in asset_batches[batch_idx - 1:]:
                for rem_u in rem_batch:
                    excluded_targets.append({
                        "url": rem_u,
                        "reason": "total_budget_exhausted_before_batch",
                        "stage": "budget_guard",
                    })
                    if rem_u not in unscanned_due_to_budget:
                        unscanned_due_to_budget.append(rem_u)
            break

        b_ok = bool(b_ok_opt)
        batches_executed += 1
        last_exec_meta = dict(b_meta)
        b_stderr = _redact_sensitive_text(str(b_meta.get("stderr") or ""))
        b_out_low = (b_out or "").lower()
        b_cancelled = bool(b_meta.get("cancelled")) or is_scan_cancelled(scan_id) or (not b_ok and "cancelled" in b_out_low)
        b_timed_out = bool(b_meta.get("timed_out")) or (not b_ok and "timed out after" in b_out_low)
        b_rc = b_meta.get("return_code")
        b_summary = _parse_kiterunner_stderr_summary(b_stderr)

        if not build_info:
            build_info = _verify_kiterunner_image_build(
                selected_kr_image,
                b_summary,
                docker_runner=run_docker_tool,
            )
            verified_image_patches = list(build_info.get("verified_image_patches") or [])
            build_verification_status = str(build_info.get("build_verification_status") or "unverified_in_current_image")
            build_provenance = dict(build_info.get("build_provenance") or {})

        if b_stderr.strip():
            if len(asset_batches) > 1:
                batch_stderrs.append(f"# --- Primary Batch {batch_idx}/{len(asset_batches)} ({len(batch_targets)} assets) ---\n{b_stderr.strip()}")
            else:
                batch_stderrs.append(b_stderr)
        if b_out is not None:
            batch_outputs_raw.append(str(b_out))
            if str(b_out).strip():
                batch_outputs.append(str(b_out).strip())
        if isinstance(b_meta.get("elapsed_seconds"), (int, float)):
            batch_elapseds.append(float(b_meta["elapsed_seconds"]))

        q_matched, q_unattr = _extract_quarantined_origins(b_summary, batch_targets)
        if int(b_summary.get("quarantined_count", 0) or 0) > 0:
            if q_unattr or not q_matched:
                quarantined_origins.update(_normalize_origin_key(t) for t in batch_targets if _normalize_origin_key(t))
            else:
                quarantined_origins.update(q_matched)

        ce_matched, ce_unattr = _extract_connection_error_origins(b_summary, batch_targets)
        if int(b_summary.get("connection_errors", 0) or 0) > 0:
            if ce_unattr or not ce_matched:
                connection_error_origins.update(_normalize_origin_key(t) for t in batch_targets if _normalize_origin_key(t))
            else:
                connection_error_origins.update(ce_matched)

        pass_name = "primary" if len(asset_batches) == 1 else f"primary_batch_{batch_idx}"
        batch_labels.append(pass_name)
        batch_summaries.append(b_summary)
        pass_entry: Dict[str, Any] = {
            "pass": pass_name,
            "mode": primary_scan_mode,
            "wordlist": os.path.basename(wordlist_param),
            "wordlist_sha256": used_wordlist_sha256,
            "success": bool(b_ok),
            "return_code": b_rc,
            "timed_out": b_timed_out,
            "elapsed_seconds": b_meta.get("elapsed_seconds"),
            "request_accounting": dict(b_summary.get("request_accounting") or {}),
            "execution_accounting": _build_execution_accounting(b_summary, primary_scan_mode=primary_scan_mode),
            "quarantined_count": int(b_summary.get("quarantined_count", 0) or 0),
            "quarantine_causes": list(b_summary.get("quarantine_causes") or []),
            "execution_incomplete": bool(b_summary.get("execution_incomplete")),
        }
        if len(asset_batches) > 1:
            pass_entry["batch_index"] = batch_idx
            pass_entry["batch_targets_count"] = len(batch_targets)
        scan_passes.append(pass_entry)

        if b_cancelled:
            cancelled_exec = True
        if b_timed_out:
            timed_out = True
        if b_rc is not None and int(b_rc) != 0:
            any_primary_non_zero_exit = True
            last_non_zero_rc = int(b_rc)

        is_global_fail, fail_reason = _classify_kiterunner_batch_failure(
            b_ok, b_out or "", b_stderr, b_meta, b_summary, build_verification_status, scan_id
        )
        if b_cancelled:
            break
        if is_global_fail:
            global_failure = True
            global_failure_reason = fail_reason
            batch_partial = True
            batch_incomplete_reasons.append(f"global_failure:{fail_reason}")
            batch_failures.append({
                "pass": pass_name,
                "batch_index": batch_idx,
                "targets_count": len(batch_targets),
                "reason": fail_reason,
                "global": True,
                "timed_out": b_timed_out,
                "return_code": b_rc,
            })
            if not b_ok:
                for failed_u in batch_targets:
                    excluded_targets.append({
                        "url": failed_u,
                        "reason": f"global_failure:{fail_reason}",
                        "stage": "global_failure_abort",
                    })
            for rem_batch in asset_batches[batch_idx:]:
                for rem_u in rem_batch:
                    excluded_targets.append({
                        "url": rem_u,
                        "reason": f"aborted_due_to_global_failure:{fail_reason}",
                        "stage": "global_failure_abort",
                    })
            break

        if b_ok:
            any_batch_succeeded = True
            report_lifecycle_progress(
                scan_id,
                stage="phase2_web_probing",
                tool="kiterunner",
                work_done=batches_executed,
                work_total=len(asset_batches),
            )
            healthy_primary_batches.append({
                "batch_idx": batch_idx,
                "batch_file": batch_container_file,
                "targets": list(batch_targets),
                "summary": b_summary,
                "elapsed_seconds": b_meta.get("elapsed_seconds"),
                "ok": True,
                "timed_out": b_timed_out,
                "quarantine_unattributed": bool(q_unattr),
                "conn_err_unattributed": bool(ce_unattr),
            })
        else:
            batch_partial = True
            batch_incomplete_reasons.append(f"batch_{batch_idx}_{fail_reason}")
            batch_failures.append({
                "pass": pass_name,
                "batch_index": batch_idx,
                "targets_count": len(batch_targets),
                "reason": fail_reason,
                "global": False,
                "timed_out": b_timed_out,
                "return_code": b_rc,
            })
            for failed_u in batch_targets:
                excluded_targets.append({
                    "url": failed_u,
                    "reason": fail_reason,
                    "stage": "batch_failure",
                })

    success = bool(any_batch_succeeded)
    if len(asset_batches) == 1:
        output = batch_outputs_raw[0] if batch_outputs_raw else ""
    else:
        output = "\n".join(batch_outputs) + ("\n" if batch_outputs else "") if any_batch_succeeded else (batch_outputs_raw[-1] if batch_outputs_raw else "")
    captured_stderr = "\n".join(batch_stderrs) + ("\n" if batch_stderrs else "")
    stderr_summary = _merge_kr_run_telemetry(batch_summaries, pass_labels=batch_labels)
    if batch_partial or batch_failures or global_failure:
        stderr_summary["execution_incomplete"] = True
        stderr_summary["completion_evidence_sufficient"] = False
        stderr_summary["scan_complete"] = False
        for b_ir in batch_incomplete_reasons:
            if b_ir not in stderr_summary["incomplete_reasons"]:
                stderr_summary["incomplete_reasons"].append(b_ir)
    exec_meta = dict(last_exec_meta)
    if any_primary_non_zero_exit and last_non_zero_rc is not None:
        exec_meta["return_code"] = last_non_zero_rc
    if batch_elapseds:
        exec_meta["elapsed_seconds"] = round(sum(batch_elapseds), 3)
    if len(asset_batches) == 1:
        exec_meta.setdefault("timeout_seconds", exec_timeout)
    else:
        exec_meta["timeout_seconds"] = int(kr_total_budget_seconds)
    companion_partial = False
    companion_non_zero_exit = False
    companion_elapsed = 0.0
    total_estimated_overlap_requests = 0

    if is_scan_cancelled(scan_id):
        try:
            cancel_metadata = {
                "tool": "kiterunner",
                "status": "cancelled",
                "execution_status": "cancelled",
                "asset_coverage_status": "partial_excluded",
                "verification_status": "skipped",
                "strategy_mode": strategy_mode,
                "base_coverage_complete": False,
                "extended_coverage_complete": False,
                "partial_execution": True,
                "timed_out": timed_out,
                "cancelled": True,
                "coverage_complete": False,
                "stderr_summary": stderr_summary,
                "request_accounting": stderr_summary.get("request_accounting", {}),
                "execution_accounting": _build_execution_accounting(stderr_summary, scan_passes=scan_passes, primary_scan_mode=primary_scan_mode),
                "budget_summary": budget.summary(unscanned_due_to_budget_count=len(unscanned_due_to_budget)),
                "batch_execution": {
                    "total_batches_planned": len(asset_batches),
                    "batches_executed": batches_executed,
                    "succeeded_batches": len(healthy_primary_batches),
                    "failed_batches": len(batch_failures),
                    "batch_failures": batch_failures,
                    "global_failure": global_failure,
                    "global_failure_reason": global_failure_reason,
                },
            }
            with open(kiterunner_metadata_file, "w", encoding="utf-8") as cf:
                json.dump(cancel_metadata, cf, ensure_ascii=False, indent=2)
        except Exception:
            pass
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    excluded_targets_sanitized = [
        {
            **item,
            "url": _redact_sensitive_text(str(item.get("url") or "")),
            "reason": _redact_sensitive_text(str(item.get("reason") or "")),
        }
        for item in excluded_targets
    ]
    submitted_targets_sanitized = [_redact_sensitive_text(u) for u in targets_for_scan]
    excluded_scope_or_dedup = [x for x in excluded_targets_sanitized if x.get("stage") in ("scope_guard", "normalization")]
    excluded_operational = [x for x in excluded_targets_sanitized if x.get("stage") not in ("scope_guard", "normalization")]
    authorized_hosts_for_probe = [urlsplit(u).hostname for u in targets_for_scan if urlsplit(u).hostname]

    input_coverage = {
        "received_count": len(current_active) + sum(1 for x in excluded_targets_sanitized if x.get("stage") == "scope_guard"),
        "normalized_valid_count": len(valid_inputs),
        "eligible_assets_count": eligible_assets_count,
        "scheduled_assets_count": scheduled_assets_count,
        "submitted_targets_count": len(targets_for_scan),
        "submitted_targets": submitted_targets_sanitized,
        "batch_size": kr_batch_size,
        "total_batches_planned": len(asset_batches),
        "batch_count": batches_executed,
        "targets_with_response_evidence_count": 0,
        "targets_with_response_evidence": [],
        "targets_without_response_evidence": submitted_targets_sanitized,
        "remaining_unscanned_assets_count": len(submitted_targets_sanitized),
        "remaining_unscanned_assets": submitted_targets_sanitized,
        "scanned_targets_count": 0,
        "scanned_assets_count": 0,
        "execution_confirmed_all_submitted_targets": False,
        "excluded_targets_count": len(excluded_targets_sanitized),
        "excluded_targets": excluded_targets_sanitized,
        "excluded_targets_scope_count": len(excluded_scope_or_dedup),
        "excluded_targets_operational_count": len(excluded_operational),
        "target_cap_applied": target_cap_applied,
    }

    # Tool failure handling (no partial stdout or non-timeout failure)
    if not success:
        stderr_body = _redact_sensitive_text(captured_stderr.strip() or (output or "Kiterunner execution failed."))
        with open(kiterunner_stderr_file, "w", encoding="utf-8") as f:
            f.write(stderr_body)
        with open(api_endpoints_json, "w", encoding="utf-8") as f:
            json.dump([], f, ensure_ascii=False, indent=2)
        with open(api_endpoints_file, "w", encoding="utf-8") as f:
            pass

        fail_status = "cancelled" if cancelled_exec else ("timed_out" if timed_out else "failed")
        fail_metadata = {
            "tool": "kiterunner",
            "status": fail_status,
            "execution_status": fail_status,
            "asset_coverage_status": "none",
            "verification_status": "skipped",
            "strategy_mode": strategy_mode,
            "base_coverage_complete": False,
            "extended_coverage_complete": False,
            "coverage_extension": {
                "enabled": bool(auto_extension_enabled and not custom_wordlist and not explicit_primary_full_scan),
                "eligible": False,
                "executed": False,
                "completed": False,
                "native_incremental_resume_supported": False,
                "strategy": "telemetry_gated_full_scan_extension",
                "skip_reason": f"primary_{fail_status}",
                "batches_planned": len(asset_batches),
                "batches_eligible": 0,
                "batches_executed": 0,
                "batches_skipped": [],
                "estimated_overlap_requests": 0,
                "quarantined_excluded_targets": [],
                "partial": False,
                "elapsed_seconds": 0.0,
            },
            "budget_summary": budget.summary(unscanned_due_to_budget_count=len(unscanned_due_to_budget)),
            "batch_execution": {
                "total_batches_planned": len(asset_batches),
                "batches_executed": batches_executed,
                "succeeded_batches": len(healthy_primary_batches),
                "failed_batches": len(batch_failures),
                "batch_failures": batch_failures,
                "global_failure": global_failure,
                "global_failure_reason": global_failure_reason,
                "quarantined_origins": sorted(quarantined_origins),
            },
            "pass_summary": {
                "planned_passes": ["primary"] + (["companion_modern_rest"] if not custom_wordlist else []) + (["primary_full_scan_extension"] if (auto_extension_enabled and not custom_wordlist and not explicit_primary_full_scan) else []),
                "executed_passes": [p.get("pass") for p in scan_passes],
                "remaining_passes": [],
            },
            "partial_execution": bool(timed_out or cancelled_exec or batch_partial),
            "timed_out": timed_out,
            "cancelled": cancelled_exec,
            "coverage_complete": False,
            "elapsed_seconds": exec_meta.get("elapsed_seconds"),
            "timeout_seconds": exec_meta.get("timeout_seconds", exec_timeout),
            "return_code": exec_meta.get("return_code"),
            "error_detail": _redact_sensitive_text((output or "")[:500]) if output else None,
            "stderr_summary": stderr_summary,
            "request_accounting": stderr_summary.get("request_accounting", {}),
            "execution_accounting": _build_execution_accounting(stderr_summary, scan_passes=scan_passes, primary_scan_mode=primary_scan_mode),
            "input_coverage": input_coverage,
            "input_count": len(valid_inputs),
            "raw_event_count": 0,
            "parsed_event_count": 0,
            "invalid_event_count": 0,
            "response_record_count": 0,
            "valid_count": 0,
            "invalid_response_count": 0,
            "duplicate_count": 0,
            "candidate_count": 0,
            "classification_summary": {"Confirmed": 0, "Uncertain": 0, "Rejected": 0},
            "excluded_endpoints": [],
            "excluded_endpoints_total": 0,
            "exclusion_reasons_breakdown": {},
            "unique_origin_count": 0,
            "methods": {},
            "status_code_counts": {},
            "engine": "kiterunner",
            "upstream_version": KITERUNNER_UPSTREAM_VERSION,
            "upstream_commit": KITERUNNER_UPSTREAM_COMMIT,
            "build_variant": (
                build_provenance.get("verified_build_variant")
                or (
                    "yemscan6"
                    if "yemscan6" in selected_kr_image
                    else (
                        "yemscan5-candidate"
                        if "yemscan5-candidate" in selected_kr_image
                        else ("yemscan4-candidate" if "yemscan4-candidate" in selected_kr_image else ("yemscan3-candidate" if "yemscan3-candidate" in selected_kr_image else ("yemscan2" if "yemscan2" in selected_kr_image else KITERUNNER_BUILD_VARIANT)))
                    )
                )
            ),
            "expected_source_patches": list(KITERUNNER_PATCHES),
            "verified_image_patches": verified_image_patches,
            "build_verification_status": build_verification_status,
            "build_provenance": build_provenance,
            "scan_passes": scan_passes,
            "wordlist": os.path.basename(wordlist_param),
            "wordlist_sha256": used_wordlist_sha256
        }
        try:
            with open(kiterunner_metadata_file, "w", encoding="utf-8") as f:
                json.dump(fail_metadata, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

        fail_msg = (
            f"توقفت أداة Kiterunner بسبب انتهاء المهلة ({exec_timeout}s) دون استكمال التغطية."
            if timed_out
            else "فشل تشغيل أداة Kiterunner أثناء فحص مسارات الـ APIs."
        )
        update_status(
            scan_id,
            progress=48,
            log_message=fail_msg,
            tool_status={"kiterunner": fail_status},
            stage_output_counts={"kiterunner": 0},
            stats_update={"api_endpoints_count": 0}
        )
        return False, []

    # Step 2: Determine companion modern REST pass eligibility (enforces quarantine & primary health continuity)
    companion_verified = bool(build_info.get("companion_wordlist_verified"))
    companion_expected = bool(not custom_wordlist and companion_verified)
    companion_skip_reason: Optional[str] = None
    companion_quarantined_excluded: List[str] = []
    companion_conn_err_excluded: List[str] = []
    comp_batches_to_run: List[Tuple[int, str, List[str]]] = []

    if custom_wordlist:
        companion_skip_reason = "custom_wordlist_specified"
    elif cancelled_exec:
        companion_skip_reason = "scan_cancelled"
    elif global_failure:
        companion_skip_reason = f"global_failure:{global_failure_reason}"
    elif build_verification_status.startswith("verification_failed") or build_verification_status == "runtime_mismatch_detected_prompt_active":
        companion_skip_reason = "image_verification_failed"
    elif not companion_verified:
        companion_skip_reason = "companion_wordlist_unverified"
    else:
        for hb in healthy_primary_batches:
            hb_sum = hb["summary"]
            hb_q_cnt = int(hb_sum.get("quarantined_count", 0) or 0)
            hb_ce_cnt = int(hb_sum.get("connection_errors", 0) or 0)
            attributed_quarantine_multi = bool(
                hb_q_cnt > 0
                and not hb.get("quarantine_unattributed")
                and len(hb["targets"]) > 1
            )
            attributed_conn_err_multi = bool(
                hb_ce_cnt > 0
                and not hb.get("conn_err_unattributed")
                and len(hb["targets"]) > 1
            )
            hb_reasons = set(hb_sum.get("incomplete_reasons") or [])
            only_attr_conn_err_incomplete = (
                attributed_conn_err_multi
                and hb_q_cnt == 0
                and hb_reasons.issubset({"connection_errors"})
            )
            if (
                hb_sum.get("failed_preflight")
                or hb_sum.get("prompt_blocked_phase2")
                or hb.get("timed_out")
                or (hb_ce_cnt > 0 and not attributed_conn_err_multi)
                or (hb_q_cnt > 0 and not attributed_quarantine_multi)
                or (
                    hb_sum.get("execution_incomplete")
                    and not attributed_quarantine_multi
                    and not only_attr_conn_err_incomplete
                )
            ):
                continue
            filtered_hb_targets: List[str] = []
            for t_u in hb["targets"]:
                t_key = _normalize_origin_key(t_u)
                if t_key in quarantined_origins:
                    companion_quarantined_excluded.append(_redact_sensitive_text(t_u))
                elif t_key in connection_error_origins:
                    companion_conn_err_excluded.append(_redact_sensitive_text(t_u))
                else:
                    filtered_hb_targets.append(t_u)
            if not filtered_hb_targets:
                continue
            if len(filtered_hb_targets) == len(hb["targets"]):
                comp_batches_to_run.append((hb["batch_idx"], hb["batch_file"], filtered_hb_targets))
            else:
                comp_local_name = f"kiterunner_comp_b{hb['batch_idx']}.txt"
                comp_local_path = os.path.join(session_dir, comp_local_name)
                with open(comp_local_path, "w", encoding="utf-8", newline="\n") as cf:
                    for t_u in filtered_hb_targets:
                        cf.write(f"{t_u}\n")
                comp_batches_to_run.append((hb["batch_idx"], f"/data/{comp_local_name}", filtered_hb_targets))

        if not comp_batches_to_run:
            if quarantined_origins:
                companion_skip_reason = "primary_target_quarantined"
            elif timed_out:
                companion_skip_reason = "primary_timed_out"
            elif not success:
                companion_skip_reason = "primary_execution_failed"
            elif stderr_summary.get("failed_preflight"):
                companion_skip_reason = "primary_failed_preflight"
            elif int(stderr_summary.get("connection_errors", 0) or 0) > 0:
                companion_skip_reason = "primary_connection_errors"
            else:
                companion_skip_reason = "primary_execution_incomplete"
        elif budget.remaining_usable() < 1.0:
            companion_skip_reason = "budget_exhausted"
            for _, _, c_targs in comp_batches_to_run:
                for cu in c_targs:
                    if cu not in unscanned_due_to_budget:
                        unscanned_due_to_budget.append(cu)

    companion_pass_status: Dict[str, Any] = {
        "expected": companion_expected,
        "executed": False,
        "skip_reason": companion_skip_reason,
        "quarantined_excluded_targets": companion_quarantined_excluded,
        "connection_error_excluded_targets": companion_conn_err_excluded,
    }

    if companion_skip_reason is None:
        companion_pass_status["executed"] = True
        comp_outs: List[str] = []
        comp_stderrs: List[str] = []
        comp_summaries: List[Dict[str, Any]] = []
        comp_labels: List[str] = []
        comp_elapseds: List[float] = []
        comp_all_ok = True
        comp_any_to = False
        comp_last_rc: Optional[int] = 0
        comp_meta_res: Dict[str, Any] = {}
        comp_batches_executed = 0

        for pos_idx, (cb_idx, cb_file, cb_targets) in enumerate(comp_batches_to_run):
            if is_scan_cancelled(scan_id):
                raise ScanCancelledException(f"Scan {scan_id} cancelled.")

            comp_args = [
                "scan",
                cb_file,
                "-w", _KITERUNNER_COMPANION_WORDLIST,
                "-x", "2",
                "-j", "20",
                "--max-redirects", "0",
                "-d", "0",
                "--kitebuilder-full-scan",
                "--quarantine-threshold", "10",
                "--fail-status-codes", "404,500,502,503,504",
                "-t", "10s",
                "-o", "json",
                "-q",
            ]
            if kr_evasion_args:
                comp_args.extend(kr_evasion_args)
            desired_comp_timeout = (
                max(60, min(180, len(cb_targets) * 15))
                if len(comp_batches_to_run) > 1
                else max(60, min(180, exec_timeout))
            )
            cb_ok_opt, cb_out, cb_meta_res, comp_budget_exhausted = _invoke_kr_docker(
                comp_args,
                desired_comp_timeout,
                allow_retry=False,
                min_required=1,
            )
            if comp_budget_exhausted or cb_ok_opt is None:
                companion_partial = True
                timed_out = True
                for _, _, rem_cb_targs in comp_batches_to_run[pos_idx:]:
                    for rcu in rem_cb_targs:
                        if rcu not in unscanned_due_to_budget:
                            unscanned_due_to_budget.append(rcu)
                break

            comp_batches_executed += 1
            cb_ok = bool(cb_ok_opt)
            comp_meta_res = dict(cb_meta_res)
            cb_stderr = _redact_sensitive_text(str(cb_meta_res.get("stderr") or ""))
            cb_summary = _parse_kiterunner_stderr_summary(cb_stderr)
            cb_rc = cb_meta_res.get("return_code")
            cb_to = bool(cb_meta_res.get("timed_out")) or (not cb_ok and "timed out after" in str(cb_out or "").lower())
            cb_cancel = bool(cb_meta_res.get("cancelled")) or is_scan_cancelled(scan_id)
            if cb_cancel:
                raise ScanCancelledException(f"Scan {scan_id} cancelled.")

            cq_matched, cq_unattr = _extract_quarantined_origins(cb_summary, cb_targets)
            if int(cb_summary.get("quarantined_count", 0) or 0) > 0:
                if cq_unattr or not cq_matched:
                    quarantined_origins.update(_normalize_origin_key(t) for t in cb_targets if _normalize_origin_key(t))
                else:
                    quarantined_origins.update(cq_matched)

            is_comp_glob, comp_fail_reason = _classify_kiterunner_batch_failure(
                cb_ok, cb_out or "", cb_stderr, cb_meta_res, cb_summary, build_verification_status, scan_id
            )
            if cb_to:
                comp_any_to = True
                timed_out = True
            if not cb_ok or (cb_rc is not None and int(cb_rc) != 0):
                comp_all_ok = False
                companion_non_zero_exit = True
                companion_partial = True
                if cb_rc is not None and int(cb_rc) != 0:
                    comp_last_rc = int(cb_rc)
                elif not cb_ok and comp_last_rc == 0:
                    comp_last_rc = cb_rc
            elif cb_rc is not None and len(comp_batches_to_run) == 1:
                comp_last_rc = cb_rc
            if isinstance(cb_meta_res.get("elapsed_seconds"), (int, float)):
                comp_elapseds.append(float(cb_meta_res["elapsed_seconds"]))
            if cb_out and str(cb_out).strip():
                comp_outs.append(str(cb_out).strip())
            if cb_stderr.strip():
                comp_stderrs.append(cb_stderr.strip())
            comp_summaries.append(cb_summary)
            comp_labels.append("companion_modern_rest" if len(comp_batches_to_run) == 1 else f"companion_batch_{cb_idx}")

            if is_comp_glob:
                global_failure = True
                global_failure_reason = comp_fail_reason
                companion_partial = True
                break

        comp_ok = bool(comp_batches_executed > 0 and comp_all_ok and not companion_partial)
        comp_to = comp_any_to
        comp_rc = comp_last_rc if len(comp_batches_to_run) > 1 else comp_meta_res.get("return_code")
        comp_out = "\n".join(comp_outs)
        comp_stderr = "\n".join(comp_stderrs)
        comp_summary = _merge_kr_run_telemetry(comp_summaries, pass_labels=comp_labels) if comp_summaries else _parse_kiterunner_stderr_summary("")
        if companion_partial:
            comp_summary["execution_incomplete"] = True
            if "companion_budget_exhausted" not in comp_summary["incomplete_reasons"]:
                comp_summary["incomplete_reasons"].append("companion_budget_exhausted")
        if comp_elapseds:
            companion_elapsed = round(sum(comp_elapseds), 3)
            comp_meta_res["elapsed_seconds"] = companion_elapsed

        if comp_out and str(comp_out).strip():
            output = f"{(output or '').rstrip()}\n{str(comp_out).strip()}\n"
        if comp_stderr:
            captured_stderr = f"{captured_stderr.rstrip()}\n# --- Companion Pass ({os.path.basename(_KITERUNNER_COMPANION_WORDLIST)}) ---\n{comp_stderr.strip()}\n"

        scan_passes.append({
            "pass": "companion_modern_rest",
            "wordlist": os.path.basename(_KITERUNNER_COMPANION_WORDLIST),
            "wordlist_sha256": build_provenance.get("companion_wordlist_sha256"),
            "success": bool(comp_ok),
            "return_code": comp_rc,
            "timed_out": comp_to,
            "elapsed_seconds": comp_meta_res.get("elapsed_seconds"),
            "request_accounting": dict(comp_summary.get("request_accounting") or {}),
            "execution_accounting": _build_execution_accounting(comp_summary),
            "quarantined_count": int(comp_summary.get("quarantined_count", 0) or 0),
            "quarantine_causes": list(comp_summary.get("quarantine_causes") or []),
            "execution_incomplete": bool(comp_summary.get("execution_incomplete")),
        })

        _fold_pass_into_stderr_summary(
            stderr_summary,
            comp_summary,
            extra_label="companion_modern_rest",
            phase_prefix="companion_",
            extra_non_zero_exit=companion_non_zero_exit,
            extra_timed_out=comp_to,
        )
        if stderr_summary["prompt_blocked_phase2"]:
            verified_image_patches = []
            build_verification_status = "runtime_mismatch_detected_prompt_active"
        if stderr_summary["execution_incomplete"] or companion_non_zero_exit or comp_to:
            companion_partial = True
    elif companion_expected or companion_skip_reason == "image_verification_failed":
        companion_partial = True
        reasons = list(stderr_summary.get("incomplete_reasons") or [])
        skip_tag = f"companion_skipped:{companion_skip_reason}"
        if skip_tag not in reasons:
            reasons.append(skip_tag)
        stderr_summary["incomplete_reasons"] = reasons
        stderr_summary["execution_incomplete"] = True
        stderr_summary["completion_evidence_sufficient"] = False

    # Snapshot Base Plan (Primary + Companion) health before Step 4 Coverage Extension
    base_execution_incomplete = bool(stderr_summary.get("execution_incomplete"))
    base_completion_evidence_sufficient = bool(stderr_summary.get("completion_evidence_sufficient"))
    base_quarantined_count = int(stderr_summary.get("quarantined_count", 0) or 0)
    base_telemetry_missing = not bool(stderr_summary.get("telemetry_present", False))

    # Step 3 & Step 4: Automatic telemetry-gated Full Scan Coverage Extension after ALL batches received Base Two-Phase + Companion
    ext_skip_reason: Optional[str] = None
    ext_batches_skipped: List[Dict[str, Any]] = []
    ext_quarantined_excluded: List[str] = []
    ext_batches_executed = 0
    ext_partial = False
    ext_all_ok = True
    ext_elapsed_total = 0.0
    ext_eligible_batches: List[Tuple[Dict[str, Any], List[str]]] = []

    if custom_wordlist:
        ext_skip_reason = "custom_wordlist_specified"
    elif explicit_primary_full_scan:
        ext_skip_reason = "primary_already_full_scan"
    elif not auto_extension_enabled:
        ext_skip_reason = "disabled_by_config"
    elif cancelled_exec or is_scan_cancelled(scan_id):
        ext_skip_reason = "scan_cancelled"
    elif global_failure:
        ext_skip_reason = f"global_failure:{global_failure_reason}"
    elif build_verification_status != "verified_manifest_binary_and_runtime":
        ext_skip_reason = "image_not_cryptographically_verified"
    else:
        for hb in healthy_primary_batches:
            hb_sum = hb["summary"]
            attributed_quarantine_multi = bool(
                int(hb_sum.get("quarantined_count", 0) or 0) > 0
                and not hb.get("quarantine_unattributed")
                and len(hb["targets"]) > 1
            )
            if (
                not hb["ok"]
                or hb["timed_out"]
                or not hb_sum.get("telemetry_present", True)
                or hb_sum.get("prompt_blocked_phase2")
                or (hb_sum.get("execution_incomplete") and not attributed_quarantine_multi)
                or hb_sum.get("failed_preflight")
                or int(hb_sum.get("connection_errors", 0) or 0) > 0
                or int(hb_sum.get("timeout_warnings", 0) or 0) > 0
                or int(hb_sum.get("failed_requests", 0) or 0) > 0
            ):
                ext_batches_skipped.append({
                    "batch_index": hb["batch_idx"],
                    "reason": "primary_batch_transport_degraded_or_incomplete",
                })
                continue
            ext_targs: List[str] = []
            for t_u in hb["targets"]:
                if _normalize_origin_key(t_u) in quarantined_origins:
                    ext_quarantined_excluded.append(_redact_sensitive_text(t_u))
                else:
                    ext_targs.append(t_u)
            if not ext_targs:
                ext_batches_skipped.append({
                    "batch_index": hb["batch_idx"],
                    "reason": "all_batch_targets_quarantined",
                })
                continue
            ext_eligible_batches.append((hb, ext_targs))

        if not ext_eligible_batches:
            if quarantined_origins:
                ext_skip_reason = "all_targets_quarantined"
            elif ext_batches_skipped:
                ext_skip_reason = "primary_transport_degraded"
            else:
                ext_skip_reason = "no_healthy_batches_eligible"
        elif budget.remaining_usable() < ext_min_budget_seconds:
            ext_skip_reason = "insufficient_remaining_budget"
            for hb, _ in ext_eligible_batches:
                ext_batches_skipped.append({
                    "batch_index": hb["batch_idx"],
                    "reason": "insufficient_remaining_budget",
                    "usable_budget_seconds": round(budget.remaining_usable(), 2),
                })

    if ext_skip_reason is None:
        for eb_idx, (hb, ext_targs) in enumerate(ext_eligible_batches):
            if is_scan_cancelled(scan_id):
                raise ScanCancelledException(f"Scan {scan_id} cancelled.")

            usable_now = budget.remaining_usable()
            if usable_now < ext_min_budget_seconds:
                for rem_hb, _ in ext_eligible_batches[eb_idx:]:
                    ext_batches_skipped.append({
                        "batch_index": rem_hb["batch_idx"],
                        "reason": "insufficient_remaining_budget",
                        "usable_budget_seconds": round(usable_now, 2),
                    })
                break

            hb_exec_reqs = int((hb["summary"].get("request_accounting") or {}).get("executed_requests") or 0)
            hb_elapsed = float(hb.get("elapsed_seconds") or 0.0)
            if hb_exec_reqs <= 0 or hb_elapsed <= 0.0:
                ext_batches_skipped.append({
                    "batch_index": hb["batch_idx"],
                    "reason": "insufficient_throughput_telemetry",
                })
                continue

            measured_rps = hb_exec_reqs / max(hb_elapsed, 0.05)
            est_full_reqs = len(ext_targs) * _PRIMARY_FULL_SCAN_EST_REQUESTS_PER_HOST
            projected_seconds = est_full_reqs / measured_rps
            max_allowed_seconds = min(ext_max_batch_seconds, usable_now * ext_safety_factor)
            if projected_seconds > max_allowed_seconds:
                ext_batches_skipped.append({
                    "batch_index": hb["batch_idx"],
                    "reason": "projected_duration_exceeds_safe_budget",
                    "measured_rps": round(measured_rps, 2),
                    "projected_seconds": round(projected_seconds, 1),
                    "max_allowed_seconds": round(max_allowed_seconds, 1),
                    "usable_budget_seconds": round(usable_now, 2),
                })
                continue

            desired_ext_timeout = int(min(ext_max_batch_seconds, max(1, int(math.floor(usable_now)))))
            ext_timeout_alloc = budget.allocate_timeout(
                desired_ext_timeout,
                min_required=int(min(ext_min_budget_seconds, usable_now)),
            )
            if ext_timeout_alloc is None:
                ext_batches_skipped.append({
                    "batch_index": hb["batch_idx"],
                    "reason": "insufficient_remaining_budget",
                })
                break

            if len(ext_targs) == len(hb["targets"]):
                ext_container_file = hb["batch_file"]
            else:
                ext_local_name = f"kiterunner_ext_b{hb['batch_idx']}.txt"
                ext_local_path = os.path.join(session_dir, ext_local_name)
                with open(ext_local_path, "w", encoding="utf-8", newline="\n") as ef:
                    for t_u in ext_targs:
                        ef.write(f"{t_u}\n")
                ext_container_file = f"/data/{ext_local_name}"

            ext_args = list(args)
            ext_args[1] = ext_container_file
            if "--kitebuilder-full-scan" not in ext_args:
                if "-d" in ext_args:
                    d_pos = ext_args.index("-d") + 2
                    ext_args.insert(d_pos, "--kitebuilder-full-scan")
                else:
                    ext_args.append("--kitebuilder-full-scan")

            e_ok_opt, e_out, e_meta, e_budget_exhausted = _invoke_kr_docker(
                ext_args,
                ext_timeout_alloc,
                allow_retry=False,
                min_required=1,
            )
            if e_budget_exhausted or e_ok_opt is None:
                ext_batches_skipped.append({
                    "batch_index": hb["batch_idx"],
                    "reason": "insufficient_remaining_budget",
                })
                break

            ext_batches_executed += 1
            e_ok = bool(e_ok_opt)
            e_stderr = _redact_sensitive_text(str(e_meta.get("stderr") or ""))
            e_summary = _parse_kiterunner_stderr_summary(e_stderr)
            e_rc = e_meta.get("return_code")
            e_to = bool(e_meta.get("timed_out")) or (not e_ok and "timed out after" in str(e_out or "").lower())
            e_cancel = bool(e_meta.get("cancelled")) or is_scan_cancelled(scan_id)
            if e_cancel:
                raise ScanCancelledException(f"Scan {scan_id} cancelled.")

            eq_matched, eq_unattr = _extract_quarantined_origins(e_summary, ext_targs)
            if int(e_summary.get("quarantined_count", 0) or 0) > 0:
                if eq_unattr or not eq_matched:
                    quarantined_origins.update(_normalize_origin_key(t) for t in ext_targs if _normalize_origin_key(t))
                else:
                    quarantined_origins.update(eq_matched)

            is_ext_glob, ext_fail_reason = _classify_kiterunner_batch_failure(
                e_ok, e_out or "", e_stderr, e_meta, e_summary, build_verification_status, scan_id
            )
            if e_to:
                timed_out = True
            e_non_zero = (not e_ok) or (e_rc is not None and int(e_rc) != 0)
            if e_non_zero or e_to or bool(e_summary.get("execution_incomplete")) or int(e_summary.get("quarantined_count", 0) or 0) > 0:
                ext_all_ok = False
                ext_partial = True

            if isinstance(e_meta.get("elapsed_seconds"), (int, float)):
                ext_elapsed_total = round(ext_elapsed_total + float(e_meta["elapsed_seconds"]), 3)
            if e_out and str(e_out).strip():
                output = f"{(output or '').rstrip()}\n{str(e_out).strip()}\n"
            if e_stderr.strip():
                captured_stderr = f"{captured_stderr.rstrip()}\n# --- Coverage Extension Batch {hb['batch_idx']} ({os.path.basename(wordlist_param)}) ---\n{e_stderr.strip()}\n"

            est_overlap_b = hb_exec_reqs
            total_estimated_overlap_requests += est_overlap_b
            ext_pass_name = (
                "primary_full_scan_extension"
                if len(asset_batches) == 1
                else f"primary_full_scan_extension_batch_{hb['batch_idx']}"
            )
            scan_passes.append({
                "pass": ext_pass_name,
                "mode": "full_scan_extension",
                "wordlist": os.path.basename(wordlist_param),
                "wordlist_sha256": used_wordlist_sha256,
                "batch_index": hb["batch_idx"],
                "batch_targets_count": len(ext_targs),
                "estimated_overlap_requests": est_overlap_b,
                "success": bool(e_ok and not e_non_zero),
                "return_code": e_rc,
                "timed_out": e_to,
                "elapsed_seconds": e_meta.get("elapsed_seconds"),
                "request_accounting": dict(e_summary.get("request_accounting") or {}),
                "execution_accounting": _build_execution_accounting(
                    e_summary,
                    primary_scan_mode="full_scan_extension",
                    estimated_overlap_operations=est_overlap_b,
                ),
                "quarantined_count": int(e_summary.get("quarantined_count", 0) or 0),
                "quarantine_causes": list(e_summary.get("quarantine_causes") or []),
                "execution_incomplete": bool(e_summary.get("execution_incomplete") or e_non_zero or e_to),
            })

            _fold_pass_into_stderr_summary(
                stderr_summary,
                e_summary,
                extra_label=ext_pass_name,
                phase_prefix="ext_",
                extra_non_zero_exit=e_non_zero,
                extra_timed_out=e_to,
            )

            if is_ext_glob:
                global_failure = True
                global_failure_reason = ext_fail_reason
                ext_partial = True
                break

        if ext_batches_executed == 0 and ext_batches_skipped and ext_skip_reason is None:
            ext_skip_reason = str(ext_batches_skipped[0].get("reason") or "skipped_by_safety_gate")

    ext_completed_flag = bool(
        not custom_wordlist
        and not explicit_primary_full_scan
        and auto_extension_enabled
        and ext_batches_executed == len(asset_batches)
        and not ext_batches_skipped
        and not ext_partial
        and ext_all_ok
        and len(quarantined_origins) == 0
    )
    coverage_extension_info: Dict[str, Any] = {
        "enabled": bool(auto_extension_enabled and not custom_wordlist and not explicit_primary_full_scan),
        "eligible": bool(ext_eligible_batches),
        "executed": ext_batches_executed > 0,
        "completed": ext_completed_flag,
        "native_incremental_resume_supported": False,
        "strategy": "telemetry_gated_full_scan_extension",
        "skip_reason": ext_skip_reason if ext_batches_executed == 0 else None,
        "batches_planned": len(asset_batches),
        "batches_eligible": len(ext_eligible_batches),
        "batches_executed": ext_batches_executed,
        "batches_skipped": ext_batches_skipped,
        "estimated_overlap_requests": total_estimated_overlap_requests,
        "quarantined_excluded_targets": ext_quarantined_excluded,
        "partial": ext_partial,
        "elapsed_seconds": ext_elapsed_total,
    }

    # Save untouched raw evidence
    raw_content = output or ""
    with open(kiterunner_raw_file, "w", encoding="utf-8") as f:
        f.write(raw_content)

    # Preserve sanitized Kiterunner stderr telemetry
    with open(kiterunner_stderr_file, "w", encoding="utf-8") as f:
        if captured_stderr:
            f.write(captured_stderr)

    # Parse and validate raw Kiterunner evidence
    raw_lines = [l.strip() for l in raw_content.splitlines() if l.strip()]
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

        # Extract all responses inside the event
        responses = record.get("responses")
        candidate_resps = []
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
                "len": fb_len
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

            # Provenance validation: candidate origin must match an allowed input origin
            if cand_origin not in valid_input_origins:
                invalid_response_count += 1
                continue

            # Also verify base target if present
            if record.get("target") and isinstance(record.get("target"), str):
                target_info = normalize_kiterunner_input(record.get("target"))
                if target_info and target_info[1] not in valid_input_origins:
                    invalid_response_count += 1
                    continue

            # Deduplication on canonical key (method.upper(), normalized_url)
            canon_key = (method, norm_url)
            if canon_key in seen_keys:
                duplicate_count += 1
                continue

            seen_keys.add(canon_key)

            scheme, host, port = cand_origin
            if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
                origin_str = f"{scheme}://{host}"
            else:
                origin_str = f"{scheme}://{host}:{port}"

            orig_ev_payload: Dict[str, Any] = {}
            for k_src, k_dst in (
                ("ct", "ct"),
                ("bh", "bh"),
                ("nbh", "nbh"),
                ("kind", "kind"),
                ("allow", "allow"),
                ("auth_scheme", "auth_scheme"),
                ("words", "words"),
                ("lines", "lines"),
            ):
                val = resp.get(k_src)
                if val is not None and val != "":
                    orig_ev_payload[k_dst] = val
            loc_ev = resp.get("loc")
            if isinstance(loc_ev, str) and loc_ev.strip():
                orig_ev_payload["loc"] = _redact_sensitive_text(loc_ev.strip())

            endpoint_record = {
                "url": norm_url,
                "origin": origin_str,
                "method": method,
                "path": clean_path,
                "status_code": sc_int,
                "content_length": content_length,
                "source": "kiterunner"
            }
            if orig_ev_payload:
                endpoint_record["original_evidence"] = orig_ev_payload
            valid_endpoints.append(endpoint_record)

            methods_count[method] = methods_count.get(method, 0) + 1
            sc_str = str(sc_int)
            status_code_counts[sc_str] = status_code_counts.get(sc_str, 0) + 1

    valid_count = len(valid_endpoints)
    unique_origin_count = len(set(ep["origin"] for ep in valid_endpoints))

    # Invariants verification
    assert raw_event_count == parsed_event_count + invalid_event_count, (
        f"Event invariant violation: raw_event={raw_event_count} != parsed={parsed_event_count} + invalid_event={invalid_event_count}"
    )
    assert response_record_count == valid_count + invalid_response_count + duplicate_count, (
        f"Response invariant violation: responses={response_record_count} != valid={valid_count} + invalid_resp={invalid_response_count} + dup={duplicate_count}"
    )

    # Evidence-first verification phase (runs BEFORE final exclusion/classification decisions)
    verify_started = time.monotonic()
    _verify_env_budget = os.getenv("YEMENSCAN_KR_VERIFY_BUDGET_SECONDS")
    verify_budget_exceeded = False

    # 1. Negative Canary Baseline per origin with valid endpoints (scope/isolation & cancellation checked)
    confirmed_canary_map: Dict[Tuple[str, int], str] = {}
    canary_results_by_origin: Dict[str, Dict[str, Any]] = {}
    prefix_canary_results: Dict[Tuple[str, str], Dict[str, Any]] = {}
    subprefix_canary_results: Dict[Tuple[str, str], Dict[str, Any]] = {}
    canary_skip_reasons: Dict[str, int] = {}
    probe_results_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    probe_skip_reasons: Dict[str, int] = {}
    probed_count = 0
    try:
        max_verify_probes = max(1, int(os.getenv("YEMENSCAN_KR_MAX_VERIFY_PROBES", "100")))
    except Exception:
        max_verify_probes = 100

    docker_lab_canaries: List[Dict[str, Any]] = []
    docker_lab_prefix_canaries: List[Dict[str, Any]] = []
    docker_lab_subprefix_canaries: List[Dict[str, Any]] = []
    docker_lab_origins_set: Set[str] = set()
    orig_sc_bounds: Dict[str, Tuple[Set[int], Dict[int, List[int]]]] = {}
    orig_prefix_counts: Dict[str, Dict[str, int]] = {}
    orig_auth_subprefix_counts: Dict[str, Dict[str, int]] = {}

    if valid_endpoints:
        for ep in valid_endpoints:
            orig = ep.get("origin")
            sc = ep.get("status_code")
            clen = ep.get("content_length")
            ep_path_str = str(ep.get("path") or "")
            ep_p1 = _extract_top_path_prefix(ep_path_str)
            ep_p2 = _extract_two_segment_prefix(ep_path_str)
            if orig and ep_p1:
                pmap = orig_prefix_counts.setdefault(orig, {})
                pmap[ep_p1] = pmap.get(ep_p1, 0) + 1
            if orig and ep_p2 and sc in (401, 403):
                smap = orig_auth_subprefix_counts.setdefault(orig, {})
                smap[ep_p2] = smap.get(ep_p2, 0) + 1
            if orig and isinstance(sc, int):
                sc_s, len_map = orig_sc_bounds.setdefault(orig, (set(), {}))
                sc_s.add(sc)
                if isinstance(clen, int) and clen >= 0:
                    len_map.setdefault(sc, []).append(clen)

    if _verify_env_budget is not None and str(_verify_env_budget).strip() != "":
        try:
            verification_budget_seconds = max(0.0, float(_verify_env_budget))
        except ValueError:
            verification_budget_seconds = min(90.0, max(30.0, float(max(1, len(orig_sc_bounds))) * 15.0))
    else:
        verification_budget_seconds = min(90.0, max(30.0, float(max(1, len(orig_sc_bounds))) * 15.0))
    canary_budget_seconds = verification_budget_seconds * 0.55

    if valid_endpoints:
        prefix_probe_tasks: List[Tuple[str, str, str, bool]] = []  # (orig, prefix, url, is_subprefix)

        for orig, (sc_s, len_map) in orig_sc_bounds.items():
            if is_scan_cancelled(scan_id):
                raise ScanCancelledException(f"Scan {scan_id} cancelled during Kiterunner canary verification.")
            if (time.monotonic() - verify_started) >= canary_budget_seconds:
                verify_budget_exceeded = True
                canary_results_by_origin[orig] = {"performed": False, "skip_reason": "verification_time_budget_exceeded"}
                canary_skip_reasons["verification_time_budget_exceeded"] = canary_skip_reasons.get("verification_time_budget_exceeded", 0) + 1
                continue

            top_prefixes_for_orig = [
                p1 for p1, cnt in sorted((orig_prefix_counts.get(orig) or {}).items(), key=lambda kv: (-kv[1], kv[0]))
                if cnt >= 1
            ][:6]
            auth_subprefixes_for_orig = [
                p2 for p2, cnt in sorted((orig_auth_subprefix_counts.get(orig) or {}).items(), key=lambda kv: (-kv[1], kv[0]))
                if cnt >= 1
            ][:3]

            allowed_o, skip_o = _validate_probe_scope_and_isolation(
                orig, exec_ctx=exec_ctx, authorized_hosts_fallback=authorized_hosts_for_probe
            )
            if (
                not allowed_o
                and skip_o == "verification_unavailable_isolated_docker_network"
                and exec_ctx.get("authorization_mode") == "local_lab"
                and eff_network_mode
                and eff_network_mode != "none"
            ):
                docker_lab_origins_set.add(orig)
                docker_lab_canaries.append({
                    "origin": orig,
                    "key": orig,
                    "canary_url": f"{orig.rstrip('/')}/__ys_api_canary_{secrets.token_hex(6)}__",
                })
                for p1 in top_prefixes_for_orig:
                    ckey = f"{orig}|{p1}"
                    docker_lab_prefix_canaries.append({
                        "origin": orig,
                        "prefix": p1,
                        "key": ckey,
                        "canary_url": f"{orig.rstrip('/')}{p1}/__ys_api_canary_{secrets.token_hex(6)}__",
                    })
                for p2 in auth_subprefixes_for_orig:
                    skey = f"{orig}|sub|{p2}"
                    docker_lab_subprefix_canaries.append({
                        "origin": orig,
                        "subprefix": p2,
                        "key": skey,
                        "canary_url": f"{orig.rstrip('/')}{p2}/__ys_api_canary_{secrets.token_hex(6)}__",
                    })
                continue

            bounds = {k_sc: (min(vs), max(vs)) for k_sc, vs in len_map.items() if vs}
            canary_res = _check_origin_negative_canary_baseline(
                orig, sc_s, bounds, exec_ctx=exec_ctx, authorized_hosts_fallback=authorized_hosts_for_probe
            )
            canary_results_by_origin[orig] = canary_res
            if not canary_res.get("performed") and canary_res.get("skip_reason"):
                sr = str(canary_res["skip_reason"])
                canary_skip_reasons[sr] = canary_skip_reasons.get(sr, 0) + 1
            if canary_res.get("confirmed_spurious"):
                reason_tag = "challenge" if canary_res.get("is_challenge") else "wildcard"
                for m_sc in canary_res.get("matched_status_codes") or sc_s:
                    confirmed_canary_map[(orig, m_sc)] = reason_tag

            if canary_res.get("performed"):
                for p1 in top_prefixes_for_orig:
                    prefix_probe_tasks.append((orig, p1, f"{orig.rstrip('/')}{p1}/__ys_api_canary_{secrets.token_hex(6)}__", False))
                for p2 in auth_subprefixes_for_orig:
                    prefix_probe_tasks.append((orig, p2, f"{orig.rstrip('/')}{p2}/__ys_api_canary_{secrets.token_hex(6)}__", True))

        if prefix_probe_tasks and (time.monotonic() - verify_started) < canary_budget_seconds:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as _pfx_pool:
                for w_start in range(0, len(prefix_probe_tasks), 4):
                    if is_scan_cancelled(scan_id):
                        raise ScanCancelledException(f"Scan {scan_id} cancelled during Kiterunner canary verification.")
                    if (time.monotonic() - verify_started) >= canary_budget_seconds:
                        break
                    wave = prefix_probe_tasks[w_start:w_start + 4]
                    fut_map = [
                        (t_orig, t_pfx, t_is_sub, _pfx_pool.submit(
                            _probe_endpoint_evidence,
                            t_url,
                            "GET",
                            exec_ctx=exec_ctx,
                            authorized_hosts_fallback=authorized_hosts_for_probe,
                        ))
                        for t_orig, t_pfx, t_url, t_is_sub in wave
                    ]
                    for t_orig, t_pfx, t_is_sub, fut in fut_map:
                        try:
                            p_res = fut.result()
                        except Exception:
                            p_res = {"probe_performed": False}
                        if isinstance(p_res, dict) and p_res.get("probe_performed"):
                            if t_is_sub:
                                subprefix_canary_results[(t_orig, t_pfx)] = p_res
                            else:
                                prefix_canary_results[(t_orig, t_pfx)] = p_res

    # 2. Priority-sorted bounded Read-only GET Evidence Verification (parallel wave execution, reserved budget >= 45%)
    # Prioritize 2xx/401/403/405 & distinct (origin, prefix, status, length) before 5xx so error floods never starve real APIs
    sig_occ_counts: Dict[Tuple[str, str, Optional[int], Optional[int]], int] = {}
    prioritized_endpoints: List[Tuple[Tuple[int, int, str, int], Dict[str, Any]]] = []
    for idx_ep, ep in enumerate(valid_endpoints):
        m_up = str(ep.get("method") or "GET").upper()
        if m_up != "GET":
            prioritized_endpoints.append(((9, 0, str(ep.get("origin") or ""), idx_ep), ep))
            continue
        ep_sc = ep.get("status_code")
        ep_orig = str(ep.get("origin") or "")
        ep_p1 = _extract_top_path_prefix(str(ep.get("path") or ""))
        ep_clen = ep.get("content_length")
        if ep_sc in (200, 201, 202, 204, 206, 401, 403, 405):
            sc_bucket = 0
        elif ep_sc in (301, 302, 303, 307, 308, 400, 422):
            sc_bucket = 1
        elif isinstance(ep_sc, int) and ep_sc >= 500:
            sc_bucket = 3
        else:
            sc_bucket = 2
        sig = (ep_orig, ep_p1, ep_sc, ep_clen)
        occ_idx = sig_occ_counts.get(sig, 0)
        sig_occ_counts[sig] = occ_idx + 1
        prioritized_endpoints.append(((sc_bucket, occ_idx, ep_orig, idx_ep), ep))

    prioritized_endpoints.sort(key=lambda pair: pair[0])

    docker_lab_probe_urls: List[str] = []
    docker_lab_seen_urls: Set[str] = set()
    direct_get_candidates: List[str] = []
    seen_probe_keys: Set[Tuple[str, str]] = set()

    for _, ep in prioritized_endpoints:
        if is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} cancelled during Kiterunner endpoint verification.")
        m_up = str(ep.get("method") or "GET").upper()
        u_str = str(ep.get("url") or "")
        ep_orig = str(ep.get("origin") or "")
        if not u_str or (m_up, u_str) in seen_probe_keys:
            continue
        seen_probe_keys.add((m_up, u_str))
        if m_up != "GET":
            pr = _probe_endpoint_evidence(
                u_str, m_up, exec_ctx=exec_ctx, authorized_hosts_fallback=authorized_hosts_for_probe
            )
            probe_results_map[(m_up, u_str)] = pr
            sr = pr.get("probe_skipped_reason") or "non_get_mutating_safety"
            probe_skip_reasons[sr] = probe_skip_reasons.get(sr, 0) + 1
            continue
        if (len(direct_get_candidates) + len(docker_lab_probe_urls)) >= max_verify_probes:
            pr = {"probe_performed": False, "probe_skipped_reason": "verification_probe_cap_reached"}
            probe_results_map[(m_up, u_str)] = pr
            probe_skip_reasons["verification_probe_cap_reached"] = probe_skip_reasons.get("verification_probe_cap_reached", 0) + 1
            continue
        if ep_orig in docker_lab_origins_set:
            if u_str not in docker_lab_seen_urls:
                docker_lab_seen_urls.add(u_str)
                docker_lab_probe_urls.append(u_str)
            continue
        direct_get_candidates.append(u_str)

    if direct_get_candidates:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as _probe_pool:
            w_idx = 0
            while w_idx < len(direct_get_candidates):
                if is_scan_cancelled(scan_id):
                    raise ScanCancelledException(f"Scan {scan_id} cancelled during Kiterunner endpoint verification.")
                if (time.monotonic() - verify_started) >= verification_budget_seconds:
                    verify_budget_exceeded = True
                    for rem_u in direct_get_candidates[w_idx:]:
                        probe_results_map[("GET", rem_u)] = {
                            "probe_performed": False,
                            "probe_skipped_reason": "verification_time_budget_exceeded",
                        }
                        probe_skip_reasons["verification_time_budget_exceeded"] = probe_skip_reasons.get("verification_time_budget_exceeded", 0) + 1
                    break
                wave_urls = direct_get_candidates[w_idx:w_idx + 4]
                fut_pairs = [
                    (u_item, _probe_pool.submit(
                        _probe_endpoint_evidence,
                        u_item,
                        "GET",
                        exec_ctx=exec_ctx,
                        authorized_hosts_fallback=authorized_hosts_for_probe,
                    ))
                    for u_item in wave_urls
                ]
                for u_item, fut in fut_pairs:
                    try:
                        pr = fut.result()
                    except Exception as exc:
                        pr = {"probe_performed": False, "probe_skipped_reason": f"probe_io_error:{type(exc).__name__}"}
                    probe_results_map[("GET", u_item)] = pr
                    if pr.get("probe_performed"):
                        probed_count += 1
                    elif pr.get("probe_skipped_reason"):
                        sr = str(pr["probe_skipped_reason"])
                        probe_skip_reasons[sr] = probe_skip_reasons.get(sr, 0) + 1
                w_idx += 4

    # 2b. Execute batched GET verification inside isolated Docker Lab network for container targets
    all_dl_canaries = docker_lab_canaries + docker_lab_prefix_canaries + docker_lab_subprefix_canaries
    if all_dl_canaries or docker_lab_probe_urls:
        rem_budget = max(1.0, verification_budget_seconds - (time.monotonic() - verify_started))
        dl_canaries, dl_probes, dl_batch_err = _run_docker_lab_verification_batch(
            session_dir=session_dir,
            scan_id=scan_id,
            network_mode=eff_network_mode,
            canary_requests=all_dl_canaries,
            probe_urls=docker_lab_probe_urls,
            exec_ctx=exec_ctx,
            authorized_hosts_fallback=authorized_hosts_for_probe,
            budget_seconds=rem_budget,
            orig_sc_bounds=orig_sc_bounds,
        )
        for c_req in docker_lab_canaries:
            orig = c_req["origin"]
            c_res = dl_canaries.get(orig) or {"performed": False, "skip_reason": dl_batch_err or "verification_unavailable_isolated_docker_network"}
            canary_results_by_origin[orig] = c_res
            if not c_res.get("performed") and c_res.get("skip_reason"):
                sr = str(c_res["skip_reason"])
                canary_skip_reasons[sr] = canary_skip_reasons.get(sr, 0) + 1
            if c_res.get("confirmed_spurious"):
                sc_s = (orig_sc_bounds.get(orig) or (set(), {}))[0]
                reason_tag = "challenge" if c_res.get("is_challenge") else "wildcard"
                for m_sc in c_res.get("matched_status_codes") or sc_s:
                    confirmed_canary_map[(orig, m_sc)] = reason_tag

        for pc_req in docker_lab_prefix_canaries:
            pc_res = dl_canaries.get(pc_req["key"])
            if pc_res and pc_res.get("performed"):
                prefix_canary_results[(pc_req["origin"], pc_req["prefix"])] = pc_res

        for spc_req in docker_lab_subprefix_canaries:
            spc_res = dl_canaries.get(spc_req["key"])
            if spc_res and spc_res.get("performed"):
                subprefix_canary_results[(spc_req["origin"], spc_req["subprefix"])] = spc_res

        for u_str in docker_lab_probe_urls:
            pr = dl_probes.get(("GET", u_str)) or {
                "probe_performed": False,
                "probe_skipped_reason": dl_batch_err or "verification_unavailable_isolated_docker_network",
            }
            probe_results_map[("GET", u_str)] = pr
            if pr.get("probe_performed"):
                probed_count += 1
            elif pr.get("probe_skipped_reason"):
                sr = str(pr["probe_skipped_reason"])
                probe_skip_reasons[sr] = probe_skip_reasons.get(sr, 0) + 1

    verify_elapsed = round(time.monotonic() - verify_started, 3)

    # 3. Classify Confirmed / Uncertain / Rejected using ALL collected evidence
    filtered_endpoints, rejected_endpoints, diagnostic_reason, filter_stats = classify_and_filter_api_endpoints(
        valid_endpoints,
        confirmed_canary_origins=confirmed_canary_map or None,
        probe_results=probe_results_map or None,
        canary_results_by_origin=canary_results_by_origin or None,
        prefix_canary_results=prefix_canary_results or None,
        subprefix_canary_results=subprefix_canary_results or None,
    )

    for rec_list in (filtered_endpoints, rejected_endpoints):
        for rec in rec_list:
            if rec.get("url"):
                rec["url"] = _redact_sensitive_text(str(rec["url"]))
            if rec.get("path"):
                rec["path"] = _redact_sensitive_text(str(rec["path"]))

    candidate_count = len(filtered_endpoints)

    # Prioritize Confirmed endpoints and primary target without fabricating URLs
    stat = get_status(scan_id) or {}
    dom = stat.get("target_domain", "")
    filtered_endpoints = prioritize_dict_records(filtered_endpoints, dom, key="url")
    filtered_endpoints.sort(key=lambda item: 0 if item.get("classification") == "Confirmed" else 1)

    # Save discovered API endpoints (Confirmed + Uncertain; Rejected never included)
    with open(api_endpoints_json, "w", encoding="utf-8") as f:
        json.dump(filtered_endpoints, f, ensure_ascii=False, indent=2)

    with open(api_endpoints_file, "w", encoding="utf-8") as f:
        for ep in filtered_endpoints:
            f.write(f"{ep['url']}\n")

    # Save ALL excluded endpoints without truncation to dedicated forensic artifact
    excluded_endpoints_filename = "kiterunner_excluded_endpoints.json"
    excluded_endpoints_path = os.path.join(session_dir, excluded_endpoints_filename)
    try:
        with open(excluded_endpoints_path, "w", encoding="utf-8") as ef:
            json.dump(rejected_endpoints, ef, ensure_ascii=False, indent=2)
    except Exception:
        pass

    from collections import Counter
    exclusion_reasons_breakdown = dict(
        Counter(str(r.get("classification_reason") or "unknown") for r in rejected_endpoints)
    )

    # Update input coverage strictly with positive response/verification evidence
    observed_hit_origins = {str(ep.get("origin") or "") for ep in valid_endpoints if ep.get("origin")}
    observed_verified_origins = {
        str(orig) for orig, cr in canary_results_by_origin.items() if cr.get("performed")
    }
    for ep in valid_endpoints:
        orig_u = str(ep.get("origin") or "")
        u_k = ("GET", str(ep.get("url") or ""))
        if orig_u and (probe_results_map.get(u_k) or {}).get("probe_performed"):
            observed_verified_origins.add(orig_u)
    origins_with_evidence = observed_hit_origins | observed_verified_origins
    targets_with_response_evidence = [t for t in targets_for_scan if t in origins_with_evidence]
    targets_without_response_evidence = [t for t in targets_for_scan if t not in origins_with_evidence]
    raw_rc = exec_meta.get("return_code")
    non_zero_exit = (raw_rc is not None and int(raw_rc) != 0)
    telemetry_missing = not bool(stderr_summary.get("telemetry_present", False))
    evidence_sufficient = bool(stderr_summary.get("completion_evidence_sufficient", False))

    exec_confirmed_all = bool(
        success
        and not non_zero_exit
        and not cancelled_exec
        and not timed_out
        and not stderr_summary.get("quarantined_count")
        and not stderr_summary.get("prompt_blocked_phase2")
        and not stderr_summary.get("execution_incomplete")
        and not companion_partial
        and not companion_non_zero_exit
        and evidence_sufficient
        and targets_for_scan
        and len(targets_without_response_evidence) == 0
    )
    input_coverage["targets_with_response_evidence_count"] = len(targets_with_response_evidence)
    input_coverage["targets_with_response_evidence"] = [_redact_sensitive_text(t) for t in targets_with_response_evidence]
    input_coverage["targets_without_response_evidence"] = [_redact_sensitive_text(t) for t in targets_without_response_evidence]
    unscanned_assets_list = list(input_coverage["targets_without_response_evidence"])
    for ex_item in excluded_targets_sanitized:
        if ex_item.get("stage") in ("target_cap", "budget_guard", "batch_abort", "batch_failure", "global_failure_abort"):
            ex_u = ex_item.get("url")
            if ex_u and ex_u not in unscanned_assets_list:
                unscanned_assets_list.append(ex_u)
    input_coverage["remaining_unscanned_assets"] = unscanned_assets_list
    input_coverage["remaining_unscanned_assets_count"] = len(unscanned_assets_list)
    input_coverage["scanned_targets_count"] = len(targets_with_response_evidence)
    input_coverage["scanned_assets_count"] = len(targets_with_response_evidence)
    input_coverage["execution_confirmed_all_submitted_targets"] = exec_confirmed_all

    # Separate: execution_status vs asset_coverage_status vs verification_status
    partial_execution = bool(
        timed_out
        or cancelled_exec
        or non_zero_exit
        or any_primary_non_zero_exit
        or batch_partial
        or bool(batch_failures)
        or global_failure
        or companion_non_zero_exit
        or companion_partial
        or ext_partial
        or telemetry_missing
        or not evidence_sufficient
        or stderr_summary.get("quarantined_count", 0) > 0
        or stderr_summary.get("connection_errors", 0) > 0
        or stderr_summary.get("prompt_blocked_phase2", False)
        or stderr_summary.get("execution_incomplete", False)
    )
    if cancelled_exec:
        execution_status = "cancelled"
    elif timed_out:
        execution_status = "partial" if (raw_event_count > 0 or valid_count > 0) else "timed_out"
    elif partial_execution:
        execution_status = "partial"
    else:
        execution_status = "completed"

    if target_cap_applied:
        asset_coverage_status = "capped"
    elif telemetry_missing and not (excluded_operational or excluded_scope_or_dedup):
        asset_coverage_status = "unconfirmed"
    elif excluded_operational or excluded_scope_or_dedup or execution_status != "completed":
        asset_coverage_status = "partial_excluded"
    elif targets_for_scan and not exec_confirmed_all:
        asset_coverage_status = "unconfirmed"
    elif targets_for_scan:
        asset_coverage_status = "full"
    else:
        asset_coverage_status = "none"

    total_evaluated = len(valid_endpoints)
    unverified_count = max(0, total_evaluated - probed_count)
    if total_evaluated == 0:
        verification_status = "skipped"
    elif probed_count == total_evaluated and not verify_budget_exceeded and not canary_skip_reasons:
        verification_status = "complete"
    elif probed_count > 0:
        verification_status = "partial"
    else:
        verification_status = "unverified"

    verification_summary = {
        "total_candidates_evaluated": total_evaluated,
        "verified_get_probes_count": probed_count,
        "unverified_count": unverified_count,
        "canary_origins_checked": sum(1 for v in canary_results_by_origin.values() if v.get("performed")),
        "prefix_canaries_checked": sum(1 for v in prefix_canary_results.values() if v.get("probe_performed") or v.get("performed")),
        "canary_skip_reasons": canary_skip_reasons,
        "probe_skip_reasons": probe_skip_reasons,
        "verification_budget_seconds": verification_budget_seconds,
        "verification_budget_exceeded": verify_budget_exceeded,
        "verification_elapsed_seconds": verify_elapsed,
        "docker_lab_verified_origins_count": sum(1 for v in canary_results_by_origin.values() if v.get("verified_via") == "docker_lab_network"),
        "docker_lab_verified_probes_count": sum(1 for v in probe_results_map.values() if v.get("verified_via") == "docker_lab_network"),
    }

    has_unscanned_base = any(
        x.get("stage") in ("target_cap", "budget_guard", "batch_abort", "batch_failure", "global_failure_abort")
        for x in excluded_targets_sanitized
    ) or bool(unscanned_due_to_budget) or bool(targets_without_response_evidence)

    base_coverage_complete = bool(
        any_batch_succeeded
        and not batch_failures
        and not global_failure
        and not cancelled_exec
        and not any_primary_non_zero_exit
        and not companion_non_zero_exit
        and not companion_partial
        and not base_execution_incomplete
        and base_completion_evidence_sufficient
        and not base_telemetry_missing
        and base_quarantined_count == 0
        and len(quarantined_origins) == 0
        and batches_executed == len(asset_batches)
        and not has_unscanned_base
        and (not companion_expected or companion_pass_status["executed"])
        and asset_coverage_status == "full"
    )
    extended_coverage_complete = bool(
        (explicit_primary_full_scan and base_coverage_complete and not custom_wordlist)
        or (
            not custom_wordlist
            and auto_extension_enabled
            and base_coverage_complete
            and ext_batches_executed == len(asset_batches)
            and not ext_batches_skipped
            and not ext_partial
            and ext_all_ok
            and len(quarantined_origins) == 0
        )
    )

    coverage_complete = bool(
        execution_status == "completed"
        and asset_coverage_status == "full"
        and exec_confirmed_all
        and evidence_sufficient
        and base_coverage_complete
        and not ext_partial
        and not batch_partial
        and batches_executed == len(asset_batches)
        and input_coverage.get("remaining_unscanned_assets_count", 0) == 0
    )

    planned_pass_names = ["primary"]
    if not custom_wordlist:
        planned_pass_names.append("companion_modern_rest")
        if auto_extension_enabled and not explicit_primary_full_scan:
            planned_pass_names.append("primary_full_scan_extension")
    executed_pass_names = [str(p.get("pass")) for p in scan_passes]
    remaining_pass_names: List[str] = []
    if not companion_pass_status["executed"] and "companion_modern_rest" in planned_pass_names:
        remaining_pass_names.append("companion_modern_rest")
    if ext_batches_executed < len(asset_batches) and "primary_full_scan_extension" in planned_pass_names:
        remaining_pass_names.append("primary_full_scan_extension")

    pass_summary = {
        "planned_passes": planned_pass_names,
        "executed_passes": executed_pass_names,
        "remaining_passes": remaining_pass_names,
    }
    budget_summary = budget.summary(unscanned_due_to_budget_count=len(unscanned_due_to_budget))
    batch_execution_summary = {
        "total_batches_planned": len(asset_batches),
        "batches_executed": batches_executed,
        "succeeded_batches": len(healthy_primary_batches),
        "failed_batches": len(batch_failures),
        "batch_failures": batch_failures,
        "global_failure": global_failure,
        "global_failure_reason": global_failure_reason,
        "quarantined_origins": sorted(quarantined_origins),
    }

    classification_summary = {
        "Confirmed": filter_stats.get("confirmed_count", 0),
        "Uncertain": filter_stats.get("uncertain_count", 0),
        "Rejected": filter_stats.get("rejected_count", 0),
    }

    total_elapsed_val = exec_meta.get("elapsed_seconds")
    if isinstance(total_elapsed_val, (int, float)) and (companion_elapsed > 0 or ext_elapsed_total > 0):
        total_elapsed_val = round(float(total_elapsed_val) + companion_elapsed + ext_elapsed_total, 3)

    # Save metadata
    metadata = {
        "tool": "kiterunner",
        "status": execution_status,
        "execution_status": execution_status,
        "asset_coverage_status": asset_coverage_status,
        "verification_status": verification_status,
        "strategy_mode": strategy_mode,
        "base_coverage_complete": base_coverage_complete,
        "extended_coverage_complete": extended_coverage_complete,
        "coverage_extension": coverage_extension_info,
        "pass_summary": pass_summary,
        "budget_summary": budget_summary,
        "batch_execution": batch_execution_summary,
        "partial_execution": partial_execution,
        "timed_out": timed_out,
        "cancelled": cancelled_exec,
        "coverage_complete": coverage_complete,
        "elapsed_seconds": total_elapsed_val,
        "timeout_seconds": exec_meta.get("timeout_seconds", exec_timeout),
        "return_code": exec_meta.get("return_code", 0 if not timed_out else None),
        "stderr_summary": stderr_summary,
        "request_accounting": stderr_summary.get("request_accounting", {}),
        "execution_accounting": _build_execution_accounting(
            stderr_summary,
            scan_passes=scan_passes,
            primary_scan_mode=primary_scan_mode,
            estimated_overlap_operations=total_estimated_overlap_requests,
        ),
        "input_coverage": input_coverage,
        "verification_summary": verification_summary,
        "input_count": len(valid_inputs),
        "raw_event_count": raw_event_count,
        "parsed_event_count": parsed_event_count,
        "invalid_event_count": invalid_event_count,
        "response_record_count": response_record_count,
        "valid_count": valid_count,
        "invalid_response_count": invalid_response_count,
        "duplicate_count": duplicate_count,
        "candidate_count": candidate_count,
        "classification_summary": classification_summary,
        "excluded_endpoints": list(rejected_endpoints),
        "excluded_endpoints_total": len(rejected_endpoints),
        "excluded_endpoints_file": excluded_endpoints_filename,
        "exclusion_reasons_breakdown": exclusion_reasons_breakdown,
        "diagnostic_reason": diagnostic_reason,
        "filter_stats": filter_stats,
        "unique_origin_count": unique_origin_count,
        "methods": methods_count,
        "status_code_counts": status_code_counts,
        "engine": "kiterunner",
        "waf_bypassed": False,
        "origin_ip": None,
        "resolved_to_origin": False,
        "waf_routing_policy": "direct_unmodified",
        "waf_provider": waf_info.get("waf_provider", "None detected"),
        "upstream_version": KITERUNNER_UPSTREAM_VERSION,
        "upstream_commit": KITERUNNER_UPSTREAM_COMMIT,
        "build_variant": (
            build_provenance.get("verified_build_variant")
            or (
                "yemscan6"
                if "yemscan6" in selected_kr_image
                else (
                    "yemscan5-candidate"
                    if "yemscan5-candidate" in selected_kr_image
                    else ("yemscan4-candidate" if "yemscan4-candidate" in selected_kr_image else ("yemscan3-candidate" if "yemscan3-candidate" in selected_kr_image else ("yemscan2" if "yemscan2" in selected_kr_image else KITERUNNER_BUILD_VARIANT)))
                )
            )
        ),
        "docker_image": selected_kr_image,
        "companion_pass": companion_pass_status,
        "preflight_enabled": ("--disable-precheck" not in args),
        "legacy_yemscan2_404_preflight_guard_applied": legacy_precheck_guard_applied,
        "expected_source_patches": list(KITERUNNER_PATCHES),
        "verified_image_patches": verified_image_patches,
        "build_verification_status": build_verification_status,
        "build_provenance": build_provenance,
        "scan_passes": scan_passes,
        "wordlist": os.path.basename(wordlist_param),
        "wordlist_sha256": used_wordlist_sha256
    }
    try:
        with open(kiterunner_metadata_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

    # Print discovered route candidates directly to stdout
    for ep in filtered_endpoints:
        print(f"{ep['method']} {ep['url']} [{ep['status_code']}] ({ep.get('classification', 'Uncertain')})", flush=True)
    if filtered_endpoints:
        print("", flush=True)

    if execution_status in ("partial", "timed_out", "cancelled"):
        tool_status = execution_status
        log_msg = (
            f"اكتمل استكشاف مسارات الـ APIs جزئياً ({execution_status}): "
            f"Confirmed={classification_summary['Confirmed']}, Uncertain={classification_summary['Uncertain']}, Rejected={classification_summary['Rejected']}."
        )
    elif candidate_count > 0:
        log_msg = (
            f"اكتمل استكشاف مسارات الـ APIs: تم تصنيف {candidate_count} مسار API "
            f"(Confirmed={classification_summary['Confirmed']}, Uncertain={classification_summary['Uncertain']}, Rejected={classification_summary['Rejected']})."
        )
        tool_status = "success"
    else:
        if diagnostic_reason:
            log_msg = f"اكتمل استكشاف مسارات الـ APIs: 0 مسارات ({diagnostic_reason})"
        else:
            log_msg = "اكتمل استكشاف مسارات الـ APIs: لم يتم العثور على أي مسار API بواسطة Kiterunner (0 مسارات)."
        tool_status = "empty"

    update_status(
        scan_id,
        progress=48,
        log_message=log_msg,
        tool_status={"kiterunner": tool_status},
        stage_output_counts={"kiterunner": candidate_count},
        stats_update={"api_endpoints_count": candidate_count}
    )

    return True, filtered_endpoints
