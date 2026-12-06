import os
import json
import time
import re
import ssl
import secrets
import shutil
import hashlib
import urllib.request
import urllib.error
from urllib.parse import urlsplit
from typing import List, Dict, Any, Tuple, Optional, Set
import requests
from core.runner import run_docker_tool, run_local_tool, is_scan_cancelled, ScanCancelledException
from core.session import update_status, get_status
from core.target_prioritizer import prioritize_urls, prioritize_dict_records
from core.scope_classifier import classify_scope

# Kiterunner official constants
KITERUNNER_WORDLIST_NAME = "routes-small.kite"
KITERUNNER_WORDLIST_SHA256 = "2b1bcac8666580c15cc763dd41a2360553439b729b6234679f5f05bdd10cb514"
KITERUNNER_UPSTREAM_VERSION = "v1.0.2"
KITERUNNER_UPSTREAM_COMMIT = "e7a7fa6"
KITERUNNER_BUILD_VARIANT = "yemscan1"
KITERUNNER_PATCHES = ["remove-default-x-forwarded-for"]
KITERUNNER_DOCKER_IMAGE = "yemscan/kiterunner:v1.0.2-yemscan1"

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

def run_httpx(session_dir: str, scan_id: str) -> Tuple[bool, List[Dict[str, Any]], List[str]]:
    """
    Runs HTTPX on discovered ports (from ports.txt) to identify live HTTP/HTTPS servers.
    Does not invent default URLs, synthetic status codes, or use Python requests fallbacks.
    Outputs: httpx_input.txt, httpx_raw.jsonl, active_urls.json, active_urls.txt, httpx_metadata.json.
    """
    print("[3/4] جاري فحص الخدمات النشطة (HTTPX)...", flush=True)
    update_status(
        scan_id,
        stage="phase2_web_probing",
        tool="httpx",
        progress=45,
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

    # Load session execution context & Stage 0 WAF bypass metadata (skip origin recon in local_lab)
    from core.session import get_session_execution_context
    exec_ctx = get_session_execution_context(session_dir)
    is_lab = exec_ctx.get("authorization_mode") == "local_lab"
    eff_network_mode = exec_ctx.get("network_mode")

    origin_ip = None
    target_root_domain = None
    if not is_lab:
        from core.origin_recon import load_waf_bypass_info
        waf_info = load_waf_bypass_info(session_dir)
        if waf_info.get("waf_bypassed") and waf_info.get("verified_origins"):
            candidate = waf_info["verified_origins"][0].get("origin_ip")
            from core.target_validator import is_safe_ip_address
            if candidate and is_safe_ip_address(candidate):
                origin_ip = candidate
                target_root_domain = waf_info.get("domain")
            else:
                origin_ip = None
                target_root_domain = None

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
            progress=55,
            log_message="اكتمل فحص خدمات الويب: لم يتم العثور على منافذ مفتوحة لفحصها (0 عناوين).",
            tool_status={"httpx": "empty"},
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
        print(f"[!] فشل تشغيل HTTPX: {err_msg}", flush=True)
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
            progress=55,
            log_message=f"فشل فحص خدمات الويب بواسطة HTTPX: {err_msg}",
            tool_status={"httpx": "failed"},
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

    # Adaptive Origin Probing: probe Origin IP with Host-header for virtual host matching
    origin_endpoints = [inp for inp in valid_inputs if origin_ip and (inp.startswith(f"{origin_ip}:") or inp == origin_ip)]
    if origin_endpoints and target_root_domain:
        orig_inp_file = os.path.join(session_dir, "httpx_origin_input.txt")
        orig_raw_file = os.path.join(session_dir, "httpx_origin_raw.jsonl")
        try:
            with open(orig_inp_file, "w", encoding="utf-8", newline="\n") as oif:
                for o_inp in origin_endpoints:
                    oif.write(f"{o_inp}\n")
            
            orig_args = [
                "-l", "/data/httpx_origin_input.txt",
                "-header", f"Host: {target_root_domain}",
                "-silent",
                "-title",
                "-tech-detect",
                "-status-code",
                "-content-length",
                "-web-server",
                "-location",
                "-asn",
                "-duc",
                "-favicon",
                "-tls-grab",
                "-method",
                "-fhr",
                "-timeout", "5",
                "-retries", "1",
                "-nf",
                "-json",
                "-o", "/data/httpx_origin_raw.jsonl"
            ]
            run_docker_tool(
                image="projectdiscovery/httpx:v1.12.0",
                args=orig_args,
                volume_dir=session_dir,
                timeout=max(60, len(origin_endpoints) * 5),
                scan_id=scan_id
            )
            if os.path.exists(orig_raw_file):
                with open(orig_raw_file, "r", encoding="utf-8", errors="replace") as orf:
                    for line in orf:
                        l = line.strip()
                        if l and os.path.exists(httpx_raw_file):
                            with open(httpx_raw_file, "a", encoding="utf-8") as hrf:
                                hrf.write(f"{l}\n")
        except Exception as e:
            print(f"[!] Warning: HTTPX Origin Host-header probe error: {e}", flush=True)

    # Read and parse raw JSONL output line by line
    raw_lines: List[str] = []
    if os.path.exists(httpx_raw_file):
        with open(httpx_raw_file, "r", encoding="utf-8", errors="replace") as f:
            raw_lines = [line.strip() for line in f if line.strip()]

    raw_count = len(raw_lines)
    seen_urls: Set[str] = set()
    web_targets: List[Dict[str, Any]] = []
    active_urls: List[str] = []
    invalid_count = 0
    duplicate_count = 0
    protocol_mismatch_count = 0
    scheme_counts = {"http": 0, "https": 0}
    status_code_counts: Dict[str, int] = {}
    unique_hosts: Set[str] = set()

    stat = get_status(scan_id) or {}
    dom = stat.get("target_domain", "")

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

        # Provenance Check 1: Extracted URL endpoint must match valid_input_endpoints
        if url_endpoint not in valid_input_endpoints:
            invalid_count += 1
            continue

        # Provenance Check 2: If "input" field is present, verify its correlation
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
                # If input does not contain a port (e.g. host only or scheme://host)
                from core.target_validator import extract_normalized_host
                clean_inp_h = extract_normalized_host(str(raw_input))
                if clean_inp_h != host:
                    invalid_count += 1
                    continue

        status_code = data.get("status_code")
        title = str(data.get("title") or "").strip().lower()

        # Check for protocol mismatch (plain HTTP request sent to HTTPS port)
        if (
            scheme == "http"
            and status_code == 400
            and any(phrase in title for phrase in [
                "plain http request was sent to https port",
                "sent to https port"
            ])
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
                "as_country": str(raw_asn.get("as_country") or "").strip()
            }

        cdn_val = bool(data.get("cdn"))
        cdn_name_val = str(data.get("cdn_name") or "").strip()
        location_val = data.get("location") or None
        tls_val = data.get("tls")

        scope_info = classify_scope(
            url=norm_url,
            host=host,
            root_domain=dom,
            cname_list=cname_list,
            asn_info=asn_dict,
            cdn_name=cdn_name_val,
            status_code=status_code,
            location=location_val,
            origin_ip=origin_ip,
            tls_info=tls_val if isinstance(tls_val, dict) else None
        )

        is_orig_target = bool(origin_ip and (host == origin_ip or str(data.get("input", "")).startswith(f"{origin_ip}:")))

        favicon_val = data.get("favicon") or data.get("favicon_hash") or data.get("favicon_md5")
        if favicon_val is not None:
            favicon_val = str(favicon_val).strip()
        favicon_url_val = data.get("favicon_url")
        method_val = data.get("method")
        final_url_val = data.get("final_url")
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
            "is_origin": is_orig_target,
            "origin_ip": origin_ip if is_orig_target else None,
            "is_third_party": scope_info["is_third_party"],
            "provider": scope_info["provider"],
            "hosting_type": scope_info["hosting_type"],
            "has_redirect": scope_info["has_redirect"],
            "redirect_type": scope_info["redirect_type"],
            "redirect_url": scope_info["redirect_url"],
            "scope_tag": scope_info["scope_tag"],
            "source": "httpx"
        })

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
        "origin_ip": origin_ip,
        "origin_live_services": [wt["url"] for wt in web_targets if wt.get("is_origin")],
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
        progress=55,
        log_message=log_msg,
        tool_status={"httpx": tool_status},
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
) -> Tuple[Set[int], Set[int]]:
    """
    Detects dynamic-token Anti-Bot / Soft-404 wildcard clusters where content_length
    jitters slightly across >= 8 diverse endpoints of length >= 300 bytes on the same
    (origin, status_code), as well as reflected-path Soft-404 responses whose length
    shifts strictly by len(path).

    Returns:
        (drop_indices, canary_suspect_indices)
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
            # Tighter tolerance for compact 300-1499B responses so real distinct JSON endpoints survive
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
                if not _is_preserved_api_path(path):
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
    Sends ONE SSRF-validated GET request to an impossible random canary path to prove
    whether an origin's API candidates are generated by an Anti-Bot JS Challenge or
    Dynamic Soft-404 Wildcard gateway. Safe offline: any DNS/socket failure returns
    confirmed_spurious=False without impacting callers.
    """
    result = {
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

        from core.target_validator import is_safe_host_or_ip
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
        sc = None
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
    Heuristically analyzes and purifies discovered Kiterunner API candidate endpoints:
    1. Filters out root paths (path == '/' or empty) which are homepage/hosting defaults.
    2. Clusters responses per Origin to detect both exact-length SPA Fallbacks AND
       dynamic-token Anti-Bot / Soft-404 Challenge clusters (fuzzy length tolerance).
    3. Filters out mass generic redirects (HTTP 308/301) lacking API payloads.
    4. Applies optional Canary baseline confirmations for smaller/challenge buckets.

    Returns:
        (filtered_endpoints, diagnostic_reason, filter_stats)
    """
    if not valid_endpoints:
        return [], "لم يستجب السيرفر لأي من مسارات الـ APIs في القاموس، أو أن الموقع محمي ولا يتيح واجهات برمجية عامة.", {
            "initial_count": 0,
            "root_path_filtered": 0,
            "wildcard_filtered": 0,
            "fuzzy_wildcard_filtered": 0,
            "canary_filtered": 0,
            "redirect_filtered": 0,
            "kept_count": 0
        }

    from collections import Counter
    root_filtered = 0
    redirect_filtered = 0
    wildcard_filtered = 0
    fuzzy_wildcard_filtered = 0
    canary_filtered = 0
    non_root_candidates: List[Dict[str, Any]] = []

    # 1. First pass: Filter root path entries (path == '/' or empty)
    for ep in valid_endpoints:
        p = (ep.get("path") or "").strip()
        if p in ("/", ""):
            root_filtered += 1
            continue
        non_root_candidates.append(ep)

    # If all were root paths (e.g., cPanel defaults where only '/' returned 200)
    if not non_root_candidates:
        diagnostic = "تم فحص النطاقات وتصفية استجابات لوحة الاستضافة الافتراضية (cPanel Default Landing Pages) على مسار الجذر /. لا توجد مسارات APIs برمجية مكشوفة."
        return [], diagnostic, {
            "initial_count": len(valid_endpoints),
            "root_path_filtered": root_filtered,
            "wildcard_filtered": 0,
            "fuzzy_wildcard_filtered": 0,
            "canary_filtered": 0,
            "redirect_filtered": 0,
            "kept_count": 0
        }

    # 2. Second pass: Group non-root candidates by origin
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
            mass_redirect = {sc for sc, count in redirect_counts.items() if sc in (301, 308) and count >= 5}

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

    # 3. Determine human-readable diagnostic reason when filtered to zero
    diagnostic_reason = ""
    if not final_kept:
        if challenge_detected:
            diagnostic_reason = "الموقع محمي ببوابة تحدي مضادة للبوتات (Anti-Bot / JS Challenge) أو صفحة حظر ديناميكية تعيد استجابات متقاربة الطول للمسارات العشوائية؛ تم تصفية الاستجابات الوهمية لتجنب الإيجابيات الكاذبة."
        elif spa_detected or wildcard_filtered > 0:
            diagnostic_reason = "الموقع يعتمد معمارية Single Page Application (SPA / Serverless)؛ تم الكشف الاستباقي عن آلية (SPA Fallback) وتصفية كافة الاستجابات الوهمية المتطابقة مع صفحة الواجهة. تم التأكد من عدم وجود أي واجهات API مكشوفة."
        elif redirect_detected or redirect_filtered > 0:
            diagnostic_reason = "تم فحص النطاقات وتصفية عمليات إعادة التوجيه العامة (308/301 Redirects) لعدم احتوائها على مسارات برمجية."
        elif root_filtered > 0:
            diagnostic_reason = "تم فحص النطاقات وتصفية استجابات لوحة الاستضافة الافتراضية (cPanel Default Landing Pages) على مسار الجذر /. لا توجد مسارات APIs برمجية مكشوفة."
        else:
            diagnostic_reason = "لم يتم العثور على أي واجهات API معلنة أو مكشوفة."

    stats = {
        "initial_count": len(valid_endpoints),
        "root_path_filtered": root_filtered,
        "wildcard_filtered": wildcard_filtered,
        "fuzzy_wildcard_filtered": fuzzy_wildcard_filtered,
        "canary_filtered": canary_filtered,
        "redirect_filtered": redirect_filtered,
        "kept_count": len(final_kept)
    }

    return final_kept, diagnostic_reason, stats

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

    # Scope Guard: strictly exclude any third-party SaaS or external redirect URLs from Kiterunner
    if third_party_set and current_active:
        filtered_active = [u for u in current_active if u not in third_party_set]
        excluded_from_kr = len(current_active) - len(filtered_active)
        if excluded_from_kr > 0:
            print(f"[Scope Guard] Kiterunner Engine: استبعاد {excluded_from_kr} رابط تابع لطرف ثالث / تحويل خارجي من فحص الـ APIs.", flush=True)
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

    # Empty Input Handling: If no verified active URLs, exit immediately without testing root domain fallback
    if not valid_inputs:
        with open(api_endpoints_json, "w", encoding="utf-8") as f:
            json.dump([], f, ensure_ascii=False, indent=2)
        with open(api_endpoints_file, "w", encoding="utf-8") as f:
            pass

        empty_metadata = {
            "tool": "kiterunner",
            "status": "completed",
            "input_count": 0,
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
            "upstream_version": KITERUNNER_UPSTREAM_VERSION,
            "upstream_commit": KITERUNNER_UPSTREAM_COMMIT,
            "build_variant": KITERUNNER_BUILD_VARIANT,
            "patches": KITERUNNER_PATCHES,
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
            progress=70,
            log_message="اكتمل استكشاف الـ APIs: لم يتم العثور على عناوين ويب نشطة لفحصها (0 مسارات).",
            tool_status={"kiterunner": "empty"},
            stats_update={"api_endpoints_count": 0}
        )
        return True, []

    targets_for_scan = list(valid_inputs)

    # Layer 1: Pre-Scan Canonical Target Deduplication against Stage 2 HTTPX redirect telemetry
    active_urls_json_path = os.path.join(session_dir, "active_urls.json")
    if os.path.exists(active_urls_json_path):
        try:
            active_recs = []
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
                preferred = cls_res.get("canonical_preferred_targets") or []
                if preferred and len(preferred) < len(targets_for_scan):
                    skipped_redirs = len(targets_for_scan) - len(preferred)
                    print(
                        f"[*] [Layer 1 Pre-Scan] تصفية {skipped_redirs} رابط إعادة توجيه مكرر قبل تشغيل Kiterunner (التركيز على {len(preferred)} وجهة قانونية).",
                        flush=True,
                    )
                    targets_for_scan = preferred
                deduped_http = _dedup_followed_http_redirects(targets_for_scan, active_recs)
                if deduped_http and len(deduped_http) < len(targets_for_scan):
                    skipped_http = len(targets_for_scan) - len(deduped_http)
                    print(
                        f"[*] [Layer 1 HTTP->HTTPS] اختصار {skipped_http} رابط HTTP محول مسبقاً إلى HTTPS قبل تشغيل Kiterunner.",
                        flush=True,
                    )
                    targets_for_scan = deduped_http
        except Exception:
            pass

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
                    by_host[h] = u
                elif sch == curr_sch:
                    if (sch == "https" and port == 443 and curr_port != 443):
                        by_host[h] = u
                    elif (sch == "http" and port == 80 and curr_port != 80):
                        by_host[h] = u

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
        targets_for_scan = pruned_sorted[:10]

    # Write normalized input file for Kiterunner (using newline="\n" for Linux Docker compatibility)
    with open(kiterunner_input_file, "w", encoding="utf-8", newline="\n") as f:
        for inp in targets_for_scan:
            f.write(f"{inp}\n")

    print("[*] جاري استكشاف مسارات الـ APIs الحقيقية (Assetnote Kiterunner)...", flush=True)
    update_status(
        scan_id,
        stage="phase2_web_probing",
        tool="kiterunner",
        progress=60,
        log_message=f"بدء فحص مسارات الـ APIs عبر Kiterunner ضد {len(targets_for_scan)} عنوان ويب نشط...",
        tool_status={"kiterunner": "running"},
        stats_update={"api_endpoints_count": 0}
    )

    if is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    # Kiterunner CLI arguments inside Docker
    # Note: Default X-Forwarded-For header is eliminated in the pinned yemscan/kiterunner:v1.0.2-yemscan1 image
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
        "-q"
    ]

    from core.waf_evasion import WAFEvasionEngine
    evasion_cfg = WAFEvasionEngine.resolve_evasion_config(session_dir)
    kr_evasion_args = WAFEvasionEngine.build_kiterunner_args(evasion_cfg)
    if kr_evasion_args:
        args.extend(kr_evasion_args)

    # Calculate realistic timeout based on target count (min 300s, max 1200s)
    exec_timeout = max(300, min(1200, len(targets_for_scan) * 60))

    # Check execution context for isolated local lab network & WAF Bypass (never runs origin bypass in lab)
    from core.session import get_session_execution_context
    exec_ctx = get_session_execution_context(session_dir)
    eff_network_mode = exec_ctx.get("network_mode")

    origin_extra_hosts: Optional[Dict[str, str]] = None
    waf_info: Dict[str, Any] = {}
    origin_ip: Optional[str] = None
    if exec_ctx.get("authorization_mode") != "local_lab":
        from core.origin_recon import load_waf_bypass_info
        waf_info = load_waf_bypass_info(session_dir)
        if waf_info.get("waf_bypassed") and waf_info.get("verified_origins"):
            origin_ip = waf_info["verified_origins"][0]["origin_ip"]
            root_dom = waf_info.get("domain") or ""
            if root_dom and origin_ip:
                origin_extra_hosts = {
                    root_dom: origin_ip,
                    f"www.{root_dom}": origin_ip
                }
                print(f"[*] تفعيل تجاوز WAF في Kiterunner: توجيه {root_dom} مباشرة إلى الأصل ({origin_ip}).", flush=True)

    kr_docker_kwargs: Dict[str, Any] = {
        "image": KITERUNNER_DOCKER_IMAGE,
        "args": args,
        "volume_dir": session_dir,
        "timeout": exec_timeout,
        "scan_id": scan_id,
        "extra_hosts": origin_extra_hosts,
        "retries": 1,
    }
    if eff_network_mode is not None:
        kr_docker_kwargs["network_mode"] = eff_network_mode

    success, output = run_docker_tool(**kr_docker_kwargs)

    if is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    # Tool failure handling
    if not success:
        with open(kiterunner_stderr_file, "w", encoding="utf-8") as f:
            f.write(output or "Kiterunner execution failed.")
        with open(api_endpoints_json, "w", encoding="utf-8") as f:
            json.dump([], f, ensure_ascii=False, indent=2)
        with open(api_endpoints_file, "w", encoding="utf-8") as f:
            pass

        fail_metadata = {
            "tool": "kiterunner",
            "status": "failed",
            "input_count": len(valid_inputs),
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
            "upstream_version": KITERUNNER_UPSTREAM_VERSION,
            "upstream_commit": KITERUNNER_UPSTREAM_COMMIT,
            "build_variant": KITERUNNER_BUILD_VARIANT,
            "patches": KITERUNNER_PATCHES,
            "wordlist": os.path.basename(wordlist_param),
            "wordlist_sha256": used_wordlist_sha256
        }
        try:
            with open(kiterunner_metadata_file, "w", encoding="utf-8") as f:
                json.dump(fail_metadata, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_status(
            scan_id,
            progress=70,
            log_message="فشل تشغيل أداة Kiterunner أثناء فحص مسارات الـ APIs.",
            tool_status={"kiterunner": "failed"},
            stats_update={"api_endpoints_count": 0}
        )
        return False, []

    # Save untouched raw evidence
    raw_content = output or ""
    with open(kiterunner_raw_file, "w", encoding="utf-8") as f:
        f.write(raw_content)

    # Also touch kiterunner_stderr.log
    with open(kiterunner_stderr_file, "w", encoding="utf-8") as f:
        pass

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

            endpoint_record = {
                "url": norm_url,
                "origin": origin_str,
                "method": method,
                "path": clean_path,
                "status_code": sc_int,
                "content_length": content_length,
                "source": "kiterunner"
            }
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

    # Heuristic smart filtering to eliminate spurious root paths, cPanel defaults, and SPA wildcard / Anti-Bot challenge fallbacks
    filtered_endpoints, diagnostic_reason, filter_stats = filter_spurious_api_endpoints(valid_endpoints)

    # Layer 3 (Negative Canary Probe): inspect smaller (>=3) or remaining dense (>=300B) uniform clusters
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

    candidate_count = len(filtered_endpoints)

    # Prioritize primary entered target at top of output lists without fabricating new URLs
    stat = get_status(scan_id) or {}
    dom = stat.get("target_domain", "")
    filtered_endpoints = prioritize_dict_records(filtered_endpoints, dom, key="url")

    # Save discovered API endpoints
    with open(api_endpoints_json, "w", encoding="utf-8") as f:
        json.dump(filtered_endpoints, f, ensure_ascii=False, indent=2)

    with open(api_endpoints_file, "w", encoding="utf-8") as f:
        for ep in filtered_endpoints:
            f.write(f"{ep['url']}\n")

    # Save metadata
    metadata = {
        "tool": "kiterunner",
        "status": "completed",
        "input_count": len(valid_inputs),
        "raw_event_count": raw_event_count,
        "parsed_event_count": parsed_event_count,
        "invalid_event_count": invalid_event_count,
        "response_record_count": response_record_count,
        "valid_count": valid_count,
        "invalid_response_count": invalid_response_count,
        "duplicate_count": duplicate_count,
        "candidate_count": candidate_count,
        "diagnostic_reason": diagnostic_reason,
        "filter_stats": filter_stats,
        "unique_origin_count": unique_origin_count,
        "methods": methods_count,
        "status_code_counts": status_code_counts,
        "engine": "kiterunner",
        "waf_bypassed": bool(waf_info.get("waf_bypassed") and waf_info.get("verified_origins")),
        "origin_ip": origin_ip if waf_info.get("waf_bypassed") and waf_info.get("verified_origins") else None,
        "resolved_to_origin": bool(origin_extra_hosts),
        "upstream_version": KITERUNNER_UPSTREAM_VERSION,
        "upstream_commit": KITERUNNER_UPSTREAM_COMMIT,
        "build_variant": KITERUNNER_BUILD_VARIANT,
        "patches": KITERUNNER_PATCHES,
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
        print(f"{ep['method']} {ep['url']} [{ep['status_code']}]", flush=True)
    if filtered_endpoints:
        print("", flush=True)

    if candidate_count > 0:
        log_msg = f"اكتمل استكشاف مسارات الـ APIs: تم اكتشاف {candidate_count} مسار API مرشح ومتحقق منه بواسطة Kiterunner."
        tool_status = "success"
    else:
        if diagnostic_reason:
            log_msg = f"اكتمل استكشاف مسارات الـ APIs: 0 مسارات ({diagnostic_reason})"
        else:
            log_msg = "اكتمل استكشاف مسارات الـ APIs: لم يتم العثور على أي مسار API بواسطة Kiterunner (0 مسارات)."
        tool_status = "empty"

    update_status(
        scan_id,
        progress=70,
        log_message=log_msg,
        tool_status={"kiterunner": tool_status},
        stats_update={"api_endpoints_count": candidate_count}
    )

    return True, filtered_endpoints
