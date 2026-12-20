"""
Isolated Standalone HTTPX Web Probing Engine for YemenScan.

Executes HTTP/HTTPS service discovery and tech-stack fingerprinting independently
inside Docker without importing any sequential pipeline or Stage 0/2 modules
(`stage2_web_probing`, `origin_recon`, `waf_evasion`, `scope_classifier`,
`stage1_discovery`, `stage3_vulnerabilities`, `pipeline`,
`sequential_execution_planner`, or `execution_engine`).

Fixes the legacy standalone bug where writing URLs into a fake `ports.txt` caused
`normalize_host_port` to drop standard URLs without explicit ports
(e.g. `https://example.com` or `http://example.com/login`).
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from core.runner import run_docker_tool
from core.standalone_tools.common import (
    HTTPX_DOCKER_IMAGE,
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.target_prioritizer import prioritize_dict_records, prioritize_urls

logger = logging.getLogger("yemenscan.standalone.httpx")


def normalize_web_url(raw_url: str) -> Optional[str]:
    """
    Normalizes a web service URL:
    - Enforces http or https scheme
    - Lowercases hostname and strips trailing dots
    - Strips default ports (:80 for http, :443 for https)
    - Preserves custom ports, path (without trailing slash unless root), and query
    """
    if not raw_url or not isinstance(raw_url, str):
        return None
    raw = raw_url.strip()
    if not raw:
        return None
    try:
        parsed = urlsplit(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return None
        port = parsed.port
        if port is not None:
            if not (1 <= port <= 65535):
                return None
            if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
                port_str = ""
            else:
                port_str = f":{port}"
        else:
            port_str = ""

        # Re-bracket IPv6 hostnames if present
        host_formatted = f"[{host}]" if ":" in host else host

        path = parsed.path.rstrip("/") if parsed.path and parsed.path != "/" else parsed.path
        if path == "/":
            path = ""
        query = f"?{parsed.query}" if parsed.query else ""
        return f"{scheme}://{host_formatted}{port_str}{path}{query}"
    except Exception:
        return None


def normalize_httpx_targets(
    targets: List[str],
) -> Tuple[List[str], Set[Tuple[str, int]], Set[str], str]:
    """
    Normalizes mixed standalone HTTPX inputs (full URLs, host:port, bare hostnames/IPs)
    into direct probe targets written to `httpx_targets.txt` (no fake `ports.txt`).

    Returns:
        (probe_inputs, allowed_endpoints, allowed_hosts, primary_domain)
    """
    seen_inputs: Set[str] = set()
    probe_inputs: List[str] = []
    allowed_endpoints: Set[Tuple[str, int]] = set()
    allowed_hosts: Set[str] = set()
    primary_domain = ""

    def _add_probe(url_str: str, host: str, port: int) -> None:
        nonlocal primary_domain
        if not primary_domain:
            primary_domain = host
        allowed_hosts.add(host)
        allowed_endpoints.add((host, port))
        if url_str not in seen_inputs:
            seen_inputs.add(url_str)
            probe_inputs.append(url_str)

    for raw_item in (targets or []):
        if not raw_item or not isinstance(raw_item, str):
            continue
        item = raw_item.strip()
        if not item:
            continue

        # 1. Explicit full URL (http:// or https://) -> preserve scheme, port, path, query
        if "://" in item:
            norm_url = normalize_web_url(item)
            if not norm_url:
                continue
            parsed = urlsplit(norm_url)
            scheme = parsed.scheme.lower()
            host = (parsed.hostname or "").lower().rstrip(".")
            if not host:
                continue
            port = parsed.port or (443 if scheme == "https" else 80)
            _add_probe(norm_url, host, port)
            continue

        # 2. Non-scheme input: bare host, host/path, or host:port[/path]
        candidate_for_parse = item
        # Bracket raw IPv6 literals without brackets
        if item.count(":") >= 2 and not item.startswith("["):
            candidate_for_parse = f"[{item}]"

        try:
            parsed = urlsplit(f"http://{candidate_for_parse}")
            host = (parsed.hostname or "").lower().rstrip(".")
            port = parsed.port
        except ValueError:
            continue

        if not host:
            continue

        host_fmt = f"[{host}]" if ":" in host else host
        path = parsed.path.rstrip("/") if parsed.path and parsed.path != "/" else ""
        query = f"?{parsed.query}" if parsed.query else ""
        suffix = f"{path}{query}"

        if port is not None:
            if not (1 <= port <= 65535):
                continue
            if port == 80:
                _add_probe(f"http://{host_fmt}{suffix}", host, 80)
            elif port == 443:
                _add_probe(f"https://{host_fmt}{suffix}", host, 443)
            else:
                _add_probe(f"https://{host_fmt}:{port}{suffix}", host, port)
                _add_probe(f"http://{host_fmt}:{port}{suffix}", host, port)
        else:
            # Bare domain/IP (or host/path): explicitly probe both HTTPS and HTTP
            _add_probe(f"https://{host_fmt}{suffix}", host, 443)
            _add_probe(f"http://{host_fmt}{suffix}", host, 80)

    return probe_inputs, allowed_endpoints, allowed_hosts, primary_domain


def _extract_input_host(raw_input: Any) -> Optional[str]:
    """Extracts normalized hostname from an HTTPX JSONL `input` field."""
    if not raw_input:
        return None
    s = str(raw_input).strip()
    if not s:
        return None
    try:
        parsed = urlsplit(s if "://" in s else f"http://{s}")
        host = (parsed.hostname or "").lower().rstrip(".")
        return host or None
    except ValueError:
        return None


def parse_httpx_output(
    raw_lines: List[str],
    allowed_endpoints: Set[Tuple[str, int]],
    allowed_hosts: Set[str],
    primary_domain: str = "",
) -> Dict[str, Any]:
    """
    Parses raw HTTPX JSONL output lines into normalized `web_targets` and
    `active_urls`, filtering protocol mismatches and out-of-scope entries.
    """
    seen_urls: Set[str] = set()
    web_targets: List[Dict[str, Any]] = []
    active_urls: List[str] = []
    invalid_count = 0
    duplicate_count = 0
    protocol_mismatch_count = 0
    scheme_counts: Dict[str, int] = {"http": 0, "https": 0}
    status_code_counts: Dict[str, int] = {}
    unique_hosts: Set[str] = set()

    for raw_line in raw_lines:
        line = str(raw_line or "").strip()
        if not line:
            continue

        try:
            data = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            invalid_count += 1
            continue

        if not isinstance(data, dict):
            invalid_count += 1
            continue

        norm_url = normalize_web_url(data.get("url"))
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

        # Provenance guard: verify result belongs to a requested target host/endpoint
        if allowed_endpoints or allowed_hosts:
            if url_endpoint not in allowed_endpoints and host not in allowed_hosts:
                invalid_count += 1
                continue

        raw_input = data.get("input")
        if raw_input and allowed_hosts:
            inp_host = _extract_input_host(raw_input)
            if inp_host and inp_host not in allowed_hosts:
                invalid_count += 1
                continue

        status_code = data.get("status_code")
        title_lower = str(data.get("title") or "").strip().lower()

        # Filter plain HTTP sent to HTTPS port 400 noise
        if (
            scheme == "http"
            and status_code == 400
            and any(
                phrase in title_lower
                for phrase in (
                    "plain http request was sent to https port",
                    "sent to https port",
                )
            )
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

        favicon_val = data.get("favicon") or data.get("favicon_hash") or data.get("favicon_md5")
        if favicon_val is not None:
            favicon_val = str(favicon_val).strip()

        tech_list = data.get("tech") or data.get("technologies") or []
        if not isinstance(tech_list, list):
            tech_list = [str(tech_list)]

        active_urls.append(norm_url)
        web_targets.append({
            "url": norm_url,
            "input": str(raw_input) if raw_input else norm_url,
            "scheme": scheme,
            "host": host,
            "port": port,
            "status_code": status_code,
            "title": data.get("title") or "",
            "webserver": data.get("webserver") or "",
            "tech": tech_list,
            "technologies": tech_list,
            "content_length": data.get("content_length"),
            "location": data.get("location") or None,
            "cname": cname_list,
            "asn": asn_dict,
            "cdn": bool(data.get("cdn")),
            "cdn_name": str(data.get("cdn_name") or "").strip(),
            "favicon_hash": favicon_val,
            "favicon_url": data.get("favicon_url"),
            "tls": data.get("tls"),
            "method": data.get("method"),
            "final_url": data.get("final_url"),
            "chain_status_codes": data.get("chain_status_codes"),
            "source": "httpx",
        })

    if primary_domain:
        active_urls = prioritize_urls(active_urls, primary_domain)
        web_targets = prioritize_dict_records(web_targets, primary_domain, key="url")

    return {
        "active_urls": active_urls,
        "web_targets": web_targets,
        "raw_count": len(raw_lines),
        "valid_count": len(active_urls),
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "protocol_mismatch_count": protocol_mismatch_count,
        "unique_host_count": len(unique_hosts),
        "scheme_counts": scheme_counts,
        "status_code_counts": status_code_counts,
    }


def run_standalone_httpx(
    targets: List[str],
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Runs HTTPX independently against a list of URLs, host:port pairs, or hostnames
    inside Docker using a dedicated `httpx_targets.txt` file (no fake `ports.txt`).
    """
    run_id, work_dir = resolve_standalone_work_dir(
        "httpx",
        session_dir=session_dir,
        scan_id=scan_id,
    )

    update_standalone_status(
        scan_id,
        "httpx",
        status="running",
        progress=25,
        log_message="بدء فحص خدمات الويب والتقنيات المستقل (HTTPX)...",
        stats_update={"live_urls_count": 0},
    )

    targets_file = os.path.join(work_dir, "httpx_targets.txt")
    raw_file = os.path.join(work_dir, "httpx_raw.jsonl")
    active_urls_json = os.path.join(work_dir, "active_urls.json")
    active_urls_txt = os.path.join(work_dir, "active_urls.txt")
    meta_file = os.path.join(work_dir, "httpx_metadata.json")

    for stale in (targets_file, raw_file, active_urls_json, active_urls_txt, meta_file):
        if os.path.exists(stale):
            try:
                os.remove(stale)
            except Exception:
                pass

    probe_inputs, allowed_endpoints, allowed_hosts, primary_domain = normalize_httpx_targets(targets)

    if not probe_inputs:
        metadata = {
            "tool": "httpx",
            "mode": "standalone",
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
            "docker_image": HTTPX_DOCKER_IMAGE,
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as mf:
                json.dump(metadata, mf, ensure_ascii=False, indent=2)
            with open(active_urls_json, "w", encoding="utf-8"):
                pass
            with open(active_urls_txt, "w", encoding="utf-8"):
                pass
        except Exception:
            pass

        update_standalone_status(
            scan_id,
            "httpx",
            status="running",
            progress=85,
            log_message="اكتمل HTTPX المستقل: لم يتم تحديد أهداف صالحة للفحص (0 خدمات نشطة).",
            tool_status={"httpx": "empty"},
            stats_update={"live_urls_count": 0},
        )
        return {
            "tool": "httpx",
            "status": "success",
            "scan_id": run_id,
            "input_targets_count": 0,
            "total_active_urls": 0,
            "active_urls": [],
            "web_targets": [],
        }

    with open(targets_file, "w", encoding="utf-8", newline="\n") as tf:
        for inp in probe_inputs:
            tf.write(f"{inp}\n")

    calc_timeout = max(180, len(probe_inputs) * 5)

    args = [
        "-l", "/data/httpx_targets.txt",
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
        "-o", "/data/httpx_raw.jsonl",
    ]

    ok, output = run_docker_tool(
        image=HTTPX_DOCKER_IMAGE,
        args=args,
        volume_dir=work_dir,
        timeout=calc_timeout,
        scan_id=scan_id,
    )

    if not ok:
        err_msg = output.strip() if output else "HTTPX tool execution failed"
        logger.warning("[Standalone HTTPX] Execution failed: %s", err_msg)
        metadata = {
            "tool": "httpx",
            "mode": "standalone",
            "status": "failed",
            "input_count": len(probe_inputs),
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "protocol_mismatch_count": 0,
            "live_service_count": 0,
            "unique_host_count": 0,
            "scheme_counts": {"http": 0, "https": 0},
            "status_code_counts": {},
            "docker_image": HTTPX_DOCKER_IMAGE,
            "error": err_msg,
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as mf:
                json.dump(metadata, mf, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_standalone_status(
            scan_id,
            "httpx",
            progress=85,
            log_message=f"فشل فحص خدمات الويب المستقل (HTTPX): {err_msg}",
            tool_status={"httpx": "failed"},
            stats_update={"live_urls_count": 0},
        )
        return {
            "tool": "httpx",
            "status": "failed",
            "scan_id": run_id,
            "input_targets_count": len(probe_inputs),
            "total_active_urls": 0,
            "active_urls": [],
            "web_targets": [],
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

    parsed = parse_httpx_output(
        raw_lines=raw_lines,
        allowed_endpoints=allowed_endpoints,
        allowed_hosts=allowed_hosts,
        primary_domain=primary_domain,
    )
    active_urls: List[str] = parsed["active_urls"]
    web_targets: List[Dict[str, Any]] = parsed["web_targets"]
    valid_count: int = parsed["valid_count"]

    with open(active_urls_json, "w", encoding="utf-8", newline="\n") as jf:
        for wt in web_targets:
            jf.write(json.dumps(wt, ensure_ascii=False) + "\n")

    with open(active_urls_txt, "w", encoding="utf-8", newline="\n") as tf:
        for url in active_urls:
            tf.write(f"{url}\n")

    metadata = {
        "tool": "httpx",
        "mode": "standalone",
        "status": "completed",
        "input_count": len(probe_inputs),
        "raw_count": parsed["raw_count"],
        "valid_count": valid_count,
        "invalid_count": parsed["invalid_count"],
        "duplicate_count": parsed["duplicate_count"],
        "protocol_mismatch_count": parsed["protocol_mismatch_count"],
        "live_service_count": valid_count,
        "unique_host_count": parsed["unique_host_count"],
        "scheme_counts": parsed["scheme_counts"],
        "status_code_counts": parsed["status_code_counts"],
        "favicon_extracted_count": sum(1 for wt in web_targets if wt.get("favicon_hash")),
        "tls_grabbed_count": sum(1 for wt in web_targets if wt.get("tls")),
        "docker_image": HTTPX_DOCKER_IMAGE,
    }
    try:
        with open(meta_file, "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
    except Exception:
        pass

    if valid_count > 0:
        log_msg = f"اكتمل HTTPX المستقل: تم اكتشاف {valid_count} خدمة ويب نشطة."
        tool_res = "success"
    else:
        log_msg = "اكتمل HTTPX المستقل: لم يتم العثور على خدمات ويب نشطة (0 عناوين)."
        tool_res = "empty"

    update_standalone_status(
        scan_id,
        "httpx",
        status="running",
        progress=85,
        log_message=log_msg,
        tool_status={"httpx": tool_res},
        stats_update={"live_urls_count": valid_count},
    )

    return {
        "tool": "httpx",
        "status": "success",
        "scan_id": run_id,
        "input_targets_count": len(probe_inputs),
        "total_active_urls": valid_count,
        "active_urls": active_urls,
        "web_targets": web_targets,
    }
