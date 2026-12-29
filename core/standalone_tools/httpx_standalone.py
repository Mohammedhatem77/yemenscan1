"""
Isolated Standalone HTTPX Web Probing Engine for YemenScan.

Executes HTTP/HTTPS service discovery, tech-stack fingerprinting, HTTP security
headers auditing, and TLS certificate inspection independently inside Docker
without importing any sequential pipeline or Stage 0/2 modules
(`stage2_web_probing`, `origin_recon`, `waf_evasion`, `scope_classifier`,
`stage1_discovery`, `stage3_vulnerabilities`, `pipeline`,
`sequential_execution_planner`, or `execution_engine`).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from core.runner import ScanCancelledException, is_scan_cancelled, run_docker_tool
from core.standalone_tools.common import (
    HTTPX_DOCKER_IMAGE,
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.target_prioritizer import prioritize_dict_records, prioritize_urls
from core.target_validator import is_authorized_local_target, is_safe_ip_address

logger = logging.getLogger("yemenscan.standalone.httpx")

MAX_STANDALONE_HTTPX_TARGETS = 100

# Core OWASP HTTP Security Headers evaluated from HTTPX `-irh` response headers
_SECURITY_HEADERS_SPEC: Tuple[Tuple[str, str, bool], ...] = (
    # (normalized_header_key, display_name, https_only)
    ("strict-transport-security", "HSTS", True),
    ("content-security-policy", "CSP", False),
    ("x-frame-options", "X-Frame-Options", False),
    ("x-content-type-options", "X-Content-Type-Options", False),
    ("referrer-policy", "Referrer-Policy", False),
    ("permissions-policy", "Permissions-Policy", False),
)

_HTTP_TO_HTTPS_400_PHRASES: Tuple[str, ...] = (
    "plain http request was sent to https port",
    "sent to https port",
    "speaking plain http to an ssl-enabled server port",
    "plain http to an ssl-enabled",
)


def _is_ip_literal(value: Any) -> bool:
    if not value or not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value.strip().strip("[]"))
        return True
    except ValueError:
        return False


def _resolve_local_nameserver() -> str:
    """Resolves the container DNS nameserver for authorized local Docker targets."""
    local_ns = "127.0.0.11"
    try:
        if os.path.exists("/etc/resolv.conf"):
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as rf:
                for line in rf:
                    parts = line.strip().split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        return parts[1]
    except Exception:
        pass
    return local_ns


def analyze_security_headers(raw_headers: Any, scheme: str = "https") -> Dict[str, Any]:
    """
    Evaluates OWASP HTTP security headers returned by HTTPX (`-irh`).
    Normalizes both hyphenated (`strict-transport-security`) and underscored
    (`strict_transport_security`) JSON header keys emitted by ProjectDiscovery httpx.
    """
    if not isinstance(raw_headers, dict) or not raw_headers:
        return {
            "evaluated": False,
            "present": [],
            "missing": [],
            "score": None,
            "grade": None,
            "missing_count": 0,
            "powered_by": "",
        }

    norm_map: Dict[str, str] = {}
    for k, v in raw_headers.items():
        key = str(k or "").strip().lower().replace("_", "-")
        if not key:
            continue
        if isinstance(v, list):
            val = ", ".join(str(x).strip() for x in v if str(x).strip())
        else:
            val = str(v or "").strip()
        if val:
            norm_map[key] = val

    if not norm_map:
        return {
            "evaluated": False,
            "present": [],
            "missing": [],
            "score": None,
            "grade": None,
            "missing_count": 0,
            "powered_by": "",
        }

    is_https = str(scheme or "").lower() == "https"
    present: List[str] = []
    missing: List[str] = []
    applicable_total = 0

    for key, label, https_only in _SECURITY_HEADERS_SPEC:
        if https_only and not is_https:
            continue
        applicable_total += 1
        if key in norm_map:
            present.append(label)
        else:
            missing.append(label)

    score = int(round((len(present) / applicable_total) * 100)) if applicable_total else 0
    if score >= 85:
        grade = "A"
    elif score >= 65:
        grade = "B"
    elif score >= 45:
        grade = "C"
    elif score >= 25:
        grade = "D"
    else:
        grade = "F"

    powered_by = norm_map.get("x-powered-by", "")
    return {
        "evaluated": True,
        "present": present,
        "missing": missing,
        "score": score,
        "grade": grade,
        "missing_count": len(missing),
        "powered_by": powered_by,
    }


def summarize_tls_info(tls_raw: Any) -> Optional[Dict[str, Any]]:
    """Extracts a compact, security-relevant summary from HTTPX `-tls-grab` output."""
    if not isinstance(tls_raw, dict) or not tls_raw:
        return None

    tls_version = str(tls_raw.get("tls_version") or tls_raw.get("version") or "").strip()
    cipher = str(tls_raw.get("cipher") or "").strip()
    subject_cn = str(tls_raw.get("subject_cn") or "").strip()
    issuer_org_raw = tls_raw.get("issuer_org")
    if isinstance(issuer_org_raw, list):
        issuer_org = ", ".join(str(x).strip() for x in issuer_org_raw if str(x).strip())
    else:
        issuer_org = str(issuer_org_raw or "").strip()
    not_after = str(tls_raw.get("not_after") or "").strip()
    expired = bool(tls_raw.get("expired", False))
    self_signed = bool(tls_raw.get("self_signed", False))
    mismatched = bool(tls_raw.get("mismatched", False))
    wildcard_cert = bool(tls_raw.get("wildcard_certificate", False))

    warnings: List[str] = []
    if expired:
        warnings.append("شهادة منتهية الصلاحية")
    if self_signed:
        warnings.append("شهادة ذاتية التوقيع")
    if mismatched:
        warnings.append("عدم تطابق اسم النطاق")
    if tls_version.lower() in ("tls10", "tls1.0", "tls11", "tls1.1", "ssl30", "ssl3.0"):
        warnings.append(f"بروتوكول TLS قديم ({tls_version})")

    return {
        "tls_version": tls_version,
        "cipher": cipher,
        "subject_cn": subject_cn,
        "issuer_org": issuer_org,
        "not_after": not_after,
        "expired": expired,
        "self_signed": self_signed,
        "mismatched": mismatched,
        "wildcard_certificate": wildcard_cert,
        "warnings": warnings,
        "has_warning": bool(warnings),
    }


def compact_tls_info(tls_raw: Any) -> Optional[Dict[str, Any]]:
    """
    Returns a compact, bounded TLS dictionary (capped to 5 SANs) to avoid
    multi-megabyte payload bloat from shared CDN certificates.
    """
    if not isinstance(tls_raw, dict) or not tls_raw:
        return None
    summary = summarize_tls_info(tls_raw) or {}
    raw_sans = tls_raw.get("subject_an")
    san_list: List[str] = []
    san_count = 0
    if isinstance(raw_sans, list):
        clean_sans = [str(s).strip() for s in raw_sans if str(s).strip()]
        san_count = len(clean_sans)
        san_list = clean_sans[:5]
    return {
        "tls_version": summary.get("tls_version", ""),
        "cipher": summary.get("cipher", ""),
        "subject_cn": summary.get("subject_cn", ""),
        "issuer_org": summary.get("issuer_org", ""),
        "not_after": summary.get("not_after", ""),
        "expired": bool(summary.get("expired", False)),
        "self_signed": bool(summary.get("self_signed", False)),
        "mismatched": bool(summary.get("mismatched", False)),
        "wildcard_certificate": bool(summary.get("wildcard_certificate", False)),
        "san_count": san_count,
        "subject_an": san_list,
    }


def _sanitize_redirect_location(raw_location: Any) -> Optional[str]:
    """
    Allows only safe HTTP/HTTPS redirect URLs or relative paths (`/path`),
    rejecting non-web schemes (`javascript:`, `file://`, `data:`, etc.).
    """
    if not raw_location or not isinstance(raw_location, str):
        return None
    loc = raw_location.strip()
    if not loc or any(ch in loc for ch in ("\r", "\n", "\x00")):
        return None
    if loc.startswith("/") and not loc.startswith("//"):
        return loc[:1024]
    norm = normalize_web_url(loc)
    return norm[:1024] if norm else None


def _extract_host_ip(data: Dict[str, Any]) -> str:
    """Extracts resolved IP address from ProjectDiscovery HTTPX JSONL across versions."""
    for key in ("host_ip", "ip"):
        val = data.get(key)
        if _is_ip_literal(val):
            return str(val).strip().strip("[]")
    for list_key in ("a", "aaaa"):
        arr = data.get(list_key)
        if isinstance(arr, list):
            for entry in arr:
                if _is_ip_literal(entry):
                    return str(entry).strip().strip("[]")
    # ProjectDiscovery httpx also places the resolved IP in `host` when probing URLs
    host_field = data.get("host")
    if _is_ip_literal(host_field):
        return str(host_field).strip().strip("[]")
    return ""


def _collect_all_response_ips(data: Dict[str, Any], url_host: str) -> List[str]:
    """Collects every IP address referenced in an HTTPX JSONL record for SSRF/Rebinding verification."""
    ips: List[str] = []
    primary_ip = _extract_host_ip(data)
    if primary_ip:
        ips.append(primary_ip)
    for list_key in ("a", "aaaa"):
        arr = data.get(list_key)
        if isinstance(arr, list):
            for entry in arr:
                if _is_ip_literal(entry):
                    ip_clean = str(entry).strip().strip("[]")
                    if ip_clean not in ips:
                        ips.append(ip_clean)
    if _is_ip_literal(url_host):
        ip_clean = url_host.strip().strip("[]")
        if ip_clean not in ips:
            ips.append(ip_clean)
    return ips


def normalize_web_url(raw_url: str) -> Optional[str]:
    """
    Normalizes a web service URL:
    - Enforces http or https scheme
    - Rejects embedded userinfo (@), whitespace, or control chars
    - Lowercases hostname and strips trailing dots
    - Strips default ports (:80 for http, :443 for https)
    - Preserves custom ports, path (without trailing slash unless root), and query
    """
    if not raw_url or not isinstance(raw_url, str):
        return None
    raw = raw_url.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    try:
        parsed = urlsplit(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None
        if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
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
    *,
    max_targets: int = MAX_STANDALONE_HTTPX_TARGETS,
) -> Tuple[List[str], Set[Tuple[str, int]], Set[str], str]:
    """
    Normalizes mixed standalone HTTPX inputs (full URLs, host:port, bare hostnames/IPs,
    including IPv6 with optional paths) into direct probe targets written to
    `httpx_targets.txt` (no fake `ports.txt`).

    Returns:
        (probe_inputs, allowed_endpoints, allowed_hosts, primary_domain)
    """
    seen_inputs: Set[str] = set()
    probe_inputs: List[str] = []
    allowed_endpoints: Set[Tuple[str, int]] = set()
    allowed_hosts: Set[str] = set()
    primary_domain = ""
    accepted_raw_items = 0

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
        if not item or item.startswith("-") or any(ch.isspace() for ch in item):
            continue
        if accepted_raw_items >= max_targets:
            break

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
            accepted_raw_items += 1
            continue

        # 2. Non-scheme input: bare host, host/path, host:port[/path], or IPv6[/path]
        authority_part, *rest_parts = re.split(r"(?=[/?#])", item, maxsplit=1)
        if "@" in authority_part:
            continue
        suffix_raw = rest_parts[0] if rest_parts else ""
        # Bracket raw IPv6 literals cleanly without swallowing /path or ?query
        if authority_part.count(":") >= 2 and not authority_part.startswith("["):
            candidate_for_parse = f"[{authority_part}]{suffix_raw}"
        else:
            candidate_for_parse = item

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
        accepted_raw_items += 1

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
    *,
    allow_private_ips: bool = False,
) -> Dict[str, Any]:
    """
    Parses raw HTTPX JSONL output lines into normalized, enriched `web_targets`
    and `active_urls`, filtering protocol mismatches, out-of-scope entries, and
    unsafe/private IP rebinding responses.
    """
    seen_urls: Set[str] = set()
    web_targets: List[Dict[str, Any]] = []
    active_urls: List[str] = []
    invalid_count = 0
    duplicate_count = 0
    protocol_mismatch_count = 0
    filtered_unsafe_ips = 0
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

        # Defense-in-depth DNS Rebinding / private network output guard
        response_ips = _collect_all_response_ips(data, host)
        if not allow_private_ips and response_ips:
            if any(not is_safe_ip_address(ip_s, allow_private=False) for ip_s in response_ips):
                filtered_unsafe_ips += 1
                continue

        status_code = data.get("status_code")
        title_lower = str(data.get("title") or "").strip().lower()

        # Filter plain HTTP sent to HTTPS port 400 noise (Nginx, Apache, Cloudflare, standard TLS ports)
        if scheme == "http" and status_code == 400 and (
            any(phrase in title_lower for phrase in _HTTP_TO_HTTPS_400_PHRASES)
            or port in (443, 8443)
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
        else:
            tech_list = [str(t).strip() for t in tech_list if str(t).strip()]

        host_ip = _extract_host_ip(data)
        raw_final_url = data.get("final_url")
        norm_final_url = normalize_web_url(raw_final_url) if isinstance(raw_final_url, str) and raw_final_url.strip() else None
        clean_location = _sanitize_redirect_location(data.get("location"))
        chain_codes = data.get("chain_status_codes") if isinstance(data.get("chain_status_codes"), list) else None
        is_redirect_response = bool(isinstance(status_code, int) and 300 <= status_code < 400)
        has_redirect = bool(
            (norm_final_url and norm_final_url != norm_url)
            or clean_location
            or (chain_codes and len(chain_codes) > 1)
            or is_redirect_response
        )
        redirect_url = norm_final_url if (norm_final_url and norm_final_url != norm_url) else clean_location

        # Evaluate security headers using effective final scheme (e.g. HTTP -> HTTPS upgrade)
        effective_scheme = "https" if (norm_final_url or "").startswith("https://") else scheme
        raw_headers = data.get("header") or data.get("headers") or {}
        sec_headers = analyze_security_headers(raw_headers, scheme=effective_scheme)
        sec_headers["is_redirect_response"] = is_redirect_response

        tls_raw = data.get("tls")
        tls_summary = summarize_tls_info(tls_raw)
        tls_compact = compact_tls_info(tls_raw)

        active_urls.append(norm_url)
        web_targets.append({
            "url": norm_url,
            "input": str(raw_input) if raw_input else norm_url,
            "scheme": scheme,
            "host": host,
            "host_ip": host_ip,
            "port": port,
            "status_code": status_code,
            "title": data.get("title") or "",
            "webserver": data.get("webserver") or "",
            "tech": tech_list,
            "technologies": tech_list,
            "content_length": data.get("content_length"),
            "location": clean_location,
            "is_redirect_response": is_redirect_response,
            "has_redirect": has_redirect,
            "redirect_url": redirect_url,
            "cname": cname_list,
            "asn": asn_dict,
            "cdn": bool(data.get("cdn")),
            "cdn_name": str(data.get("cdn_name") or "").strip(),
            "favicon_hash": favicon_val,
            "favicon_url": data.get("favicon_url"),
            "tls": tls_compact,
            "tls_summary": tls_summary,
            "security_headers": sec_headers,
            "method": data.get("method"),
            "final_url": norm_final_url,
            "chain_status_codes": chain_codes,
            "source": "httpx",
        })

    if primary_domain:
        active_urls = prioritize_urls(active_urls, primary_domain)
        web_targets = prioritize_dict_records(web_targets, primary_domain, key="url")

    cdn_detected_count = sum(1 for wt in web_targets if wt.get("cdn") or wt.get("cdn_name"))
    missing_security_headers_count = sum(
        1
        for wt in web_targets
        if isinstance(wt.get("security_headers"), dict)
        and wt["security_headers"].get("evaluated")
        and int(wt["security_headers"].get("missing_count") or 0) > 0
    )

    return {
        "active_urls": active_urls,
        "web_targets": web_targets,
        "raw_count": len(raw_lines),
        "valid_count": len(active_urls),
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "protocol_mismatch_count": protocol_mismatch_count,
        "filtered_unsafe_ips": filtered_unsafe_ips,
        "unique_host_count": len(unique_hosts),
        "scheme_counts": scheme_counts,
        "status_code_counts": status_code_counts,
        "cdn_detected_count": cdn_detected_count,
        "missing_security_headers_count": missing_security_headers_count,
    }


def _build_httpx_summary(
    input_count: int,
    valid_count: int,
    scheme_counts: Dict[str, int],
    cdn_detected_count: int,
    missing_security_headers_count: int,
    protocol_mismatch_count: int,
    filtered_unsafe_ips: int,
) -> Tuple[str, str]:
    """Builds machine-readable diagnosis_status and clear Arabic audit summary."""
    if valid_count > 0:
        https_n = int(scheme_counts.get("https", 0))
        http_n = int(scheme_counts.get("http", 0))
        sec_note = (
            f" ({missing_security_headers_count} خدمة بها ترويسات أمان ناقصة)"
            if missing_security_headers_count > 0
            else ""
        )
        cdn_note = f" • خلف CDN/WAF: {cdn_detected_count}" if cdn_detected_count > 0 else ""
        return (
            "live_services_found",
            f"اكتمل فحص HTTPX لـ {input_count} هدفاً: تم كشف {valid_count} خدمة ويب نشطة "
            f"(HTTPS: {https_n} | HTTP: {http_n}){sec_note}{cdn_note}.",
        )
    if filtered_unsafe_ips > 0:
        return (
            "blocked_private_ip",
            f"تم استبعاد {filtered_unsafe_ips} استجابة تشير إلى عناوين شبكة خاصة/محلية أثناء الفحص (حماية DNS Rebinding / SSRF).",
        )
    mismatch_part = (
        f" وتم استبعاد {protocol_mismatch_count} استجابة خاطئة لبروتوكول HTTP على منفذ HTTPS"
        if protocol_mismatch_count > 0
        else ""
    )
    return (
        "no_live_services",
        f"اكتمل فحص HTTPX بنجاح لـ {input_count} هدفاً ولم تستجب أي خدمة ويب نشطة (0 خدمات){mismatch_part} — "
        f"قد تكون الأهداف متوقفة، أو لا تشغّل خادم ويب على المنافذ المفحوصة، أو تحجب الاتصال بجدار حماية.",
    )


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

    if scan_id and is_scan_cancelled(scan_id):
        logger.info("[Standalone HTTPX] Scan %s cancelled before start.", scan_id)
        update_standalone_status(
            scan_id,
            "httpx",
            status="stopped",
            progress=100,
            is_completed=True,
            tool_status={"httpx": "stopped"},
            log_message="تم إيقاف فحص خدمات الويب المستقل (HTTPX) قبل التنفيذ بناءً على طلب المستخدم.",
        )
        return {
            "tool": "httpx",
            "status": "stopped",
            "scan_id": run_id,
            "input_targets_count": 0,
            "total_active_urls": 0,
            "active_urls": [],
            "web_targets": [],
            "diagnosis_status": "stopped",
            "summary": "تم إيقاف فحص HTTPX بناءً على طلب المستخدم.",
        }

    update_standalone_status(
        scan_id,
        "httpx",
        status="running",
        progress=25,
        tool_status={"httpx": "running"},
        log_message="بدء فحص خدمات الويب وترويسات الأمان والتقنيات المستقل (HTTPX)...",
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
            "filtered_unsafe_ips": 0,
            "live_service_count": 0,
            "unique_host_count": 0,
            "scheme_counts": {"http": 0, "https": 0},
            "status_code_counts": {},
            "cdn_detected_count": 0,
            "missing_security_headers_count": 0,
            "diagnosis_status": "no_valid_targets",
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
            "primary_domain": "",
            "input_targets_count": 0,
            "total_active_urls": 0,
            "unique_host_count": 0,
            "scheme_counts": {"http": 0, "https": 0},
            "status_code_counts": {},
            "raw_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "protocol_mismatch_count": 0,
            "filtered_unsafe_ips": 0,
            "cdn_detected_count": 0,
            "missing_security_headers_count": 0,
            "diagnosis_status": "no_valid_targets",
            "summary": "لم يتم تحديد أهداف ويب صالحة للفحص عبر HTTPX.",
            "active_urls": [],
            "web_targets": [],
        }

    with open(targets_file, "w", encoding="utf-8", newline="\n") as tf:
        for inp in probe_inputs:
            tf.write(f"{inp}\n")

    calc_timeout = min(600, max(180, len(probe_inputs) * 8))
    any_local_target = any(is_authorized_local_target(h) for h in allowed_hosts)

    args = [
        "-l", "/data/httpx_targets.txt",
        "-silent",
        "-title",
        "-tech-detect",
        "-status-code",
        "-content-length",
        "-web-server",
        "-ip",
        "-irh",
        "-location",
        "-cname",
        "-asn",
        "-cdn",
        "-duc",
        "-favicon",
        "-tls-grab",
        "-method",
        "-fhr",
        "-rl", "50",
        "-timeout", "10",
        "-retries", "2",
        "-nf",
        "-nfs",
        "-json",
        "-o", "/data/httpx_raw.jsonl",
    ]

    if not any_local_target:
        args.extend(["-e", "private-ips"])
    else:
        args.extend(["-r", _resolve_local_nameserver()])

    cancelled_mid_run = False
    try:
        ok, output = run_docker_tool(
            image=HTTPX_DOCKER_IMAGE,
            args=args,
            volume_dir=work_dir,
            timeout=calc_timeout,
            scan_id=scan_id,
        )
    except ScanCancelledException:
        cancelled_mid_run = True
        ok, output = False, ""

    if cancelled_mid_run or (scan_id and is_scan_cancelled(scan_id)):
        logger.info("[Standalone HTTPX] Scan %s cancelled during execution.", scan_id)
        update_standalone_status(
            scan_id,
            "httpx",
            status="stopped",
            progress=100,
            is_completed=True,
            tool_status={"httpx": "stopped"},
            log_message="تم إيقاف فحص خدمات الويب المستقل (HTTPX) أثناء التنفيذ.",
        )
        return {
            "tool": "httpx",
            "status": "stopped",
            "scan_id": run_id,
            "primary_domain": primary_domain,
            "input_targets_count": len(probe_inputs),
            "total_active_urls": 0,
            "active_urls": [],
            "web_targets": [],
            "diagnosis_status": "stopped",
            "summary": "تم إيقاف فحص HTTPX أثناء التنفيذ.",
        }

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
            "filtered_unsafe_ips": 0,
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
            status="failed",
            progress=85,
            has_error=True,
            error=err_msg,
            log_message=f"فشل فحص خدمات الويب المستقل (HTTPX): {err_msg}",
            tool_status={"httpx": "failed"},
            stats_update={"live_urls_count": 0},
        )
        return {
            "tool": "httpx",
            "status": "failed",
            "scan_id": run_id,
            "primary_domain": primary_domain,
            "input_targets_count": len(probe_inputs),
            "total_active_urls": 0,
            "active_urls": [],
            "web_targets": [],
            "diagnosis_status": "failed",
            "summary": f"فشل تنفيذ فحص HTTPX: {err_msg}",
            "error": err_msg,
            "error_message": err_msg,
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
        allow_private_ips=any_local_target,
    )
    active_urls: List[str] = parsed["active_urls"]
    web_targets: List[Dict[str, Any]] = parsed["web_targets"]
    valid_count: int = parsed["valid_count"]

    diagnosis_status, summary_text = _build_httpx_summary(
        input_count=len(probe_inputs),
        valid_count=valid_count,
        scheme_counts=parsed["scheme_counts"],
        cdn_detected_count=parsed["cdn_detected_count"],
        missing_security_headers_count=parsed["missing_security_headers_count"],
        protocol_mismatch_count=parsed["protocol_mismatch_count"],
        filtered_unsafe_ips=parsed["filtered_unsafe_ips"],
    )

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
        "primary_domain": primary_domain,
        "input_count": len(probe_inputs),
        "raw_count": parsed["raw_count"],
        "valid_count": valid_count,
        "invalid_count": parsed["invalid_count"],
        "duplicate_count": parsed["duplicate_count"],
        "protocol_mismatch_count": parsed["protocol_mismatch_count"],
        "filtered_unsafe_ips": parsed["filtered_unsafe_ips"],
        "live_service_count": valid_count,
        "unique_host_count": parsed["unique_host_count"],
        "scheme_counts": parsed["scheme_counts"],
        "status_code_counts": parsed["status_code_counts"],
        "cdn_detected_count": parsed["cdn_detected_count"],
        "missing_security_headers_count": parsed["missing_security_headers_count"],
        "favicon_extracted_count": sum(1 for wt in web_targets if wt.get("favicon_hash")),
        "tls_grabbed_count": sum(1 for wt in web_targets if wt.get("tls")),
        "diagnosis_status": diagnosis_status,
        "docker_image": HTTPX_DOCKER_IMAGE,
    }
    try:
        with open(meta_file, "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
    except Exception:
        pass

    if valid_count > 0:
        log_msg = (
            f"اكتمل HTTPX المستقل: تم اكتشاف {valid_count} خدمة ويب نشطة "
            f"(HTTPS: {parsed['scheme_counts'].get('https', 0)}, HTTP: {parsed['scheme_counts'].get('http', 0)})."
        )
        tool_res = "success"
    else:
        log_msg = summary_text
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
        "primary_domain": primary_domain,
        "input_targets_count": len(probe_inputs),
        "total_active_urls": valid_count,
        "unique_host_count": parsed["unique_host_count"],
        "scheme_counts": parsed["scheme_counts"],
        "status_code_counts": parsed["status_code_counts"],
        "raw_count": parsed["raw_count"],
        "invalid_count": parsed["invalid_count"],
        "duplicate_count": parsed["duplicate_count"],
        "protocol_mismatch_count": parsed["protocol_mismatch_count"],
        "filtered_unsafe_ips": parsed["filtered_unsafe_ips"],
        "cdn_detected_count": parsed["cdn_detected_count"],
        "missing_security_headers_count": parsed["missing_security_headers_count"],
        "diagnosis_status": diagnosis_status,
        "summary": summary_text,
        "active_urls": active_urls,
        "web_targets": web_targets,
    }
