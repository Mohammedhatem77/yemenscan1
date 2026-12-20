"""
Isolated Standalone Origin IP Reconnaissance & WAF Bypass Engine for YemenScan.

Performs standalone CDN/WAF detection, candidate origin IP discovery, and
active Host-header origin verification asynchronously inside Celery without
importing `core.origin_recon`, `core.scope_classifier`, `stage1_discovery`,
`stage2_web_probing`, `stage3_vulnerabilities`, `pipeline`,
`sequential_execution_planner`, or `execution_engine`.

Security:
- Enforces `is_safe_host_or_ip` on the target domain before any outbound HTTP request.
- Enforces `is_safe_ip_address` on every candidate IP before active verification
  (strict SSRF / loopback / RFC 1918 / cloud metadata protection).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import requests

from core.runner import ScanCancelledException, is_scan_cancelled
from core.standalone_tools.common import (
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.target_validator import is_safe_host_or_ip, is_safe_ip_address

logger = logging.getLogger("yemenscan.standalone.origin")

# Known CDN / WAF CIDR blocks
KNOWN_CDN_NETWORKS: Dict[str, List[str]] = {
    "Cloudflare": [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    ],
    "CloudFront / AWS": [
        "13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "13.249.0.0/16",
        "18.64.0.0/14", "52.84.0.0/15", "54.192.0.0/16", "54.230.0.0/16",
        "54.239.128.0/18", "54.239.192.0/19", "54.240.128.0/18", "65.8.0.0/16",
        "65.9.0.0/17", "70.132.0.0/18", "99.84.0.0/16", "99.86.0.0/16",
        "143.204.0.0/16", "204.246.164.0/22", "205.251.192.0/19",
    ],
    "Fastly": [
        "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
        "103.245.224.0/24", "104.156.80.0/20", "146.75.0.0/16", "151.101.0.0/16",
        "157.52.64.0/18", "167.82.0.0/17", "167.82.128.0/20", "185.31.16.0/22",
        "199.27.72.0/21", "199.232.0.0/16",
    ],
    "Akamai": [
        "23.32.0.0/11", "23.64.0.0/14", "23.192.0.0/11", "104.64.0.0/10",
        "184.24.0.0/13", "184.84.0.0/14", "96.6.0.0/15",
    ],
    "Imperva / Incapsula": [
        "199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21", "103.28.248.0/22",
        "45.64.64.0/22", "185.11.124.0/22", "192.230.64.0/18",
    ],
}

_PARSED_NETWORKS: List[Tuple[str, ipaddress.IPv4Network]] = []
for _provider, _cidrs in KNOWN_CDN_NETWORKS.items():
    for _cidr in _cidrs:
        try:
            _PARSED_NETWORKS.append((_provider, ipaddress.IPv4Network(_cidr)))
        except Exception:
            pass

COMMON_DIRECT_SUBDOMAINS: Tuple[str, ...] = (
    "direct", "origin", "direct-connect", "mail", "smtp", "imap",
    "webmail", "cpanel", "vpn", "remote", "ftp", "dev", "stage",
    "staging", "admin", "backend", "api-origin", "corp", "internal",
)

# Self-contained third-party SaaS / cloud PTR & CNAME exclusion patterns
_THIRD_PARTY_SAAS_PATTERNS: Tuple[re.Pattern, ...] = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"\.googlehosted\.com$",
        r"\.ghs\.google\.com$",
        r"\.ghs\.googlehosted\.com$",
        r"\.google\.com$",
        r"\.1e100\.net$",
        r"\.office365\.com$",
        r"\.outlook\.com$",
        r"\.sharepoint\.com$",
        r"\.microsoftonline\.com$",
        r"\.lync\.com$",
        r"\.moodlecloud\.com$",
        r"\.moodle\.com$",
        r"\.instructure\.com$",
        r"\.blackboard\.com$",
        r"\.zendesk\.com$",
        r"\.freshdesk\.com$",
        r"\.force\.com$",
        r"\.salesforce\.com$",
        r"\.atlassian\.net$",
        r"\.statuspage\.io$",
        r"\.myshopify\.com$",
        r"\.shopify\.com$",
    )
)


def _clean_domain(domain: str) -> str:
    clean = str(domain or "").strip().lower()
    if "://" in clean:
        clean = urlparse(clean).netloc or clean.split("://", 1)[1]
    clean = clean.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    return clean


def _is_domain_matching_root(host: str, root_domain: str) -> bool:
    h = _clean_domain(host)
    r = _clean_domain(root_domain)
    if not h or not r:
        return False
    return h == r or h.endswith("." + r)


def is_ip_in_cdn(ip_str: str) -> Tuple[bool, Optional[str]]:
    """Checks whether an IPv4 address belongs to a known CDN / WAF network."""
    try:
        ip = ipaddress.IPv4Address(str(ip_str).strip())
        for provider, net in _PARSED_NETWORKS:
            if ip in net:
                return True, provider
    except Exception:
        pass
    return False, None


def resolve_domain_ips(domain: str) -> List[str]:
    """Resolves DNS A records for a domain."""
    ips: List[str] = []
    try:
        for info in socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def _is_candidate_subdomain_in_scope(sub_fqdn: str, root_domain: str) -> bool:
    """Rejects subdomains aliasing via DNS to external third-party SaaS providers."""
    clean_root = _clean_domain(root_domain)
    try:
        hostname, aliases, _ = socket.gethostbyname_ex(sub_fqdn)
        for cand in [hostname] + list(aliases):
            c = _clean_domain(cand)
            if c and not _is_domain_matching_root(c, clean_root):
                return False
    except Exception:
        pass
    return True


def _is_ip_associated_with_cloud_saas(ip_str: str) -> bool:
    """Checks reverse DNS (PTR) to skip external SaaS / shared cloud endpoints."""
    try:
        host, _, _ = socket.gethostbyaddr(str(ip_str).strip())
        h_clean = _clean_domain(host)
        if any(pat.search(h_clean) for pat in _THIRD_PARTY_SAAS_PATTERNS):
            return True
    except Exception:
        pass
    return False


def detect_waf_presence(domain: str) -> Dict[str, Any]:
    """
    Identifies whether a domain is fronted by a CDN/WAF using DNS CIDR matching
    and SSRF-checked HTTP response headers.
    """
    clean_dom = _clean_domain(domain)
    is_safe, reason = is_safe_host_or_ip(clean_dom)
    if not is_safe:
        raise ValueError(f"هدف Origin Recon غير مسموح به أمنياً: {reason}")

    domain_ips = resolve_domain_ips(clean_dom)
    is_waf = False
    provider_name: Optional[str] = None

    for ip in domain_ips:
        in_cdn, prov = is_ip_in_cdn(ip)
        if in_cdn:
            is_waf = True
            provider_name = prov
            break

    detected_headers: Dict[str, str] = {}
    if not is_waf:
        for proto in ("https://", "http://"):
            try:
                resp = requests.get(
                    f"{proto}{clean_dom}",
                    timeout=5,
                    headers={"User-Agent": "YemenScan-ASM/2.0"},
                    allow_redirects=True,
                    verify=False,
                )
                srv = resp.headers.get("server", "").lower()
                if "cloudflare" in srv or "cf-ray" in resp.headers:
                    is_waf = True
                    provider_name = "Cloudflare"
                elif "akamai" in srv or "x-akamai" in resp.headers:
                    is_waf = True
                    provider_name = "Akamai"
                elif "cloudfront" in srv or "x-amz-cf-id" in resp.headers:
                    is_waf = True
                    provider_name = "CloudFront"
                elif "sucuri" in srv or "x-sucuri-id" in resp.headers:
                    is_waf = True
                    provider_name = "Sucuri"
                elif "vercel" in srv or "x-vercel-id" in resp.headers:
                    is_waf = True
                    provider_name = "Vercel Edge"
                detected_headers = dict(resp.headers)
                break
            except Exception:
                continue

    return {
        "domain": clean_dom,
        "is_behind_waf": is_waf,
        "waf_provider": provider_name or ("Generic CDN/WAF" if is_waf else "None detected"),
        "current_ips": domain_ips,
        "headers_sample": {k: v for k, v in list(detected_headers.items())[:5]},
    }


def find_candidate_origin_ips(
    domain: str,
    additional_subdomains: Optional[List[str]] = None,
) -> List[str]:
    """
    Harvests unique, SSRF-safe, non-CDN candidate origin IPs from common direct
    subdomains (and optional additional subdomains).
    """
    clean_dom = _clean_domain(domain)
    candidate_ips: Set[str] = set()

    sub_list = list(COMMON_DIRECT_SUBDOMAINS)
    if additional_subdomains:
        for s in additional_subdomains:
            s_clean = _clean_domain(s)
            if s_clean and s_clean != clean_dom and s_clean.endswith(f".{clean_dom}"):
                sub_prefix = s_clean[: -len(f".{clean_dom}")].strip(".")
                if sub_prefix and sub_prefix not in sub_list:
                    sub_list.append(sub_prefix)

    for sub in sub_list:
        sub_fqdn = f"{sub}.{clean_dom}"
        if not _is_candidate_subdomain_in_scope(sub_fqdn, clean_dom):
            continue

        for ip in resolve_domain_ips(sub_fqdn):
            if not is_safe_ip_address(ip):
                continue
            in_cdn, _ = is_ip_in_cdn(ip)
            if not in_cdn and not _is_ip_associated_with_cloud_saas(ip):
                candidate_ips.add(ip)

    return sorted(candidate_ips)


def verify_origin_ip(
    candidate_ip: str,
    target_domain: str,
    baseline_title: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Actively verifies whether `candidate_ip` serves `target_domain` directly
    using an explicit `Host` header, with strict SSRF protection.
    """
    if not is_safe_ip_address(candidate_ip):
        return (
            False,
            f"Candidate IP {candidate_ip} is rejected by SSRF Guard "
            "(private, loopback, link-local, or cloud metadata).",
        )

    clean_dom = _clean_domain(target_domain)
    req_headers = {
        "Host": clean_dom,
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    for proto in ("https://", "http://"):
        try:
            resp = requests.get(
                f"{proto}{candidate_ip}",
                headers=req_headers,
                timeout=6,
                verify=False,
                allow_redirects=True,
            )
            if resp.status_code in (200, 301, 302, 403, 401):
                resp_text = resp.text.lower()
                if clean_dom in resp_text:
                    return (
                        True,
                        f"Server at {candidate_ip} responded with {resp.status_code} "
                        f"referencing {clean_dom} via Host header.",
                    )
                if baseline_title and baseline_title.lower() in resp_text:
                    return (
                        True,
                        f"Server at {candidate_ip} rendered matching title '{baseline_title}'.",
                    )
                if resp.status_code == 200 and len(resp.text) > 200:
                    return True, f"Direct backend response 200 OK received from {candidate_ip}."
        except Exception:
            continue

    return False, "Candidate IP did not respond with matching host content."


def run_standalone_origin_recon(
    domain: str,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
    additional_subdomains: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Executes isolated standalone Origin IP reconnaissance & WAF bypass discovery
    inside a Celery worker with SSRF protection, isolated `running_origin`
    progress updates, and persisted JSON artifacts.
    """
    clean_dom = _clean_domain(domain)
    if not clean_dom:
        raise ValueError("يرجى إدخال نطاق صالح لاستكشاف السيرفر الحقيقي (Origin IP).")

    is_safe, reason = is_safe_host_or_ip(clean_dom)
    if not is_safe:
        raise ValueError(f"هدف Origin Recon غير مسموح به أمنياً: {reason}")

    run_id, work_dir = resolve_standalone_work_dir(
        "origin",
        session_dir=session_dir,
        scan_id=scan_id,
    )

    update_standalone_status(
        scan_id,
        "origin",
        status="running",
        progress=25,
        log_message=f"بدء استكشاف السيرفر الحقيقي (Origin Recon) للنطاق: {clean_dom}...",
        tool_status={"origin": "running"},
    )

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    waf_info = detect_waf_presence(clean_dom)

    baseline_title: Optional[str] = None
    try:
        r = requests.get(f"https://{clean_dom}", timeout=5, verify=False)
        match = re.search(r"<title>(.*?)</title>", r.text, re.IGNORECASE | re.DOTALL)
        if match:
            baseline_title = match.group(1).strip()
    except Exception:
        pass

    update_standalone_status(
        scan_id,
        "origin",
        status="running",
        progress=55,
        log_message=f"جاري فحص النطاقات الفرعية المباشرة بحثاً عن عناوين IP مرشحة لـ {clean_dom}...",
    )

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    candidates = find_candidate_origin_ips(
        clean_dom,
        additional_subdomains=additional_subdomains,
    )

    verified_origins: List[Dict[str, Any]] = []
    for ip in candidates:
        if scan_id and is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} cancelled.")
        is_origin, evidence = verify_origin_ip(ip, clean_dom, baseline_title)
        if is_origin:
            verified_origins.append({
                "origin_ip": ip,
                "verified": True,
                "confidence": "HIGH",
                "evidence": evidence,
            })

    waf_bypassed = len(verified_origins) > 0 and waf_info["is_behind_waf"]
    if waf_bypassed:
        summary = (
            f"تم كشف السيرفر الحقيقي (Origin IP) وتجاوز جدار الحماية "
            f"{waf_info['waf_provider']} بنجاح!"
        )
    elif waf_info["is_behind_waf"]:
        summary = "الهدف محمي بجدار حماية ولم يتم كشف سيرفر الأصل."
    else:
        summary = "الهدف غير محمي بجدار حماية خارجي (مباشر)."

    result: Dict[str, Any] = {
        "tool": "origin",
        "status": "success",
        "scan_id": run_id,
        "domain": clean_dom,
        "is_behind_waf": waf_info["is_behind_waf"],
        "waf_provider": waf_info["waf_provider"],
        "current_ips": waf_info["current_ips"],
        "candidate_ips_found": len(candidates),
        "candidates": candidates,
        "origin_discovered": len(verified_origins) > 0,
        "waf_bypassed": waf_bypassed,
        "verified_origins": verified_origins,
        "summary": summary,
    }

    origin_result_file = os.path.join(work_dir, "origin_recon.json")
    meta_file = os.path.join(work_dir, "origin_metadata.json")
    try:
        with open(origin_result_file, "w", encoding="utf-8") as rf:
            json.dump(result, rf, ensure_ascii=False, indent=2)
        with open(meta_file, "w", encoding="utf-8") as mf:
            json.dump(
                {
                    "tool": "origin",
                    "mode": "standalone",
                    "status": "completed",
                    "domain": clean_dom,
                    "is_behind_waf": waf_info["is_behind_waf"],
                    "waf_provider": waf_info["waf_provider"],
                    "candidate_ips_found": len(candidates),
                    "verified_origins_count": len(verified_origins),
                    "waf_bypassed": waf_bypassed,
                },
                mf,
                ensure_ascii=False,
                indent=2,
            )
    except Exception:
        pass

    update_standalone_status(
        scan_id,
        "origin",
        status="running",
        progress=85,
        log_message=f"اكتمل Origin Recon المستقل: {summary}",
        tool_status={"origin": "success"},
    )

    return result
