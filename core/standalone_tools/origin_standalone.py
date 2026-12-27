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
import ssl
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import urlparse

import requests

from core.runner import ScanCancelledException, is_scan_cancelled
from core.standalone_tools.common import (
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.target_validator import is_safe_host_or_ip, is_safe_ip_address

logger = logging.getLogger("yemenscan.standalone.origin")

# Known CDN / WAF CIDR blocks (IPv4 & IPv6)
KNOWN_CDN_NETWORKS: Dict[str, List[str]] = {
    "Cloudflare": [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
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
        "2a04:4e40::/32", "2a04:4e42::/32",
    ],
    "Akamai": [
        "23.32.0.0/11", "23.64.0.0/14", "23.192.0.0/11", "104.64.0.0/10",
        "184.24.0.0/13", "184.84.0.0/14", "96.6.0.0/15",
    ],
    "Imperva / Incapsula": [
        "199.83.128.0/21", "198.143.32.0/19", "149.126.72.0/21", "103.28.248.0/22",
        "45.64.64.0/22", "185.11.124.0/22", "192.230.64.0/18",
    ],
    "Sucuri": [
        "192.88.134.0/23", "185.93.228.0/22", "66.248.200.0/22", "208.109.0.0/22",
    ],
    "DDoS-Guard": [
        "190.115.16.0/20", "186.2.160.0/20", "45.10.240.0/22",
    ],
}

_WAF_CAPABLE_CDN_PROVIDERS: Set[str] = {
    "Cloudflare",
    "CloudFront / AWS",
    "Akamai",
    "Imperva / Incapsula",
    "Sucuri",
    "DDoS-Guard",
}

_CNAME_WAF_CDN_RULES: Tuple[Tuple[str, str, bool, bool], ...] = (
    (".cloudflare.net", "Cloudflare", True, True),
    (".cloudflare-dns.com", "Cloudflare", True, True),
    (".cloudfront.net", "CloudFront / AWS WAF", True, True),
    (".akamai.net", "Akamai", True, True),
    (".akamaiedge.net", "Akamai", True, True),
    (".edgekey.net", "Akamai", True, True),
    (".fastly.net", "Fastly", False, True),
    (".fastlylb.net", "Fastly", False, True),
    (".incapdns.net", "Imperva / Incapsula", True, True),
    (".impervadns.net", "Imperva / Incapsula", True, True),
    (".sucuri.net", "Sucuri", True, True),
    (".azurefd.net", "Azure Front Door / WAF", True, True),
    (".azureedge.net", "Azure Front Door / WAF", True, True),
    (".b-cdn.net", "BunnyCDN", False, True),
    (".vercel-dns.com", "Vercel Edge", True, True),
    (".netlify.app", "Netlify Edge", False, True),
)

_GENERIC_DEFAULT_TITLE_MARKERS: Tuple[str, ...] = (
    "welcome to nginx",
    "apache2",
    "index of",
    "403 forbidden",
    "404 not found",
    "502 bad gateway",
    "503 service unavailable",
    "default web site",
    "cpanel",
    "webmail",
    "roundcube",
    "plesk",
    "iis windows server",
    "coming soon",
    "under construction",
    "access denied",
    "just a moment",
    "attention required",
)

_GENERIC_BODY_MARKERS: Tuple[str, ...] = (
    "welcome to nginx!",
    "apache2 ubuntu default page",
    "apache2 debian default page",
    "cpanel default website",
    "default web site page",
    "plesk obsidian",
)

_PARSED_NETWORKS: List[Tuple[str, Union[ipaddress.IPv4Network, ipaddress.IPv6Network]]] = []
for _provider, _cidrs in KNOWN_CDN_NETWORKS.items():
    for _cidr in _cidrs:
        try:
            _PARSED_NETWORKS.append((_provider, ipaddress.ip_network(_cidr, strict=False)))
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
    """Checks whether an IPv4 or IPv6 address belongs to a known CDN / WAF network."""
    try:
        ip = ipaddress.ip_address(str(ip_str).strip())
        for provider, net in _PARSED_NETWORKS:
            if ip.version == net.version and ip in net:
                return True, provider
    except Exception:
        pass
    return False, None


def resolve_domain_ips(domain: str) -> List[str]:
    """Resolves DNS A and AAAA records for a domain."""
    ips: List[str] = []
    try:
        for info in socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
            sockaddr = info[4]
            if sockaddr:
                ip = str(sockaddr[0]).split("%", 1)[0]
                if ip and ip not in ips:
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


def _match_cname_waf_cdn(domain: str) -> Optional[Tuple[str, bool, bool, str]]:
    try:
        hostname, aliases, _ = socket.gethostbyname_ex(domain)
        for cand in [hostname] + list(aliases or []):
            c_low = str(cand or "").strip().lower().rstrip(".")
            if not c_low:
                continue
            for suffix, prov_name, is_waf, is_cdn in _CNAME_WAF_CDN_RULES:
                if c_low.endswith(suffix) or c_low == suffix.lstrip("."):
                    return prov_name, is_waf, is_cdn, c_low
    except Exception:
        pass
    return None


def _match_http_waf_cdn_headers(headers: Dict[str, Any]) -> List[Tuple[str, bool, bool, str]]:
    low_headers = {str(k).strip().lower(): str(v).strip() for k, v in (headers or {}).items()}
    srv = low_headers.get("server", "").lower()
    via = low_headers.get("via", "").lower()
    x_served_by = low_headers.get("x-served-by", "").lower()
    x_cdn = low_headers.get("x-cdn", "").lower()
    set_cookie = low_headers.get("set-cookie", "").lower()

    matches: List[Tuple[str, bool, bool, str]] = []
    if "cloudflare" in srv or "cf-ray" in low_headers or "cf-cache-status" in low_headers or "__cf_bm" in set_cookie:
        matches.append(("Cloudflare", True, True, "http_header:Cloudflare"))
    if "akamai" in srv or "akamaighost" in srv or "akamai-grn" in low_headers or any(k.startswith("x-akamai") for k in low_headers):
        matches.append(("Akamai", True, True, "http_header:Akamai"))
    if "cloudfront" in srv or "awselb" in srv or "x-amz-cf-id" in low_headers or "x-amz-cf-pop" in low_headers or "x-amzn-errortype" in low_headers:
        matches.append(("CloudFront / AWS WAF", True, True, "http_header:CloudFront_AWS"))
    if "x-iinfo" in low_headers or "imperva" in x_cdn or "incapsula" in x_cdn or "incap_ses_" in set_cookie or "visid_incap_" in set_cookie:
        matches.append(("Imperva / Incapsula", True, True, "http_header:Imperva"))
    if "sucuri" in srv or "x-sucuri-id" in low_headers or "x-sucuri-cache" in low_headers:
        matches.append(("Sucuri", True, True, "http_header:Sucuri"))
    if "x-fastly-request-id" in low_headers or "fastly" in x_served_by or "fastly" in via:
        matches.append(("Fastly", False, True, "http_header:Fastly"))
    if "x-azure-ref" in low_headers or "x-fd-healthprobe" in low_headers or "x-msedge-ref" in low_headers:
        matches.append(("Azure Front Door / WAF", True, True, "http_header:Azure_WAF"))
    if "bigip" in srv or "x-wa-info" in low_headers or "bigipserver" in set_cookie:
        matches.append(("F5 BIG-IP ASM", True, False, "http_header:F5_BIGIP"))
    if "mod_security" in srv or "modsecurity" in srv or "x-mod-security" in low_headers:
        matches.append(("ModSecurity", True, False, "http_header:ModSecurity"))
    if "fortiweb" in srv or "fortiwafsid" in set_cookie:
        matches.append(("Fortinet FortiWeb", True, False, "http_header:FortiWeb"))
    if "barracuda" in srv or "barra_counter_session" in set_cookie:
        matches.append(("Barracuda WAF", True, False, "http_header:Barracuda"))
    if "x-sl-compstate" in low_headers:
        matches.append(("Radware AppWall", True, False, "http_header:Radware"))
    if "bunnycdn" in srv or "cdn-pullzone" in low_headers:
        matches.append(("BunnyCDN", False, True, "http_header:BunnyCDN"))
    if "vercel" in srv or "x-vercel-id" in low_headers:
        matches.append(("Vercel Edge", True, True, "http_header:Vercel_Edge"))
    if "netlify" in srv or "x-nf-request-id" in low_headers:
        matches.append(("Netlify Edge", False, True, "http_header:Netlify_Edge"))
    if "ddos-guard" in srv or "__ddg1_" in set_cookie:
        matches.append(("DDoS-Guard", True, True, "http_header:DDoS-Guard"))
    return matches


def detect_waf_presence(domain: str) -> Dict[str, Any]:
    """
    Identifies whether a domain is fronted by a CDN/WAF using IPv4/IPv6 DNS CIDR matching,
    passive CNAME inspection, and SSRF-checked HTTP response headers/cookies.
    """
    clean_dom = _clean_domain(domain)
    is_safe, reason = is_safe_host_or_ip(clean_dom)
    if not is_safe:
        raise ValueError(f"هدف Origin Recon غير مسموح به أمنياً: {reason}")

    domain_ips = resolve_domain_ips(clean_dom)
    waf_detected = False
    cdn_detected = False
    cdn_provider: Optional[str] = None
    waf_provider: Optional[str] = None
    detection_basis: List[str] = []
    detection_confidence = "none"

    for ip in domain_ips:
        in_cdn, prov = is_ip_in_cdn(ip)
        if in_cdn and prov:
            cdn_detected = True
            cdn_provider = prov
            if prov in _WAF_CAPABLE_CDN_PROVIDERS:
                waf_detected = True
                waf_provider = prov
            detection_basis.append(f"dns_cidr:{prov}")
            detection_confidence = "high"
            break

    detected_headers: Dict[str, str] = {}
    if not detection_basis:
        cname_match = _match_cname_waf_cdn(clean_dom)
        if cname_match:
            prov_name, c_waf, c_cdn, _ = cname_match
            if c_cdn:
                cdn_detected = True
                cdn_provider = cdn_provider or prov_name
            if c_waf:
                waf_detected = True
                waf_provider = waf_provider or prov_name
            detection_basis.append(f"dns_cname:{prov_name}")
            detection_confidence = "medium"

        for proto in ("https://", "http://"):
            try:
                resp = requests.get(
                    f"{proto}{clean_dom}",
                    timeout=5,
                    headers={"User-Agent": "YemenScan-ASM/2.0"},
                    allow_redirects=True,
                    verify=False,
                )
                detected_headers = dict(resp.headers)
                for prov_name, h_waf, h_cdn, tag in _match_http_waf_cdn_headers(detected_headers):
                    if h_cdn:
                        cdn_detected = True
                        cdn_provider = cdn_provider or prov_name
                    if h_waf:
                        waf_detected = True
                        waf_provider = waf_provider or prov_name
                    if tag not in detection_basis:
                        detection_basis.append(tag)
                    detection_confidence = "high"
                break
            except Exception:
                continue

    is_behind_waf = bool(waf_detected or cdn_detected)
    effective_provider = waf_provider or cdn_provider or ("Generic CDN/WAF" if is_behind_waf else "None detected")

    return {
        "domain": clean_dom,
        "is_behind_waf": is_behind_waf,
        "waf_detected": waf_detected,
        "cdn_detected": cdn_detected,
        "cdn_provider": cdn_provider,
        "waf_provider": effective_provider,
        "detection_basis": detection_basis,
        "detection_confidence": detection_confidence,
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


def _extract_html_title(html_text: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html_text or "", re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


def _is_generic_title(title: str, *, allow_empty: bool = False) -> bool:
    t = re.sub(r"\s+", " ", str(title or "")).strip().lower()
    if not t:
        return not allow_empty
    if re.match(r"^(?:40[0-9]|50[0-9])\b", t):
        return True
    return any(marker in t for marker in _GENERIC_DEFAULT_TITLE_MARKERS)


def _has_generic_body_markers(body_lower: str) -> bool:
    return any(marker in (body_lower or "") for marker in _GENERIC_BODY_MARKERS)


def _check_tls_san_covers_domain(candidate_ip: str, target_domain: str, timeout: float = 2.5) -> bool:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((candidate_ip, 443), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=target_domain) as ssock:
                cert = ssock.getpeercert() or {}
        sans = [
            str(val).strip().lower().rstrip(".")
            for kind, val in (cert.get("subjectAltName") or ())
            if kind == "DNS" and val
        ]
        if target_domain in sans:
            return True
        if "." in target_domain:
            parent = target_domain.split(".", 1)[1]
            if f"*.{parent}" in sans:
                return True
        if f"*.{target_domain}" in sans:
            return True
    except Exception:
        pass
    return False


def verify_origin_ip(
    candidate_ip: str,
    target_domain: str,
    baseline_title: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Actively verifies whether `candidate_ip` serves `target_domain` directly
    using an explicit `Host` header and strict ownership proof, with SSRF protection.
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

    host_part = f"[{candidate_ip}]" if ":" in candidate_ip and not candidate_ip.startswith("[") else candidate_ip
    base_title_clean = re.sub(r"\s+", " ", str(baseline_title or "")).strip()
    base_title_usable = len(base_title_clean) >= 4 and not _is_generic_title(base_title_clean)

    for proto in ("https://", "http://"):
        try:
            resp = requests.get(
                f"{proto}{host_part}",
                headers=req_headers,
                timeout=6,
                verify=False,
                allow_redirects=True,
            )
            if resp.status_code in (200, 301, 302, 403, 401):
                resp_body = str(resp.text or "")
                resp_text = resp_body.lower()
                resp_title = _extract_html_title(resp_body)
                title_generic = _is_generic_title(resp_title, allow_empty=True)
                body_generic = _has_generic_body_markers(resp_text)

                if base_title_usable and not title_generic:
                    bt_low = base_title_clean.lower()
                    rt_low = resp_title.lower()
                    if rt_low and (bt_low == rt_low or bt_low in rt_low or rt_low in bt_low or bt_low in resp_text):
                        return (
                            True,
                            f"Server at {candidate_ip} rendered matching title '{base_title_clean}'.",
                        )

                if clean_dom in resp_text and not title_generic and not body_generic:
                    if resp.status_code in (200, 301, 302) or clean_dom in resp_title.lower():
                        return (
                            True,
                            f"Server at {candidate_ip} responded with {resp.status_code} "
                            f"referencing {clean_dom} via Host header.",
                        )

                if proto == "https://" and getattr(type(resp), "__module__", "").startswith("requests"):
                    if _check_tls_san_covers_domain(candidate_ip, clean_dom):
                        return (
                            True,
                            f"TLS certificate at {candidate_ip} presents a trusted SAN covering {clean_dom}.",
                        )
        except Exception:
            continue

    return False, "Candidate IP did not respond with verifiable host ownership proof."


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
        "waf_detected": bool(waf_info.get("waf_detected", False)),
        "cdn_detected": bool(waf_info.get("cdn_detected", False)),
        "cdn_provider": waf_info.get("cdn_provider"),
        "waf_provider": waf_info["waf_provider"],
        "detection_basis": list(waf_info.get("detection_basis") or []),
        "detection_confidence": waf_info.get("detection_confidence", "none"),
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
                    "waf_detected": bool(waf_info.get("waf_detected", False)),
                    "cdn_detected": bool(waf_info.get("cdn_detected", False)),
                    "cdn_provider": waf_info.get("cdn_provider"),
                    "waf_provider": waf_info["waf_provider"],
                    "detection_basis": list(waf_info.get("detection_basis") or []),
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
