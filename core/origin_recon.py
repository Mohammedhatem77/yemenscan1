"""
YemenScan Passive WAF/CDN Detection & Origin Exposure Reconnaissance Module.
Identifies whether a target is protected by a WAF or CDN and discovers exposed
in-scope direct subdomains / candidate Origin IPs using:
1. IPv4 & IPv6 CDN/WAF CIDR matching, passive CNAME inspection, and HTTP header/cookie signatures.
2. Unproxied in-scope subdomains correlation (combining Subfinder results and common direct prefixes).
3. Hardened Host-header & TLS SAN verification (strictly rejecting generic/default pages and SSRF targets).
4. Post-HTTPX passive telemetry enrichment across all live web assets.
"""

import socket
import ssl
import ipaddress
import logging
import re
import threading
from typing import Dict, Any, List, Optional, Set, Tuple, Union
from urllib.parse import urlparse
import requests

from core.scope_classifier import KNOWN_PROVIDERS, is_domain_matching_root, clean_domain

logger = logging.getLogger("yemenscan.origin_recon")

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

# Providers whose edge IP ranges commonly include integrated WAF capabilities
_WAF_CAPABLE_CDN_PROVIDERS: Set[str] = {
    "Cloudflare",
    "CloudFront / AWS",
    "Akamai",
    "Imperva / Incapsula",
    "Sucuri",
    "DDoS-Guard",
}

# Passive CNAME suffix -> (provider_name, is_waf, is_cdn)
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

# Pre-parsed IP networks (IPv4 & IPv6) for fast lookups
_PARSED_NETWORKS: List[Tuple[str, Union[ipaddress.IPv4Network, ipaddress.IPv6Network]]] = []
for provider, cidrs in KNOWN_CDN_NETWORKS.items():
    for cidr in cidrs:
        try:
            _PARSED_NETWORKS.append((provider, ipaddress.ip_network(cidr, strict=False)))
        except Exception:
            pass

COMMON_DIRECT_SUBDOMAINS = [
    "direct", "origin", "direct-connect", "mail", "smtp", "imap",
    "webmail", "cpanel", "vpn", "remote", "ftp", "dev", "stage",
    "staging", "admin", "backend", "api-origin", "corp", "internal"
]

_LAST_DIRECT_SUBDOMAINS = threading.local()


def is_ip_in_cdn(ip_str: str) -> Tuple[bool, Optional[str]]:
    """Checks if an IPv4 or IPv6 address belongs to a known CDN / WAF provider."""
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


def _match_cname_waf_cdn(domain: str) -> Optional[Tuple[str, bool, bool, str]]:
    """Passively checks DNS CNAME/alias chains against known CDN/WAF providers."""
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
    """
    Matches passive HTTP response headers and Set-Cookie values against known
    WAF and CDN signatures. Returns list of (provider, is_waf, is_cdn, evidence_tag).
    """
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
    Passively identifies if a domain is fronted by a WAF or CDN.
    Checks IPv4/IPv6 DNS CIDR ranges, CNAME chains, and HTTP response headers/cookies.
    """
    clean_dom = domain.strip().lower()
    if clean_dom.startswith("http://") or clean_dom.startswith("https://"):
        clean_dom = urlparse(clean_dom).netloc.split(":")[0]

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

    # If DNS CIDR didn't match, inspect CNAME chain and HTTP response headers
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
                    verify=False
                )
                detected_headers = dict(resp.headers)
                header_matches = _match_http_waf_cdn_headers(detected_headers)
                for prov_name, h_waf, h_cdn, tag in header_matches:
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
        "headers_sample": {k: v for k, v in list(detected_headers.items())[:5]}
    }


def is_candidate_subdomain_in_scope(sub_fqdn: str, root_domain: str) -> bool:
    """
    Scope Guard Pre-Filter:
    Checks if candidate subdomain points via CNAME or DNS aliases to an external
    third-party SaaS provider (e.g. Google, Shopify, AWS, Zendesk).
    Prevents out-of-scope external infrastructure from being targeted as an Origin IP.
    """
    clean_root = clean_domain(root_domain)
    try:
        hostname, aliases, _ = socket.gethostbyname_ex(sub_fqdn)
        candidates_to_check = [hostname] + aliases
        for cand in candidates_to_check:
            c = clean_domain(cand)
            if c and not is_domain_matching_root(c, clean_root):
                for prov in KNOWN_PROVIDERS:
                    for pat in prov.get("cname_regex", []):
                        if re.search(pat, c, re.IGNORECASE):
                            return False
                return False
    except Exception:
        pass
    return True


def is_ip_associated_with_cloud_saas(ip_str: str) -> bool:
    """
    Checks reverse DNS (PTR) of IP to ensure it's not a generic SaaS / cloud endpoint
    belonging to an external cloud provider.
    """
    try:
        host, _, _ = socket.gethostbyaddr(ip_str.strip())
        h_clean = clean_domain(host)
        for prov in KNOWN_PROVIDERS:
            for pat in prov.get("cname_regex", []):
                if re.search(pat, h_clean, re.IGNORECASE):
                    return True
    except Exception:
        pass
    return False


def find_candidate_origin_ips(domain: str, additional_subdomains: Optional[List[str]] = None) -> List[str]:
    """
    Harvests candidate origin IPs by querying common unproxied subdomains
    (plus any discovered subdomains from Subfinder) and extracting unique,
    in-scope non-CDN IP addresses. Also records newly uncovered direct
    unproxied in-scope FQDNs in thread-local storage for pipeline promotion.
    """
    clean_dom = domain.strip().lower()
    if clean_dom.startswith("http://") or clean_dom.startswith("https://"):
        clean_dom = urlparse(clean_dom).netloc.split(":")[0]

    candidate_ips: Set[str] = set()
    discovered_direct_subdomains: Set[str] = set()

    additional_set: Set[str] = set()
    sub_list = list(COMMON_DIRECT_SUBDOMAINS)
    if additional_subdomains:
        for s in additional_subdomains:
            s_clean = clean_domain(s)
            if s_clean:
                additional_set.add(s_clean)
            if s_clean and s_clean != clean_dom and s_clean.endswith(f".{clean_dom}"):
                sub_prefix = s_clean[:-len(f".{clean_dom}")].strip(".")
                if sub_prefix and sub_prefix not in sub_list:
                    sub_list.append(sub_prefix)

    for sub in sub_list:
        sub_fqdn = f"{sub}.{clean_dom}"

        # Scope Guard Pre-Filter: skip any third-party SaaS subdomains
        if not is_candidate_subdomain_in_scope(sub_fqdn, clean_dom):
            logger.debug("[Scope Guard] Skipping unproxied candidate %s: points to third-party SaaS.", sub_fqdn)
            continue

        from core.target_validator import is_safe_ip_address
        sub_ips = resolve_domain_ips(sub_fqdn)
        sub_has_direct_ip = False
        for ip in sub_ips:
            # Scope & SSRF Guard: ensure candidate IP is safe public address
            if not is_safe_ip_address(ip):
                logger.debug("[Scope Guard] Skipping IP %s: private, loopback, link-local, or cloud metadata.", ip)
                continue
            in_cdn, _ = is_ip_in_cdn(ip)
            if not in_cdn:
                if is_ip_associated_with_cloud_saas(ip):
                    logger.debug("[Scope Guard] Skipping IP %s: reverse DNS indicates third-party SaaS.", ip)
                    continue
                candidate_ips.add(ip)
                sub_has_direct_ip = True

        if sub_has_direct_ip and sub_fqdn != clean_dom and sub_fqdn not in additional_set:
            discovered_direct_subdomains.add(sub_fqdn)

    by_dom = getattr(_LAST_DIRECT_SUBDOMAINS, "by_domain", None)
    if not isinstance(by_dom, dict):
        by_dom = {}
        _LAST_DIRECT_SUBDOMAINS.by_domain = by_dom
    by_dom[clean_dom] = sorted(discovered_direct_subdomains)

    return sorted(list(candidate_ips))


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
    """Checks whether candidate_ip presents a trusted CA-signed TLS certificate covering target_domain."""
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


def verify_origin_ip(candidate_ip: str, target_domain: str, baseline_title: Optional[str] = None) -> Tuple[bool, str]:
    """
    Verifies if candidate_ip is a genuine Origin Server by sending a direct
    HTTP request with 'Host: <target_domain>' header and requiring strict
    ownership proof (non-generic title match, domain reference without default-page
    markers, or trusted TLS SAN match).
    """
    from core.target_validator import is_safe_ip_address
    if not is_safe_ip_address(candidate_ip):
        return False, f"Candidate IP {candidate_ip} is rejected by Scope Guard (private, loopback, link-local, or cloud metadata)."
    clean_dom = target_domain.strip().lower()
    if clean_dom.startswith("http://") or clean_dom.startswith("https://"):
        clean_dom = urlparse(clean_dom).netloc.split(":")[0]

    req_headers = {
        "Host": clean_dom,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
    }

    host_part = f"[{candidate_ip}]" if ":" in candidate_ip and not candidate_ip.startswith("[") else candidate_ip
    base_title_clean = re.sub(r"\s+", " ", str(baseline_title or "")).strip()
    base_title_usable = len(base_title_clean) >= 4 and not _is_generic_title(base_title_clean)

    for proto in ("https://", "http://"):
        try:
            url = f"{proto}{host_part}"
            resp = requests.get(
                url,
                headers=req_headers,
                timeout=6,
                verify=False,
                allow_redirects=True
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
                        return True, f"Server at {candidate_ip} rendered matching title '{base_title_clean}'."

                if clean_dom in resp_text and not title_generic and not body_generic:
                    if resp.status_code in (200, 301, 302) or clean_dom in resp_title.lower():
                        return True, f"Server at {candidate_ip} responded with {resp.status_code} referencing {clean_dom} via Host header."

                if proto == "https://" and getattr(type(resp), "__module__", "").startswith("requests"):
                    if _check_tls_san_covers_domain(candidate_ip, clean_dom):
                        return True, f"TLS certificate at {candidate_ip} presents a trusted SAN covering {clean_dom}."
        except Exception:
            continue

    return False, "Candidate IP did not respond with verifiable host ownership proof."


def run_origin_recon(domain: str, additional_subdomains: Optional[List[str]] = None) -> Dict[str, Any]:
    """
    Main orchestrator for passive WAF/CDN detection and Origin exposure assessment.
    """
    clean_dom = domain.strip().lower()
    if clean_dom.startswith("http://") or clean_dom.startswith("https://"):
        clean_dom = urlparse(clean_dom).netloc.split(":")[0]

    logger.info("[Origin Recon] Analyzing domain: %s", clean_dom)
    waf_info = detect_waf_presence(clean_dom)

    # Fetch baseline title if possible
    baseline_title = None
    try:
        r = requests.get(f"https://{clean_dom}", timeout=5, verify=False)
        m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.IGNORECASE | re.DOTALL)
        if m:
            baseline_title = re.sub(r"\s+", " ", m.group(1)).strip()
    except Exception:
        pass

    by_dom = getattr(_LAST_DIRECT_SUBDOMAINS, "by_domain", None)
    if isinstance(by_dom, dict):
        by_dom.pop(clean_dom, None)

    candidates = find_candidate_origin_ips(clean_dom, additional_subdomains=additional_subdomains)
    by_dom_after = getattr(_LAST_DIRECT_SUBDOMAINS, "by_domain", None)
    discovered_direct_subdomains: List[str] = list(
        by_dom_after.pop(clean_dom, []) if isinstance(by_dom_after, dict) else []
    )

    verified_origins = []
    for ip in candidates:
        is_origin, reason = verify_origin_ip(ip, clean_dom, baseline_title)
        if is_origin:
            verified_origins.append({
                "origin_ip": ip,
                "verified": True,
                "confidence": "HIGH",
                "evidence": reason
            })

    waf_bypassed = len(verified_origins) > 0 and waf_info["is_behind_waf"]

    return {
        "status": "success",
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
        "discovered_direct_subdomains": discovered_direct_subdomains,
        "origin_discovered": len(verified_origins) > 0,
        "waf_bypassed": waf_bypassed,
        "verified_origins": verified_origins,
        "routing_policy": "passive_telemetry_only",
        "summary": (
            f"تم رصد خادم أصل مكشوف (Origin Exposure) خلف {waf_info['waf_provider']} (للتوثيق وإثراء الأصول دون تغيير توجيه الشبكة)."
            if waf_bypassed else
            ("الهدف محمي بجدار حماية/CDN ولم يتم كشف خادم أصل مكشوف." if waf_info["is_behind_waf"] else "الهدف غير محمي بجدار حماية خارجي (مباشر).")
        )
    }


def _classify_httpx_waf_cdn_signals(wt: Dict[str, Any]) -> Tuple[List[str], List[str], List[str]]:
    """Extracts (waf_providers, cdn_providers, basis_tags) passively from one HTTPX web target record."""
    waf_provs: List[str] = []
    cdn_provs: List[str] = []
    basis: List[str] = []

    cdn_flag = bool(wt.get("cdn"))
    cdn_name = str(wt.get("cdn_name") or "").strip()
    webserver = str(wt.get("webserver") or "").strip()
    techs = wt.get("technologies") or wt.get("tech") or []
    cnames = wt.get("cname") or []
    tokens = [cdn_name, webserver] + [str(t) for t in techs if t] + [str(c) for c in cnames if c]
    joined = " | ".join(tok for tok in tokens if tok).lower()

    provider_rules = (
        ("cloudflare", "Cloudflare", True, True),
        ("cloudfront", "CloudFront / AWS WAF", True, True),
        ("aws waf", "CloudFront / AWS WAF", True, False),
        ("akamai", "Akamai", True, True),
        ("imperva", "Imperva / Incapsula", True, True),
        ("incapsula", "Imperva / Incapsula", True, True),
        ("sucuri", "Sucuri", True, True),
        ("fastly", "Fastly", False, True),
        ("azure front door", "Azure Front Door / WAF", True, True),
        ("azurefd", "Azure Front Door / WAF", True, True),
        ("azureedge", "Azure Front Door / WAF", True, True),
        ("f5", "F5 BIG-IP ASM", True, False),
        ("big-ip", "F5 BIG-IP ASM", True, False),
        ("bigip", "F5 BIG-IP ASM", True, False),
        ("modsecurity", "ModSecurity", True, False),
        ("mod_security", "ModSecurity", True, False),
        ("fortiweb", "Fortinet FortiWeb", True, False),
        ("barracuda", "Barracuda WAF", True, False),
        ("radware", "Radware AppWall", True, False),
        ("bunny", "BunnyCDN", False, True),
        ("vercel", "Vercel Edge", True, True),
        ("netlify", "Netlify Edge", False, True),
        ("ddos-guard", "DDoS-Guard", True, True),
    )

    for kw, canon_name, is_waf, is_cdn in provider_rules:
        if kw in joined:
            if is_waf and canon_name not in waf_provs:
                waf_provs.append(canon_name)
                basis.append(f"httpx_waf:{canon_name}")
            if is_cdn and canon_name not in cdn_provs:
                cdn_provs.append(canon_name)
                basis.append(f"httpx_cdn:{canon_name}")

    if cdn_flag and not cdn_provs and not waf_provs:
        label = cdn_name or "Generic CDN"
        cdn_provs.append(label)
        basis.append(f"httpx_cdn:{label}")

    return waf_provs, cdn_provs, basis


def enrich_waf_info_from_httpx(session_dir: str, web_targets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Enriches session waf_bypass.json passively using HTTPX CDN/tech/CNAME telemetry
    across all active web assets (subdomains + root) without modifying scan routing.
    """
    import os
    from core.fs_utils import atomic_write_json

    existing = load_waf_bypass_info(session_dir)
    if existing.get("status") == "none":
        existing = {
            "status": "success",
            "domain": "",
            "is_behind_waf": False,
            "waf_detected": False,
            "cdn_detected": False,
            "cdn_provider": None,
            "waf_provider": "None detected",
            "detection_basis": [],
            "detection_confidence": "none",
            "current_ips": [],
            "candidate_ips_found": 0,
            "candidates": [],
            "discovered_direct_subdomains": [],
            "origin_discovered": False,
            "waf_bypassed": False,
            "verified_origins": [],
            "routing_policy": "passive_telemetry_only",
        }

    observed_waf: List[str] = []
    observed_cdn: List[str] = []
    basis: List[str] = list(existing.get("detection_basis") or [])
    protected_urls: List[str] = []

    for wt in (web_targets or []):
        if not isinstance(wt, dict):
            continue
        w_provs, c_provs, wt_basis = _classify_httpx_waf_cdn_signals(wt)
        if w_provs or c_provs:
            u = str(wt.get("url") or "").strip()
            if u and u not in protected_urls and len(protected_urls) < 20:
                protected_urls.append(u)
        for p in w_provs:
            if p not in observed_waf:
                observed_waf.append(p)
        for p in c_provs:
            if p not in observed_cdn:
                observed_cdn.append(p)
        for b in wt_basis:
            if b not in basis:
                basis.append(b)

    waf_detected = bool(existing.get("waf_detected")) or bool(observed_waf)
    cdn_detected = bool(existing.get("cdn_detected")) or bool(observed_cdn)
    is_behind = bool(existing.get("is_behind_waf")) or waf_detected or cdn_detected

    cdn_provider = existing.get("cdn_provider") or (observed_cdn[0] if observed_cdn else None)
    cur_waf_prov = str(existing.get("waf_provider") or "").strip()
    if cur_waf_prov and cur_waf_prov.lower() != "none detected":
        effective_prov = cur_waf_prov
    elif observed_waf:
        effective_prov = observed_waf[0]
    elif observed_cdn:
        effective_prov = observed_cdn[0]
    else:
        effective_prov = "None detected"

    existing.update({
        "is_behind_waf": is_behind,
        "waf_detected": waf_detected,
        "cdn_detected": cdn_detected,
        "cdn_provider": cdn_provider,
        "waf_provider": effective_prov,
        "detection_basis": basis,
        "detection_confidence": existing.get("detection_confidence") if existing.get("detection_confidence") not in (None, "none") else ("high" if is_behind else "none"),
        "httpx_enriched": True,
        "observed_waf_providers": observed_waf,
        "observed_cdn_providers": observed_cdn,
        "protected_assets_count": len(protected_urls),
        "protected_assets_sample": protected_urls,
        "routing_policy": "passive_telemetry_only",
    })

    waf_file = os.path.join(session_dir, "waf_bypass.json")
    atomic_write_json(waf_file, existing, indent=2, ensure_ascii=False)
    return existing


def load_waf_bypass_info(session_dir: str) -> Dict[str, Any]:
    """Safely retrieves WAF/CDN passive telemetry and Origin exposure metadata from a session directory."""
    import os
    import json
    waf_file = os.path.join(session_dir, "waf_bypass.json")
    if os.path.exists(waf_file):
        try:
            with open(waf_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "status": "none",
        "is_behind_waf": False,
        "waf_detected": False,
        "cdn_detected": False,
        "cdn_provider": None,
        "waf_provider": "None detected",
        "detection_basis": [],
        "discovered_direct_subdomains": [],
        "waf_bypassed": False,
        "origin_discovered": False,
        "verified_origins": []
    }
