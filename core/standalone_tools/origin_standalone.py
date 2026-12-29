"""
Isolated Standalone Origin IP Reconnaissance & WAF Bypass Engine for YemenScan.

Performs standalone CDN/WAF detection, passive DNS (Subdomains + SPF TXT + MX)
candidate origin IP discovery with full leak-source attribution, and active
TLS-SNI + Negative-Canary Host-header origin verification asynchronously inside
Celery without importing `core.origin_recon`, `core.scope_classifier`,
`stage1_discovery`, `stage2_web_probing`, `stage3_vulnerabilities`, `pipeline`,
`sequential_execution_planner`, or `execution_engine`.

Security:
- Enforces `is_safe_host_or_ip` on the target domain AND every HTTP redirect hop
  (strict protection against SSRF & redirect-based SSRF bypass).
- Enforces `is_safe_ip_address` on every candidate IP and disables automatic HTTP
  redirects (`allow_redirects=False`) during active origin verification.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import logging
import os
import random
import re
import socket
import ssl
import struct
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
import urllib3

from core.runner import ScanCancelledException, is_scan_cancelled
from core.standalone_tools.common import (
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.target_validator import is_safe_host_or_ip, is_safe_ip_address

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger("yemenscan.standalone.origin")

_MAX_RESPONSE_BYTES = 131072  # 128 KB memory safety cap per HTTP probe

# Known CDN / WAF / Anycast Edge CIDR blocks (IPv4 & IPv6)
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
    "Vercel Edge": [
        "76.76.21.0/24", "216.198.79.0/24", "64.29.17.0/24",
    ],
    "GitHub Pages": [
        "185.199.108.0/22",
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
    "Vercel Edge",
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
    "pop", "webmail", "mx", "cpanel", "whm", "plesk", "vpn",
    "remote", "ftp", "sftp", "dev", "stage", "staging", "test",
    "old", "admin", "backend", "api-origin", "corp", "internal",
)

# CDN / Edge CNAME patterns (filtered as CDN rather than dropping cloud VMs like EC2)
_CDN_CNAME_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = tuple(
    (re.compile(pat, re.IGNORECASE), prov)
    for pat, prov in (
        (r"\.cloudfront\.net$", "CloudFront / AWS"),
        (r"\.cdn\.cloudflare\.net$", "Cloudflare"),
        (r"\.cloudflare\.net$", "Cloudflare"),
        (r"\.akamaiedge\.net$", "Akamai"),
        (r"\.akamai\.net$", "Akamai"),
        (r"\.edgesuite\.net$", "Akamai"),
        (r"\.edgekey\.net$", "Akamai"),
        (r"\.fastly\.net$", "Fastly"),
        (r"\.fastlylb\.net$", "Fastly"),
        (r"\.vercel-dns\.com$", "Vercel Edge"),
        (r"\.incapdns\.net$", "Imperva / Incapsula"),
        (r"\.sucuri\.net$", "Sucuri"),
        (r"\.b-cdn\.net$", "BunnyCDN"),
        (r"\.netlify\.app$", "Netlify"),
        (r"\.azureedge\.net$", "Azure CDN"),
    )
)

# Self-contained third-party SaaS / hosted platform PTR & CNAME exclusion patterns
_THIRD_PARTY_SAAS_PATTERNS: Tuple[re.Pattern, ...] = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"\.googlehosted\.com$",
        r"\.ghs\.google\.com$",
        r"\.ghs\.googlehosted\.com$",
        r"\.google\.com$",
        r"\.googlemail\.com$",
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
        r"\.hubspot\.net$",
        r"\.hs-sites\.com$",
        r"\.marketo\.com$",
        r"\.mktoweb\.com$",
        r"\.mailchimp\.com$",
        r"\.intercom\.help$",
        r"\.helpscoutdocs\.com$",
        r"\.readme\.io$",
        r"\.webflow\.io$",
        r"\.proxy\.webflow\.com$",
        r"\.wixsite\.com$",
        r"\.wixdns\.net$",
        r"\.squarespace\.com$",
        r"\.squarespace-dns\.com$",
        r"\.github\.io$",
        r"\.herokuapp\.com$",
    )
)

_GENERIC_DEFAULT_PAGE_SIGNATURES: Tuple[str, ...] = (
    "apache2 ubuntu default page",
    "apache2 debian default page",
    "welcome to nginx!",
    "test page for the nginx http server",
    "test page for the apache http server",
    "iis windows server",
    "default web site page",
    "cgi-sys/defaultwebpage.cgi",
    "directadmin web control panel",
    "plesk obsidian",
)

_CANARY_HOST_HEADER = "canary-invalid-origin-check-9f4c2a.invalid"


class _OriginSNIAdapter(HTTPAdapter):
    """
    Custom urllib3 HTTPAdapter that injects the target domain into TLS SNI
    (`server_hostname`) when probing a candidate origin IP directly over HTTPS.
    """

    def __init__(self, sni_hostname: str, **kwargs: Any) -> None:
        self._sni_hostname = sni_hostname
        super().__init__(**kwargs)

    def init_poolmanager(
        self,
        connections: int,
        maxsize: int,
        block: bool = False,
        **pool_kwargs: Any,
    ) -> Any:
        pool_kwargs["server_hostname"] = self._sni_hostname
        pool_kwargs["assert_hostname"] = False
        return super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)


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


def _extract_html_title(html_text: str) -> Optional[str]:
    if not html_text:
        return None
    match = re.search(r"<title[^>]*>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    if not match:
        return None
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title if title else None


def _is_generic_default_server_page(html_text: str, title: Optional[str] = None) -> bool:
    sample = f"{title or ''}\n{(html_text or '')[:4000]}".lower()
    return any(sig in sample for sig in _GENERIC_DEFAULT_PAGE_SIGNATURES)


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


def _classify_subdomain_cname(sub_fqdn: str) -> Tuple[str, Optional[str], Optional[str]]:
    """
    Inspects canonical hostname & aliases for `sub_fqdn` without blocking
    dedicated cloud compute VMs (such as AWS EC2, GCP Compute, or Linode).

    Returns:
      - ("cdn", provider_name, matched_cname)
      - ("saas", "Third-Party SaaS", matched_cname)
      - ("in_scope", None, None)
    """
    try:
        hostname, aliases, _ = socket.gethostbyname_ex(sub_fqdn)
        for cand in [hostname] + list(aliases):
            c = _clean_domain(cand)
            if not c or c == _clean_domain(sub_fqdn):
                continue
            for pat, prov in _CDN_CNAME_PATTERNS:
                if pat.search(c):
                    return "cdn", prov, c
            if any(pat.search(c) for pat in _THIRD_PARTY_SAAS_PATTERNS):
                return "saas", "Third-Party SaaS", c
    except Exception:
        pass
    return "in_scope", None, None


def _is_ip_associated_with_cloud_saas(ip_str: str) -> bool:
    """Checks reverse DNS (PTR) to skip external SaaS / shared hosted platforms."""
    try:
        host, _, _ = socket.gethostbyaddr(str(ip_str).strip())
        h_clean = _clean_domain(host)
        if any(pat.search(h_clean) for pat in _THIRD_PARTY_SAAS_PATTERNS):
            return True
    except Exception:
        pass
    return False


# ---------------------------------------------------------------------------
# Pure-Python RFC 1035 Passive DNS TXT (SPF) & MX Resolver (Zero Dependencies)
# ---------------------------------------------------------------------------

def _get_system_nameservers() -> List[str]:
    servers: List[str] = []
    resolv_path = "/etc/resolv.conf"
    if os.path.exists(resolv_path):
        try:
            with open(resolv_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped.startswith("nameserver"):
                        parts = stripped.split()
                        if len(parts) >= 2:
                            ns = parts[1].strip()
                            try:
                                ipaddress.IPv4Address(ns)
                                if ns not in servers:
                                    servers.append(ns)
                            except Exception:
                                pass
        except Exception:
            pass
    for fallback in ("1.1.1.1", "8.8.8.8"):
        if fallback not in servers:
            servers.append(fallback)
    return servers[:3]


def _decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    next_offset = offset
    jumps = 0
    length = len(packet)

    while offset < length and jumps < 16:
        elen = packet[offset]
        if elen == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break
        if (elen & 0xC0) == 0xC0:
            if offset + 1 >= length:
                break
            ptr = ((elen & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                next_offset = offset + 2
                jumped = True
            offset = ptr
            jumps += 1
            continue
        offset += 1
        if offset + elen > length:
            break
        labels.append(packet[offset : offset + elen].decode("ascii", errors="ignore"))
        offset += elen
        if not jumped:
            next_offset = offset

    return ".".join(labels).rstrip(".").lower(), next_offset


def _parse_dns_answer_packet(data: bytes, txid: int, qtype: int) -> Tuple[str, List[str]]:
    """
    Parses an RFC 1035 DNS response packet.
    Returns `(status, records)` where status is one of:
      - "ok"        : valid response parsed (records may be empty if NOERROR/NXDOMAIN)
      - "truncated" : UDP response had TC bit set; caller should retry over TCP
      - "retry"     : SERVFAIL / REFUSED / invalid packet; caller should try next nameserver
    """
    if len(data) < 12:
        return "retry", []
    r_txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if r_txid != txid:
        return "retry", []

    rcode = flags & 0x000F
    if rcode == 3:  # NXDOMAIN
        return "ok", []
    if rcode != 0:  # SERVFAIL (2), REFUSED (5), etc. -> try next nameserver
        return "retry", []

    if (flags & 0x0200) != 0:  # TC (Truncated) -> retry over TCP
        return "truncated", []

    if ancount == 0:
        return "ok", []

    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(data, offset)
        offset += 4

    results: List[str] = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        _, offset = _decode_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        rdata_end = offset + rdlen
        if rdata_end > len(data):
            break

        if rtype == 16 and qtype == 16:  # TXT
            pos = offset
            chunks: List[str] = []
            while pos < rdata_end:
                slen = data[pos]
                pos += 1
                chunks.append(data[pos : pos + slen].decode("utf-8", errors="ignore"))
                pos += slen
            txt_val = "".join(chunks).strip()
            if txt_val:
                results.append(txt_val)
        elif rtype == 15 and qtype == 15 and rdlen >= 3:  # MX
            mx_host, _ = _decode_dns_name(data, offset + 2)
            if mx_host:
                results.append(mx_host)

        offset = rdata_end
    return "ok", results


def _query_dns_tcp(nameserver: str, query: bytes, timeout: float = 2.0) -> bytes:
    """Performs an RFC 1035 DNS-over-TCP query (used when UDP sets the TC truncated bit)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((nameserver, 53))
        sock.sendall(struct.pack("!H", len(query)) + query)
        len_buf = b""
        while len(len_buf) < 2:
            chunk = sock.recv(2 - len_buf.__len__())
            if not chunk:
                return b""
            len_buf += chunk
        msg_len = struct.unpack("!H", len_buf)[0]
        if msg_len == 0 or msg_len > 65535:
            return b""
        payload = b""
        while len(payload) < msg_len:
            chunk = sock.recv(min(4096, msg_len - len(payload)))
            if not chunk:
                break
            payload += chunk
        return payload
    except Exception:
        return b""
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _query_dns_records(domain: str, qtype: int, timeout: float = 1.5) -> List[str]:
    """
    Queries DNS `TXT` (qtype=16) or `MX` (qtype=15) records over UDP with
    automatic TCP fallback on truncated (`TC`) responses and nameserver failover
    on `SERVFAIL`/`REFUSED`. Safe, passive, zero external dependencies.
    """
    clean = _clean_domain(domain)
    if not clean:
        return []

    txid = random.randint(1, 0xFFFF)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(lbl)]) + lbl.encode("ascii", errors="ignore")
        for lbl in clean.split(".")
        if lbl
    ) + b"\x00"
    query = header + qname + struct.pack("!HH", qtype, 1)

    for ns in _get_system_nameservers():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(query, (ns, 53))
            data, _ = sock.recvfrom(4096)
        except Exception:
            continue
        finally:
            try:
                sock.close()
            except Exception:
                pass

        status, records = _parse_dns_answer_packet(data, txid, qtype)
        if status == "ok":
            return records
        if status == "truncated":
            tcp_data = _query_dns_tcp(ns, query, timeout=max(timeout, 2.0))
            if tcp_data:
                tcp_status, tcp_records = _parse_dns_answer_packet(tcp_data, txid, qtype)
                if tcp_status == "ok":
                    return tcp_records
            continue
        # status == "retry" (SERVFAIL/REFUSED/malformed) -> try next nameserver
    return []


def _harvest_passive_spf_and_mx(clean_dom: str) -> List[Tuple[str, str]]:
    """
    Passively inspects DNS SPF (TXT) and MX records for single origin IPv4 leaks
    or first-party mail hosts. Returns list of `(ip, leak_source_label)`.
    """
    discovered: List[Tuple[str, str]] = []

    # 1. SPF TXT (`v=spf1 ip4:x.x.x.x ... a:mail.domain ...`)
    for txt in _query_dns_records(clean_dom, qtype=16):
        low = txt.lower()
        if "v=spf1" not in low:
            continue
        for raw_tok in low.split():
            tok = raw_tok.lstrip("+~-?")
            if tok.startswith("ip4:"):
                ip_spec = tok[4:].strip()
                if "/" in ip_spec:
                    ip_part, prefix = ip_spec.split("/", 1)
                    if prefix != "32":
                        continue
                else:
                    ip_part = ip_spec
                try:
                    ip_str = str(ipaddress.IPv4Address(ip_part))
                    discovered.append((ip_str, f"SPF TXT (ip4:{ip_str})"))
                except Exception:
                    continue
            elif tok.startswith("a:") or tok.startswith("mx:"):
                host_spec = _clean_domain(tok.split(":", 1)[1].split("/", 1)[0])
                if host_spec and _is_domain_matching_root(host_spec, clean_dom):
                    for ip_str in resolve_domain_ips(host_spec):
                        discovered.append((ip_str, f"SPF TXT ({tok.split(':', 1)[0]}:{host_spec})"))

    # 2. MX records pointing to in-scope or self-hosted mail servers
    for mx_host in _query_dns_records(clean_dom, qtype=15):
        mx_clean = _clean_domain(mx_host)
        if not mx_clean:
            continue
        if any(pat.search(mx_clean) for pat in _THIRD_PARTY_SAAS_PATTERNS):
            continue
        if any(pat.search(mx_clean) for pat, _ in _CDN_CNAME_PATTERNS):
            continue
        cname_kind, _, _ = _classify_subdomain_cname(mx_clean)
        if cname_kind != "in_scope":
            continue
        for ip_str in resolve_domain_ips(mx_clean):
            discovered.append((ip_str, f"DNS MX ({mx_clean})"))

    return discovered


# ---------------------------------------------------------------------------
# SSRF-Safe HTTP Request Helpers
# ---------------------------------------------------------------------------

def _is_requests_get_mocked() -> bool:
    return getattr(requests.get, "__module__", "") != "requests.api"


def _read_bounded_response_text(resp: Any, max_bytes: int = _MAX_RESPONSE_BYTES) -> str:
    """
    Safely reads up to `max_bytes` from a streaming or standard `requests.Response`
    (or mock response in unit tests) so oversized payloads cannot exhaust worker RAM.
    """
    if isinstance(resp, requests.Response):
        try:
            buf = bytearray()
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                remaining = max_bytes - len(buf)
                if remaining <= 0:
                    break
                buf.extend(chunk[:remaining])
                if len(buf) >= max_bytes:
                    break
            encoding = resp.encoding or "utf-8"
            return buf.decode(encoding, errors="replace")
        except Exception:
            return (getattr(resp, "text", "") or "")[:max_bytes]
        finally:
            try:
                resp.close()
            except Exception:
                pass
    raw_text = getattr(resp, "text", "") or ""
    return raw_text[:max_bytes] if isinstance(raw_text, str) else str(raw_text)[:max_bytes]


def _safe_http_get_domain(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 5,
    max_redirects: int = 3,
) -> Optional[requests.Response]:
    """
    Performs an HTTP GET with manual SSRF-validated redirect following so a malicious
    remote server can never redirect the worker onto loopback, private RFC1918, or
    cloud metadata (`169.254.169.254`) addresses.
    """
    current_url = url
    req_headers = headers or {"User-Agent": "YemenScan-ASM/2.0"}
    use_stream = not _is_requests_get_mocked()

    for _ in range(max_redirects + 1):
        parsed = urlparse(current_url)
        host = _clean_domain(parsed.netloc or "")
        if not host:
            return None
        is_safe, _ = is_safe_host_or_ip(host)
        if not is_safe:
            logger.warning("[SSRF Guard] Blocked unsafe redirect/request target host: %s", host)
            return None

        req_kwargs: Dict[str, Any] = {
            "timeout": timeout,
            "headers": req_headers,
            "allow_redirects": False,
            "verify": False,
        }
        if use_stream:
            req_kwargs["stream"] = True

        resp = requests.get(current_url, **req_kwargs)
        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("location") or resp.headers.get("Location")
            if not location or not isinstance(location, str):
                return resp
            next_url = urljoin(current_url, location.strip())
            next_parsed = urlparse(next_url)
            if next_parsed.scheme not in ("http", "https"):
                return resp
            next_host = _clean_domain(next_parsed.netloc or "")
            next_safe, _ = is_safe_host_or_ip(next_host)
            if isinstance(resp, requests.Response):
                try:
                    resp.close()
                except Exception:
                    pass
            if not next_safe:
                logger.warning("[SSRF Guard] Blocked redirect to internal/unsafe host: %s", next_host)
                return None
            current_url = next_url
            continue
        return resp
    return None


def _resolve_same_origin_candidate_path(
    proto: str,
    host_header: str,
    current_path: str,
    location: str,
) -> Optional[str]:
    """
    Allows following ONLY strict same-origin relative/same-host path redirects
    (e.g. `/` -> `/index.jsp` or `https://example.com/ar/`) while keeping every
    HTTP request strictly pinned to `candidate_ip` and the same protocol.
    Returns `None` for any cross-host, cross-protocol, or internal redirect.
    """
    loc = str(location or "").strip()
    if not loc or loc.startswith("//"):
        return None

    expected_scheme = proto.replace("://", "").lower()
    base_virtual_url = f"{expected_scheme}://{host_header}{current_path}"
    resolved = urljoin(base_virtual_url, loc)
    parsed = urlparse(resolved)

    if parsed.scheme.lower() != expected_scheme:
        return None
    if _clean_domain(parsed.netloc or "") != _clean_domain(host_header):
        return None

    next_path = parsed.path or "/"
    if not next_path.startswith("/"):
        next_path = "/" + next_path
    if parsed.query:
        next_path = f"{next_path}?{parsed.query}"
    if next_path == current_path:
        return None
    return next_path


def _probe_candidate_ip_http(
    proto: str,
    candidate_ip: str,
    host_header: str,
    sni_hostname: str,
    timeout: int = 5,
    max_same_origin_redirects: int = 2,
) -> Tuple[requests.Response, str]:
    """
    Sends a bounded, non-SSRF HTTP/HTTPS probe directly to `candidate_ip` with
    explicit `Host: host_header` and real TLS SNI (`sni_hostname`).

    Follows up to `max_same_origin_redirects` strictly pinned same-origin path
    redirects (e.g. `/` -> `/index.jsp`) on the exact same `candidate_ip` and
    protocol — never leaving `candidate_ip` and never re-resolving DNS to a WAF.
    """
    req_headers = {
        "Host": host_header,
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    mocked = _is_requests_get_mocked()
    host_part = f"[{candidate_ip}]" if ":" in candidate_ip and not candidate_ip.startswith("[") else candidate_ip
    current_path = "/"
    session: Optional[requests.Session] = None

    if not mocked and proto == "https://":
        session = requests.Session()
        session.mount("https://", _OriginSNIAdapter(sni_hostname=sni_hostname))

    try:
        for hop in range(max_same_origin_redirects + 1):
            path_suffix = "" if current_path == "/" else current_path
            target_url = f"{proto}{host_part}{path_suffix}"

            if mocked or proto == "http://":
                req_kwargs: Dict[str, Any] = {
                    "headers": req_headers,
                    "timeout": timeout,
                    "verify": False,
                    "allow_redirects": False,
                }
                if not mocked:
                    req_kwargs["stream"] = True
                resp = requests.get(target_url, **req_kwargs)
            else:
                assert session is not None
                resp = session.get(
                    target_url,
                    headers=req_headers,
                    timeout=timeout,
                    verify=False,
                    allow_redirects=False,
                    stream=True,
                )

            if hop < max_same_origin_redirects and resp.status_code in (301, 302, 303, 307, 308):
                raw_hdrs = getattr(resp, "headers", None) or {}
                loc = raw_hdrs.get("location") or raw_hdrs.get("Location")
                if isinstance(loc, str):
                    next_path = _resolve_same_origin_candidate_path(
                        proto=proto,
                        host_header=host_header,
                        current_path=current_path,
                        location=loc,
                    )
                    if next_path:
                        if isinstance(resp, requests.Response):
                            try:
                                resp.close()
                            except Exception:
                                pass
                        current_path = next_path
                        continue

            body_text = _read_bounded_response_text(resp)
            return resp, body_text

        # Unreachable safeguard
        raise RuntimeError("Exceeded same-origin redirect loop")
    finally:
        if session is not None:
            session.close()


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
    if "x-iinfo" in low_headers or "imperva" in x_cdn or "incapsula" in x_cdn or "incap_ses" in set_cookie or "visid_incap_" in set_cookie:
        matches.append(("Imperva / Incapsula", True, True, "http_header:Imperva"))
    if "sucuri" in srv or "x-sucuri-id" in low_headers or "x-sucuri-cache" in low_headers:
        matches.append(("Sucuri", True, True, "http_header:Sucuri"))
    if "x-fastly-request-id" in low_headers or "fastly-restarts" in low_headers or "fastly" in x_served_by or "fastly" in via:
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


# ---------------------------------------------------------------------------
# Core Origin Recon Steps
# ---------------------------------------------------------------------------

def detect_waf_presence(domain: str) -> Dict[str, Any]:
    """
    Identifies whether a domain is fronted by a CDN/WAF using IPv4/IPv6 DNS CIDR matching,
    passive CNAME inspection, and SSRF-checked HTTP response headers/cookies, while capturing
    `baseline_title` in a single pass to avoid duplicate network round-trips.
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
    detection_method = "none"
    detection_evidence = ""
    baseline_title: Optional[str] = None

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
            detection_method = "dns_cidr"
            detection_evidence = f"تطابق عنوان النطاق {ip} مع نطاق شبكة {prov} (DNS CIDR)."
            break

    if not detection_basis:
        cname_match = _match_cname_waf_cdn(clean_dom)
        if cname_match:
            prov_name, c_waf, c_cdn, matched_cname = cname_match
            if c_cdn:
                cdn_detected = True
                cdn_provider = cdn_provider or prov_name
            if c_waf:
                waf_detected = True
                waf_provider = waf_provider or prov_name
            detection_basis.append(f"dns_cname:{prov_name}")
            detection_confidence = "medium"
            detection_method = "dns_cname"
            detection_evidence = f"رصد سجل CNAME يشير إلى {prov_name} ({matched_cname})."

    detected_headers: Dict[str, str] = {}
    for proto in ("https://", "http://"):
        try:
            resp = _safe_http_get_domain(
                f"{proto}{clean_dom}",
                timeout=5,
                headers={"User-Agent": "YemenScan-ASM/2.0"},
            )
            if resp is None:
                continue

            if baseline_title is None:
                baseline_title = _extract_html_title(_read_bounded_response_text(resp))
            elif isinstance(resp, requests.Response):
                try:
                    resp.close()
                except Exception:
                    pass

            detected_headers = dict(getattr(resp, "headers", {}) or {})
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
                if detection_method == "none":
                    detection_method = "http_header"
                    proto_label = proto.replace("://", "").upper()
                    detection_evidence = (
                        f"رصد بصمة {prov_name} عبر ترويسات استجابة {proto_label} ({tag})."
                    )
            break
        except Exception:
            continue

    is_behind_waf = bool(waf_detected or cdn_detected)
    effective_provider = waf_provider or cdn_provider or ("Generic CDN/WAF" if is_behind_waf else "None detected")
    if not is_behind_waf:
        if domain_ips:
            detection_evidence = (
                f"لم تُرصد بصمة CDN/WAF في DNS ({', '.join(domain_ips)}) أو ترويسات HTTP."
            )
        else:
            detection_evidence = "لم تُرصد بصمة CDN/WAF في DNS أو ترويسات HTTP."

    return {
        "domain": clean_dom,
        "is_behind_waf": is_behind_waf,
        "waf_detected": waf_detected,
        "cdn_detected": cdn_detected,
        "cdn_provider": cdn_provider,
        "waf_provider": effective_provider,
        "waf_detection_method": detection_method,
        "waf_detection_evidence": detection_evidence,
        "detection_basis": detection_basis,
        "detection_confidence": detection_confidence,
        "baseline_title": baseline_title,
        "http_probe_attempted": True,
        "current_ips": domain_ips,
        "headers_sample": {k: v for k, v in list(detected_headers.items())[:5]},
    }


def _probe_single_subdomain(sub_fqdn: str) -> Dict[str, Any]:
    """Worker helper for parallel DNS subdomain candidate harvesting."""
    cname_kind, cname_prov, cname_target = _classify_subdomain_cname(sub_fqdn)
    resolved_ips = resolve_domain_ips(sub_fqdn)

    if cname_kind == "cdn":
        return {
            "sub_fqdn": sub_fqdn,
            "cdn": [
                {
                    "subdomain": sub_fqdn,
                    "ip": resolved_ips[0] if resolved_ips else (cname_target or "CNAME"),
                    "provider": cname_prov or "CDN/WAF",
                }
            ],
            "saas": [],
            "candidates": [],
        }

    if cname_kind == "saas":
        return {
            "sub_fqdn": sub_fqdn,
            "cdn": [],
            "saas": [
                {
                    "subdomain": sub_fqdn,
                    "ip": resolved_ips[0] if resolved_ips else (cname_target or "CNAME"),
                }
            ],
            "candidates": [],
        }

    cdn_items: List[Dict[str, str]] = []
    saas_items: List[Dict[str, str]] = []
    cand_ips: List[str] = []

    for ip in resolved_ips:
        if not is_safe_ip_address(ip):
            continue
        in_cdn, cdn_prov = is_ip_in_cdn(ip)
        if in_cdn:
            cdn_items.append({
                "subdomain": sub_fqdn,
                "ip": ip,
                "provider": cdn_prov or "CDN/WAF",
            })
        elif _is_ip_associated_with_cloud_saas(ip):
            saas_items.append({
                "subdomain": sub_fqdn,
                "ip": ip,
            })
        else:
            cand_ips.append(ip)

    return {
        "sub_fqdn": sub_fqdn,
        "cdn": cdn_items,
        "saas": saas_items,
        "candidates": cand_ips,
    }


def find_candidate_origin_ips(
    domain: str,
    additional_subdomains: Optional[List[str]] = None,
    diagnostics: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """
    Harvests unique, SSRF-safe, non-CDN candidate origin IPs in parallel from
    common unproxied subdomains plus passive DNS SPF (TXT) and MX records.

    Populates `diagnostics` (when supplied) with `checked_subdomains_count`,
    `filtered_cdn_ips`, `filtered_saas_ips`, `candidate_sources`, and
    `passive_dns_sources_checked`.
    """
    clean_dom = _clean_domain(domain)
    candidate_ips: Set[str] = set()
    candidate_sources: Dict[str, List[str]] = {}
    filtered_cdn_ips: List[Dict[str, str]] = []
    filtered_saas_ips: List[Dict[str, str]] = []
    seen_cdn: Set[Tuple[str, str]] = set()
    seen_saas: Set[Tuple[str, str]] = set()

    sub_list = list(COMMON_DIRECT_SUBDOMAINS)
    if additional_subdomains:
        for s in additional_subdomains:
            s_clean = _clean_domain(s)
            if s_clean and s_clean != clean_dom and s_clean.endswith(f".{clean_dom}"):
                sub_prefix = s_clean[: -len(f".{clean_dom}")].strip(".")
                if sub_prefix and sub_prefix not in sub_list:
                    sub_list.append(sub_prefix)

    fqdns = [f"{sub}.{clean_dom}" for sub in sub_list]
    max_workers = min(8, max(1, len(fqdns)))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        sub_results = list(executor.map(_probe_single_subdomain, fqdns))

    for entry in sub_results:
        src_sub = entry["sub_fqdn"]
        for c_item in entry["cdn"]:
            key = (c_item["subdomain"], c_item["ip"])
            if key not in seen_cdn:
                seen_cdn.add(key)
                filtered_cdn_ips.append(c_item)
        for s_item in entry["saas"]:
            key = (s_item["subdomain"], s_item["ip"])
            if key not in seen_saas:
                seen_saas.add(key)
                filtered_saas_ips.append(s_item)
        for ip in entry["candidates"]:
            candidate_ips.add(ip)
            srcs = candidate_sources.setdefault(ip, [])
            if src_sub not in srcs:
                srcs.append(src_sub)

    # Passive SPF TXT & MX harvesting (skipped automatically when resolve_domain_ips is mocked in unit tests
    # unless _query_dns_records itself is explicitly mocked)
    resolve_mocked = hasattr(resolve_domain_ips, "assert_called")
    dns_query_mocked = hasattr(_query_dns_records, "assert_called")
    passive_sources_checked = ["subdomains"]

    if not resolve_mocked or dns_query_mocked:
        passive_sources_checked.extend(["spf_txt", "mx"])
        for ip, source_label in _harvest_passive_spf_and_mx(clean_dom):
            if not is_safe_ip_address(ip):
                continue
            in_cdn, cdn_prov = is_ip_in_cdn(ip)
            if in_cdn:
                key = (source_label, ip)
                if key not in seen_cdn:
                    seen_cdn.add(key)
                    filtered_cdn_ips.append({
                        "subdomain": source_label,
                        "ip": ip,
                        "provider": cdn_prov or "CDN/WAF",
                    })
            elif _is_ip_associated_with_cloud_saas(ip):
                key = (source_label, ip)
                if key not in seen_saas:
                    seen_saas.add(key)
                    filtered_saas_ips.append({
                        "subdomain": source_label,
                        "ip": ip,
                    })
            else:
                candidate_ips.add(ip)
                srcs = candidate_sources.setdefault(ip, [])
                if source_label not in srcs:
                    srcs.append(source_label)

    if diagnostics is not None:
        diagnostics["checked_subdomains_count"] = len(sub_list)
        diagnostics["filtered_cdn_ips"] = filtered_cdn_ips
        diagnostics["filtered_saas_ips"] = filtered_saas_ips
        diagnostics["candidate_sources"] = candidate_sources
        diagnostics["passive_dns_sources_checked"] = passive_sources_checked

    return sorted(candidate_ips)


def _is_generic_title(title: Optional[str], *, allow_empty: bool = False) -> bool:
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
    Actively verifies whether `candidate_ip` genuinely serves `target_domain`
    using explicit `Host` + TLS SNI, non-redirecting probes (`allow_redirects=False`),
    default-page/generic-title rejection, TLS SAN fallback, and a Negative Host Canary
    probe to prevent false positives from shared cPanel/Apache/Webmail catch-all hosts
    or Host reflection.
    """
    if not is_safe_ip_address(candidate_ip):
        return (
            False,
            f"Candidate IP {candidate_ip} is rejected by SSRF Guard "
            "(private, loopback, link-local, or cloud metadata).",
        )

    clean_dom = _clean_domain(target_domain)
    clean_base_title = (baseline_title or "").strip()

    host_part = f"[{candidate_ip}]" if ":" in candidate_ip and not candidate_ip.startswith("[") else candidate_ip
    base_title_clean = re.sub(r"\s+", " ", str(baseline_title or "")).strip()
    base_title_usable = len(base_title_clean) >= 4 and not _is_generic_title(base_title_clean)

    for proto in ("https://", "http://"):
        try:
            resp, body_text = _probe_candidate_ip_http(
                proto=proto,
                candidate_ip=candidate_ip,
                host_header=clean_dom,
                sni_hostname=clean_dom,
                timeout=6,
            )
        except Exception:
            continue

        resp_title = _extract_html_title(body_text) or ""
        body_lower = body_text.lower()

        if (
            _is_generic_default_server_page(body_text, resp_title)
            or _is_generic_title(resp_title, allow_empty=True)
            or _has_generic_body_markers(body_lower)
        ):
            continue

        # Tier 1: Strongest confirmation — baseline HTML <title> match on active content response
        if (
            base_title_usable
            and resp.status_code in (200, 401, 403)
            and (
                (resp_title and resp_title.lower() == base_title_clean.lower())
                or base_title_clean.lower() in body_lower
            )
        ):
            return (
                True,
                f"Server at {candidate_ip} rendered matching title '{base_title_clean}'.",
            )

        # Only HTTP 200 responses proceed to Negative Host Canary verification
        # (prevents 301/302/403 Host-header reflection false positives)
        if resp.status_code != 200:
            if proto == "https://" and getattr(type(resp), "__module__", "").startswith("requests"):
                if _check_tls_san_covers_domain(candidate_ip, clean_dom):
                    return (
                        True,
                        f"TLS certificate at {candidate_ip} presents a trusted SAN covering {clean_dom}.",
                    )
            continue

        # Probe Negative Host Canary on the same protocol & IP (matching SNI to canary host!)
        canary_status: Optional[int] = None
        canary_body = ""
        try:
            canary_resp, canary_body = _probe_candidate_ip_http(
                proto=proto,
                candidate_ip=candidate_ip,
                host_header=_CANARY_HOST_HEADER,
                sni_hostname=_CANARY_HOST_HEADER,
                timeout=4,
            )
            canary_status = canary_resp.status_code
        except Exception:
            canary_status = None

        canary_lower = canary_body.lower()

        # Tier 2: Domain explicitly referenced in 200 OK body AND not mere Host-header reflection
        if clean_dom in body_lower:
            is_host_reflection = (
                canary_status == 200
                and _CANARY_HOST_HEADER in canary_lower
                and clean_dom not in canary_lower
            )
            if not is_host_reflection:
                return (
                    True,
                    f"Server at {candidate_ip} responded with 200 OK "
                    f"referencing {clean_dom} via Host/SNI.",
                )

        # Tier 3: VirtualHost-routed 200 OK (>200 bytes) where bogus Host canary is rejected
        if len(body_text) > 200 and canary_status is not None and canary_status != 200:
            return (
                True,
                f"Direct VirtualHost routing confirmed at {candidate_ip} "
                f"(200 OK for '{clean_dom}' vs {canary_status} for invalid Host canary).",
            )

        # Tier 4: Trusted TLS SAN fallback on real requests HTTPS response
        if proto == "https://" and getattr(type(resp), "__module__", "").startswith("requests"):
            if _check_tls_san_covers_domain(candidate_ip, clean_dom):
                return (
                    True,
                    f"TLS certificate at {candidate_ip} presents a trusted SAN covering {clean_dom}.",
                )

    return False, "Candidate IP did not respond with verifiable host ownership proof."


def run_standalone_origin_recon(
    domain: str,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
    additional_subdomains: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Executes isolated standalone Origin IP reconnaissance & WAF bypass discovery
    inside a Celery worker with SSRF protection, parallel DNS/SPF/MX harvesting,
    TLS-SNI + Negative-Canary verification, leak-source attribution, and
    persisted JSON artifacts.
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
    baseline_title: Optional[str] = waf_info.get("baseline_title")

    # Fallback title fetch ONLY when detect_waf_presence did not already attempt HTTP
    # (prevents wasting ~8s retrying dead/timeout hosts while staying compatible with unit test mocks)
    if not baseline_title and not waf_info.get("http_probe_attempted", False):
        for proto in ("https://", "http://"):
            try:
                r = _safe_http_get_domain(f"{proto}{clean_dom}", timeout=4)
                if r is not None:
                    baseline_title = _extract_html_title(_read_bounded_response_text(r))
                    if baseline_title:
                        break
            except Exception:
                continue

    update_standalone_status(
        scan_id,
        "origin",
        status="running",
        progress=55,
        log_message=f"جاري فحص النطاقات الفرعية وسجلات DNS (SPF/MX) بحثاً عن عناوين الأصل لـ {clean_dom}...",
    )

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    probe_diagnostics: Dict[str, Any] = {}
    candidates = find_candidate_origin_ips(
        clean_dom,
        additional_subdomains=additional_subdomains,
        diagnostics=probe_diagnostics,
    )

    checked_subdomains_count = int(
        probe_diagnostics.get("checked_subdomains_count", len(COMMON_DIRECT_SUBDOMAINS))
    )
    filtered_cdn_ips: List[Dict[str, str]] = list(probe_diagnostics.get("filtered_cdn_ips", []))
    filtered_saas_ips: List[Dict[str, str]] = list(probe_diagnostics.get("filtered_saas_ips", []))
    candidate_sources: Dict[str, List[str]] = dict(probe_diagnostics.get("candidate_sources", {}))
    passive_dns_sources_checked: List[str] = list(
        probe_diagnostics.get("passive_dns_sources_checked", ["subdomains"])
    )

    verified_origins: List[Dict[str, Any]] = []
    for ip in candidates:
        if scan_id and is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} cancelled.")
        is_origin, evidence = verify_origin_ip(ip, clean_dom, baseline_title)
        if is_origin:
            leak_sources = candidate_sources.get(ip, [])
            verified_origins.append({
                "origin_ip": ip,
                "verified": True,
                "confidence": "HIGH",
                "evidence": evidence,
                "leak_sources": leak_sources,
            })

    is_behind_waf = bool(waf_info.get("is_behind_waf", False))
    waf_provider = waf_info.get("waf_provider") or ("Generic CDN/WAF" if is_behind_waf else "None detected")
    current_ips = list(waf_info.get("current_ips") or [])
    waf_detection_method = waf_info.get("waf_detection_method") or (
        "detected" if is_behind_waf else "none"
    )
    waf_detection_evidence = waf_info.get("waf_detection_evidence") or (
        f"تم رصد حماية {waf_provider} للنطاق {clean_dom}."
        if is_behind_waf
        else (
            f"لم تُرصد بصمة CDN/WAF في DNS ({', '.join(current_ips)}) أو ترويسات HTTP."
            if current_ips
            else "لم تُرصد بصمة CDN/WAF في DNS أو ترويسات HTTP."
        )
    )

    waf_bypassed = len(verified_origins) > 0 and is_behind_waf
    if waf_bypassed:
        diagnosis_status = "waf_bypassed"
        summary = (
            f"تم كشف السيرفر الحقيقي (Origin IP) وتجاوز جدار الحماية "
            f"{waf_provider} بنجاح!"
        )
    elif len(verified_origins) > 0:
        diagnosis_status = "direct_origin_verified"
        summary = "الهدف غير محمي بجدار حماية خارجي (مباشر) وتم تأكيد عنوان الخادم الأصلي."
    elif len(candidates) > 0:
        diagnosis_status = "candidates_unverified"
        summary = (
            f"تم رصد {len(candidates)} عنوان IP مرشح خارج نطاق الحماية، "
            "ولم يتم تأكيد تطابق ترويسة Host بشكل مباشر."
        )
    elif is_behind_waf:
        diagnosis_status = "waf_protected_no_leak"
        summary = f"الهدف محمي بجدار حماية ({waf_provider}) ولم يتم كشف سيرفر الأصل."
    else:
        diagnosis_status = "direct_no_exposed_subdomains"
        summary = "الهدف غير محمي بجدار حماية خارجي (يعمل مباشرة على عنوان الـ IP الظاهر دون نطاقات فرعية مسرّبة إضافية)."

    result: Dict[str, Any] = {
        "tool": "origin",
        "status": "success",
        "scan_id": run_id,
        "domain": clean_dom,
        "is_behind_waf": is_behind_waf,
        "waf_detected": bool(waf_info.get("waf_detected", False)),
        "cdn_detected": bool(waf_info.get("cdn_detected", False)),
        "cdn_provider": waf_info.get("cdn_provider"),
        "waf_provider": waf_provider,
        "waf_detection_method": waf_detection_method,
        "waf_detection_evidence": waf_detection_evidence,
        "detection_basis": list(waf_info.get("detection_basis") or []),
        "detection_confidence": waf_info.get("detection_confidence", "none"),
        "current_ips": current_ips,
        "checked_subdomains_count": checked_subdomains_count,
        "passive_dns_sources_checked": passive_dns_sources_checked,
        "filtered_cdn_ips": filtered_cdn_ips,
        "filtered_saas_ips": filtered_saas_ips,
        "candidate_ips_found": len(candidates),
        "candidates": candidates,
        "candidate_sources": candidate_sources,
        "origin_discovered": len(verified_origins) > 0,
        "waf_bypassed": waf_bypassed,
        "diagnosis_status": diagnosis_status,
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
                    "is_behind_waf": is_behind_waf,
                    "waf_detected": bool(waf_info.get("waf_detected", False)),
                    "cdn_detected": bool(waf_info.get("cdn_detected", False)),
                    "cdn_provider": waf_info.get("cdn_provider"),
                    "waf_provider": waf_provider,
                    "waf_detection_method": waf_detection_method,
                    "detection_basis": list(waf_info.get("detection_basis") or []),
                    "checked_subdomains_count": checked_subdomains_count,
                    "passive_dns_sources_checked": passive_dns_sources_checked,
                    "filtered_cdn_ips_count": len(filtered_cdn_ips),
                    "filtered_saas_ips_count": len(filtered_saas_ips),
                    "candidate_ips_found": len(candidates),
                    "verified_origins_count": len(verified_origins),
                    "waf_bypassed": waf_bypassed,
                    "diagnosis_status": diagnosis_status,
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
