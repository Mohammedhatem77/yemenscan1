"""
Context-Aware IPv4 & IPv6 Detection Utilities for YemScan ISAE Privacy Core.

Design principles (Fail-Closed, Zero Broad Allowlists):
- Default classification for any syntactically valid IPv4/IPv6 address is REAL IP (sensitive).
- Positive network cues (URL scheme/authority, `:port`, `/CIDR`, URL path, `--resolve` `host:port:ip`,
  network/HTTP header keys, IPv4-mapped IPv6, RFC1918/loopback/link-local/RFC5737 ranges in ambiguous
  contexts) ALWAYS force classification as REAL IP.
- Only structurally unambiguous non-IP tokens are excluded from raw-IP detection:
  * CPE 2.2 / 2.3 product version fields (`cpe:2.3:a:vendor:product:3.3.0.14:...`)
  * Explicit version keywords (`version 3.3.0.14`, `ver=1.2.3.4`, `"version":"3.3.0.14"`, `v1.2.3.4`)
  * RFC 7231 `Product/X.Y.Z.W` software version tokens (strictly outside URL paths and non-network keys)
  * Technology-field `Product Name:X.Y.Z.W` fingerprints (e.g., `Open Journal Systems:3.3.0.14` in
    `technologies`/`cpes`/`webserver` or multi-word Title-Case software names in prose, never network keys)
  * 5+ segment OIDs (`1.3.6.1.4.1`) and SemVer prerelease tokens (`1.2.3.4-rc1`)
  * Non-IP double-colon programming namespace operators (`std::vector`, `App::Models::User`)
- Pure Python stdlib only (no external dependencies, no network, no persistence).
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Iterator, List, Literal, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit


@dataclass(frozen=True)
class IpMatch:
    """Validated real IPv4/IPv6 span located within text."""

    start: int
    end: int
    raw_text: str
    canonical_ip: str
    version: Literal[4, 6]


_PURE_VERSION_FIELDS: frozenset[str] = frozenset(
    {
        "version",
        "software_version",
        "product_version",
        "app_version",
        "api_version",
        "schema_version",
        "contract_version",
        "os_version",
        "kernel_version",
        "client_version",
        "server_version",
        "engine_version",
        "plugin_version",
        "pkg_version",
        "firmware_version",
        "sdk_version",
    }
)

# Structured JSON field names whose elements represent software/technology fingerprints or version strings.
_TECH_OR_VERSION_FIELDS: frozenset[str] = frozenset(
    {
        "technology",
        "technologies",
        "tech",
        "tech_stack",
        "cpe",
        "cpes",
        "webserver",
    }
) | _PURE_VERSION_FIELDS

# Network, IP, HTTP header, protocol, path, and log-event keywords that MUST NEVER be treated
# as software product prefixes before `:` or `/`.
_NETWORK_OR_NON_PRODUCT_KEYWORDS: frozenset[str] = frozenset(
    {
        "ip",
        "ips",
        "ipv4",
        "ipv6",
        "ip_address",
        "ip_addr",
        "ipaddr",
        "ipaddress",
        "host",
        "hosts",
        "hostname",
        "origin",
        "origins",
        "origin_ip",
        "origin_ips",
        "real_ip",
        "realip",
        "client",
        "clients",
        "client_ip",
        "remote",
        "remote_ip",
        "remote_addr",
        "src",
        "source",
        "source_ip",
        "src_ip",
        "dst",
        "dest",
        "destination",
        "dst_ip",
        "dest_ip",
        "addr",
        "address",
        "addresses",
        "target",
        "targets",
        "endpoint",
        "endpoints",
        "proxy",
        "proxies",
        "upstream",
        "backend",
        "backends",
        "peer",
        "peers",
        "node",
        "nodes",
        "gateway",
        "gw",
        "dns",
        "ns",
        "nameserver",
        "subnet",
        "cidr",
        "net",
        "network",
        "bind",
        "listen",
        "from",
        "to",
        "via",
        "for",
        "forwarded",
        "x-forwarded-for",
        "x-real-ip",
        "x-client-ip",
        "x-originating-ip",
        "cf-connecting-ip",
        "true-client-ip",
        "http",
        "https",
        "tcp",
        "udp",
        "ssh",
        "ftp",
        "smtp",
        "rdp",
        "tls",
        "ssl",
        "connect",
        "connect-to",
        "resolve",
        "ping",
        "scan",
        "asset",
        "assets",
        "api",
        "v1",
        "v2",
        "v3",
        "admin",
        "url",
        "uri",
        "href",
        "location",
        "referer",
        "referrer",
        "allow",
        "deny",
        "block",
        "blocked",
        "whitelist",
        "blacklist",
        "local",
        "public",
        "private",
        "internal",
        "external",
        "wan",
        "lan",
        "nat",
        "vip",
        "elb",
        "alb",
        "cdn",
        "waf",
        "edge",
        "ingress",
        "egress",
        "pod",
        "vm",
        "instance",
        "db",
        "database",
        "found",
        "error",
        "err",
        "warn",
        "warning",
        "info",
        "debug",
        "detected",
        "matched",
        "connected",
        "resolved",
        "leaked",
        "observed",
        "redirect",
        "listening",
        "binding",
        "server_ip",
        "host_ip",
        "peer_ip",
        "backend_ip",
        "upstream_ip",
        "a_record",
    }
)

# Standalone single-word prefix `Server:` is treated as network header; multi-word software names
# like `Apache HTTP Server:2.4.58.1` are handled separately.
_SINGLE_WORD_NETWORK_EXTRA: frozenset[str] = frozenset({"server", "servers", "service", "services"})

_EXPLICIT_VERSION_LABEL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_])"
    r"(?:version|ver|vers|release|rel|build|rev|revision|patch|"
    r"software_version|product_version|app_version|api_version|schema_version|"
    r"contract_version|os_version|kernel_version|client_version|server_version|"
    r"engine_version|plugin_version|pkg_version|firmware_version|sdk_version|v\.)"
    r'(?:\\?"|\')?\s*(?:[:=]\s*(?:\\?"|\')?|\s+)$',
    re.IGNORECASE,
)

_EXPLICIT_NON_IP_ID_LABEL_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_])"
    r"(?:oid|iso|itu|rfc|section|clause|chapter|paragraph|figure|table|requirement|spec|standard)"
    r"\s*(?:[:=#]\s*|\s+)$",
    re.IGNORECASE,
)

_CPE_VERSION_PREFIX_RE = re.compile(
    r"cpe:(?:2\.3:[aho]|/[aho]):[A-Za-z0-9._~-]+:[A-Za-z0-9._~-]+:$",
    re.IGNORECASE,
)

_RESOLVE_HOST_PORT_PREFIX_RE = re.compile(r":[0-9]{1,5}:$")

_RFC7231_PRODUCT_SLASH_RE = re.compile(
    r"(?:^|[\s\"'(\[,;{}]|\\[\"'])([A-Za-z][A-Za-z0-9._+-]{1,40})/$"
)

_MULTIWORD_TECH_COLON_RE = re.compile(
    r"(?:^|[\s\"'(\[,;{}]|\\[\"'])([A-Za-z][A-Za-z0-9._+-]*(?:\s+[A-Za-z0-9][A-Za-z0-9._+-]*)+):$"
)

_SINGLE_OR_MULTI_TECH_COLON_RE = re.compile(
    r"^\s*([A-Za-z][A-Za-z0-9 ._+-]{1,80}):$"
)

_PRECEDING_NETWORK_KEY_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]{0,40})(?:\\?[\"'])?\s*(?:[:=]\s*(?:\\?[\"'])?|\s+)$"
)

_PORT_AFTER_RE = re.compile(r"^(?::|%3[Aa])([0-9]{1,5})(?![0-9A-Za-z.:_-])")
_CIDR_AFTER_RE = re.compile(r"^(?:/|%2[Ff])([0-9]{1,2})(?![0-9A-Za-z./_-])")
_URL_PATH_AFTER_RE = re.compile(r"^/[A-Za-z0-9._~%/?#&=+-]+")

# Percent-encoded non-alphanumeric delimiter right before an IP (e.g. %2F10.0.0.5, %3A10.0.0.5, %3D10.0.0.5)
_PCT_DELIM_BEFORE_RE = re.compile(r"%([0-9A-Fa-f]{2})$")
_ALLOWED_PCT_DELIM_CHARS = frozenset(":/ =,@[(;&?\"'\r\n\t<>")

# Candidate IPv4 regex (context/boundaries verified in Python so URL-encoded & range forms work accurately)
_IPV4_CANDIDATE_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")

# Candidate IPv6 regex: IPv4-mapped branch FIRST, then `::`-prefixed IPv6, then `<hex>:`-prefixed IPv6.
# Never begins with a single stray leading colon (so `X-Real-IP:2001:db8::1` matches `2001:db8::1` cleanly).
_IPV6_CANDIDATE_RE = re.compile(
    r"(?:(?:[0-9A-Fa-f]{1,4}:){1,6}|::(?:[0-9A-Fa-f]{1,4}:){0,5})(?:\d{1,3}\.){3}\d{1,3}"
    r"|::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?"
    r"|[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}"
)

_LINK_LOCAL_ZONE_RE = re.compile(r"^%(?![0-9A-Fa-f]{2}(?:[^0-9A-Za-z]|$))([A-Za-z][A-Za-z0-9._-]{0,15})")
_PURE_HEX_GROUP_RE = re.compile(r"^[0-9A-Fa-f]{1,4}$")

_UNTRUSTED_ENVELOPE_RE = re.compile(
    r"(<UNTRUSTED_SCAN_DATA\b[^>]*>)(.*?)(</UNTRUSTED_SCAN_DATA>)",
    re.DOTALL,
)

# Ranges that are strongly indicative of real network addresses in ambiguous free-text colon forms
_RESERVED_OR_NET_TEST_V4_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)


def _is_reserved_or_test_v4(addr: ipaddress.IPv4Address) -> bool:
    return any(addr in net for net in _RESERVED_OR_NET_TEST_V4_NETWORKS)


def _is_network_keyword(token: str, *, include_single_server: bool = True) -> bool:
    low = token.strip().lower()
    if not low:
        return False
    if low.startswith("x-"):
        return True
    if low in _NETWORK_OR_NON_PRODUCT_KEYWORDS:
        return True
    if include_single_server and low in _SINGLE_WORD_NETWORK_EXTRA:
        return True
    return False


def _bounded_url_unquote(text: str, *, max_rounds: int = 2) -> str:
    if "%" not in text:
        return text
    cur = text
    for _ in range(max_rounds):
        dec = unquote(cur)
        if dec == cur:
            break
        cur = dec
    return cur


def _has_valid_ipv6_boundaries(text: str, start: int, end: int) -> bool:
    # Right boundary: must not continue into identifier/hex/colon
    if end < len(text):
        nxt = text[end]
        if nxt.isalnum() or nxt in ("_", ":"):
            return False
        # Do not cut inside an IPv4-like dotted tail (e.g., partial match before `.1`)
        if nxt == "." and end + 1 < len(text) and text[end + 1].isdigit():
            return False

    # Left boundary
    if start > 0:
        prev = text[start - 1]
        if prev.isalnum() or prev == "_":
            # Allow URL-encoded non-alphanumeric delimiter right before IPv6 (e.g. %5B2001:db8::1%5D)
            prefix = text[max(0, start - 3) : start]
            m_pct = _PCT_DELIM_BEFORE_RE.search(prefix)
            if m_pct:
                decoded_char = chr(int(m_pct.group(1), 16))
                if decoded_char not in _ALLOWED_PCT_DELIM_CHARS:
                    return False
            else:
                return False
        elif prev == ":":
            # Allow header/key colon immediately before IPv6 (e.g. `Host:2001:db8::1`, `X-Real-IP:fe80::1`),
            # while rejecting slices of overlong hex:hex:... chains (`1111:2222:...:9999`) or `::` splits.
            if start >= 2 and text[start - 2] == ":":
                return False
            before_colon = text[max(0, start - 48) : start - 1]
            m_tok = re.search(r"([A-Za-z0-9_-]+)$", before_colon)
            if not m_tok:
                return False
            tok = m_tok.group(1)
            if _PURE_HEX_GROUP_RE.match(tok):
                return False
    return True


def iter_real_ipv6_matches(
    text: str,
    *,
    field_context: Optional[str] = None,
) -> Iterator[IpMatch]:
    """Yields validated real IPv6 matches (including IPv4-mapped IPv6 and link-local zones)."""
    if ":" not in text:
        return
    last_end = -1
    for m in _IPV6_CANDIDATE_RE.finditer(text):
        start, end = m.start(), m.end()
        if start < last_end:
            continue
        raw = m.group(0)
        if not _has_valid_ipv6_boundaries(text, start, end):
            continue
        try:
            addr = ipaddress.IPv6Address(raw)
        except ValueError:
            continue

        # Exclude bare `::` in prose unless bracketed `[::]`, CIDR `::/0`, or network context
        if raw == "::":
            prev_ch = text[start - 1] if start > 0 else ""
            next_ch = text[end] if end < len(text) else ""
            is_bracketed = prev_ch == "[" and next_ch == "]"
            is_cidr = bool(re.match(r"^/(?:12[0-8]|1[01]\d|[1-9]?\d)(?!\d)", text[end:]))
            prefix = text[max(0, start - 32) : start]
            m_key = _PRECEDING_NETWORK_KEY_RE.search(prefix)
            has_net_ctx = (
                prefix.endswith(("://", "@"))
                or (m_key is not None and _is_network_keyword(m_key.group(1)))
            )
            if not (is_bracketed or is_cidr or has_net_ctx):
                continue

        # Optionally include link-local zone suffix (`fe80::1%eth0`) without swallowing URL %XX encoding
        match_end = end
        raw_full = raw
        if addr.is_link_local and end < len(text) and text[end] == "%":
            m_zone = _LINK_LOCAL_ZONE_RE.match(text[end:])
            if m_zone:
                match_end = end + m_zone.end()
                raw_full = text[start:match_end]

        last_end = match_end
        yield IpMatch(
            start=start,
            end=match_end,
            raw_text=raw_full,
            canonical_ip=addr.compressed,
            version=6,
        )


def _has_valid_ipv4_boundaries(text: str, start: int, end: int) -> bool:
    # Right boundary: reject 5-segment OIDs (`1.3.6.1.4`), SemVer prerelease (`1.2.3.4-beta`),
    # alphanumeric continuations (`1.2.3.4a`, `1.2.3.4_rc1`), while allowing trailing sentence dot,
    # `:port`, `/cidr`, `/path`, `-<digit>` IP ranges, and `%XX` URL-encoded delimiters.
    if end < len(text):
        nxt = text[end]
        if nxt.isalnum() or nxt == "_":
            return False
        if nxt == "." and end + 1 < len(text) and text[end + 1].isdigit():
            return False
        if nxt == "-" and end + 1 < len(text) and text[end + 1].isalpha():
            return False

    # Left boundary
    if start > 0:
        prev = text[start - 1]
        if prev.isalnum() or prev in (".", "_"):
            # Allow URL-encoded non-alphanumeric delimiter right before IPv4 (e.g. %2F10.0.0.5)
            prefix = text[max(0, start - 3) : start]
            m_pct = _PCT_DELIM_BEFORE_RE.search(prefix)
            if m_pct:
                decoded_char = chr(int(m_pct.group(1), 16))
                if decoded_char not in _ALLOWED_PCT_DELIM_CHARS:
                    return False
            else:
                return False
        elif prev == "-":
            # Allow IP range `192.0.2.1-192.0.2.50`; reject package versions like `openssl-1.1.1.2`
            before_dash = text[max(0, start - 16) : start - 1]
            if not re.search(r"(?:^|[^0-9A-Za-z.])(?:\d{1,3}\.){3}\d{1,3}$", before_dash):
                return False
    return True


def _has_positive_network_context_v4(prefix: str, suffix: str) -> bool:
    """Returns True when unambiguous network syntax surrounds the IPv4 candidate."""
    # 1. URL scheme / authority (`://`, `//`, `@`, or percent-encoded equivalents)
    if prefix.endswith(("://", "//", "@")):
        return True
    prefix_decoded = _bounded_url_unquote(prefix)
    if prefix_decoded != prefix and prefix_decoded.endswith(("://", "//", "@")):
        return True

    # 2. curl `--resolve host:443:1.2.3.4` / `--connect-to` pattern
    if _RESOLVE_HOST_PORT_PREFIX_RE.search(prefix):
        return True

    # 3. Valid TCP/UDP port immediately after (`1.2.3.4:8080` or `1.2.3.4%3A8080`)
    m_port = _PORT_AFTER_RE.match(suffix)
    if m_port:
        port_num = int(m_port.group(1))
        if 1 <= port_num <= 65535:
            return True

    # 4. Valid IPv4 CIDR immediately after (`10.0.0.0/24` or `10.0.0.0%2F24`)
    m_cidr = _CIDR_AFTER_RE.match(suffix)
    if m_cidr:
        prefix_len = int(m_cidr.group(1))
        if 0 <= prefix_len <= 32:
            return True

    # 5. URL path immediately after (`1.2.3.4/admin`)
    if _URL_PATH_AFTER_RE.match(suffix):
        return True

    # 6. Explicit network / HTTP header / CLI key immediately before
    m_key = _PRECEDING_NETWORK_KEY_RE.search(prefix_decoded)
    if m_key:
        key_tok = m_key.group(1)
        if _is_network_keyword(key_tok, include_single_server=False):
            return True
        if key_tok.strip().lower() in _SINGLE_WORD_NETWORK_EXTRA:
            # Treat `Server: 203.0.113.10` or standalone `Server:203.0.113.10` as network header,
            # while NOT falsely overriding multi-word software names like `Apache HTTP Server:2.4.58.1`.
            has_trailing_space = bool(prefix_decoded and prefix_decoded[-1].isspace())
            before_key = prefix_decoded[: m_key.start(1)].rstrip()
            preceded_by_word = bool(before_key and before_key[-1].isalnum())
            if has_trailing_space or not preceded_by_word:
                return True

    return False


def _is_unambiguous_non_ip_v4(
    text: str,
    start: int,
    end: int,
    addr: ipaddress.IPv4Address,
    *,
    field_context: Optional[str],
) -> bool:
    """
    Fail-Closed classifier: returns True ONLY when strong structural/contextual evidence proves
    the 4-octet dotted number is a software version or non-IP identifier (never a real IP).
    """
    prefix = text[max(0, start - 96) : start]
    suffix = text[end : min(len(text), end + 32)]

    # Positive network cues ALWAYS override any non-IP heuristic!
    if _has_positive_network_context_v4(prefix, suffix):
        return False

    # 1. CPE 2.2 / 2.3 version field (`cpe:2.3:a:vendor:product:3.3.0.14:...`)
    if _CPE_VERSION_PREFIX_RE.search(prefix):
        return True

    # 2. Explicit version keyword immediately preceding (`version 3.3.0.14`, `"version":"3.3.0.14"`, `ver=1.2.3.4`)
    if _EXPLICIT_VERSION_LABEL_RE.search(prefix) and not _is_reserved_or_test_v4(addr):
        return True

    # 2b. Standalone value inside an explicit pure-version JSON field (`{"version": "3.3.0.14"}`)
    norm_field = field_context.strip().lower() if isinstance(field_context, str) else ""
    if (
        norm_field in _PURE_VERSION_FIELDS
        and not text[:start].strip()
        and not text[end:].strip()
        and not _is_reserved_or_test_v4(addr)
    ):
        return True

    # 3. RFC 7231 `Product/X.Y.Z.W` software token (e.g. `Apache/2.4.58.1`, `Chrome/128.0.0.0`)
    #    Strictly excludes URL paths (`https://.../app/1.2.3.4` or `/hosts/1.2.3.4`) and network keys!
    prefix_unq = _bounded_url_unquote(prefix)
    m_slash = _RFC7231_PRODUCT_SLASH_RE.search(prefix_unq)
    if m_slash:
        product_tok = m_slash.group(1)
        if not _is_network_keyword(product_tok, include_single_server=True):
            # Ensure we are NOT inside a URL path segment
            token_start_in_prefix = m_slash.start(1)
            before_product = prefix_unq[:token_start_in_prefix]
            if not before_product.endswith(("/", "://")):
                return True

    # 4. Structured technology/version field (`technologies`, `cpes`, `webserver`, `version`):
    #    Allows Wappalyzer/httpx `Product:X.Y.Z.W` (no whitespace after `:`), e.g.
    #    `Open Journal Systems:3.3.0.14`, `WordPress:6.4.2.1`, while STILL catching bare IPs
    #    (`203.0.113.10`), URLs (`http://203.0.113.10`), and network-prefixed strings (`origin_ip:1.2.3.4`).
    if norm_field in _TECH_OR_VERSION_FIELDS:
        full_before = text[:start]
        full_after = text[end:].strip()
        if not full_after:
            m_tech = _SINGLE_OR_MULTI_TECH_COLON_RE.match(full_before)
            if m_tech:
                label = m_tech.group(1).strip()
                words = [w for w in re.split(r"\s+", label) if w]
                if (
                    words
                    and not _is_network_keyword(label, include_single_server=True)
                    and not _is_network_keyword(words[-1], include_single_server=(len(words) == 1))
                ):
                    return True

    # 5. Free-text multi-word Title-Case `Product Name:X.Y.Z.W` (no space after `:`),
    #    e.g. `"Open Journal Systems:3.3.0.14"`, `"Apache HTTP Server:2.4.58.1"`, `"jQuery UI:1.13.2.1"`.
    #    Never matches single-word `found:203.0.113.10`, `PrimaryDB:10.0.0.5`, HTTP headers (`Host: ...`),
    #    network keywords, or RFC1918/loopback/link-local/RFC5737 test IP ranges.
    m_multi = _MULTIWORD_TECH_COLON_RE.search(prefix)
    if m_multi and not _is_reserved_or_test_v4(addr):
        product_phrase = m_multi.group(1).strip()
        words = [w for w in re.split(r"\s+", product_phrase) if w]
        has_upper = any(ch.isupper() for ch in product_phrase)
        if (
            len(words) >= 2
            and has_upper
            and not _is_network_keyword(words[-1], include_single_server=False)
            and not _is_network_keyword(product_phrase, include_single_server=True)
        ):
            return True

    # 6. Explicit non-IP identifier prefix (`OID 1.3.6.1`, `Section 1.2.3.4`, `Clause 2.1.3.4`)
    if _EXPLICIT_NON_IP_ID_LABEL_RE.search(prefix) and not _is_reserved_or_test_v4(addr):
        return True

    return False


def iter_real_ipv4_matches(
    text: str,
    *,
    field_context: Optional[str] = None,
    excluded_spans: Sequence[Tuple[int, int]] = (),
) -> Iterator[IpMatch]:
    """Yields validated real IPv4 matches while avoiding non-IP software versions and OIDs."""
    if "." not in text:
        return
    for m in _IPV4_CANDIDATE_RE.finditer(text):
        start, end = m.start(), m.end()
        if any(es <= start and end <= ee for es, ee in excluded_spans):
            continue
        if not _has_valid_ipv4_boundaries(text, start, end):
            continue
        raw = m.group(0)
        try:
            addr = ipaddress.IPv4Address(raw)
        except ValueError:
            continue
        if _is_unambiguous_non_ip_v4(text, start, end, addr, field_context=field_context):
            continue
        yield IpMatch(
            start=start,
            end=end,
            raw_text=raw,
            canonical_ip=addr.compressed,
            version=4,
        )


def _contains_raw_ip_plain(text: str, *, field_context: Optional[str] = None) -> bool:
    v6_spans: List[Tuple[int, int]] = []
    for m6 in iter_real_ipv6_matches(text, field_context=field_context):
        return True
    for _m4 in iter_real_ipv4_matches(text, field_context=field_context, excluded_spans=v6_spans):
        return True
    return False


def _contains_raw_ip_string_leaf(
    text: str,
    *,
    field_context: Optional[str] = None,
    max_depth: int = 16,
    max_decode_rounds: int = 2,
    _depth: int = 0,
) -> bool:
    if not text:
        return False
    if _depth > max_depth:
        return True

    # 1. If the string contains an UntrustedContentGuard envelope (e.g., Gemini wire `contents[].parts[].text`),
    #    unwrap the inner JSON with exact field context AND inspect the outer envelope text too.
    if "<UNTRUSTED_SCAN_DATA" in text:
        matches = list(_UNTRUSTED_ENVELOPE_RE.finditer(text))
        if matches:
            pos = 0
            for m in matches:
                outer_before = text[pos : m.start()]
                if outer_before and _contains_raw_ip_plain(outer_before, field_context=field_context):
                    return True
                inner = m.group(2).strip()
                if inner:
                    if inner.startswith(("{", "[")):
                        try:
                            parsed_inner = json.loads(inner)
                            if contains_raw_ip_in_json(
                                parsed_inner,
                                max_depth=max_depth,
                                _depth=_depth + 1,
                            ):
                                return True
                        except (ValueError, TypeError):
                            if _contains_raw_ip_plain(inner, field_context=field_context):
                                return True
                    else:
                        if _contains_raw_ip_plain(inner, field_context=field_context):
                            return True
                pos = m.end()
            outer_after = text[pos:]
            if outer_after and _contains_raw_ip_plain(outer_after, field_context=field_context):
                return True
            return False

    # 2. If the leaf itself is a serialized JSON object/array string, inspect its parsed structure
    #    so nested JSON keys (like `"version":"3.3.0.14"` vs `"ip":"203.0.113.10"`) keep exact context
    #    AND unicode-escaped IPs (`\u0032\u0030\u0033.0.113.10`) are decoded before inspection.
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] in ("{", "[") and stripped[-1] in ("}", "]"):
        try:
            parsed_leaf = json.loads(stripped)
            if isinstance(parsed_leaf, (Mapping, list)):
                return contains_raw_ip_in_json(
                    parsed_leaf,
                    max_depth=max_depth,
                    parent_key=field_context,
                    _depth=_depth + 1,
                )
        except (ValueError, TypeError):
            pass

    # 3. Direct plain-text check
    if _contains_raw_ip_plain(text, field_context=field_context):
        return True

    # 4. Bounded URL-decoded check so percent-encoded IPs (`%32%30%33.0.113.10`, `%5B2001%3Adb8%3A%3A1%5D`)
    #    cannot evade detection.
    if "%" in text and max_decode_rounds > 0:
        decoded = _bounded_url_unquote(text, max_rounds=max_decode_rounds)
        if decoded != text and _contains_raw_ip_plain(decoded, field_context=field_context):
            return True

    return False


def contains_raw_ip_in_json(
    obj: Any,
    *,
    max_depth: int = 16,
    parent_key: Optional[str] = None,
    _depth: int = 0,
) -> bool:
    """
    Recursively inspects a parsed JSON structure (dicts/lists/tuples/strings) for real raw IPv4/IPv6
    addresses while preserving exact field-key context (`technologies`, `cpes`, `version`, etc.).
    Fails closed (returns True) if recursion depth exceeds `max_depth`.
    """
    if _depth > max_depth:
        return True
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            k_str = str(k)
            if _contains_raw_ip_plain(k_str):
                return True
            if contains_raw_ip_in_json(v, max_depth=max_depth, parent_key=k_str, _depth=_depth + 1):
                return True
        return False
    if isinstance(obj, (list, tuple)):
        for item in obj:
            if contains_raw_ip_in_json(item, max_depth=max_depth, parent_key=parent_key, _depth=_depth + 1):
                return True
        return False
    if isinstance(obj, str):
        return _contains_raw_ip_string_leaf(
            obj,
            field_context=parent_key,
            max_depth=max_depth,
            _depth=_depth + 1,
        )
    return False


def contains_raw_ip(
    text: str,
    *,
    field_context: Optional[str] = None,
    max_decode_rounds: int = 2,
) -> bool:
    """
    Public context-aware raw IPv4/IPv6 detector for both plain text and JSON payloads.
    """
    if not isinstance(text, str) or not text:
        return False
    return _contains_raw_ip_string_leaf(
        text,
        field_context=field_context,
        max_decode_rounds=max_decode_rounds,
    )


def extract_host_from_value(value: str) -> Optional[str]:
    """
    Extracts the bare hostname or IP (IPv4 or IPv6) from a URL, `[IPv6]:port`, bare IPv6,
    `IPv4:port`, `IP/CIDR`, `host:port`, or bare hostname without truncating IPv6 colons.
    """
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if "://" in cleaned:
        try:
            return urlsplit(cleaned).hostname
        except ValueError:
            return None

    # Strip CIDR or trailing path cleanly
    head = cleaned.split("/", 1)[0].strip()
    if not head:
        return None

    # Bracketed IPv6 (`[2001:db8::1]` or `[2001:db8::1]:8443`)
    if head.startswith("["):
        close_idx = head.find("]")
        if close_idx > 1:
            return head[1:close_idx].strip()

    # Bare IPv6 (contains >= 2 colons, e.g. `2001:db8::1`, `::ffff:192.0.2.1`, `fe80::1%eth0`)
    if head.count(":") >= 2:
        cand = head.split("%", 1)[0]
        try:
            ipaddress.IPv6Address(cand)
            return cand
        except ValueError:
            pass

    # Standard `host:port` or `ipv4:port` or bare host
    return head.split(":", 1)[0].strip() or None
