"""
Strict Pseudonymization Engine for YemScan ISAE (Phase 4 — Section 7, ADR-001).

Replaces target-identifying data with deterministic, analysis-scoped aliases matching
Phase 3 contract patterns:
- Root Target Domain: `TARGET_DOMAIN_1`, `TARGET_DOMAIN_2`, ...
- Subdomain:          `SUBDOMAIN_01.TARGET_DOMAIN_1`, ...
- Hostname:           `HOST_01`, ...
- IPv4:               `IP_HOST_01`, ...
- IPv6:               `IP_V6_01`, ...
- Origin IP:          `IP_ORIGIN_01`, ...
- Scan:               `SCAN_01`, ...
- Asset:              `A_0001`, ...
- Finding:            `F_0001`, ...
- Evidence:           `EV_0001`, ...
- Enrichment ref:     `EREF_0001`, ...

Guarantees:
- Handles IDN / Punycode normalization (`münchen.example` == `xn--mnchen-3ya.example`).
- Handles IPv4 and canonical compressed IPv6 (`2001:0db8::1` == `2001:db8::1`).
- Handles URL parsing (`urlsplit`) + bounded URL-decoded forms without corrupting paths/ports.
- Boundary-aware replacement: NEVER alters `CVE-*`, `CWE-*`, `CVSS:*`, OWASP IDs, or software versions.
- Deterministic within one `(owner_id, scan_id, analysis_id)` map across all batches.
- Never mutates original inputs.
- Honest limitation: pseudonymization reduces direct target identification but does NOT
  guarantee 100% anonymity against indirect re-identification from unique technical fingerprints.
"""

from __future__ import annotations

import copy
import ipaddress
import re
from collections.abc import Mapping
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit, urlunsplit

from core.ai_analysis.exceptions import PseudonymizationError
from core.ai_analysis.privacy.ip_detection import (
    iter_real_ipv4_matches,
    iter_real_ipv6_matches,
)
from core.ai_analysis.privacy.mapping import PseudonymizationMap
from core.ai_analysis.repositories import AccessContext

_PROTECTED_REF_TOKEN_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,7}|CWE-\d{1,5}|CVSS:\d\.\d/[^\s,;]+|A\d{2}:20\d{2}|API\d{1,2}:20\d{2})\b"
)
_EXISTING_ALIAS_HOST_RE = re.compile(
    r"^(?:(?:SUBDOMAIN_\d{2,}\.)?TARGET_DOMAIN_\d+|HOST_\d{2,}|IP_(?:HOST|ORIGIN|V6)_\d{2,})$",
    re.IGNORECASE,
)
_URL_SCHEME_RE = re.compile(
    r"https?://(?:(?:\[(?:REDACTED|BLOCKED)_[A-Z0-9_]+\])|(?:\[[0-9A-Fa-f:]+\])|[^\s'\"<>\]\)\\])+",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"(?<![0-9A-Za-z._-])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z._-])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


def normalize_domain_idn(domain: str) -> str:
    """Normalizes domain/subdomain to lowercase ASCII Punycode (IDNA) without trailing dot."""
    cleaned = domain.strip().rstrip(".").lower()
    if not cleaned:
        raise PseudonymizationError("Domain cannot be empty.")
    try:
        return cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise PseudonymizationError(f"Invalid IDN/domain syntax: {exc}") from exc


def normalize_ip(ip_text: str) -> Tuple[str, str]:
    """Returns `(namespace, canonical_ip_str)` where namespace is `'ipv4'` or `'ipv6'`."""
    cleaned = ip_text.strip().strip("[]")
    # Strip optional link-local zone identifier (e.g. `fe80::1%eth0`) so interface names never leak
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise PseudonymizationError(f"Invalid IP address syntax: {exc}") from exc
    return ("ipv4" if addr.version == 4 else "ipv6"), addr.compressed


class StrictPseudonymizer:
    """
    Deterministic, analysis-scoped pseudonymizer backed by an in-memory `PseudonymizationMap`.
    """

    def __init__(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        mapping: Optional[PseudonymizationMap] = None,
    ) -> None:
        self._access = access
        self._analysis_id = analysis_id
        self._map = mapping if mapping is not None else PseudonymizationMap(access=access, analysis_id=analysis_id)
        self._counters: Dict[str, int] = {
            "domain": 0,
            "subdomain": 0,
            "hostname": 0,
            "ipv4": 0,
            "ipv6": 0,
            "origin_ip": 0,
            "scan_id": 0,
            "asset_id": 0,
            "finding_id": 0,
            "evidence_id": 0,
            "enrichment_id": 0,
        }
        # Track registered root domains (normalized Punycode -> alias) & raw unicode variants
        self._root_domains: Dict[str, str] = {}
        self._domain_variants: Dict[str, str] = {}  # raw lowercase/unicode/punycode -> alias

    @property
    def mapping(self) -> PseudonymizationMap:
        return self._map

    def _next_counter(self, namespace: str) -> int:
        self._counters[namespace] += 1
        return self._counters[namespace]

    def pseudonymize_scan_id(self, scan_id: str) -> str:
        existing = self._map.get_alias(
            access=self._access, analysis_id=self._analysis_id, namespace="scan_id", original_value=scan_id
        )
        if existing:
            return existing
        alias = f"SCAN_{self._next_counter('scan_id'):02d}"
        return self._map.register(
            access=self._access, analysis_id=self._analysis_id, namespace="scan_id", original_value=scan_id, alias=alias
        )

    def pseudonymize_asset_id(self, asset_id: str, *, preferred_alias: Optional[str] = None) -> str:
        existing = self._map.get_alias(
            access=self._access, analysis_id=self._analysis_id, namespace="asset_id", original_value=asset_id
        )
        if existing:
            return existing
        alias = preferred_alias if preferred_alias else f"A_{self._next_counter('asset_id'):04d}"
        return self._map.register(
            access=self._access, analysis_id=self._analysis_id, namespace="asset_id", original_value=asset_id, alias=alias
        )

    def pseudonymize_finding_id(self, finding_id: str, *, preferred_alias: Optional[str] = None) -> str:
        existing = self._map.get_alias(
            access=self._access, analysis_id=self._analysis_id, namespace="finding_id", original_value=finding_id
        )
        if existing:
            return existing
        alias = preferred_alias if preferred_alias else f"F_{self._next_counter('finding_id'):04d}"
        return self._map.register(
            access=self._access,
            analysis_id=self._analysis_id,
            namespace="finding_id",
            original_value=finding_id,
            alias=alias,
        )

    def pseudonymize_evidence_id(self, evidence_id: str, *, preferred_alias: Optional[str] = None) -> str:
        existing = self._map.get_alias(
            access=self._access, analysis_id=self._analysis_id, namespace="evidence_id", original_value=evidence_id
        )
        if existing:
            return existing
        alias = preferred_alias if preferred_alias else f"EV_{self._next_counter('evidence_id'):04d}"
        return self._map.register(
            access=self._access,
            analysis_id=self._analysis_id,
            namespace="evidence_id",
            original_value=evidence_id,
            alias=alias,
        )

    def pseudonymize_enrichment_id(self, enrichment_id: str, *, preferred_alias: Optional[str] = None) -> str:
        existing = self._map.get_alias(
            access=self._access,
            analysis_id=self._analysis_id,
            namespace="enrichment_id",
            original_value=enrichment_id,
        )
        if existing:
            return existing
        alias = preferred_alias if preferred_alias else f"EREF_{self._next_counter('enrichment_id'):04d}"
        return self._map.register(
            access=self._access,
            analysis_id=self._analysis_id,
            namespace="enrichment_id",
            original_value=enrichment_id,
            alias=alias,
        )

    def pseudonymize_domain(self, domain: str) -> str:
        """Registers/returns `TARGET_DOMAIN_N` for a root target domain (IDN/Punycode unified)."""
        raw_lower = domain.strip().rstrip(".").lower()
        norm = normalize_domain_idn(domain)
        existing = self._map.get_alias(
            access=self._access, analysis_id=self._analysis_id, namespace="domain", original_value=norm
        )
        if existing:
            self._domain_variants[raw_lower] = existing
            return existing
        alias = f"TARGET_DOMAIN_{self._next_counter('domain')}"
        self._map.register(
            access=self._access, analysis_id=self._analysis_id, namespace="domain", original_value=norm, alias=alias
        )
        self._root_domains[norm] = alias
        self._domain_variants[norm] = alias
        self._domain_variants[raw_lower] = alias
        return alias

    def pseudonymize_subdomain(self, subdomain: str, *, root_domain: Optional[str] = None) -> str:
        """Registers/returns `SUBDOMAIN_NN.TARGET_DOMAIN_K` preserving root domain hierarchy."""
        raw_lower = subdomain.strip().rstrip(".").lower()
        norm = normalize_domain_idn(subdomain)

        # If exact root domain passed, return root alias
        if norm in self._root_domains:
            self._domain_variants[raw_lower] = self._root_domains[norm]
            return self._root_domains[norm]

        existing = self._map.get_alias(
            access=self._access, analysis_id=self._analysis_id, namespace="subdomain", original_value=norm
        )
        if existing:
            self._domain_variants[raw_lower] = existing
            return existing

        parent_alias: Optional[str] = None
        if root_domain is not None:
            parent_alias = self.pseudonymize_domain(root_domain)
        else:
            for r_norm, r_alias in sorted(self._root_domains.items(), key=lambda kv: len(kv[0]), reverse=True):
                if norm.endswith(f".{r_norm}"):
                    parent_alias = r_alias
                    break

        if parent_alias is None:
            # Derive root domain from last two labels cleanly without leaking original
            parts = norm.split(".")
            derived_root = ".".join(parts[-2:]) if len(parts) >= 2 else norm
            parent_alias = self.pseudonymize_domain(derived_root)
            if norm == derived_root:
                return parent_alias

        alias = f"SUBDOMAIN_{self._next_counter('subdomain'):02d}.{parent_alias}"
        self._map.register(
            access=self._access, analysis_id=self._analysis_id, namespace="subdomain", original_value=norm, alias=alias
        )
        self._domain_variants[norm] = alias
        self._domain_variants[raw_lower] = alias
        return alias

    def pseudonymize_hostname(self, hostname: str) -> str:
        """
        Pseudonymizes a host (IP, registered root domain, subdomain, bare hostname,
        `host:port`, `[IPv6]:port`, or `IP/CIDR`) while preserving port or CIDR suffix.
        """
        raw = hostname.strip()
        # Handle CIDR notation (`10.0.0.0/24`, `2001:db8::/32`)
        if "/" in raw and "://" not in raw:
            base_part, suffix_part = raw.split("/", 1)
            if suffix_part.isdigit():
                base_clean = base_part.strip().strip("[]").split("%", 1)[0]
                try:
                    addr = ipaddress.ip_address(base_clean)
                    max_prefix = 32 if addr.version == 4 else 128
                    if 0 <= int(suffix_part) <= max_prefix:
                        return f"{self.pseudonymize_ip(base_clean)}/{suffix_part}"
                except ValueError:
                    pass

        # Handle `[IPv6]:port` (e.g. `[2001:db8::1]:8443`)
        if raw.startswith("[") and "]:" in raw:
            bracket_host, port_part = raw[1:].split("]:", 1)
            if port_part.isdigit():
                return f"{self.pseudonymize_ip(bracket_host)}:{port_part}"

        # Handle `ipv4:port` or `domain:port` (exactly one colon and numeric port)
        if raw.count(":") == 1 and not raw.startswith("["):
            host_part, port_part = raw.split(":", 1)
            if port_part.isdigit():
                return f"{self.pseudonymize_hostname(host_part)}:{port_part}"

        cleaned = raw.strip("[]").rstrip(".")
        # 0. Preserve already-pseudonymized ISAE aliases idempotently (never re-alias TARGET_DOMAIN_1 -> HOST_01)
        if _EXISTING_ALIAS_HOST_RE.match(cleaned):
            return cleaned.upper()
        # 1. Check IPv4 / IPv6 (including optional link-local `%zone`)
        ip_cand = cleaned.split("%", 1)[0] if "%" in cleaned else cleaned
        try:
            ipaddress.ip_address(ip_cand)
            return self.pseudonymize_ip(ip_cand)
        except ValueError:
            pass

        # 2. Check domain / subdomain
        if "." in cleaned:
            norm = normalize_domain_idn(cleaned)
            if norm in self._root_domains:
                return self._root_domains[norm]
            for r_norm in self._root_domains:
                if norm.endswith(f".{r_norm}"):
                    return self.pseudonymize_subdomain(cleaned)
            # Standalone external/target domain
            return self.pseudonymize_domain(cleaned)

        # 3. Bare internal hostname (no dot)
        low = cleaned.lower()
        existing = self._map.get_alias(
            access=self._access, analysis_id=self._analysis_id, namespace="hostname", original_value=low
        )
        if existing:
            return existing
        alias = f"HOST_{self._next_counter('hostname'):02d}"
        self._map.register(
            access=self._access, analysis_id=self._analysis_id, namespace="hostname", original_value=low, alias=alias
        )
        self._domain_variants[low] = alias
        return alias

    def pseudonymize_ip(self, ip_text: str, *, is_origin: bool = False) -> str:
        """Pseudonymizes IPv4, IPv6, or Origin IP using canonical representation."""
        ip_ns, canonical_ip = normalize_ip(ip_text)
        ns = "origin_ip" if is_origin else ip_ns

        # Preserve consistent `IP_ORIGIN_NN` alias whenever a pre-registered origin IP
        # reappears in headers, URLs, curl commands, or security evidence.
        if not is_origin:
            existing_origin = self._map.get_alias(
                access=self._access,
                analysis_id=self._analysis_id,
                namespace="origin_ip",
                original_value=canonical_ip,
            )
            if existing_origin:
                return existing_origin

        existing = self._map.get_alias(
            access=self._access, analysis_id=self._analysis_id, namespace=ns, original_value=canonical_ip
        )
        if existing:
            return existing

        if is_origin:
            alias = f"IP_ORIGIN_{self._next_counter('origin_ip'):02d}"
        elif ip_ns == "ipv4":
            alias = f"IP_HOST_{self._next_counter('ipv4'):02d}"
        else:
            alias = f"IP_V6_{self._next_counter('ipv6'):02d}"

        return self._map.register(
            access=self._access, analysis_id=self._analysis_id, namespace=ns, original_value=canonical_ip, alias=alias
        )

    def pseudonymize_url(self, url: str) -> str:
        """
        Pseudonymizes the host/domain/IP inside a URL while preserving scheme, port,
        path, and safe query parameters. Also handles URL-encoded host references in path/query.
        """
        parsed = urlsplit(url)
        if not parsed.netloc:
            return self.pseudonymize_text(url)

        host = parsed.hostname
        if not host:
            return self.pseudonymize_text(url)

        host_alias = self.pseudonymize_hostname(host)
        port_part = f":{parsed.port}" if parsed.port is not None else ""
        userinfo_part = ""
        if "@" in parsed.netloc:
            userinfo_raw = parsed.netloc.rsplit("@", 1)[0]
            userinfo_part = f"{userinfo_raw}@"

        new_netloc = f"{userinfo_part}{host_alias}{port_part}"
        new_path = self.pseudonymize_text(parsed.path) if parsed.path else parsed.path
        new_query = self.pseudonymize_text(parsed.query) if parsed.query else parsed.query
        new_frag = self.pseudonymize_text(parsed.fragment) if parsed.fragment else parsed.fragment
        return urlunsplit((parsed.scheme, new_netloc, new_path, new_query, new_frag))

    def pseudonymize_text(self, text: str, *, field_context: Optional[str] = None) -> str:
        """
        Boundary- and context-aware pseudonymization over free text:
        - Protects CVE, CWE, CVSS vectors, OWASP codes, and software versions from accidental mutation.
        - Replaces embedded URLs via URL parser.
        - Replaces registered domains/subdomains/variants (longest-first, case-insensitive, boundary-checked).
        - Replaces real IPv6 addresses (including IPv4-mapped `::ffff:a.b.c.d`, compressed, full,
          bracketed, CIDR, header-adjacent, and link-local zones) BEFORE standalone IPv4.
        - Replaces real IPv4 addresses (standalone, IP:port, CIDR, HTTP headers, curl `--resolve`,
          nested JSON strings, URL-encoded query values) without corrupting 4-part software versions.
        """
        if not text:
            return text

        # 1. Shield authoritative security reference tokens so they can NEVER be corrupted
        shielded: List[str] = []

        def _shield(match: re.Match[str]) -> str:
            idx = len(shielded)
            shielded.append(match.group(0))
            return f"__ISAE_REF_SHIELD_{idx}__"

        working = _PROTECTED_REF_TOKEN_RE.sub(_shield, text)

        # 2. Pseudonymize embedded HTTP/HTTPS URLs
        working = _URL_SCHEME_RE.sub(lambda m: self.pseudonymize_url(m.group(0)), working)

        # 3. Replace registered domains/subdomains/IDN variants (longest first so subdomains win over root!)
        if self._domain_variants:
            for orig_variant, alias in sorted(
                self._domain_variants.items(), key=lambda kv: len(kv[0]), reverse=True
            ):
                if len(orig_variant) < 3:
                    continue
                pattern = re.compile(
                    rf"(?<![A-Za-z0-9_-]){re.escape(orig_variant)}(?![A-Za-z0-9_-])",
                    re.IGNORECASE,
                )
                working = pattern.sub(alias, working)
                # Also check URL-encoded variant if percent-encoding differs
                encoded_dot = orig_variant.replace(".", "%2e")
                if encoded_dot != orig_variant:
                    working = re.compile(re.escape(encoded_dot), re.IGNORECASE).sub(alias, working)

        # 4. Replace real IPv6 addresses FIRST (so IPv4-mapped `::ffff:192.0.2.1` maps as one IPv6 alias!)
        v6_matches = list(iter_real_ipv6_matches(working, field_context=field_context))
        if v6_matches:
            parts: List[str] = []
            cursor = 0
            for m6 in v6_matches:
                parts.append(working[cursor : m6.start])
                parts.append(self.pseudonymize_ip(m6.canonical_ip))
                cursor = m6.end
            parts.append(working[cursor:])
            working = "".join(parts)

        # 5. Replace real IPv4 addresses while preserving software versions (`Open Journal Systems:3.3.0.14`,
        #    `Apache/2.4.58.1`, `Chrome/128.0.0.0`, `cpe:2.3:...`, OIDs) intact
        v4_matches = list(iter_real_ipv4_matches(working, field_context=field_context))
        if v4_matches:
            parts = []
            cursor = 0
            for m4 in v4_matches:
                parts.append(working[cursor : m4.start])
                parts.append(self.pseudonymize_ip(m4.canonical_ip))
                cursor = m4.end
            parts.append(working[cursor:])
            working = "".join(parts)

        # 6. Restore shielded reference tokens intact
        for idx, token in enumerate(shielded):
            working = working.replace(f"__ISAE_REF_SHIELD_{idx}__", token)

        return working

    def pseudonymize_structured(
        self,
        data: Any,
        *,
        max_depth: int = 12,
        max_items: int = 2_000,
        parent_key: Optional[str] = None,
    ) -> Any:
        """
        Recursively pseudonymizes nested dicts/lists/tuples while passing parent field keys as
        context (`technologies`, `cpes`, `version`, etc.) without mutating the original object.
        """
        item_counter = [0]

        def _walk(node: Any, field_key: Optional[str], depth: int) -> Any:
            if depth > max_depth:
                raise PseudonymizationError(f"Structured data exceeds max_depth ({max_depth}).")
            item_counter[0] += 1
            if item_counter[0] > max_items:
                raise PseudonymizationError(f"Structured data exceeds max_items ({max_items}).")

            if isinstance(node, Mapping):
                out: Dict[str, Any] = {}
                for k, v in node.items():
                    k_str = self.pseudonymize_text(str(k))
                    out[k_str] = _walk(v, str(k), depth + 1)
                return out
            if isinstance(node, list):
                return [_walk(item, field_key, depth + 1) for item in node]
            if isinstance(node, tuple):
                return tuple(_walk(item, field_key, depth + 1) for item in node)
            if isinstance(node, str):
                return self.pseudonymize_text(node, field_context=field_key)
            return copy.deepcopy(node)

        return _walk(data, parent_key, 0)
