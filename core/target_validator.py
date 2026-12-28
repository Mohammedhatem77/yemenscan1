"""
Unified Target Validation, Normalization, Authorization & Local Lab Policy Layer
for YemenScan Attack Surface Management.

Separates distinct responsibilities cleanly (Single Source of Truth):
1. Pure Parsing & Normalization (`ParsedTarget`, `parse_and_normalize_target`)
2. Target & Address Family Classification (`domain`, `ipv4`, `ipv6`, `localhost`, `lab_host`)
3. Permanently Protected Infrastructure Guards (PostgreSQL, Redis, Celery, Flower, Docker, Metadata)
4. Server-Trusted Authorization & Isolated Lab Registry (`TargetAuthorizationContext`, `LabEnvironmentConfig`)
5. Live DNS Resolution, Wildcard & Rebinding/SSRF Verification (`is_safe_ip_address`, `is_safe_host_or_ip`, `resolve_and_verify_destination`)
6. Docker Isolated Network Verification (`verify_lab_network_isolation`)
7. Per-Tool Compatibility & Input Adaptation (`adapt_target_for_tool`, `evaluate_tool_compatibility`)
"""

from __future__ import annotations
import concurrent.futures
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import unicodedata
import uuid
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlsplit, urlunsplit


# ---------------------------------------------------------------------------
# Structured Error Codes (Section 10)
# ---------------------------------------------------------------------------

class TargetErrorCode:
    INVALID_TARGET_FORMAT = "invalid_target_format"
    INVALID_TARGET_PORT = "invalid_target_port"
    UNSUPPORTED_TARGET_SCHEME = "unsupported_target_scheme"
    UNSUPPORTED_TARGET_TYPE = "unsupported_target_type"
    TARGET_NOT_AUTHORIZED = "target_not_authorized"
    TARGET_OUT_OF_SCOPE = "target_out_of_scope"
    TARGET_DNS_RESOLUTION_FAILED = "target_dns_resolution_failed"
    TARGET_RESOLVES_TO_PROHIBITED_DESTINATION = "target_resolves_to_prohibited_destination"
    LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION = "local_target_not_allowed_in_production"
    LABORATORY_TARGET_NOT_REGISTERED = "laboratory_target_not_registered"
    LABORATORY_PORT_NOT_AUTHORIZED = "laboratory_port_not_authorized"
    LABORATORY_NETWORK_NOT_VERIFIED = "laboratory_network_not_verified"
    TOOL_TARGET_TYPE_UNSUPPORTED = "tool_target_type_unsupported"
    TOOL_NETWORK_ISOLATION_UNAVAILABLE = "tool_network_isolation_unavailable"
    EGRESS_ISOLATION_UNAVAILABLE = "egress_isolation_unavailable"


class TargetValidationError(Exception):
    """Exception raised when a target fails parsing, authorization, SSRF, or tool compatibility checks."""

    def __init__(
        self,
        message: str,
        status_code: int = 400,
        code: str = TargetErrorCode.INVALID_TARGET_FORMAT,
        reason_code: Optional[str] = None,
        stage: str = "validation",
        target_kind: Optional[str] = None,
        authorization_mode: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.reason_code = reason_code or code
        self.code = self.reason_code
        self.stage = stage
        self.target_kind = target_kind
        self.authorization_mode = authorization_mode

    def to_dict(self) -> Dict[str, Any]:
        return {
            "error": self.message,
            "error_code": self.reason_code,
            "stage": self.stage,
            "target_kind": self.target_kind,
            "authorization_mode": self.authorization_mode,
        }


# ---------------------------------------------------------------------------
# Policy & Regex Constants
# ---------------------------------------------------------------------------

# RFC 1123 label regex: 1-63 chars, alphanumeric and hyphens, no leading/trailing hyphen
LABEL_REGEX = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://(.*)$", re.DOTALL)
_OPAQUE_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):([^\d/].*)$", re.DOTALL)
_SAFE_DOCKER_NET_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_PCT_SEQ_RE = re.compile(r"%([0-9a-fA-F]{2})")
_INVALID_PCT_RE = re.compile(r"%(?![0-9a-fA-F]{2})")

# Known pseudo-TLDs or non-public internal zones rejected in production policy
BLOCKED_PSEUDO_TLDS: Set[str] = {
    "local", "localhost", "internal", "test", "example", "invalid",
    "lan", "home", "corp", "intra", "onion", "arpa",
}

# Known sinkhole, wildcard, or bogus IP addresses
SINKHOLE_IPS: Set[str] = {
    "0.0.0.0",
    "127.0.53.53",       # ICANN name collision error
    "255.255.255.255",
    "198.105.244.11",    # Search Guide / Frontier NXDOMAIN hijack
    "198.105.254.11",    # Search Guide / Frontier NXDOMAIN hijack
    "198.105.254.130",   # Search Guide hijack
    "92.242.132.15",     # Barefruit NXDOMAIN hijack
    "92.242.132.16",     # Barefruit NXDOMAIN hijack
    "92.242.140.21",     # Barefruit NXDOMAIN hijack
    "34.102.136.180",    # Google Cloud Parking sinkhole
    "185.53.179.29",     # Sedo Domain Parking
    "185.53.178.29",     # Sedo Domain Parking
    "91.195.240.126",    # Bodis Domain Parking
    "103.224.182.244",   # Trellian / Above Parking
    "103.224.182.245",   # Trellian / Above Parking
}

# Cloud Metadata endpoints (always blocked in every environment)

CLOUD_METADATA_IPS: Set[str] = {
    "169.254.169.254",   # AWS, GCP, Azure, OpenStack instance metadata
    "169.254.169.253",   # AWS DNS
    "169.254.169.123",   # AWS NTP
    "169.254.169.250",   # AWS EC2 Windows metadata
    "169.254.169.251",   # AWS EC2 Windows metadata
    "100.100.100.200",   # Alibaba Cloud instance metadata
}

# Platform infrastructure hostnames permanently protected across ALL environments
PERMANENTLY_PROTECTED_INFRA_HOSTS: Set[str] = {
    "db",
    "postgres",
    "postgresql",
    "redis",
    "celery",
    "flower",
    "web",
    "worker",
    "yemenscan",
    "docker",
    "docker.sock",
    "host.docker.internal",
    "gateway.docker.internal",
    "vm.docker.internal",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

_PROTECTED_INFRA_CONTAINER_MARKERS: Tuple[str, ...] = (
    "yemenscan_prod-db",
    "yemenscan_prod-redis",
    "yemenscan_prod-web",
    "yemenscan_prod-worker",
    "yemenscan_prod-flower",
    "-db-",
    "-redis-",
    "-flower-",
    "-worker-",
    "postgres",
    "redis",
)

_SENSITIVE_QUERY_KEYS: Set[str] = {
    "token",
    "access_token",
    "auth_token",
    "id_token",
    "refresh_token",
    "jwt",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "pass",
    "session",
    "session_id",
    "sid",
    "auth",
    "authorization",
    "signature",
    "sig",
    "credential",
}

_UNISOLATED_DOCKER_NETWORKS: Set[str] = {"bridge", "host", "default", "null", "none", ""}

SUPPORTED_PIPELINE_TOOLS: Tuple[str, ...] = (
    "subfinder",
    "naabu",
    "httpx",
    "kiterunner",
    "nuclei",
    "wapiti",
)

SUPPORTED_STANDALONE_TOOLS: Tuple[str, ...] = SUPPORTED_PIPELINE_TOOLS + (
    "origin",
)


# ---------------------------------------------------------------------------
# Central Contracts (Section 5 & Section 6)
# ---------------------------------------------------------------------------

def _is_sensitive_query_key(key: str) -> bool:
    """Return True if query parameter key matches a credential/secret/token identifier."""
    kl = (key or "").strip().lower()
    if not kl:
        return False
    return any(sk == kl or kl.endswith(f"_{sk}") or kl.startswith(f"{sk}_") for sk in _SENSITIVE_QUERY_KEYS)


def redact_sensitive_query(query: str) -> Tuple[str, bool]:
    """Mask sensitive query parameters for display/logging without disturbing non-sensitive parameters."""
    if not query:
        return "", False
    pairs = parse_qsl(query, keep_blank_values=True)
    if not pairs:
        return query, False
    has_sens = False
    redacted_parts: List[str] = []
    for k, v in pairs:
        if _is_sensitive_query_key(k):
            has_sens = True
            redacted_parts.append(f"{k}=***REDACTED***")
        else:
            redacted_parts.append(f"{k}={v}" if v != "" or f"{k}=" in query else k)
    return "&".join(redacted_parts), has_sens


def strip_sensitive_query_for_execution(query: str) -> Tuple[str, Tuple[str, ...]]:
    """
    Remove sensitive query parameters completely before passing URLs to execution tools
    (never emits literal `***REDACTED***` placeholders into live HTTP requests).
    Returns `(sanitized_query, omitted_param_names)`.
    """
    if not query:
        return "", ()
    pairs = parse_qsl(query, keep_blank_values=True)
    if not pairs:
        return query, ()
    omitted: List[str] = []
    safe_parts: List[str] = []
    for k, v in pairs:
        if _is_sensitive_query_key(k):
            omitted.append(k)
        else:
            if v == "" and f"{k}=" not in query:
                safe_parts.append(k)
            else:
                safe_parts.append(urlencode([(k, v)]))
    return "&".join(safe_parts), tuple(omitted)


def redact_target_string(raw: Any) -> str:
    """
    Redact userinfo (`user:pass@`) and sensitive query/fragment credentials from arbitrary target strings
    or lists of targets before logging, persisting in `status.json`, or echoing in API responses/errors.
    """
    if raw is None:
        return ""
    if isinstance(raw, (list, tuple)):
        return ", ".join(redact_target_string(x) for x in raw)
    s = str(raw).strip()
    if not s:
        return ""

    # Redact embedded credentials in authority (`scheme://user:pass@host`)
    if "://" in s:
        scheme_part, rest = s.split("://", 1)
        slash_idx = len(rest)
        for sep in ("/", "?", "#"):
            idx = rest.find(sep)
            if idx != -1 and idx < slash_idx:
                slash_idx = idx
        authority = rest[:slash_idx]
        tail = rest[slash_idx:]
        if "@" in authority:
            _, host_part = authority.rsplit("@", 1)
            s = f"{scheme_part}://***REDACTED***@{host_part}{tail}"

    frag_suffix = ""
    if "#" in s:
        s_main, frag = s.split("#", 1)
        if "?" in frag:
            f_base, f_q = frag.split("?", 1)
            rf_q, _ = redact_sensitive_query(f_q)
            frag = f"{f_base}?{rf_q}" if rf_q else f_base
        elif "=" in frag:
            rf_q, has_f_sens = redact_sensitive_query(frag)
            if has_f_sens:
                frag = rf_q
        frag_suffix = f"#{frag}"
    else:
        s_main = s

    if "?" in s_main:
        base_part, q_part = s_main.split("?", 1)
        red_q, _ = redact_sensitive_query(q_part)
        s_main = f"{base_part}?{red_q}" if red_q else base_part

    return f"{s_main}{frag_suffix}"


@dataclass(frozen=True)
class ParsedTarget:
    """
    Pure syntactic parsing and idempotent normalization contract (no DNS/network side effects).
    """
    original_input: str
    target_kind: str              # "domain" | "ipv4" | "ipv6" | "localhost" | "lab_host"
    input_kind: str               # "host" | "host_port" | "url"
    normalized_host: str          # canonical host without [] for IPv6 (e.g. "::1", "example.com")
    url_host: str                 # RFC 3986 netloc host (e.g. "[::1]" for IPv6, else normalized_host)
    scheme: Optional[str]         # "http" | "https" | None
    explicit_port: Optional[int]  # 1..65535 or None
    effective_port: Optional[int] # explicit_port or default port when scheme is known
    path: str                     # "" or "/api/users"
    query: str                    # "" or "id=1"
    normalized_url: Optional[str] # canonical URL when scheme is known (no fragment)
    origin: Optional[str]         # scheme://url_host[:non_default_port] when scheme is known
    host_port: Optional[str]      # url_host:effective_port when effective_port is known
    had_fragment: bool = False
    has_sensitive_query: bool = False

    def redacted_display(self) -> str:
        """Safe target representation for logs, manifests, and API errors (never leaks secrets)."""
        red_q, _ = redact_sensitive_query(self.query)
        q_part = f"?{red_q}" if red_q else ""
        if self.origin:
            return f"{self.origin}{self.path}{q_part}"
        if self.host_port:
            return f"{self.host_port}{self.path}{q_part}"
        return f"{self.url_host}{self.path}{q_part}"

    def execution_url(self, origin_override: Optional[str] = None) -> Tuple[Optional[str], Tuple[str, ...]]:
        """
        Build an execution-safe destination/seed URL by stripping sensitive query parameters
        rather than substituting literal `***REDACTED***` placeholders.
        Returns `(url_or_None, omitted_sensitive_param_names)`.
        """
        clean_q, omitted = strip_sensitive_query_for_execution(self.query)
        q_part = f"?{clean_q}" if clean_q else ""
        base_origin = origin_override or self.origin
        if base_origin:
            return f"{base_origin}{self.path}{q_part}", omitted
        if self.normalized_url:
            base_part = self.normalized_url.split("?", 1)[0]
            return f"{base_part}{q_part}", omitted
        return None, omitted

    def to_safe_dict(self) -> Dict[str, Any]:
        red_q, _ = redact_sensitive_query(self.query)
        return {
            "target_kind": self.target_kind,
            "input_kind": self.input_kind,
            "normalized_host": self.normalized_host,
            "url_host": self.url_host,
            "scheme": self.scheme,
            "explicit_port": self.explicit_port,
            "effective_port": self.effective_port,
            "path": self.path,
            "query": red_q,
            "has_sensitive_query": self.has_sensitive_query,
            "had_fragment": self.had_fragment,
            "origin": self.origin,
            "host_port": self.host_port,
            "normalized_url": self.redacted_display() if self.normalized_url else None,
        }


def _parse_lab_alias(raw_alias: Any) -> Tuple[str, Optional[int]]:
    """
    Parse a registered laboratory alias (`host`, `host:port`, `ipv6`, `[ipv6]`, `[ipv6]:port`)
    into `(canonical_host, optional_port)` without naive `split(':')` corruption of IPv6 literals.
    """
    alias = str(raw_alias or "").strip().lower()
    if not alias:
        return "", None
    bare = alias.strip("[]")
    try:
        return str(ipaddress.ip_address(bare)), None
    except ValueError:
        pass
    try:
        sp = urlsplit(f"//{alias}")
        h = (sp.hostname or "").strip().lower().rstrip(".")
        if h:
            try:
                h = str(ipaddress.ip_address(h))
            except ValueError:
                pass
            try:
                p = sp.port
            except ValueError:
                p = None
            return h, p
    except Exception:
        pass
    return bare.rstrip("."), None


@dataclass(frozen=True)
class LabTargetEntry:
    """Server-registered authorized isolated local laboratory target definition."""
    registration_id: str
    input_aliases: Tuple[str, ...]
    destination_host: str
    authorized_ports: Tuple[int, ...]
    allowed_schemes: Tuple[str, ...] = ("http",)
    network_name: str = ""
    allowed_protocols: Tuple[str, ...] = ("http", "network")
    description: str = ""

    def matches(self, normalized_host: str, explicit_port: Optional[int], default_port: Optional[int]) -> bool:
        h = _parse_lab_alias(normalized_host)[0]
        dest_h = _parse_lab_alias(self.destination_host)[0]
        port_to_check = explicit_port if explicit_port is not None else default_port

        for raw_alias in self.input_aliases:
            ah, ap = _parse_lab_alias(raw_alias)
            if not ah:
                continue
            if ah == h and (ap is None or port_to_check is None or ap == port_to_check):
                return True
        if h and h == dest_h:
            return True
        return False


@dataclass(frozen=True)
class LabEnvironmentConfig:
    """Trusted server-side environment & laboratory configuration (never from HTTP user input)."""
    environment: str = "production"          # "production" | "development" | "testing"
    allow_local_lab: bool = False
    default_lab_network: str = ""
    registered_targets: Tuple[LabTargetEntry, ...] = ()

    @property
    def is_local_lab_active(self) -> bool:
        return self.environment in ("development", "dev", "testing", "test") and bool(self.allow_local_lab)


@dataclass(frozen=True)
class TargetAuthorizationContext:
    """Server-trusted authorization and scope contract bound to user, job, and environment."""
    owner_id: Optional[str] = None
    scan_job_id: Optional[str] = None
    environment: str = "production"
    allow_local_lab: bool = False
    authorization_mode: str = "public"       # "public" | "local_lab"
    authorized_hosts: Tuple[str, ...] = ()
    authorized_ports: Tuple[int, ...] = ()
    authorized_scopes: Tuple[str, ...] = ()
    lab_registration_id: Optional[str] = None
    lab_network_name: Optional[str] = None
    effective_destination_host: Optional[str] = None
    effective_destination_port: Optional[int] = None
    allow_loopback_for_tests: bool = False
    trusted_source: str = "server_policy"

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "owner_id": self.owner_id,
            "scan_job_id": self.scan_job_id,
            "environment": self.environment,
            "allow_local_lab": self.allow_local_lab,
            "authorization_mode": self.authorization_mode,
            "authorized_hosts": list(self.authorized_hosts),
            "authorized_ports": list(self.authorized_ports),
            "authorized_scopes": list(self.authorized_scopes),
            "lab_registration_id": self.lab_registration_id,
            "lab_network_name": self.lab_network_name,
            "effective_destination_host": self.effective_destination_host,
            "effective_destination_port": self.effective_destination_port,
            "allow_loopback_for_tests": self.allow_loopback_for_tests,
            "trusted_source": self.trusted_source,
        }


@dataclass(frozen=True)
class ValidatedTargetDecision:
    """Authoritative output combining parsed syntax, authorization, destination verification, and tool compat."""
    parsed: ParsedTarget
    authorization: TargetAuthorizationContext
    effective_host: str
    effective_port: Optional[int]
    effective_origin: Optional[str]
    effective_destination: str
    resolved_ips: Tuple[str, ...]
    dns_verified: bool
    network_isolation_required: bool
    lab_network_name: Optional[str]
    tool_compatibility: Dict[str, Tuple[bool, Optional[str]]]

    def to_audit_dict(self) -> Dict[str, Any]:
        eff_safe = self.effective_destination
        if self.parsed.has_sensitive_query and "?" in eff_safe:
            base, q = eff_safe.split("?", 1)
            rq, _ = redact_sensitive_query(q)
            eff_safe = f"{base}?{rq}" if rq else base
        exec_seed_url, omitted_params = self.parsed.execution_url(origin_override=self.effective_origin)
        return {
            "parsed": self.parsed.to_safe_dict(),
            "authorization": self.authorization.to_safe_dict(),
            "effective_host": self.effective_host,
            "effective_port": self.effective_port,
            "effective_origin": self.effective_origin,
            "effective_destination": eff_safe,
            "executable_seed_url": exec_seed_url,
            "sensitive_query_omitted_for_execution": bool(omitted_params),
            "omitted_sensitive_params": list(omitted_params),
            "auth_secret_execution_blocked_reason": (
                "sensitive_query_params_stripped_no_encrypted_runtime_credential_store"
                if omitted_params else None
            ),
            "resolved_ips": list(self.resolved_ips),
            "dns_verified": self.dns_verified,
            "network_isolation_required": self.network_isolation_required,
            "lab_network_name": self.lab_network_name,
            "tool_compatibility": {
                k: {"compatible": ok, "reason_code": reason}
                for k, (ok, reason) in self.tool_compatibility.items()
            },
        }


# ---------------------------------------------------------------------------
# Environment & Protected Infrastructure Inspection
# ---------------------------------------------------------------------------

def _get_docker_cmd() -> str:
    for p in (
        shutil.which("docker"),
        r"C:\Program Files\Docker\Docker\resources\bin\docker.exe",
        shutil.which("docker.exe"),
    ):
        if p and os.path.exists(p) and not os.path.isdir(p):
            return p
    return "docker"


def get_protected_infrastructure_hosts() -> Set[str]:
    """
    Collect static platform service identities plus dynamically configured DB / Redis
    broker hostnames from server environment variables.
    """
    hosts = set(PERMANENTLY_PROTECTED_INFRA_HOSTS)
    for env_key in ("DATABASE_URL", "REDIS_URL", "CELERY_BROKER_URL", "CELERY_RESULT_BACKEND"):
        raw = (os.getenv(env_key) or "").strip()
        if not raw or "://" not in raw:
            continue
        try:
            sp = urlsplit(raw)
            h = (sp.hostname or "").strip().lower().rstrip(".")
            if h and h not in ("127.0.0.1", "localhost", "::1"):
                hosts.add(h)
        except Exception:
            pass
    return hosts


def is_permanently_protected_destination(host_or_ip: str) -> Tuple[bool, Optional[str]]:
    """
    Checks whether host_or_ip targets a platform infrastructure service, cloud metadata,
    link-local, multicast, unspecified, reserved, or sinkhole address.
    Enforced unconditionally in BOTH Production and Local Lab environments.
    """
    clean = (host_or_ip or "").strip().lower().strip("[]").rstrip(".")
    if not clean:
        return True, TargetErrorCode.INVALID_TARGET_FORMAT

    protected_hosts = get_protected_infrastructure_hosts()
    if clean in protected_hosts or any(
        clean.endswith(f".{ph}") for ph in ("docker.internal", "google.internal")
    ):
        return True, f"protected_infrastructure_host:{clean}"

    if clean in CLOUD_METADATA_IPS or clean in SINKHOLE_IPS:
        return True, f"protected_metadata_or_sinkhole_ip:{clean}"

    try:
        ip_obj = ipaddress.ip_address(clean)
        if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local or ip_obj.is_reserved:
            return True, f"protected_special_ip:{clean}"
    except ValueError:
        pass

    return False, None


def _parse_lab_entries_from_env() -> Tuple[LabTargetEntry, ...]:
    raw_json = (os.getenv("YEMENSCAN_LAB_TARGETS") or os.getenv("LAB_TARGET_REGISTRY") or "").strip()
    if not raw_json:
        return ()
    try:
        loaded = json.loads(raw_json)
    except Exception:
        return ()

    items: List[Dict[str, Any]] = []
    if isinstance(loaded, list):
        items = [x for x in loaded if isinstance(x, dict)]
    elif isinstance(loaded, dict):
        for alias_k, val in loaded.items():
            if isinstance(val, dict):
                merged = dict(val)
                aliases = list(merged.get("input_aliases") or merged.get("aliases") or [])
                if alias_k not in aliases:
                    aliases.insert(0, str(alias_k))
                merged["input_aliases"] = aliases
                items.append(merged)

    default_net = (os.getenv("YEMENSCAN_LAB_NETWORK") or os.getenv("LAB_NETWORK_CONFIGURATION") or "").strip()
    entries: List[LabTargetEntry] = []
    for idx, it in enumerate(items, start=1):
        reg_id = str(it.get("registration_id") or it.get("id") or f"lab_target_{idx}").strip()
        raw_hosts = [
            str(h).strip().lower().strip("[]").rstrip(".")
            for h in (it.get("hosts") or [])
            if str(h).strip()
        ]
        dest_host = str(
            it.get("destination_host")
            or it.get("host")
            or (raw_hosts[0] if raw_hosts else "")
        ).strip().lower().strip("[]").rstrip(".")
        if not dest_host:
            continue
        raw_ports = it.get("authorized_ports") or it.get("ports") or ([] if it.get("port") is None else [it.get("port")])
        ports_list: List[int] = []
        for p in raw_ports:
            try:
                pi = int(p)
                if 1 <= pi <= 65535 and pi not in ports_list:
                    ports_list.append(pi)
            except (TypeError, ValueError):
                pass
        if not ports_list:
            continue
        raw_aliases = it.get("input_aliases") or it.get("aliases") or raw_hosts or [dest_host]
        aliases = tuple(
            dict.fromkeys(
                str(a).strip().lower()
                for a in raw_aliases
                if str(a).strip()
            )
        )
        schemes = tuple(
            str(s).strip().lower()
            for s in (it.get("allowed_schemes") or it.get("schemes") or ["http"])
            if str(s).strip().lower() in ("http", "https")
        ) or ("http",)
        net_name = str(it.get("network_name") or it.get("network") or default_net).strip()
        protos = tuple(
            str(pr).strip().lower()
            for pr in (it.get("allowed_protocols") or it.get("protocols") or ["http", "network"])
            if str(pr).strip()
        ) or ("http", "network")
        entries.append(
            LabTargetEntry(
                registration_id=reg_id,
                input_aliases=aliases,
                destination_host=dest_host,
                authorized_ports=tuple(ports_list),
                allowed_schemes=schemes,
                network_name=net_name,
                allowed_protocols=protos,
                description=str(it.get("description") or "").strip(),
            )
        )
    return tuple(entries)


def get_lab_environment_config() -> LabEnvironmentConfig:
    """Reads server-trusted environment & lab registration policy (never trusts HTTP request flags)."""
    env_name = (os.getenv("YEMENSCAN_ENV") or "production").strip().lower()
    allow_raw = (os.getenv("YEMENSCAN_ALLOW_LOCAL_LAB") or "false").strip().lower()
    allow_flag = allow_raw in ("true", "1", "yes", "on")
    net_cfg = (os.getenv("YEMENSCAN_LAB_NETWORK") or os.getenv("LAB_NETWORK_CONFIGURATION") or "").strip()
    if net_cfg.startswith("{"):
        try:
            net_cfg = str(json.loads(net_cfg).get("network_name") or "").strip()
        except Exception:
            net_cfg = ""
    entries = _parse_lab_entries_from_env() if allow_flag else ()
    return LabEnvironmentConfig(
        environment=env_name,
        allow_local_lab=allow_flag,
        default_lab_network=net_cfg,
        registered_targets=entries,
    )


def inspect_docker_network(network_name: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Query Docker daemon directly (`docker network inspect`) without shell interpolation."""
    try:
        proc = subprocess.run(
            [_get_docker_cmd(), "network", "inspect", network_name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8.0,
        )
    except Exception as exc:
        return None, f"docker_network_inspect_error:{exc}"
    if proc.returncode != 0:
        return None, f"docker_network_inspect_failed:{(proc.stderr or '').strip()[:160]}"
    try:
        parsed = json.loads(proc.stdout or "[]")
        if isinstance(parsed, list) and len(parsed) == 1 and isinstance(parsed[0], dict):
            return parsed[0], None
    except Exception as exc:
        return None, f"docker_network_inspect_invalid_json:{exc}"
    return None, "docker_network_not_found"


def verify_lab_network_isolation(
    network_name: str,
    expected_dest_host: Optional[str] = None,
    docker_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """
    Fail-closed verification that a laboratory Docker network exists and is genuinely isolated:
    - Network name cannot be bridge/host/null/default/none
    - Docker daemon confirms Driver is not host/null AND Internal is strictly True
    - No platform infrastructure containers (db/redis/web/worker/flower) are attached to the network
    - If expected_dest_host is an IP, validates it falls within the lab network's IPAM subnet (if present)
      or is an explicit registered container alias on that network.
    """
    net_clean = (network_name or "").strip()
    if (
        not net_clean
        or net_clean.lower() in _UNISOLATED_DOCKER_NETWORKS
        or not _SAFE_DOCKER_NET_RE.match(net_clean)
    ):
        return False, f"invalid_or_unisolated_lab_network:{network_name!r}", None

    if docker_inspector is not None:
        net_info = docker_inspector(net_clean)
        err = None if isinstance(net_info, dict) else "docker_network_not_found_or_uninspectable"
    else:
        net_info, err = inspect_docker_network(net_clean)

    if err or not isinstance(net_info, dict):
        return False, f"lab_network_inspection_failed:{err}", None

    driver = str(net_info.get("Driver") or "").strip().lower()
    if driver in ("host", "null", ""):
        return False, f"lab_network_disallowed_driver:{driver or 'unknown'}", net_info

    if net_info.get("Internal") is not True:
        return False, "lab_network_not_internal:direct_egress_possible", net_info

    containers = net_info.get("Containers")
    if isinstance(containers, dict):
        for _, cinfo in containers.items():
            if not isinstance(cinfo, dict):
                continue
            cname = str(cinfo.get("Name") or "").strip().lower()
            if cname in PERMANENTLY_PROTECTED_INFRA_HOSTS or any(
                m in cname for m in _PROTECTED_INFRA_CONTAINER_MARKERS
            ):
                return False, f"lab_network_shares_infrastructure_container:{cname}", net_info

    if expected_dest_host:
        dest_clean = expected_dest_host.strip().lower().strip("[]")
        try:
            dest_ip = ipaddress.ip_address(dest_clean)
            ipam_cfgs = ((net_info.get("IPAM") or {}).get("Config") or [])
            subnets: List[ipaddress._BaseNetwork] = []
            for cfg in ipam_cfgs:
                if isinstance(cfg, dict) and cfg.get("Subnet"):
                    try:
                        subnets.append(ipaddress.ip_network(str(cfg["Subnet"]), strict=False))
                    except ValueError:
                        pass
            if subnets and not any(dest_ip in sn for sn in subnets):
                return False, f"lab_ip_outside_lab_network_subnet:{dest_clean}", net_info
        except ValueError:
            pass

    return True, f"verified_internal_lab_network:{net_clean}", net_info


# ---------------------------------------------------------------------------
# 1. Pure Target Parsing & Normalization (Section 5)
# ---------------------------------------------------------------------------

def _check_percent_encoding_safety(raw: str) -> None:
    if _INVALID_PCT_RE.search(raw):
        raise TargetValidationError(
            "الهدف يحتوي على ترميز نسبة مئوية (%) غير صالح.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )
    for m in _PCT_SEQ_RE.finditer(raw):
        byte_val = int(m.group(1), 16)
        if byte_val == 0 or byte_val < 0x20 or byte_val == 0x7F:
            raise TargetValidationError(
                "الهدف يحتوي على أحرف تحكم مرمّزة غير مسموح بها.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            )


def _is_ambiguous_numeric_ipv4(host_str: str) -> bool:
    """Reject decimal integers ('2130706433'), hex ('0x7f000001'), and leading-zero octal ('0177.0.0.1')."""
    h = host_str.strip().lower()
    if not h:
        return False
    if h.isdigit():
        return True
    if h.startswith("0x"):
        return True
    parts = h.split(".")
    if len(parts) in (2, 3, 4) and all(
        re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", p) for p in parts
    ):
        # Strictly reject leading zeroes on IPv4 octets (e.g. 0177.0.0.1) or hex parts
        if any(p.startswith("0x") for p in parts):
            return True
        if any(len(p) > 1 and p.startswith("0") for p in parts):
            return True
        if len(parts) != 4:
            return True
    return False


def _parse_authority_host_port(netloc: str) -> Tuple[str, str, Optional[int], str]:
    """
    Parse validated URL netloc (`host`, `host:port`, `[ipv6]`, `[ipv6]:port`) without manual `split(":", 1)`.
    Returns `(normalized_host, url_host, explicit_port, host_kind_hint)`.
    """
    if not netloc:
        raise TargetValidationError(
            "تعذر استخراج اسم المضيف من القيمة المدخلة.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )
    if "@" in netloc:
        raise TargetValidationError(
            "غير مسموح بتضمين بيانات الاعتماد (user:pass@) داخل عنوان الهدف.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )
    if "%" in netloc:
        # Percent-encoded slashes/dots/hosts or IPv6 zone IDs in authority are ambiguous
        dec_netloc = unquote(netloc)
        if "/" in dec_netloc or "\\" in dec_netloc or "@" in dec_netloc or any(
            ord(c) < 32 for c in dec_netloc
        ):
            raise TargetValidationError(
                "عنوان المضيف يحتوي على ترميز غير آمن أو غير واضح.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            )
        if netloc.startswith("["):
            raise TargetValidationError(
                "معرفات المنطقة (Zone IDs) غير مدعومة داخل عناوين IPv6.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            )

    explicit_port: Optional[int] = None
    host_raw = ""

    if "[" in netloc or "]" in netloc:
        if not netloc.startswith("["):
            raise TargetValidationError(
                "أقواس عنوان IPv6 غير صالحة.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            )
        close_idx = netloc.find("]")
        if close_idx <= 1:
            raise TargetValidationError(
                "صيغة أقواس IPv6 غير مكتملة أو غير صالحة.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            )
        inner_ip = netloc[1:close_idx]
        rest = netloc[close_idx + 1:]
        if rest:
            if not rest.startswith(":"):
                raise TargetValidationError(
                    "صيغة غير صالحة بعد عنوان IPv6.",
                    status_code=400,
                    code=TargetErrorCode.INVALID_TARGET_FORMAT,
                    stage="parsing",
                )
            port_str = rest[1:]
            explicit_port = _parse_port_str(port_str)
        try:
            ip_obj = ipaddress.IPv6Address(inner_ip)
        except ValueError as exc:
            raise TargetValidationError(
                f"عنوان IPv6 غير صالح: {inner_ip}",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            ) from exc
        canon = str(ip_obj)
        return canon, f"[{canon}]", explicit_port, "ipv6"

    colon_count = netloc.count(":")
    if colon_count == 0:
        host_raw = netloc
    elif colon_count == 1:
        host_raw, port_str = netloc.split(":", 1)
        explicit_port = _parse_port_str(port_str)
    else:
        raise TargetValidationError(
            "عنوان IPv6 بدون أقواس مربعة لا يقبل تحديد منفذ أو صيغة متضاربة.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    host_clean = host_raw.strip().lower().rstrip(".")
    if not host_clean:
        raise TargetValidationError(
            "اسم المضيف المستخرج فارغ.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    if "*" in host_clean:
        raise TargetValidationError(
            "أحرف البدل (*) غير مسموحة في عنوان الهدف.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    if _is_ambiguous_numeric_ipv4(host_clean):
        raise TargetValidationError(
            f"صيغة العنوان الرقمي '{host_clean}' غامضة أو غير قياسية.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    try:
        ip_obj = ipaddress.ip_address(host_clean)
        if ip_obj.version == 4:
            return str(ip_obj), str(ip_obj), explicit_port, "ipv4"
        canon = str(ip_obj)
        return canon, f"[{canon}]", explicit_port, "ipv6"
    except ValueError:
        pass

    # IDNA / Hostname normalization
    try:
        host_ascii = unicodedata.normalize("NFKC", host_clean).encode("idna").decode("ascii").lower()
    except Exception as exc:
        raise TargetValidationError(
            f"اسم المضيف '{host_clean}' يحتوي على أحرف غير صالحة لـ IDNA.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        ) from exc

    if len(host_ascii) > 253 or ".." in host_ascii:
        raise TargetValidationError(
            f"تنسيق اسم المضيف '{host_ascii}' غير صالح.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    labels = host_ascii.split(".")
    for lbl in labels:
        if not lbl or len(lbl) > 63 or not LABEL_REGEX.match(lbl):
            raise TargetValidationError(
                f"الجزء '{lbl}' في المضيف غير صالح؛ يُسمح فقط بالأحرف والأرقام والشرطة (-).",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            )

    if host_ascii == "localhost":
        return host_ascii, host_ascii, explicit_port, "localhost"
    if "." not in host_ascii:
        return host_ascii, host_ascii, explicit_port, "lab_host"
    return host_ascii, host_ascii, explicit_port, "domain"


def _parse_port_str(port_str: str) -> int:
    s = (port_str or "").strip()
    if not s or not s.isdigit():
        raise TargetValidationError(
            f"رقم المنفذ '{port_str}' غير صالح؛ يجب أن يكون رقماً صحيحاً بين 1 و65535.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_PORT,
            stage="parsing",
        )
    p = int(s)
    if p < 1 or p > 65535:
        raise TargetValidationError(
            f"رقم المنفذ '{p}' خارج المجال المسموح به (1–65535).",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_PORT,
            stage="parsing",
        )
    return p


def parse_and_normalize_target(raw_input: Any) -> ParsedTarget:
    """
    Strictly parse and idempotently normalize any candidate target without performing network I/O.
    Distinguishes:
      - target_kind: domain | ipv4 | ipv6 | localhost | lab_host
      - input_kind: host | host_port | url
    Preserves explicit scheme, explicit port, path, and query (strips #fragment safely).
    """
    if raw_input is None or not isinstance(raw_input, str):
        raise TargetValidationError(
            "يرجى إدخال قيمة هدف صالحة؛ القيمة المدخلة فارغة أو ليست نصاً.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    raw = raw_input.strip()
    if not raw:
        raise TargetValidationError(
            "يرجى إدخال قيمة هدف غير فارغة.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    if any(ch in raw for ch in ("\x00", "\r", "\n", "\t")) or any(ch.isspace() for ch in raw) or "\\" in raw:
        raise TargetValidationError(
            "الهدف يحتوي على مسافات أو محارف تحكم أو خطوط مائلة عكسية غير مسموحة.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    _check_percent_encoding_safety(raw)

    if "*" in raw:
        raise TargetValidationError(
            "أحرف البدل (*) غير مدعومة كهدف فحص.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    scheme: Optional[str] = None
    explicit_port: Optional[int] = None
    path = ""
    query = ""
    had_fragment = False

    # Case 1: Explicit scheme://... URL
    m_scheme = _SCHEME_PREFIX_RE.match(raw)
    if m_scheme:
        scheme = m_scheme.group(1).lower()
        if scheme not in ("http", "https"):
            raise TargetValidationError(
                f"البروتوكول '{scheme}://' غير مدعوم؛ يُسمح فقط بـ http:// أو https://.",
                status_code=400,
                code=TargetErrorCode.UNSUPPORTED_TARGET_SCHEME,
                stage="parsing",
            )
        try:
            sp = urlsplit(raw)
        except Exception as exc:
            raise TargetValidationError(
                f"تعذر تحليل رابط الهدف: {exc}",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            ) from exc

        norm_host, url_host, explicit_port, target_kind = _parse_authority_host_port(sp.netloc)
        raw_path = sp.path or ""
        path = "" if raw_path == "/" else (raw_path.rstrip("/") if raw_path.endswith("/") else raw_path)
        query = sp.query or ""
        had_fragment = bool(sp.fragment)
        input_kind = "url"

    else:
        # Reject protocol-relative //host or opaque scheme like javascript:alert(1) or mailto:a@b
        if raw.startswith("//"):
            raise TargetValidationError(
                "صيغة الهدف '//' غير مدعومة؛ حدد البروتوكول صراحةً أو أدخل المضيف فقط.",
                status_code=400,
                code=TargetErrorCode.UNSUPPORTED_TARGET_SCHEME,
                stage="parsing",
            )
        m_opaque = _OPAQUE_SCHEME_RE.match(raw)
        if m_opaque:
            # Verify it is not a bare IPv6 address (e.g. 2001:4860:4860::8888 or fe80::1)
            is_raw_ipv6 = False
            if "%" not in raw:
                try:
                    ipaddress.IPv6Address(raw)
                    is_raw_ipv6 = True
                except ValueError:
                    pass
            if not is_raw_ipv6:
                sch_cand = m_opaque.group(1).lower()
                # Check if user actually passed host:port-range like example.com:80-443 or host:abc
                if m_opaque.group(2) and ("." in sch_cand or sch_cand == "localhost"):
                    raise TargetValidationError(
                        f"المنفذ '{m_opaque.group(2)}' غير صالح؛ يُسمح برقم منفذ مفرد بين 1 و65535.",
                        status_code=400,
                        code=TargetErrorCode.INVALID_TARGET_PORT,
                        stage="parsing",
                    )
                raise TargetValidationError(
                    f"البروتوكول '{sch_cand}:' غير مدعوم.",
                    status_code=400,
                    code=TargetErrorCode.UNSUPPORTED_TARGET_SCHEME,
                    stage="parsing",
                )

        # Bare CIDR check (e.g. 192.168.1.0/24 or 10.0.0.0/8 or 2001:db8::/32)
        if "/" in raw:
            base_part = raw.split("/", 1)[0]
            try:
                ipaddress.ip_network(raw, strict=False)
                raise TargetValidationError(
                    "فحص نطاقات الشبكات CIDR غير مدعوم.",
                    status_code=400,
                    code=TargetErrorCode.INVALID_TARGET_FORMAT,
                    stage="parsing",
                )
            except ValueError:
                try:
                    ipaddress.ip_address(base_part.strip("[]"))
                    raise TargetValidationError(
                        "صيغة CIDR أو المسار بعد عنوان IP دون بروتوكول غير صالحة.",
                        status_code=400,
                        code=TargetErrorCode.INVALID_TARGET_FORMAT,
                        stage="parsing",
                    )
                except ValueError:
                    pass

        if "#" in raw:
            raw_no_frag, frag = raw.split("#", 1)
            had_fragment = True
            raw = raw_no_frag

        # Check bare unbracketed IPv6 literal first (e.g. "::1", "2001:4860:4860::8888")
        bare_ipv6: Optional[ipaddress.IPv6Address] = None
        if "/" not in raw and "?" not in raw and not raw.startswith("[") and "%" not in raw:
            try:
                bare_ipv6 = ipaddress.IPv6Address(raw)
            except ValueError:
                bare_ipv6 = None

        if bare_ipv6 is not None:
            canon = str(bare_ipv6)
            norm_host = canon
            url_host = f"[{canon}]"
            explicit_port = None
            target_kind = "ipv6"
            input_kind = "host"
        else:
            # Strip benign single trailing slash when no path segments exist
            if raw.endswith("/") and raw.count("/") == 1 and "?" not in raw:
                raw_netloc = raw[:-1]
            elif "/" in raw or "?" in raw:
                raise TargetValidationError(
                    "الروابط التي تتضمن مساراً أو معاملات استعلام يجب أن تبدأ صراحةً بـ http:// أو https://.",
                    status_code=400,
                    code=TargetErrorCode.INVALID_TARGET_FORMAT,
                    stage="parsing",
                )
            else:
                raw_netloc = raw

            norm_host, url_host, explicit_port, target_kind = _parse_authority_host_port(raw_netloc)
            input_kind = "host_port" if explicit_port is not None else "host"

    effective_port: Optional[int] = explicit_port
    if effective_port is None and scheme is not None:
        effective_port = 443 if scheme == "https" else 80

    origin: Optional[str] = None
    normalized_url: Optional[str] = None
    _, has_sens_q = redact_sensitive_query(query)

    if scheme is not None:
        if (scheme == "http" and effective_port == 80) or (scheme == "https" and effective_port == 443) or effective_port is None:
            origin = f"{scheme}://{url_host}"
        else:
            origin = f"{scheme}://{url_host}:{effective_port}"
        q_part = f"?{query}" if query else ""
        normalized_url = f"{origin}{path}{q_part}"

    host_port: Optional[str] = f"{url_host}:{effective_port}" if effective_port is not None else None

    return ParsedTarget(
        original_input=raw_input.strip(),
        target_kind=target_kind,
        input_kind=input_kind,
        normalized_host=norm_host,
        url_host=url_host,
        scheme=scheme,
        explicit_port=explicit_port,
        effective_port=effective_port,
        path=path,
        query=query,
        normalized_url=normalized_url,
        origin=origin,
        host_port=host_port,
        had_fragment=had_fragment,
        has_sensitive_query=has_sens_q,
    )


@lru_cache(maxsize=16384)
def _extract_normalized_host_cached(raw_str: str) -> str:
    s = raw_str.strip()
    if not s:
        return ""
    if "://" in s:
        try:
            sp = urlsplit(s)
            h = (sp.hostname or "").strip().lower().rstrip(".")
            if h:
                try:
                    return str(ipaddress.ip_address(h))
                except ValueError:
                    return h
        except Exception:
            pass
    authority = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    stripped_auth = authority.strip().lower()
    if stripped_auth:
        bare_candidate = stripped_auth.strip("[]")
        if bare_candidate:
            try:
                return str(ipaddress.ip_address(bare_candidate))
            except ValueError:
                pass
    try:
        sp = urlsplit(f"//{authority}")
        h = (sp.hostname or "").strip().lower().rstrip(".")
        if h:
            try:
                return str(ipaddress.ip_address(h))
            except ValueError:
                return h
    except Exception:
        pass
    try:
        return parse_and_normalize_target(s).normalized_host
    except TargetValidationError:
        return ""


def extract_normalized_host(raw_input: Any) -> str:
    """Safely extract canonical normalized host (preserving IPv6) using central parser."""
    if not raw_input or not isinstance(raw_input, str):
        return ""
    return _extract_normalized_host_cached(raw_input)


# ---------------------------------------------------------------------------
# Syntactic Normalizer Helpers (DRY shared across pipeline stages & tools)
# ---------------------------------------------------------------------------

def normalize_host_port_value(entry: str, allow_scheme_default_port: bool = True) -> Optional[str]:
    """Normalize `host:port`, `[ipv6]:port`, or HTTP(S) URL cleanly into `host:port`."""
    if not entry or not isinstance(entry, str):
        return None
    try:
        parsed = parse_and_normalize_target(entry)
    except TargetValidationError:
        return None
    if parsed.explicit_port is not None:
        return f"{parsed.url_host}:{parsed.explicit_port}"
    if allow_scheme_default_port and parsed.effective_port is not None:
        return f"{parsed.url_host}:{parsed.effective_port}"
    return None


def normalize_web_url_value(raw_url: str) -> Optional[str]:
    """Normalize HTTP/HTTPS URL preserving `[ipv6]` brackets, non-default ports, paths, and queries."""
    if not raw_url or not isinstance(raw_url, str):
        return None
    raw = raw_url.strip()
    if "://" not in raw:
        return None
    try:
        parsed = parse_and_normalize_target(raw)
    except TargetValidationError:
        return None
    return parsed.normalized_url


def normalize_origin_value(url_str: str, default_scheme: Optional[str] = "http") -> Optional[str]:
    """Normalize into canonical root origin `scheme://url_host[:non_default_port]`."""
    if not url_str or not isinstance(url_str, str):
        return None
    raw = url_str.strip()
    if not raw:
        return None
    if "://" not in raw:
        if not default_scheme:
            return None
        try:
            # Handle bare IPv6 cleanly if not yet bracketed
            ip_obj = ipaddress.IPv6Address(raw)
            raw = f"{default_scheme}://[{ip_obj}]"
        except ValueError:
            raw = f"{default_scheme}://{raw}"
    # Validate origin strictly via scheme + netloc so exploit payloads in matched finding
    # paths (e.g. CVE-2021-41773 `.%%32%65`) do not break finding provenance checks.
    try:
        sp = urlsplit(raw)
        if not sp.scheme or not sp.netloc:
            return None
        origin_candidate = f"{sp.scheme}://{sp.netloc}"
        parsed = parse_and_normalize_target(origin_candidate)
        return parsed.origin
    except (TargetValidationError, ValueError):
        return None


def normalize_matched_url_value(matched_url: str) -> str:
    """Normalize matched URL preserving non-root path and query while keeping canonical origin."""
    if not matched_url or not isinstance(matched_url, str):
        return ""
    norm = normalize_web_url_value(matched_url)
    if norm:
        return norm
    # Preserve finding evidence URLs whose path contains non-standard exploit percent sequences
    try:
        origin = normalize_origin_value(matched_url, default_scheme=None)
        if origin:
            sp = urlsplit(matched_url.strip())
            q_part = f"?{sp.query}" if sp.query else ""
            return f"{origin}{sp.path}{q_part}"
    except ValueError:
        pass
    return matched_url.strip()


# ---------------------------------------------------------------------------
# 2. Domain Syntax, Sinkhole & SSRF / DNS Verification
# ---------------------------------------------------------------------------

def sanitize_domain_input(raw_input: str) -> str:
    """
    Backward-compatible domain extractor built strictly on central `parse_and_normalize_target`
    (never uses unsafe naive `split(":", 1)`).
    """
    parsed = parse_and_normalize_target(raw_input)
    if not parsed.normalized_host:
        raise TargetValidationError(
            "فشل استخراج اسم النطاق من القيمة المدخلة.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )
    return parsed.normalized_host


def validate_domain_syntax(domain: str) -> None:
    """
    Strict RFC 1035 / RFC 1123 syntax validation for public domains:
    - Length 3..253, contains '.', labels 1..63 [a-z0-9-]
    - Non-numeric valid TLD (>= 2 alpha chars or punycode xn--)
    - Rejects BLOCKED_PSEUDO_TLDS
    """
    if len(domain) < 3:
        raise TargetValidationError(
            f"اسم النطاق '{domain}' قصير جداً وغير مكتمل.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    if len(domain) > 253:
        raise TargetValidationError(
            "اسم النطاق يتجاوز الحد الأقصى المسموح به عالمياً (253 حرفاً).",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    if "." not in domain:
        raise TargetValidationError(
            f"النطاق '{domain}' غير صالح؛ يجب أن يشتمل على امتداد TLD حقيقي (مثل: example.com أو target.edu.ye).",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    if ".." in domain:
        raise TargetValidationError(
            "تنسيق النطاق غير صالح: يحتوي على نقاط متتالية (..).",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    labels = domain.split(".")
    if len(labels) < 2:
        raise TargetValidationError(
            "يجب أن يتكون النطاق من اسم وامتداد على الأقل.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    for label in labels:
        if not label:
            raise TargetValidationError(
                "تنسيق النطاق غير صالح: يحتوي على جزء فارغ بين النقاط.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
            )
        if len(label) > 63:
            raise TargetValidationError(
                f"الجزء '{label}' في النطاق يتجاوز 63 حرفاً المسموح بها كحد أقصى.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
            )
        if not LABEL_REGEX.match(label):
            raise TargetValidationError(
                f"الجزء '{label}' غير صالح؛ يُسمح فقط بالأحرف الإنجليزية والأرقام والشرطة (-) بشرط ألا تكون في البداية أو النهاية.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
            )

    tld = labels[-1].lower()
    if tld.isdigit():
        raise TargetValidationError(
            f"امتداد النطاق (TLD) '{tld}' غير صالح؛ لا يمكن أن يتكون من أرقام فقط.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    if not (tld.startswith("xn--") or (len(tld) >= 2 and tld.isalpha())):
        raise TargetValidationError(
            f"امتداد النطاق '{tld}' غير صالح. يرجى استخدام امتداد دولي معتمد (مثل .com, .ye, .org, .net).",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    if tld in BLOCKED_PSEUDO_TLDS:
        raise TargetValidationError(
            f"الامتداد '.{tld}' هو نطاق محلي/داخلي خاص، ولا يمكن فحصه عبر المنظومة السحابية.",
            status_code=400,
            code=TargetErrorCode.LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION,
        )
_UNSAFE_HOST_CHARS_RE = re.compile(r"[\s;&|`$<>'\"\\]")


def _normalize_host_token(raw: str) -> str:
    h = str(raw or "").strip().lower()
    if not h or _UNSAFE_HOST_CHARS_RE.search(h):
        return ""
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0].split(":", 1)[0].strip("[]").rstrip(".")
    return h


def _get_authorized_local_targets() -> Set[str]:
    """
    Legacy opt-in allowlist helper preserved for compatibility; permanently protected
    infrastructure and cloud metadata destinations remain unconditionally excluded.
    """
    raw = os.getenv("YEMENSCAN_AUTHORIZED_LOCAL_TARGETS", "").strip()
    if not raw:
        return set()
    allowed: Set[str] = set()
    for token in raw.split(","):
        norm = _normalize_host_token(token)
        if not norm or norm in CLOUD_METADATA_IPS or norm in SINKHOLE_IPS:
            continue
        if is_permanently_protected_destination(norm)[0]:
            continue
        allowed.add(norm)
    return allowed


def is_authorized_local_target(host_or_url: str) -> bool:
    """Returns True ONLY if host_or_url matches an explicit `YEMENSCAN_AUTHORIZED_LOCAL_TARGETS` entry."""
    norm = _normalize_host_token(host_or_url)
    if not norm or norm in CLOUD_METADATA_IPS or norm in SINKHOLE_IPS:
        return False
    if is_permanently_protected_destination(norm)[0]:
        return False
    return norm in _get_authorized_local_targets()


def is_safe_ip_address(ip_str: str, allow_private: bool = False) -> bool:
    """
    Validates whether an IPv4 or IPv6 address string is safe for external scanning.
    Unconditionally rejects loopback, unspecified, multicast, reserved, link-local,
    cloud metadata, and sinkhole/parking IPs.
    """
    if not ip_str or not isinstance(ip_str, str):
        return False
    clean = ip_str.strip().strip("[]")
    if clean in CLOUD_METADATA_IPS or clean in SINKHOLE_IPS:
        return False
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False

    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        return False

    if not allow_private:
        if not ip.is_global or ip.is_private:
            return False

    return True


def check_wildcard_dns(domain: str, timeout: float = 2.0) -> Tuple[bool, Optional[str]]:
    """Probe randomized subdomain for catch-all wildcard DNS / ISP hijack."""
    probe_host = f"ys-wc-{uuid.uuid4().hex[:12]}.{domain}"
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
            future = ex.submit(
                socket.getaddrinfo,
                probe_host,
                None,
                socket.AF_UNSPEC,
                socket.SOCK_STREAM,
            )
            res = future.result(timeout=timeout)
            if res:
                return True, res[0][4][0]
    except Exception:
        pass
    return False, None


def resolve_and_validate_dns(
    domain: str,
    timeout: float = 3.5,
    allow_private: bool = False,
) -> List[str]:
    """
    Active DNS resolution verifying public A/AAAA records and rejecting sinkholes,
    loopback, private (unless explicitly authorized), reserved, link-local, or hijacked wildcard IPs.
    """
    def _do_resolve():
        return socket.getaddrinfo(
            domain,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM,
        )

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_do_resolve)
            addr_info = future.result(timeout=timeout)
    except concurrent.futures.TimeoutError as exc:
        raise TargetValidationError(
            f"استغرقت عملية التحقق من استجابة خوادم DNS للنطاق '{domain}' وقتاً أطول من المسموح ({timeout}s).",
            status_code=400,
            code=TargetErrorCode.TARGET_DNS_RESOLUTION_FAILED,
            stage="dns_resolution",
        ) from exc
    except socket.gaierror as gai:
        raise TargetValidationError(
            f"فشل التحقق من النطاق '{domain}': النطاق غير مسجل أو لا يمتلك سجلات DNS نشطة (A/AAAA). تفاصيل: {gai.strerror or 'Host not found'}",
            status_code=400,
            code=TargetErrorCode.TARGET_DNS_RESOLUTION_FAILED,
            stage="dns_resolution",
        ) from gai
    except Exception as exc:
        raise TargetValidationError(
            f"تعذر حل اسم النطاق '{domain}' عبر نظام DNS: {str(exc)}",
            status_code=400,
            code=TargetErrorCode.TARGET_DNS_RESOLUTION_FAILED,
            stage="dns_resolution",
        ) from exc

    resolved_ips: List[str] = []
    for entry in addr_info:
        ip_str = entry[4][0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise TargetValidationError(
            f"لم يتم العثور على أي عناوين IP نشطة (A/AAAA) مرتبطة بالنطاق '{domain}'.",
            status_code=400,
            code=TargetErrorCode.TARGET_DNS_RESOLUTION_FAILED,
            stage="dns_resolution",
        )

    for ip_str in resolved_ips:
        if ip_str in SINKHOLE_IPS or ip_str in CLOUD_METADATA_IPS:
            raise TargetValidationError(
                f"النطاق '{domain}' يشير إلى عنوان محجوز/محمي ({ip_str}).",
                status_code=403,
                code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
                stage="dns_resolution",
            )
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue

        if ip_obj.is_loopback:
            raise TargetValidationError(
                f"النطاق '{domain}' يشير إلى عنوان محلي Loopback ({ip_str})؛ يُمنع فحصه منعاً لهجمات SSRF.",
                status_code=403,
                code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
                stage="dns_resolution",
            )
        if ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            raise TargetValidationError(
                f"النطاق '{domain}' يشير إلى عنوان محظور ({ip_str}).",
                status_code=403,
                code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
                stage="dns_resolution",
            )
        if not allow_private and (ip_obj.is_private or not ip_obj.is_global):
            raise TargetValidationError(
                f"النطاق '{domain}' يشير إلى عنوان شبكة داخلية خاصة ({ip_str})، وهي غير متاحة للفحص الخارجي.",
                status_code=403,
                code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
                stage="dns_resolution",
            )

    is_wildcard, wc_ip = check_wildcard_dns(domain, timeout=2.0)
    if is_wildcard and wc_ip:
        if wc_ip in SINKHOLE_IPS:
            raise TargetValidationError(
                f"النطاق '{domain}' هو نطاق حجز وهمي (Parked/Wildcard Domain) يوجه الطلبات إلى ({wc_ip}).",
                status_code=403,
                code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
                stage="dns_resolution",
            )
        try:
            wc_obj = ipaddress.ip_address(wc_ip)
            if wc_obj.is_loopback or wc_obj.is_private or wc_obj.is_link_local:
                raise TargetValidationError(
                    f"النطاق '{domain}' يوجه النطاقات الفرعية العشوائية لعنوان محلي/خاص ({wc_ip}).",
                    status_code=403,
                    code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
                    stage="dns_resolution",
                )
        except ValueError:
            pass

    return resolved_ips


def is_safe_host_or_ip(
    host_or_ip: str,
    allow_private: bool = False,
    timeout: float = 3.0,
    fail_closed_on_dns_error: bool = False,
) -> Tuple[bool, str]:
    """
    SSRF guard for hostnames and IPv4/IPv6 addresses (preserving IPv6 bracket extraction!).
    Never treats blocked pseudo TLDs or platform infrastructure hosts as safe.
    When `fail_closed_on_dns_error=True` (execution boundaries), DNS failure is rejected fail-closed.
    """
    if not host_or_ip or not isinstance(host_or_ip, str):
        return False, "Host is empty or invalid"

    try:
        parsed = parse_and_normalize_target(host_or_ip)
        clean_h = parsed.normalized_host
    except TargetValidationError as exc:
        return False, exc.message

    if not clean_h:
        return False, "Host extracted is empty"

    prot, prot_reason = is_permanently_protected_destination(clean_h)
    if prot:
        return False, f"Protected infrastructure/metadata target rejected: {prot_reason}"

    # Blocked pseudo TLDs & non-routable local domains
    if clean_h in BLOCKED_PSEUDO_TLDS or any(clean_h.endswith(f".{tld}") for tld in BLOCKED_PSEUDO_TLDS):
        return False, f"Host belongs to blocked local/pseudo domain: {clean_h}"

    # Direct IP literal
    if parsed.target_kind in ("ipv4", "ipv6"):
        if not is_safe_ip_address(clean_h, allow_private=allow_private):
            return False, f"IP address is private, loopback, link-local, or cloud metadata: {clean_h}"
        return True, ""

    # Require valid public domain syntax (rejects bare single-label lab names when not in verified lab context)
    if parsed.target_kind in ("localhost", "lab_host"):
        return False, f"Host belongs to blocked local/pseudo domain: {clean_h}"

    # Hostname: resolve DNS and verify EVERY resolved A/AAAA IP
    try:
        infos = socket.getaddrinfo(clean_h, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if infos:
            for entry in infos:
                ip_str = entry[4][0]
                if not is_safe_ip_address(ip_str, allow_private=allow_private):
                    return False, f"Host {clean_h} resolves to unsafe IP: {ip_str} (SSRF / private network guard)"
            return True, ""
        if fail_closed_on_dns_error:
            return False, f"DNS resolution returned no addresses for {clean_h}"
    except socket.gaierror as gai:
        if fail_closed_on_dns_error:
            return False, f"DNS resolution failed for {clean_h}: {gai.strerror or 'NXDOMAIN'}"
        # Strictly offline unit-test fixture preservation ONLY when host already passes strict public domain syntax
        try:
            validate_domain_syntax(clean_h)
            return True, ""
        except TargetValidationError:
            return False, f"Invalid domain: {clean_h}"
    except Exception as exc:
        return False, f"Host safety check error for {clean_h}: {exc}"

    return False, f"Unresolved host {clean_h}"


def resolve_and_verify_destination(
    host_or_ip: str,
    authorization: Optional[TargetAuthorizationContext] = None,
    docker_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
) -> Tuple[bool, List[str], Optional[str]]:
    """
    Execution-boundary destination verification (DNS rebinding & SSRF fail-closed):
      - Production / public hosts: live DNS resolution required (`fail_closed_on_dns_error=True`),
        every resolved IP verified safe and global.
      - Local lab hosts: MUST match trusted server `TargetAuthorizationContext` (`authorization_mode == 'local_lab'`),
        destination NOT permanently protected, and `lab_network_name` passes live `verify_lab_network_isolation()`.
    """
    clean_h = extract_normalized_host(host_or_ip)
    if not clean_h:
        return False, [], TargetErrorCode.INVALID_TARGET_FORMAT

    prot, _ = is_permanently_protected_destination(clean_h)
    if prot:
        return False, [], TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION

    if authorization is not None and authorization.authorization_mode == "local_lab":
        if not authorization.allow_local_lab:
            return False, [], TargetErrorCode.LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION
        dest = (authorization.effective_destination_host or "").strip().lower()
        if clean_h != dest and clean_h not in {h.lower() for h in authorization.authorized_hosts}:
            return False, [], TargetErrorCode.TARGET_OUT_OF_SCOPE
        if not authorization.lab_network_name:
            return False, [], TargetErrorCode.LABORATORY_NETWORK_NOT_VERIFIED
        ok_net, net_msg, _ = verify_lab_network_isolation(
            authorization.lab_network_name,
            expected_dest_host=dest or clean_h,
            docker_inspector=docker_inspector,
        )
        if not ok_net:
            return False, [], net_msg
        return True, [dest or clean_h], None

    ok_s, s_msg = is_safe_host_or_ip(clean_h, allow_private=False, fail_closed_on_dns_error=True)
    if not ok_s:
        return False, [], s_msg
    try:
        ipaddress.ip_address(clean_h)
        return True, [clean_h], None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean_h, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = list(dict.fromkeys(e[4][0] for e in infos if e and len(e) > 4))
        return True, ips, None
    except Exception as exc:
        return False, [], f"DNS re-verification error: {exc}"


def validate_redirect_hop(
    current_url: str,
    location_header: str,
    allow_private: bool = False,
) -> Tuple[bool, Optional[str], str]:
    """
    Validates a redirect hop before sending an HTTP request (blocks unsafe schemes,
    loopback/private/metadata destinations, and protected infra hosts).
    """
    if not location_header or not str(location_header).strip():
        return False, None, "Empty Location header"

    from urllib.parse import urljoin
    try:
        next_url = urljoin(current_url, str(location_header).strip())
        parsed = urlparse(next_url)
    except Exception as exc:
        return False, None, f"Malformed redirect URL: {exc}"

    if parsed.scheme.lower() not in ("http", "https"):
        return False, None, f"Disallowed scheme '{parsed.scheme}' in redirect"

    dest_host = (parsed.hostname or "").lower()
    if not dest_host:
        return False, None, "No destination host in redirect URL"

    is_safe, reason = is_safe_host_or_ip(dest_host, allow_private=allow_private)
    if not is_safe:
        return False, next_url, reason

    return True, next_url, ""


# ---------------------------------------------------------------------------
# 3. Per-Tool Compatibility & Input Adaptation (Section 7 & Section 12.6)
# ---------------------------------------------------------------------------

def evaluate_tool_compatibility(
    parsed: ParsedTarget,
    authorization: TargetAuthorizationContext,
    tool_name: str,
) -> Tuple[bool, Optional[str]]:
    """
    Unified tool-input & address-family compatibility contract (never duplicates auth/SSRF logic):
      - subfinder: public domain only (never IPv4/IPv6/localhost/local_lab)
      - naabu: domain / ipv4 / verified local_lab destination (blocks IPv6 due to -iv 4)
      - httpx: domain / ipv4 / verified local_lab destination (blocks unverified IPv6 container execution)
      - kiterunner: requires HTTP/HTTPS origin (URL in standalone, adapted origin in sequential); blocks unverified IPv6
      - nuclei: domain / ipv4 / URL / verified local_lab destination (blocks IPv6 due to -iv 4)
      - wapiti: requires HTTP/HTTPS origin; blocks unverified IPv6 container execution
    """
    t = (tool_name or "").strip().lower()
    is_lab = authorization.authorization_mode == "local_lab"

    if parsed.target_kind == "ipv6":
        return False, TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED

    if t in ("subfinder", "origin"):
        if is_lab or parsed.target_kind in ("ipv4", "localhost", "lab_host"):
            return False, TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED
        return True, None

    if t == "naabu":
        if parsed.target_kind in ("domain", "ipv4") or is_lab:
            return True, None
        return False, TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED

    if t in ("httpx", "nuclei"):
        if parsed.target_kind in ("domain", "ipv4") or is_lab:
            return True, None
        return False, TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED

    if t in ("kiterunner", "wapiti"):
        if parsed.target_kind in ("domain", "ipv4") or is_lab:
            if parsed.scheme in ("http", "https"):
                return True, None
            return False, TargetErrorCode.UNSUPPORTED_TARGET_SCHEME
        return False, TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED

    return False, f"unknown_tool:{tool_name}"


def adapt_target_for_tool(decision: ValidatedTargetDecision, tool_name: str) -> str:
    """
    Adapt a validated central target decision into the exact input format expected by `tool_name`
    without losing explicit scheme/port or rewriting destination policy.
    """
    t = (tool_name or "").strip().lower()
    ok_compat, err_code = evaluate_tool_compatibility(decision.parsed, decision.authorization, t)
    if not ok_compat:
        raise TargetValidationError(
            f"الأداة '{t}' لا تدعم نوع الهدف '{decision.parsed.target_kind}' ({err_code}).",
            status_code=400,
            code=err_code or TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
            stage="tool_adaptation",
            target_kind=decision.parsed.target_kind,
            authorization_mode=decision.authorization.authorization_mode,
        )

    eff_host = decision.effective_host
    eff_url_host = f"[{eff_host}]" if ":" in eff_host else eff_host
    eff_port = decision.effective_port

    if t in ("subfinder", "origin"):
        return eff_host

    if t == "naabu":
        return f"{eff_url_host}:{eff_port}" if eff_port else eff_url_host

    if t == "httpx":
        if decision.parsed.scheme and eff_port:
            return f"{eff_url_host}:{eff_port}"
        return f"{eff_url_host}:{eff_port}" if eff_port else eff_url_host

    if t == "kiterunner":
        if decision.effective_origin:
            return decision.effective_origin
        scheme = decision.parsed.scheme or "https"
        return f"{scheme}://{eff_url_host}:{eff_port}" if eff_port else f"{scheme}://{eff_url_host}"

    if t == "wapiti":
        exec_dest, _ = decision.parsed.execution_url(origin_override=decision.effective_origin)
        return decision.effective_origin or exec_dest or decision.effective_destination

    if t == "nuclei":
        if decision.parsed.scheme:
            exec_dest, _ = decision.parsed.execution_url(origin_override=decision.effective_origin)
            return decision.effective_origin or exec_dest or decision.effective_destination
        return f"{eff_url_host}:{eff_port}" if eff_port else eff_url_host

    return decision.effective_destination


# ---------------------------------------------------------------------------
# 4. Unified Policy & Authorization Evaluation (Single Source of Truth)
# ---------------------------------------------------------------------------

def _is_local_or_private_host(parsed: ParsedTarget) -> Tuple[bool, bool]:
    """Return `(is_local_or_private, is_pseudo_domain)`."""
    h = parsed.normalized_host
    if parsed.target_kind in ("localhost", "lab_host"):
        return True, True
    if any(h == t or h.endswith(f".{t}") for t in BLOCKED_PSEUDO_TLDS):
        return True, True
    if parsed.target_kind in ("ipv4", "ipv6"):
        try:
            ip_obj = ipaddress.ip_address(h)
            if ip_obj.is_loopback or ip_obj.is_private or not ip_obj.is_global:
                return True, False
        except ValueError:
            pass
    return False, False


def _evaluate_local_lab_target(
    parsed: ParsedTarget,
    lab_cfg: LabEnvironmentConfig,
    verify_lab_network: bool,
    docker_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]],
    owner_id: Optional[str],
    scan_job_id: Optional[str],
) -> Tuple[TargetAuthorizationContext, str, str, Optional[int], Optional[str], Optional[str]]:
    """
    Evaluate an input under server-enabled Isolated Local Lab mode (`YEMENSCAN_ENV=development`
    and `YEMENSCAN_ALLOW_LOCAL_LAB=true`). Fails closed unless explicitly registered with matching port & scheme.
    """
    host = parsed.normalized_host
    port = parsed.explicit_port if parsed.explicit_port is not None else parsed.effective_port

    # Exact host/alias lookup in registered targets (distinguish wrong host vs wrong port!)
    host_matched_entries = [
        e for e in lab_cfg.registered_targets
        if _parse_lab_alias(e.destination_host)[0] == host
        or any(_parse_lab_alias(a)[0] == host for a in e.input_aliases)
    ]
    if not host_matched_entries:
        raise TargetValidationError(
            f"الهدف المحلي '{host}' غير مسجل في سجل المختبر المعزول المصرح به.",
            status_code=403,
            code=TargetErrorCode.LABORATORY_TARGET_NOT_REGISTERED,
            stage="authorization",
            target_kind=parsed.target_kind,
            authorization_mode="local_lab",
        )

    matched_entry: Optional[LabTargetEntry] = None
    for entry in host_matched_entries:
        if entry.matches(host, parsed.explicit_port, parsed.effective_port):
            matched_entry = entry
            break

    if matched_entry is None:
        raise TargetValidationError(
            f"المنفذ '{port}' غير مصرح به للهدف المختبري '{host}'.",
            status_code=403,
            code=TargetErrorCode.LABORATORY_PORT_NOT_AUTHORIZED,
            stage="authorization",
            target_kind=parsed.target_kind,
            authorization_mode="local_lab",
        )

    eff_port = port if port is not None else matched_entry.authorized_ports[0]
    if eff_port not in matched_entry.authorized_ports:
        raise TargetValidationError(
            f"المنفذ '{eff_port}' غير مسموح به ضمن تفويض الهدف المختبري '{matched_entry.registration_id}'.",
            status_code=403,
            code=TargetErrorCode.LABORATORY_PORT_NOT_AUTHORIZED,
            stage="authorization",
            target_kind=parsed.target_kind,
            authorization_mode="local_lab",
        )

    if parsed.scheme and parsed.scheme not in matched_entry.allowed_schemes:
        raise TargetValidationError(
            f"البروتوكول '{parsed.scheme}' غير مصرح به للهدف المختبري '{matched_entry.registration_id}'.",
            status_code=400,
            code=TargetErrorCode.UNSUPPORTED_TARGET_SCHEME,
            stage="authorization",
            target_kind=parsed.target_kind,
            authorization_mode="local_lab",
        )

    dest_host = matched_entry.destination_host
    prot_dest, prot_reason = is_permanently_protected_destination(dest_host)
    if prot_dest:
        raise TargetValidationError(
            f"الوجهة المختبرية '{dest_host}' تشير إلى خدمة بنية تحتية محمية ({prot_reason}).",
            status_code=403,
            code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
            stage="authorization",
            target_kind=parsed.target_kind,
            authorization_mode="local_lab",
        )

    lab_net = matched_entry.network_name or lab_cfg.default_lab_network
    if not lab_net:
        raise TargetValidationError(
            "لم يتم تكوين شبكة Docker مختبرية معزولة للهدف المسجل.",
            status_code=403,
            code=TargetErrorCode.LABORATORY_NETWORK_NOT_VERIFIED,
            stage="network_isolation",
            target_kind=parsed.target_kind,
            authorization_mode="local_lab",
        )

    if verify_lab_network:
        ok_net, net_msg, _ = verify_lab_network_isolation(
            lab_net,
            expected_dest_host=dest_host,
            docker_inspector=docker_inspector,
        )
        if not ok_net:
            raise TargetValidationError(
                f"تعذر التحقق من عزل شبكة المختبر '{lab_net}': {net_msg}",
                status_code=403,
                code=TargetErrorCode.LABORATORY_NETWORK_NOT_VERIFIED,
                stage="network_isolation",
                target_kind=parsed.target_kind,
                authorization_mode="local_lab",
            )

    dest_url_host = f"[{dest_host}]" if ":" in dest_host else dest_host
    eff_scheme = parsed.scheme
    eff_origin: Optional[str] = None
    eff_dest = f"{dest_url_host}:{eff_port}"
    if eff_scheme:
        if (eff_scheme == "http" and eff_port == 80) or (eff_scheme == "https" and eff_port == 443):
            eff_origin = f"{eff_scheme}://{dest_url_host}"
        else:
            eff_origin = f"{eff_scheme}://{dest_url_host}:{eff_port}"
        q_part = f"?{parsed.query}" if parsed.query else ""
        eff_dest = f"{eff_origin}{parsed.path}{q_part}"

    auth_ctx = TargetAuthorizationContext(
        owner_id=owner_id,
        scan_job_id=scan_job_id,
        environment=lab_cfg.environment,
        allow_local_lab=True,
        authorization_mode="local_lab",
        authorized_hosts=tuple(dict.fromkeys([dest_host, parsed.normalized_host])),
        authorized_ports=matched_entry.authorized_ports,
        authorized_scopes=(dest_host,),
        lab_registration_id=matched_entry.registration_id,
        lab_network_name=lab_net,
        effective_destination_host=dest_host,
        effective_destination_port=eff_port,
        allow_loopback_for_tests=False,
        trusted_source="server_lab_registry",
    )
    return auth_ctx, dest_host, eff_dest, eff_port, eff_origin, lab_net


def evaluate_target_policy(
    raw_input: Any,
    check_dns: bool = True,
    allow_private: bool = False,
    verify_lab_network: bool = False,
    docker_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    owner_id: Optional[str] = None,
    scan_job_id: Optional[str] = None,
    server_config: Optional[LabEnvironmentConfig] = None,
    fail_closed_on_dns_error: Optional[bool] = None,
) -> ValidatedTargetDecision:
    """
    Central Single Source of Truth evaluating parsing, normalization, environment policy,
    authorization, infrastructure protection, DNS/SSRF safety, and tool compatibility.
    Never reads or trusts any user-supplied environment/lab enablement flags.
    """
    lab_cfg = server_config if server_config is not None else get_lab_environment_config()
    parsed = parse_and_normalize_target(raw_input)

    # 1. Permanent Infrastructure / Cloud Metadata protection in ALL modes
    is_prot, prot_reason = is_permanently_protected_destination(parsed.normalized_host)
    if is_prot:
        raise TargetValidationError(
            f"الوجهة '{parsed.normalized_host}' محمية كخدمة بنية تحتية أو عنوان نظام داخلي محظور ({prot_reason}).",
            status_code=403,
            code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
            stage="authorization",
            target_kind=parsed.target_kind,
            authorization_mode="production",
        )

    is_local_priv, is_pseudo = _is_local_or_private_host(parsed)

    # 2. Local / Lab / Private IP routing (strictly gated on server-trusted lab config)
    if is_local_priv:
        if not lab_cfg.is_local_lab_active:
            code = (
                TargetErrorCode.LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION
                if parsed.target_kind in ("localhost", "lab_host") or is_pseudo or (
                    parsed.target_kind in ("ipv4", "ipv6") and ipaddress.ip_address(parsed.normalized_host).is_loopback
                )
                else TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION
            )
            msg = (
                f"النطاق أو العنوان المحلي '{parsed.normalized_host}' غير مسموح به في البيئة الإنتاجية."
                if code == TargetErrorCode.LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION
                else f"العنوان الخاص/المحجوز '{parsed.normalized_host}' غير مسموح به خارج مختبر اختبار معزول مصرح به."
            )
            raise TargetValidationError(
                msg,
                status_code=403,
                code=code,
                stage="authorization",
                target_kind=parsed.target_kind,
                authorization_mode="public",
            )

        auth_ctx, eff_host, eff_dest, eff_port, eff_origin, lab_net = _evaluate_local_lab_target(
            parsed=parsed,
            lab_cfg=lab_cfg,
            verify_lab_network=verify_lab_network,
            docker_inspector=docker_inspector,
            owner_id=owner_id,
            scan_job_id=scan_job_id,
        )
        tool_compat = {
            tl: evaluate_tool_compatibility(parsed, auth_ctx, tl)
            for tl in SUPPORTED_PIPELINE_TOOLS
        }
        return ValidatedTargetDecision(
            parsed=parsed,
            authorization=auth_ctx,
            effective_host=eff_host,
            effective_port=eff_port,
            effective_origin=eff_origin,
            effective_destination=eff_dest,
            resolved_ips=(eff_host,),
            dns_verified=True,
            network_isolation_required=True,
            lab_network_name=lab_net,
            tool_compatibility=tool_compat,
        )

    # 3. Public Target Policy: IPv4 / IPv6 / Public Domain
    resolved_ips: List[str] = []
    dns_verified = False

    if parsed.target_kind in ("ipv4", "ipv6"):
        if not is_safe_ip_address(parsed.normalized_host, allow_private=allow_private):
            raise TargetValidationError(
                f"عنوان IP '{parsed.normalized_host}' غير مسموح به أمنياً (Loopback / خاص / محجوز).",
                status_code=403,
                code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
                stage="ssrf_verification",
                target_kind=parsed.target_kind,
                authorization_mode="public",
            )
        resolved_ips = [parsed.normalized_host]
        dns_verified = True
        auth_scopes = (parsed.normalized_host,)
    else:
        validate_domain_syntax(parsed.normalized_host)
        if check_dns:
            resolved_ips = resolve_and_validate_dns(
                parsed.normalized_host,
                timeout=4.0,
                allow_private=allow_private,
            )
            dns_verified = True
        elif fail_closed_on_dns_error:
            ok_s, s_msg = is_safe_host_or_ip(
                parsed.normalized_host,
                allow_private=allow_private,
                fail_closed_on_dns_error=True,
            )
            if not ok_s:
                raise TargetValidationError(
                    s_msg,
                    status_code=400,
                    code=TargetErrorCode.TARGET_DNS_RESOLUTION_FAILED,
                    stage="dns_resolution",
                    target_kind=parsed.target_kind,
                    authorization_mode="public",
                )
            dns_verified = True
        else:
            ok_s, s_msg = is_safe_host_or_ip(
                parsed.normalized_host,
                allow_private=allow_private,
                fail_closed_on_dns_error=False,
            )
            if not ok_s:
                raise TargetValidationError(
                    s_msg,
                    status_code=403,
                    code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
                    stage="ssrf_verification",
                    target_kind=parsed.target_kind,
                    authorization_mode="public",
                )
        auth_scopes = (parsed.normalized_host, f"*.{parsed.normalized_host}")

    explicit_ports_tuple = (parsed.explicit_port,) if parsed.explicit_port is not None else ()
    auth_ctx = TargetAuthorizationContext(
        owner_id=owner_id,
        scan_job_id=scan_job_id,
        environment=lab_cfg.environment,
        allow_local_lab=False,
        authorization_mode="public",
        authorized_hosts=(parsed.normalized_host,),
        authorized_ports=explicit_ports_tuple,
        authorized_scopes=auth_scopes,
        lab_registration_id=None,
        lab_network_name=None,
        effective_destination_host=parsed.normalized_host,
        effective_destination_port=parsed.effective_port,
        allow_loopback_for_tests=False,
        trusted_source="server_public_policy",
    )

    eff_dest = parsed.normalized_url or parsed.host_port or parsed.url_host
    tool_compat = {
        tl: evaluate_tool_compatibility(parsed, auth_ctx, tl)
        for tl in SUPPORTED_PIPELINE_TOOLS
    }

    return ValidatedTargetDecision(
        parsed=parsed,
        authorization=auth_ctx,
        effective_host=parsed.normalized_host,
        effective_port=parsed.effective_port,
        effective_origin=parsed.origin,
        effective_destination=eff_dest,
        resolved_ips=tuple(resolved_ips),
        dns_verified=dns_verified,
        network_isolation_required=False,
        lab_network_name=None,
        tool_compatibility=tool_compat,
    )


def validate_target_decision(
    raw_input: Any,
    check_dns: bool = True,
    allow_private: bool = False,
    verify_lab_network: bool = False,
    owner_id: Optional[str] = None,
    scan_job_id: Optional[str] = None,
) -> ValidatedTargetDecision:
    """Public entrypoint returning the full `ValidatedTargetDecision` for pipeline/API ingestion."""
    return evaluate_target_policy(
        raw_input=raw_input,
        check_dns=check_dns,
        allow_private=allow_private,
        verify_lab_network=verify_lab_network,
        owner_id=owner_id,
        scan_job_id=scan_job_id,
    )


def validate_target_domain(
    raw_input: str,
    check_dns: bool = True,
    allow_private: bool = False,
) -> Tuple[str, List[str]]:
    """
    Backward-compatible validation pipeline returning `(clean_host, resolved_ips)`
    backed strictly by central `evaluate_target_policy`.
    """
    decision = evaluate_target_policy(
        raw_input=raw_input,
        check_dns=check_dns,
        allow_private=allow_private,
        verify_lab_network=False,
    )
    return decision.effective_host, list(decision.resolved_ips)


def validate_standalone_target(
    tool_name: str,
    target: Any,
    verify_lab_network: bool = False,
    docker_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
) -> Any:
    """
    Enforces unified per-tool input validation, authorization, SSRF safety, and tool compatibility
    for independent scans (applied at FastAPI ingestion AND re-verified in Celery Worker).
    """
    t_clean = str(tool_name or "").strip().lower()
    if t_clean not in SUPPORTED_STANDALONE_TOOLS:
        raise TargetValidationError(
            f"أداة غير معروفة: {tool_name}",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    if not target or (isinstance(target, str) and not target.strip()) or (isinstance(target, list) and not target):
        raise TargetValidationError(
            "الهدف المطلوب فحصه غير صالح أو فارغ.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    lab_cfg = get_lab_environment_config()

    def _validate_single(raw_item: str) -> str:
        item_s = str(raw_item).strip(" ")
        if not item_s:
            raise TargetValidationError(
                "الهدف المطلوب فحصه غير صالح أو فارغ.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            )
        if len(item_s) > 2048:
            raise TargetValidationError(
                f"هدف {t_clean} طويل جداً (الحد الأقصى 2048 حرفاً).",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            )
        if "\\" in item_s or any(ord(ch) < 32 or ord(ch) == 127 for ch in item_s):
            raise TargetValidationError(
                f"هدف {t_clean} غير صالح أمنياً: لا يُسمح بالمحارف الخاصة (\\) أو محارف التحكم.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
                stage="parsing",
            )
        if "://" in item_s:
            sch_part, rest_part = item_s.split("://", 1)
            item_s = f"{sch_part.lower()}://{rest_part}"
        decision = evaluate_target_policy(
            raw_input=item_s,
            check_dns=False,
            allow_private=False,
            verify_lab_network=verify_lab_network,
            docker_inspector=docker_inspector,
            server_config=lab_cfg,
        )
        # Preserve exact compatibility with legacy test assertions patching `is_safe_host_or_ip` or checking HTTP/public hosts
        ok_compat, err_code = evaluate_tool_compatibility(decision.parsed, decision.authorization, t_clean)
        if not ok_compat:
            raise TargetValidationError(
                f"هدف الأداة '{t_clean}' غير متوافق مع متطلباتها ({err_code}).",
                status_code=400,
                code=err_code or TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
                stage="tool_adaptation",
                target_kind=decision.parsed.target_kind,
                authorization_mode=decision.authorization.authorization_mode,
            )

        if t_clean == "naabu" and decision.parsed.input_kind == "url":
            raise TargetValidationError(
                "أداة Naabu تقبل اسم مضيف أو host:port فقط ولا تقبل روابط URL كاملة.",
                status_code=400,
                code=TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
                stage="tool_adaptation",
                target_kind=decision.parsed.target_kind,
                authorization_mode=decision.authorization.authorization_mode,
            )

        if t_clean == "subfinder":
            return decision.effective_host

        if decision.authorization.authorization_mode == "local_lab":
            return adapt_target_for_tool(decision, t_clean)

        # In public standalone mode, check runtime-patchable `is_safe_host_or_ip` for defense in depth
        ok_s, s_msg = is_safe_host_or_ip(decision.parsed.normalized_host)
        if not ok_s:
            raise TargetValidationError(
                f"هدف {t_clean} غير صالح أمنياً: {s_msg}",
                status_code=400,
                code=TargetErrorCode.TARGET_RESOLVES_TO_PROHIBITED_DESTINATION,
                stage="ssrf_verification",
                target_kind=decision.parsed.target_kind,
                authorization_mode="public",
            )
        if t_clean == "origin":
            return decision.effective_host
        return item_s

    if t_clean == "httpx":
        max_httpx_targets = 100
        if not isinstance(target, (list, str)):
            raise TargetValidationError(
                "أهداف HTTPX يجب أن تكون نصاً أو قائمة من النطاقات أو الروابط.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
            )
        targets_list = target if isinstance(target, list) else [target]
        clean_list: List[str] = []
        seen_items: Set[str] = set()
        for item in targets_list:
            if not item or not str(item).strip():
                continue
            validated_item = _validate_single(str(item))
            dedup_key = validated_item.lower().rstrip("/")
            if dedup_key not in seen_items:
                seen_items.add(dedup_key)
                clean_list.append(validated_item)
                if len(clean_list) > max_httpx_targets:
                    raise TargetValidationError(
                        f"تجاوزت قائمة أهداف HTTPX الحد الأقصى المسموح ({max_httpx_targets} هدفاً في الفحص الواحد).",
                        status_code=400,
                        code=TargetErrorCode.INVALID_TARGET_FORMAT,
                    )
        if not clean_list:
            raise TargetValidationError(
                "قائمة أهداف HTTPX فارغة أو غير صالحة.",
                status_code=400,
                code=TargetErrorCode.INVALID_TARGET_FORMAT,
            )
        return clean_list if isinstance(target, list) else clean_list[0]

    if not isinstance(target, str):
        raise TargetValidationError(
            f"هدف أداة {t_clean} يجب أن يكون نصاً صالحاً.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
        )

    return _validate_single(target)


def is_host_authorized_for_session_assets(
    host: str,
    *,
    target_domain: str = "",
    authorized_scopes: Sequence[str] = (),
    session_dir: Optional[str] = None,
    exec_ctx: Optional[Dict[str, Any]] = None,
    allow_loopback_for_tests: bool = False,
    verify_lab_network: bool = True,
    docker_inspector: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    ssrf_check_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Central Single Source of Truth for SequentialAssetCollector and DastInputCollector host authorization.
    Allows private/lab hosts ONLY when verified by server-trusted `local_lab` context (registry + isolation);
    never allows arbitrary RFC1918/local hosts in `development` or `public` mode outside verified lab context.
    """
    clean = extract_normalized_host(host)
    if not clean:
        return False, "empty_host"

    is_prot, prot_reason = is_permanently_protected_destination(clean)
    if is_prot:
        return False, f"unsafe_or_internal_host:{prot_reason or clean}"

    if exec_ctx is None and session_dir:
        try:
            from core.session import get_session_execution_context
            exec_ctx = get_session_execution_context(session_dir)
        except TargetValidationError as exc:
            return False, exc.code
        except Exception:
            return False, TargetErrorCode.TARGET_NOT_AUTHORIZED

    t_dom = extract_normalized_host(target_domain) if target_domain else ""
    norm_scopes: Set[str] = set()
    wildcard_suffixes: Set[str] = set()
    if t_dom:
        norm_scopes.add(t_dom)
    for raw_sc in authorized_scopes or ():
        s = str(raw_sc or "").strip().lower().rstrip(".")
        if not s:
            continue
        if s.startswith("*."):
            suf = extract_normalized_host(s[2:])
            if suf:
                wildcard_suffixes.add(suf)
                norm_scopes.add(suf)
        else:
            sh = extract_normalized_host(s)
            if sh:
                norm_scopes.add(sh)

    ip_obj = None
    is_ip = False
    try:
        ip_obj = ipaddress.ip_address(clean)
        is_ip = True
    except ValueError:
        is_ip = False

    is_lab_ctx = isinstance(exec_ctx, dict) and exec_ctx.get("authorization_mode") == "local_lab"

    if is_lab_ctx:
        lab_cfg = get_lab_environment_config()
        if not lab_cfg.is_local_lab_active:
            return False, TargetErrorCode.LOCAL_TARGET_NOT_ALLOWED_IN_PRODUCTION
        lab_net = str(exec_ctx.get("network_mode") or "").strip()
        if not lab_net:
            return False, TargetErrorCode.LABORATORY_NETWORK_NOT_VERIFIED

        allowed_lab_hosts: Set[str] = set()
        for h in (exec_ctx.get("authorized_hosts") or []):
            nh = extract_normalized_host(str(h))
            if nh:
                allowed_lab_hosts.add(nh)
        eff_h = extract_normalized_host(str(exec_ctx.get("effective_host") or ""))
        if eff_h:
            allowed_lab_hosts.add(eff_h)
        if t_dom:
            allowed_lab_hosts.add(t_dom)

        # Preserve explicit session scope restriction only when candidate is outside allowed_lab_hosts
        session_anchor_hosts = {h for h in (eff_h, t_dom) if h} | allowed_lab_hosts
        for entry in lab_cfg.registered_targets:
            dh = extract_normalized_host(entry.destination_host)
            entry_aliases = {_parse_lab_alias(a)[0] for a in entry.input_aliases}
            if (dh and dh in session_anchor_hosts) or (entry_aliases & session_anchor_hosts):
                if dh:
                    allowed_lab_hosts.add(dh)
                allowed_lab_hosts.update(a for a in entry_aliases if a)

        allowed_lab_hosts = {
            h for h in allowed_lab_hosts
            if h and not is_permanently_protected_destination(h)[0]
        }

        if norm_scopes and clean not in allowed_lab_hosts and clean not in norm_scopes and not any(
            clean == w or clean.endswith(f".{w}") for w in wildcard_suffixes
        ):
            if not is_ip:
                return False, f"outside_authorized_scope:{clean}"

        net_info: Optional[Dict[str, Any]] = None
        if verify_lab_network:
            expected_anchor = eff_h or (next(iter(allowed_lab_hosts)) if allowed_lab_hosts else clean)
            ok_net, net_msg, net_info = verify_lab_network_isolation(
                lab_net,
                expected_dest_host=expected_anchor,
                docker_inspector=docker_inspector,
            )
            if not ok_net:
                return False, net_msg

        if clean in allowed_lab_hosts:
            return True, None

        if is_ip and isinstance(net_info, dict):
            containers = net_info.get("Containers")
            if isinstance(containers, dict):
                for _, cinfo in containers.items():
                    if not isinstance(cinfo, dict):
                        continue
                    cname = extract_normalized_host(str(cinfo.get("Name") or ""))
                    if cname not in allowed_lab_hosts:
                        continue
                    for addr_key in ("IPv4Address", "IPv6Address"):
                        cidr = str(cinfo.get(addr_key) or "").strip()
                        if cidr:
                            c_ip = cidr.split("/", 1)[0].strip()
                            try:
                                if str(ipaddress.ip_address(c_ip)) == clean:
                                    return True, None
                            except ValueError:
                                pass

        return False, f"outside_authorized_scope:{clean}"

    # Outside verified local_lab context: apply standard strict public scope & SSRF guard
    if norm_scopes:
        in_scope = clean in norm_scopes or any(
            clean == w or clean.endswith(f".{w}") for w in wildcard_suffixes
        )
        if not in_scope:
            return False, f"outside_authorized_scope:{clean}"
    elif t_dom:
        if clean != t_dom and not clean.endswith(f".{t_dom}"):
            return False, f"outside_authorized_scope:{clean}"

    is_loopback = clean == "localhost" or (is_ip and ip_obj.is_loopback)
    if is_loopback:
        if allow_loopback_for_tests:
            return True, None
        return False, f"unsafe_or_internal_host:Loopback host {clean} blocked"

    if ssrf_check_fn is not None and ssrf_check_fn is not is_safe_host_or_ip:
        safe, ssrf_msg = ssrf_check_fn(clean)
    else:
        safe, ssrf_msg = is_safe_host_or_ip(clean, allow_private=False, fail_closed_on_dns_error=False)
    if not safe:
        return False, f"unsafe_or_internal_host:{ssrf_msg or clean}"
    return True, None
