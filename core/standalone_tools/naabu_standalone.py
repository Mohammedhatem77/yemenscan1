"""
Isolated Standalone Naabu Port Scanning Engine for YemenScan.

Executes high-speed TCP port discovery independently inside Docker without
importing any sequential pipeline or Stage 0 modules (`stage1_discovery`,
`origin_recon`, `stage2_web_probing`, `stage3_vulnerabilities`, `pipeline`,
`sequential_execution_planner`, or `execution_engine`).

Provides strict port allowlist validation (anti-flag-injection & DoS guard),
curated port/service security risk classification, IP preservation, bounded
DNS diagnostics, clean cancellation handling, and Celery error propagation.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import logging
import os
import re
import socket
from typing import Any, Dict, List, Optional, Set, Tuple

from core.runner import ScanCancelledException, is_scan_cancelled, run_docker_tool
from core.session import get_session_execution_context
from core.standalone_tools.common import (
    NAABU_DOCKER_IMAGE,
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.target_prioritizer import prioritize_ports
from core.target_validator import (
    TargetValidationError,
    is_authorized_local_target,
    is_safe_ip_address,
    parse_and_normalize_target,
)

logger = logging.getLogger("yemenscan.standalone.naabu")

# Default curated 34-port list used when the user leaves the standalone ports field blank
DEFAULT_STANDALONE_NAABU_PORTS = (
    "80,81,82,443,444,2082,2083,2086,2087,3000,3001,4000,4200,4433,"
    "5000,5001,7001,8000,8008,8080,8081,8082,8083,8090,8181,8443,"
    "8500,8834,8888,9000,9090,9200,9443,10000"
)
DEFAULT_STANDALONE_SCANNED_PORTS: List[int] = [
    int(p) for p in DEFAULT_STANDALONE_NAABU_PORTS.split(",")
]

ALLOWED_TOP_PORTS: Dict[str, str] = {
    "top-100": "100",
    "top-1000": "1000",
}

MAX_PORTS_SPEC_LENGTH = 500
MAX_STANDALONE_PORTS_COUNT = 2000

# Strict allowlist for numeric port lists and ranges: e.g. "80,443,8000-8090"
_STRICT_PORTS_PATTERN = re.compile(r"^[0-9]+(?:-[0-9]+)?(?:\s*,\s*[0-9]+(?:-[0-9]+)?)*$")

_CATEGORY_LABELS: Dict[str, str] = {
    "web": "خدمة ويب",
    "database": "قاعدة بيانات",
    "remote_access": "وصول إداري عن بُعد",
    "admin_panel": "لوحة إدارة / بنية سحابية",
    "mail_dns": "بريد / DNS",
    "network": "خدمة شبكية",
}

_RISK_RANK: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

# Tuple layout: (service_name, category, risk_level, is_web, web_scheme, exposure_note)
PORT_INTELLIGENCE_MAP: Dict[int, Tuple[str, str, str, bool, Optional[str], str]] = {
    # Remote Access & File Sharing
    21: ("FTP", "remote_access", "high", False, None, "بروتوكول نقل ملفات غير مشفّر (FTP) — تحقق من الدخول المجهول والتشفير"),
    22: ("SSH", "remote_access", "medium", False, None, "وصول إداري عن بُعد (SSH) — تأكد من تعطيل كلمات المرور وتقييد الـ IP"),
    23: ("Telnet", "remote_access", "critical", False, None, "بروتوكول Telnet غير مشفّر بالكامل — خطر حرج ويجب إيقافه فوراً"),
    135: ("MS-RPC", "remote_access", "high", False, None, "منفذ Windows RPC مكشوف للإنترنت العام"),
    139: ("NetBIOS", "remote_access", "high", False, None, "خدمة مشاركة الملفات NetBIOS مكشوفة للإنترنت"),
    445: ("SMB", "remote_access", "critical", False, None, "مشاركة ملفات SMB مكشوفة للإنترنت — خطر حرج للبرمجيات الخبيثة والفدية"),
    3389: ("RDP", "remote_access", "high", False, None, "سطح المكتب البعيد RDP مكشوف — هدف أساسي لهجمات التخمين والفدية"),
    5900: ("VNC", "remote_access", "high", False, None, "واجهة التحكم عن بُعد VNC مكشوفة للإنترنت"),
    # Mail & DNS
    25: ("SMTP", "mail_dns", "low", False, None, "خدمة إرسال البريد SMTP — تحقق من عدم وجود Open Relay"),
    53: ("DNS", "mail_dns", "low", False, None, "خدمة أسماء النطاقات DNS"),
    110: ("POP3", "mail_dns", "medium", False, None, "خدمة بريد POP3 غير مشفّرة"),
    143: ("IMAP", "mail_dns", "medium", False, None, "خدمة بريد IMAP غير مشفّرة"),
    465: ("SMTPS", "mail_dns", "low", False, None, "خدمة إرسال البريد المشفّرة SMTPS"),
    587: ("SMTP-Submission", "mail_dns", "low", False, None, "منفذ تسليم البريد SMTP (STARTTLS)"),
    993: ("IMAPS", "mail_dns", "low", False, None, "خدمة بريد IMAP مشفّرة (TLS)"),
    995: ("POP3S", "mail_dns", "low", False, None, "خدمة بريد POP3 مشفّرة (TLS)"),
    # Network & Directory
    161: ("SNMP", "network", "high", False, None, "بروتوكول إدارة الشبكات SNMP — خطر كشف إعدادات البنية التحتية"),
    389: ("LDAP", "admin_panel", "high", False, None, "خدمة الدليل LDAP غير مشفّرة مكشوفة خارجياً"),
    636: ("LDAPS", "admin_panel", "medium", False, None, "خدمة الدليل LDAPS مكشوفة خارجياً"),
    # Databases & Caching
    1433: ("MSSQL", "database", "critical", False, None, "قاعدة بيانات Microsoft SQL Server مكشوفة للإنترنت العام"),
    1521: ("Oracle DB", "database", "critical", False, None, "منفذ Oracle Database مكشوف — يجب حجبه عن الإنترنت العام"),
    3306: ("MySQL / MariaDB", "database", "critical", False, None, "قاعدة بيانات MySQL/MariaDB مكشوفة للإنترنت العام"),
    5432: ("PostgreSQL", "database", "critical", False, None, "قاعدة بيانات PostgreSQL مكشوفة للإنترنت العام"),
    5984: ("CouchDB", "database", "high", True, "http", "واجهة قاعدة بيانات CouchDB مكشوفة خارجياً"),
    6379: ("Redis", "database", "critical", False, None, "خادم Redis مكشوف — خطر حرج لتسريب البيانات وتنفيذ الأوامر"),
    9200: ("Elasticsearch", "database", "critical", True, "http", "واجهة Elasticsearch REST API مكشوفة — خطر تسريب بيانات حرج"),
    9300: ("Elasticsearch-Node", "database", "high", False, None, "منفذ تواصل عُقد Elasticsearch مكشوف خارجياً"),
    11211: ("Memcached", "database", "critical", False, None, "خادم Memcached مكشوف — خطر تسريب الذاكرة وهجمات DDoS"),
    27017: ("MongoDB", "database", "critical", False, None, "قاعدة بيانات MongoDB مكشوفة للإنترنت العام"),
    # Cloud, Containers & Admin Panels
    2082: ("cPanel", "admin_panel", "high", True, "http", "لوحة cPanel غير مشفّرة (HTTP) — خطر اعتراض بيانات الدخول"),
    2083: ("cPanel SSL", "admin_panel", "medium", True, "https", "لوحة تحكم cPanel (HTTPS) — يُنصح بتقييد الوصول حسب الـ IP"),
    2086: ("WHM", "admin_panel", "high", True, "http", "لوحة إدارة الخادم WHM غير مشفّرة (HTTP) — خطر عالٍ"),
    2087: ("WHM SSL", "admin_panel", "high", True, "https", "لوحة إدارة الخادم WHM (HTTPS) — عالية الحساسية"),
    2375: ("Docker API", "admin_panel", "critical", True, "http", "واجهة Docker Daemon غير مشفّرة (2375) — خطر اختراق كامل للخادم!"),
    2376: ("Docker TLS", "admin_panel", "high", True, "https", "واجهة Docker Daemon (TLS) — تحقق من مصادقة الشهادات"),
    6443: ("Kubernetes API", "admin_panel", "high", True, "https", "واجهة تحكم Kubernetes API مكشوفة خارجياً"),
    7001: ("WebLogic", "admin_panel", "high", True, "http", "Oracle WebLogic Server — هدف متكرر لثغرات تنفيذ الأوامر (RCE)"),
    7002: ("WebLogic SSL", "admin_panel", "high", True, "https", "Oracle WebLogic SSL — راجع التحديثات وتقييد الوصول"),
    8500: ("Consul", "admin_panel", "high", True, "http", "واجهة HashiCorp Consul — خطر كشف الأسرار والخدمات الداخلية"),
    8834: ("Nessus", "admin_panel", "high", True, "https", "واجهة فاحص الثغرات Nessus — يجب عزلها عن الإنترنت العام"),
    8888: ("HTTP-Alt / Jupyter", "admin_panel", "medium", True, "http", "منفذ ويب بديل أو Jupyter Notebook — تحقق من المصادقة"),
    9000: ("App / Portainer", "admin_panel", "medium", True, "http", "منفذ خدمة إدارة شائع (Portainer / SonarQube / PHP-FPM)"),
    9090: ("Prometheus / Admin", "admin_panel", "medium", True, "http", "واجهة مراقبة أو إدارة شائعة (Prometheus / Cockpit)"),
    10000: ("Webmin", "admin_panel", "high", True, "https", "لوحة إدارة الخادم Webmin — هدف شائع للاستغلال"),
    # Standard & Alternative Web Services (HTTP / HTTPS)
    80: ("HTTP", "web", "low", True, "http", "خدمة ويب قياسية (HTTP)"),
    81: ("HTTP-Alt", "web", "low", True, "http", "منفذ ويب بديل (HTTP)"),
    82: ("HTTP-Alt", "web", "low", True, "http", "منفذ ويب بديل (HTTP)"),
    443: ("HTTPS", "web", "low", True, "https", "خدمة ويب مشفّرة قياسية (TLS/HTTPS)"),
    444: ("HTTPS-Alt", "web", "low", True, "https", "منفذ ويب مشفّر بديل (HTTPS)"),
    3000: ("Node / Dev Web", "web", "medium", True, "http", "منفذ تطبيق أو تطوير شائع (Node.js / Grafana / React)"),
    3001: ("Node / Dev Web", "web", "medium", True, "http", "منفذ تطبيق أو تطوير بديل (HTTP)"),
    4000: ("Dev Web", "web", "medium", True, "http", "منفذ تطبيق أو تطوير مكشوف (HTTP)"),
    4200: ("Angular / Dev Web", "web", "medium", True, "http", "منفذ تطوير واجهة أمامية مكشوف (HTTP)"),
    4433: ("HTTPS-Alt", "web", "low", True, "https", "منفذ ويب مشفّر بديل (HTTPS)"),
    5000: ("App / Registry", "web", "medium", True, "http", "منفذ تطبيق ويب أو Docker Registry (Flask/Gunicorn)"),
    5001: ("App-Alt", "web", "medium", True, "http", "منفذ تطبيق ويب أو خدمة بديلة (HTTP)"),
    8000: ("HTTP-Alt", "web", "low", True, "http", "منفذ تطبيق ويب بديل (HTTP)"),
    8008: ("HTTP-Alt", "web", "low", True, "http", "منفذ تطبيق ويب بديل (HTTP)"),
    8080: ("HTTP-Proxy / Alt", "web", "low", True, "http", "منفذ ويب بديل أو بروكسي تطبيقات (HTTP)"),
    8081: ("HTTP-Alt", "web", "low", True, "http", "منفذ تطبيق ويب بديل (HTTP)"),
    8082: ("HTTP-Alt", "web", "low", True, "http", "منفذ تطبيق ويب بديل (HTTP)"),
    8083: ("HTTP-Alt", "web", "low", True, "http", "منفذ تطبيق ويب بديل (HTTP)"),
    8090: ("HTTP-Alt", "web", "low", True, "http", "منفذ تطبيق ويب بديل (HTTP)"),
    8181: ("HTTP-Alt", "web", "low", True, "http", "منفذ تطبيق ويب بديل (HTTP)"),
    8443: ("HTTPS-Alt", "web", "low", True, "https", "منفذ ويب مشفّر بديل (HTTPS)"),
    9443: ("HTTPS-Admin", "web", "medium", True, "https", "منفذ HTTPS بديل — غالباً واجهة إدارة أو تطبيق داخلي"),
}


def _format_web_url(host: str, port: int, scheme: str) -> str:
    """Formats a clean HTTP/HTTPS URL, bracketing IPv6 literals and omitting default ports."""
    safe_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{safe_host}"
    return f"{scheme}://{safe_host}:{port}"


def classify_port(host: str, port: int, tls_hint: bool = False) -> Dict[str, Any]:
    """
    Returns curated service intelligence, security risk classification, and
    proper HTTP/HTTPS URL metadata for an open TCP port.
    """
    meta = PORT_INTELLIGENCE_MAP.get(port)
    if meta:
        service, category, risk_level, is_web, web_scheme, exposure_note = meta
        if tls_hint and is_web and web_scheme == "http":
            web_scheme = "https"
    elif tls_hint:
        service = f"TLS/{port}"
        category = "web"
        risk_level = "low"
        is_web = True
        web_scheme = "https"
        exposure_note = "خدمة محمية بـ TLS على منفذ مخصص"
    else:
        service = f"TCP/{port}"
        category = "network"
        risk_level = "low"
        is_web = False
        web_scheme = None
        exposure_note = "خدمة شبكية مفتوحة — يوصى بالتحقق من هويتها وتقييد الوصول لها"

    web_url = _format_web_url(host, port, web_scheme) if (is_web and web_scheme) else None

    return {
        "service": service,
        "category": category,
        "category_label": _CATEGORY_LABELS.get(category, "خدمة شبكية"),
        "risk_level": risk_level,
        "is_web": is_web,
        "web_scheme": web_scheme,
        "web_url": web_url,
        "exposure_note": exposure_note,
    }


def validate_and_normalize_ports(ports: Optional[str]) -> Tuple[List[str], str, str]:
    """
    Strictly validates and normalizes a user-supplied standalone Naabu ports specification.

    Returns:
        (port_flags, mode_label, normalized_spec)
        - Empty/None -> (["-p", DEFAULT_STANDALONE_NAABU_PORTS], "curated-34", DEFAULT_STANDALONE_NAABU_PORTS)
        - "top-100" | "top-1000" -> (["-tp", "100"|"1000"], "top-100"|"top-1000", "top-100"|"top-1000")
        - Numeric list/ranges (e.g. "80,443,8000-8090") -> (["-p", normalized_csv], "custom", normalized_csv)

    Raises:
        ValueError: On flag injection attempts, non-numeric characters, out-of-range
                    ports (<1 or >65535), inverted ranges (start > end), or exceeding
                    MAX_STANDALONE_PORTS_COUNT (DoS guard).
    """
    if ports is None:
        return ["-p", DEFAULT_STANDALONE_NAABU_PORTS], "curated-34", DEFAULT_STANDALONE_NAABU_PORTS

    if not isinstance(ports, str):
        raise ValueError("صيغة المنافذ غير صالحة: يجب أن تكون نصاً (مثال: 80,443 أو top-100).")

    # Support Arabic comma transparently before strict allowlist validation
    raw = ports.strip().replace("،", ",")
    if not raw:
        return ["-p", DEFAULT_STANDALONE_NAABU_PORTS], "curated-34", DEFAULT_STANDALONE_NAABU_PORTS

    if len(raw) > MAX_PORTS_SPEC_LENGTH:
        raise ValueError(
            f"قيمة المنافذ طويلة جداً (الحد الأقصى {MAX_PORTS_SPEC_LENGTH} حرفاً)."
        )

    raw_lower = raw.lower()
    if raw_lower in ALLOWED_TOP_PORTS:
        top_n = ALLOWED_TOP_PORTS[raw_lower]
        return ["-tp", top_n], raw_lower, raw_lower

    if raw.startswith("-"):
        raise ValueError(
            "قيمة المنافذ مرفوضة أمنياً: لا يُسمح ببدء المدخل بـ '-' لمنع حقن أعلام الأوامر."
        )

    if not _STRICT_PORTS_PATTERN.match(raw):
        raise ValueError(
            "صيغة المنافذ غير صالحة: يُسمح فقط بأرقام المنافذ والفواصل والنطاقات "
            "(مثال: 80,443,8000-8090) أو القيم المعتمدة top-100 و top-1000."
        )

    normalized_tokens: List[str] = []
    seen_tokens: Set[str] = set()
    unique_ports: Set[int] = set()

    for raw_token in raw.split(","):
        token = raw_token.strip()
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            start_p = int(start_s)
            end_p = int(end_s)
            if not (1 <= start_p <= 65535) or not (1 <= end_p <= 65535):
                raise ValueError(
                    f"نطاق المنافذ '{token}' خارج المجال المسموح (1 إلى 65535)."
                )
            if start_p > end_p:
                raise ValueError(
                    f"نطاق المنافذ '{token}' غير صالح: يجب أن يكون المنفذ الأول أصغر من أو يساوي الثاني."
                )
            span = end_p - start_p + 1
            if span > MAX_STANDALONE_PORTS_COUNT:
                raise ValueError(
                    f"نطاق المنافذ '{token}' كبير جداً ({span} منفذاً). "
                    f"الحد الأقصى للفحص المستقل هو {MAX_STANDALONE_PORTS_COUNT} منفذ."
                )
            unique_ports.update(range(start_p, end_p + 1))
            if len(unique_ports) > MAX_STANDALONE_PORTS_COUNT:
                raise ValueError(
                    f"مجموع المنافذ المطلوبة يتجاوز الحد الأقصى المسموح ({MAX_STANDALONE_PORTS_COUNT} منفذ)."
                )
            canonical_token = f"{start_p}-{end_p}" if start_p != end_p else str(start_p)
        else:
            port_num = int(token)
            if not (1 <= port_num <= 65535):
                raise ValueError(
                    f"رقم المنفذ '{token}' خارج المجال المسموح (1 إلى 65535)."
                )
            unique_ports.add(port_num)
            if len(unique_ports) > MAX_STANDALONE_PORTS_COUNT:
                raise ValueError(
                    f"مجموع المنافذ المطلوبة يتجاوز الحد الأقصى المسموح ({MAX_STANDALONE_PORTS_COUNT} منفذ)."
                )
            canonical_token = str(port_num)

        if canonical_token not in seen_tokens:
            seen_tokens.add(canonical_token)
            normalized_tokens.append(canonical_token)

    normalized_csv = ",".join(normalized_tokens)
    return ["-p", normalized_csv], "custom", normalized_csv


def normalize_target_host(target: str) -> Optional[str]:
    """
    Normalizes a target hostname or IP address for Naabu:
    strips whitespace, scheme, path, query, fragment, trailing port, and trailing dots.
    Rejects flag-like leading dashes, embedded whitespace, or userinfo (@).
    """
    if not target or not isinstance(target, str):
        return None
    raw = target.strip()
    if not raw or raw.startswith("-") or any(ch.isspace() for ch in raw):
        return None
    t = raw.lower()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = re.split(r"[/?#]", t, maxsplit=1)[0]
    if "@" in t:
        return None
    if t.startswith("["):
        # Bracketed IPv6 literal, e.g. [2001:db8::1]:8080
        if "]" not in t:
            return None
        t = t[1 : t.index("]")]
    elif t.count(":") == 1:
        t = t.split(":", 1)[0]
    t = t.rstrip(".")
    return t if t else None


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


def _resolve_target_ipv4(target: str, timeout: float = 2.5) -> Tuple[bool, List[str]]:
    """
    Fast, bounded IPv4 DNS check for diagnostic audit clarity when 0 ports open.
    Returns (dns_resolved, unique_ips). Never raises.
    """
    try:
        ip_obj = ipaddress.ip_address(target)
        return True, [str(ip_obj)]
    except ValueError:
        pass

    def _lookup() -> List[str]:
        infos = socket.getaddrinfo(target, None, socket.AF_INET, socket.SOCK_STREAM)
        ips: List[str] = []
        for entry in infos:
            ip_s = str(entry[4][0]).strip()
            if ip_s and ip_s not in ips:
                ips.append(ip_s)
        return ips

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_lookup)
    try:
        ips = future.result(timeout=timeout)
        return bool(ips), ips
    except Exception:
        return False, []
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def parse_naabu_output(
    raw_lines: List[str],
    primary_target: str,
    *,
    allow_private_ips: bool = False,
) -> Dict[str, Any]:
    """
    Parses raw Naabu JSONL lines into deduplicated, validated, prioritized
    `host:port` endpoints AND rich `port_details` (preserving IP, protocol,
    service intelligence, risk level, and accurate HTTP/HTTPS URLs).
    Drops private/loopback/metadata IPs (DNS Rebinding guard) unless
    `allow_private_ips=True` for an authorized local lab target.
    """
    seen_endpoints: Set[Tuple[str, int]] = set()
    discovered_ports: List[str] = []
    port_details: List[Dict[str, Any]] = []
    observed_ips: List[str] = []
    invalid_count = 0
    duplicate_count = 0
    filtered_unsafe_ips = 0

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

        host_val = data.get("host")
        ip_val = data.get("ip")
        clean_ip = ""
        if ip_val and isinstance(ip_val, str) and ip_val.strip():
            cand_ip = ip_val.strip()
            if cand_ip.count(":") == 1:
                cand_ip = cand_ip.split(":", 1)[0]
            clean_ip = cand_ip

        target_host = ""
        if host_val and isinstance(host_val, str) and host_val.strip():
            candidate = host_val.strip().rstrip(".").lower()
            if candidate.startswith("[") and "]" in candidate:
                candidate = candidate[1 : candidate.index("]")]
            elif candidate.count(":") == 1:
                candidate = candidate.split(":", 1)[0]
            if candidate:
                target_host = candidate

        if not target_host and clean_ip:
            target_host = clean_ip

        if not target_host:
            invalid_count += 1
            continue

        # Defense-in-depth DNS Rebinding / private network output guard
        ip_to_check = clean_ip or (target_host if _is_ip_literal(target_host) else "")
        if not allow_private_ips and ip_to_check and not is_safe_ip_address(ip_to_check, allow_private=False):
            filtered_unsafe_ips += 1
            continue

        port_raw = data.get("port")
        try:
            port_num = int(port_raw)
            if not (1 <= port_num <= 65535):
                invalid_count += 1
                continue
        except (ValueError, TypeError):
            invalid_count += 1
            continue

        canonical_key = (target_host.lower(), port_num)
        if canonical_key in seen_endpoints:
            duplicate_count += 1
            continue

        seen_endpoints.add(canonical_key)
        endpoint_str = (
            f"[{target_host}]:{port_num}"
            if ":" in target_host and not target_host.startswith("[")
            else f"{target_host}:{port_num}"
        )
        discovered_ports.append(endpoint_str)

        if clean_ip and clean_ip not in observed_ips:
            observed_ips.append(clean_ip)

        proto_raw = str(data.get("protocol") or "tcp").strip().lower()
        protocol = proto_raw if proto_raw in ("tcp", "udp") else "tcp"
        tls_hint = bool(data.get("tls", False))
        intel = classify_port(target_host, port_num, tls_hint=tls_hint)

        port_details.append({
            "endpoint": endpoint_str,
            "host": target_host,
            "ip": clean_ip or (target_host if _is_ip_literal(target_host) else ""),
            "port": port_num,
            "protocol": protocol,
            "service": intel["service"],
            "category": intel["category"],
            "category_label": intel["category_label"],
            "risk_level": intel["risk_level"],
            "is_web": intel["is_web"],
            "web_scheme": intel["web_scheme"],
            "web_url": intel["web_url"],
            "exposure_note": intel["exposure_note"],
        })

    discovered_ports = prioritize_ports(discovered_ports, primary_target or "")

    # Sort detailed records by security risk -> web priority -> numeric port -> host
    port_details.sort(
        key=lambda item: (
            _RISK_RANK.get(item["risk_level"], 9),
            0 if item["is_web"] else 1,
            int(item["port"]),
            item["host"],
        )
    )

    unique_ports = {int(item["port"]) for item in port_details}
    web_ports_count = sum(1 for item in port_details if item["is_web"])
    high_risk_ports_count = sum(
        1 for item in port_details if item["risk_level"] in ("critical", "high")
    )

    return {
        "open_ports": discovered_ports,
        "port_details": port_details,
        "observed_ips": observed_ips,
        "raw_count": len(raw_lines),
        "valid_count": len(discovered_ports),
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "filtered_unsafe_ips": filtered_unsafe_ips,
        "unique_port_count": len(unique_ports),
        "web_ports_count": web_ports_count,
        "high_risk_ports_count": high_risk_ports_count,
    }


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _detect_target_ip_version(target: str) -> str:
    """Returns '6' for explicit IPv6 literals, and '4' for IPv4 addresses or hostnames."""
    try:
        ip_obj = ipaddress.ip_address(target)
        return "6" if isinstance(ip_obj, ipaddress.IPv6Address) else "4"
    except ValueError:
        return "4"


def _detect_port_spoofing(valid_count: int, ports_scanned_count: int) -> bool:
    """
    Heuristic detector for Firewall Tarpit / Honeypot / Port-Spoofing targets
    that respond SYN-ACK across nearly all probed ports.
    """
    if valid_count >= 80:
        return True
    if ports_scanned_count >= 50 and valid_count >= int(ports_scanned_count * 0.8):
        return True
    return False


def _estimate_ports_volume(mode_label: str, ports_spec: str) -> int:
    """Returns exact unique number of ports requested for timeout/rate tuning and reporting."""
    if mode_label == "top-1000":
        return 1000
    if mode_label == "top-100":
        return 100
    if mode_label == "curated-34":
        return len(DEFAULT_STANDALONE_SCANNED_PORTS)
    unique_ports: Set[int] = set()
    for token in ports_spec.split(","):
        tok = token.strip()
        if not tok:
            continue
        if "-" in tok:
            s, e = tok.split("-", 1)
            unique_ports.update(range(int(s), int(e) + 1))
        else:
            unique_ports.add(int(tok))
    return len(unique_ports)


def _build_naabu_summary(
    target: str,
    mode_label: str,
    ports_scanned_count: int,
    valid_count: int,
    web_ports_count: int,
    high_risk_ports_count: int,
    dns_resolved: bool,
    resolved_ips: List[str],
    *,
    port_spoofing_suspected: bool = False,
    filtered_unsafe_ips: int = 0,
) -> Tuple[str, str]:
    """Builds machine-readable diagnosis_status and clear Arabic audit summary."""
    ip_hint = f" ({', '.join(resolved_ips[:3])})" if resolved_ips else ""
    if valid_count > 0:
        risk_part = (
            f" منها {high_risk_ports_count} منفذاً عالي الخطورة/حساساً"
            if high_risk_ports_count > 0
            else " بدون منافذ إدارية أو قواعد بيانات حرجة مكشوفة"
        )
        spoof_note = (
            " ⚠️ تنبيه: عدد المنافذ المفتوحة مرتفع بشكل غير اعتيادي مما يرجّح وجود Firewall Tarpit أو Port Spoofing."
            if port_spoofing_suspected
            else ""
        )
        return (
            "ports_found",
            f"اكتمل فحص Naabu للهدف {target}{ip_hint} (النطاق: {mode_label} — {ports_scanned_count} منفذاً): "
            f"تم كشف {valid_count} منفذ مفتوح ({web_ports_count} ويب)،{risk_part}.{spoof_note}",
        )
    if filtered_unsafe_ips > 0:
        return (
            "blocked_private_ip",
            f"تم رصد واستبعاد {filtered_unsafe_ips} نتيجة تشير إلى عناوين شبكة خاصة/محلية للهدف {target} (حماية DNS Rebinding / SSRF).",
        )
    if not dns_resolved:
        return (
            "dns_unresolved",
            f"اكتمل فحص Naabu للهدف {target} (النطاق: {mode_label} — {ports_scanned_count} منفذاً)، "
            f"لكن لم يتم حل عنوان IP نشط للهدف عبر DNS وبالتالي لم تُكتشف منافذ مفتوحة (0 منافذ).",
        )
    return (
        "no_open_ports",
        f"اكتمل فحص Naabu للهدف {target}{ip_hint} بنجاح (فُحص {ports_scanned_count} منفذاً بنمط {mode_label}) "
        f"ولم تُرصد أي منافذ مفتوحة — يُرجّح إغلاق المنافذ المفحوصة أو تصفيتها عبر جدار حماية (Firewall/WAF).",
    )


def run_standalone_naabu(
    target: str,
    ports: Optional[str] = None,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Runs Naabu independently against a single host or IP inside Docker,
    honoring validated custom ports or presets and returning the enriched standalone payload.
    """
    clean_target = normalize_target_host(target)
    if not clean_target:
        raise ValueError("يرجى إدخال هدف صالح (نطاق أو عنوان IP) لفحص المنافذ.")

    # Defense-in-depth validation even when invoked directly outside the HTTP router
    port_flags, mode_label, ports_spec = validate_and_normalize_ports(ports)
    port_volume = _estimate_ports_volume(mode_label, ports_spec)

    explicit_port: Optional[int] = None
    try:
        parsed_t = parse_and_normalize_target(target)
        if parsed_t.explicit_port is not None and 1 <= int(parsed_t.explicit_port) <= 65535:
            explicit_port = int(parsed_t.explicit_port)
    except TargetValidationError:
        explicit_port = None

    if explicit_port is not None and mode_label not in ("top-100", "top-1000"):
        port_tokens = [tok.strip() for tok in ports_spec.split(",") if tok.strip()]
        explicit_s = str(explicit_port)
        if explicit_s not in port_tokens:
            ports_spec = ",".join([explicit_s] + port_tokens)
            port_flags = ["-p", ports_spec]

    run_id, work_dir = resolve_standalone_work_dir(
        "naabu",
        session_dir=session_dir,
        scan_id=scan_id,
    )

    if scan_id and is_scan_cancelled(scan_id):
        logger.info("[Standalone Naabu] Scan %s cancelled before start.", scan_id)
        update_standalone_status(
            scan_id,
            "naabu",
            status="stopped",
            progress=100,
            is_completed=True,
            tool_status={"naabu": "stopped"},
            log_message="تم إيقاف فحص المنافذ المستقل (Naabu) قبل التنفيذ بناءً على طلب المستخدم.",
        )
        return {
            "tool": "naabu",
            "status": "stopped",
            "scan_id": run_id,
            "target": clean_target,
            "ports_scanned": ports_spec,
            "ports_mode": mode_label,
            "ports_scanned_count": port_volume,
            "open_ports_count": 0,
            "unique_port_count": 0,
            "web_ports_count": 0,
            "high_risk_ports_count": 0,
            "open_ports": [],
            "port_details": [],
            "resolved_ips": [],
            "dns_resolved": False,
            "diagnosis_status": "stopped",
            "summary": "تم إيقاف فحص Naabu بناءً على طلب المستخدم.",
        }

    network_mode: Optional[str] = None
    if session_dir or os.path.exists(os.path.join(work_dir, "status.json")):
        try:
            network_mode = get_session_execution_context(work_dir).get("network_mode")
        except TargetValidationError:
            network_mode = None

    update_standalone_status(
        scan_id,
        "naabu",
        status="running",
        progress=25,
        tool_status={"naabu": "running"},
        log_message=(
            f"بدء فحص المنافذ المستقل (Naabu) للهدف {clean_target} "
            f"(النطاق: {mode_label} — {port_volume} منفذاً)..."
        ),
        stats_update={"open_ports_count": 0},
    )

    naabu_targets_file = os.path.join(work_dir, "naabu_targets.txt")
    raw_file = os.path.join(work_dir, "naabu_raw.jsonl")
    ports_file = os.path.join(work_dir, "ports.txt")
    meta_file = os.path.join(work_dir, "naabu_metadata.json")

    for stale in (naabu_targets_file, raw_file, ports_file, meta_file):
        if os.path.exists(stale):
            try:
                os.remove(stale)
            except Exception:
                pass

    with open(naabu_targets_file, "w", encoding="utf-8", newline="\n") as tf:
        tf.write(f"{clean_target}\n")

    ip_version = _detect_target_ip_version(clean_target)
    allow_local = is_authorized_local_target(clean_target)

    # 3-tier adaptive rate/timeout tuning: gentler rate (50 pps) on small scans (<=100 ports)
    # significantly reduces packet drops on rate-limited servers (e.g. scanme.nmap.org).
    if port_volume <= 100:
        rate_val = "50"
        probe_timeout = "5s"
        probe_retries = "3"
        calc_timeout = 240
    elif port_volume <= 200:
        rate_val = "100"
        probe_timeout = "5s"
        probe_retries = "3"
        calc_timeout = 240
    else:
        rate_val = "150"
        probe_timeout = "3s"
        probe_retries = "2"
        calc_timeout = 360

    args: List[str] = [
        "-list", "/data/naabu_targets.txt",
        "-silent",
        *port_flags,
        "-s", "c",
        "-duc",
        "-iv", ip_version,
        "-Pn",
        "-timeout", probe_timeout,
        "-retries", probe_retries,
        "-rate", rate_val,
        "-verify",
        "-json",
        "-o", "/data/naabu_raw.jsonl",
    ]

    if allow_local:
        args.extend(["-r", _resolve_local_nameserver()])

    docker_kwargs: Dict[str, Any] = {
        "image": NAABU_DOCKER_IMAGE,
        "args": args,
        "volume_dir": work_dir,
        "timeout": calc_timeout,
        "scan_id": scan_id,
    }
    if network_mode is not None:
        docker_kwargs["network_mode"] = network_mode

    cancelled_mid_run = False
    try:
        ok, output = run_docker_tool(**docker_kwargs)
    except ScanCancelledException:
        cancelled_mid_run = True
        ok, output = False, ""

    if cancelled_mid_run or (scan_id and is_scan_cancelled(scan_id)):
        logger.info("[Standalone Naabu] Scan %s cancelled during execution.", scan_id)
        update_standalone_status(
            scan_id,
            "naabu",
            status="stopped",
            progress=100,
            is_completed=True,
            tool_status={"naabu": "stopped"},
            log_message="تم إيقاف فحص المنافذ المستقل (Naabu) أثناء التنفيذ.",
        )
        return {
            "tool": "naabu",
            "status": "stopped",
            "scan_id": run_id,
            "target": clean_target,
            "ports_scanned": ports_spec,
            "ports_mode": mode_label,
            "ports_scanned_count": port_volume,
            "open_ports_count": 0,
            "unique_port_count": 0,
            "web_ports_count": 0,
            "high_risk_ports_count": 0,
            "open_ports": [],
            "port_details": [],
            "resolved_ips": [],
            "dns_resolved": False,
            "diagnosis_status": "stopped",
            "summary": "تم إيقاف فحص Naabu أثناء التنفيذ.",
        }

    if not ok:
        err_msg = output.strip() if output else "Naabu tool execution failed"
        logger.warning("[Standalone Naabu] Execution failed for %s: %s", clean_target, err_msg)
        metadata = {
            "tool": "naabu",
            "mode": "standalone",
            "status": "failed",
            "target": clean_target,
            "ports_mode": mode_label,
            "ports_spec": ports_spec,
            "ports_scanned_count": port_volume,
            "input_count": 1,
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "open_endpoint_count": 0,
            "unique_port_count": 0,
            "web_ports_count": 0,
            "high_risk_ports_count": 0,
            "docker_image": NAABU_DOCKER_IMAGE,
            "error": err_msg,
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as mf:
                json.dump(metadata, mf, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_standalone_status(
            scan_id,
            "naabu",
            status="failed",
            progress=85,
            has_error=True,
            error=err_msg,
            log_message=f"فشل فحص المنافذ المستقل (Naabu): {err_msg}",
            tool_status={"naabu": "failed"},
            stats_update={"open_ports_count": 0},
        )
        return {
            "tool": "naabu",
            "status": "failed",
            "scan_id": run_id,
            "target": clean_target,
            "ports_scanned": ports_spec,
            "ports_mode": mode_label,
            "ports_scanned_count": port_volume,
            "open_ports_count": 0,
            "unique_port_count": 0,
            "web_ports_count": 0,
            "high_risk_ports_count": 0,
            "open_ports": [],
            "port_details": [],
            "resolved_ips": [],
            "dns_resolved": False,
            "diagnosis_status": "failed",
            "summary": f"فشل تنفيذ فحص Naabu: {err_msg}",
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

    parsed = parse_naabu_output(raw_lines, clean_target, allow_private_ips=allow_local)
    open_ports: List[str] = parsed["open_ports"]
    port_details: List[Dict[str, Any]] = parsed["port_details"]
    valid_count: int = parsed["valid_count"]
    unique_port_count: int = parsed["unique_port_count"]
    web_ports_count: int = parsed["web_ports_count"]
    high_risk_ports_count: int = parsed["high_risk_ports_count"]
    filtered_unsafe_ips: int = parsed["filtered_unsafe_ips"]
    port_spoofing_suspected: bool = _detect_port_spoofing(valid_count, port_volume)

    resolved_ips: List[str] = list(parsed["observed_ips"])
    dns_resolved = bool(resolved_ips)
    if not resolved_ips:
        dns_resolved, pre_ips = _resolve_target_ipv4(clean_target)
        for ip_s in pre_ips:
            if not allow_local and not is_safe_ip_address(ip_s, allow_private=False):
                continue
            if ip_s not in resolved_ips:
                resolved_ips.append(ip_s)
        if pre_ips and not resolved_ips and not allow_local:
            dns_resolved = False

    # Backfill IP into port_details if Naabu omitted ip on any row
    if resolved_ips:
        primary_ip = resolved_ips[0]
        for entry in port_details:
            if not entry.get("ip"):
                entry["ip"] = primary_ip

    diagnosis_status, summary_text = _build_naabu_summary(
        target=clean_target,
        mode_label=mode_label,
        ports_scanned_count=port_volume,
        valid_count=valid_count,
        web_ports_count=web_ports_count,
        high_risk_ports_count=high_risk_ports_count,
        dns_resolved=dns_resolved,
        resolved_ips=resolved_ips,
        port_spoofing_suspected=port_spoofing_suspected,
        filtered_unsafe_ips=filtered_unsafe_ips,
    )

    with open(ports_file, "w", encoding="utf-8", newline="\n") as pf:
        for ep in open_ports:
            pf.write(f"{ep}\n")

    metadata = {
        "tool": "naabu",
        "mode": "standalone",
        "status": "completed",
        "target": clean_target,
        "ip_version": ip_version,
        "ports_mode": mode_label,
        "ports_spec": ports_spec,
        "ports_scanned_count": port_volume,
        "resolved_ips": resolved_ips,
        "dns_resolved": dns_resolved,
        "diagnosis_status": diagnosis_status,
        "port_spoofing_suspected": port_spoofing_suspected,
        "input_count": 1,
        "raw_count": parsed["raw_count"],
        "valid_count": valid_count,
        "invalid_count": parsed["invalid_count"],
        "duplicate_count": parsed["duplicate_count"],
        "filtered_unsafe_ips": filtered_unsafe_ips,
        "open_endpoint_count": valid_count,
        "unique_port_count": unique_port_count,
        "web_ports_count": web_ports_count,
        "high_risk_ports_count": high_risk_ports_count,
        "rate": int(rate_val),
        "retries": int(probe_retries),
        "timeout": probe_timeout,
        "docker_image": NAABU_DOCKER_IMAGE,
    }
    try:
        with open(meta_file, "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
    except Exception:
        pass

    if valid_count > 0:
        log_msg = (
            f"اكتمل Naabu المستقل: تم اكتشاف {valid_count} منفذ مفتوح "
            f"({unique_port_count} فريداً، {web_ports_count} ويب، {high_risk_ports_count} عالي الخطورة)."
        )
        tool_res = "success"
    else:
        log_msg = summary_text
        tool_res = "empty"

    update_standalone_status(
        scan_id,
        "naabu",
        status="running",
        progress=85,
        log_message=log_msg,
        tool_status={"naabu": tool_res},
        stats_update={
            "open_ports_count": valid_count,
            "web_ports_count": web_ports_count,
            "high_risk_ports_count": high_risk_ports_count,
        },
    )

    return {
        "tool": "naabu",
        "status": "success",
        "scan_id": run_id,
        "target": clean_target,
        "ip_version": ip_version,
        "ports_scanned": ports_spec,
        "ports_mode": mode_label,
        "ports_scanned_count": port_volume,
        "open_ports_count": valid_count,
        "unique_port_count": unique_port_count,
        "web_ports_count": web_ports_count,
        "high_risk_ports_count": high_risk_ports_count,
        "raw_count": parsed["raw_count"],
        "invalid_count": parsed["invalid_count"],
        "duplicate_count": parsed["duplicate_count"],
        "filtered_unsafe_ips": filtered_unsafe_ips,
        "port_spoofing_suspected": port_spoofing_suspected,
        "resolved_ips": resolved_ips,
        "dns_resolved": dns_resolved,
        "diagnosis_status": diagnosis_status,
        "summary": summary_text,
        "open_ports": open_ports,
        "port_details": port_details,
    }
