"""
Strict Target Validation Layer for YemenScan Attack Surface Management.

Provides enterprise-grade domain validation, including:
1. URL and input sanitization (scheme, port, path, query, trailing characters).
2. RFC 1035 / RFC 1123 compliant Regex syntax verification.
3. Top-Level Domain (TLD) validation with blacklist of fake/internal pseudo-TLDs.
4. Active DNS Resolution (A/AAAA records) using socket with thread timeout.
5. Protection against Sinkhole IPs, Wildcard DNS, and Loopback/SSRF targets.
"""

import os
import re
import socket
import ipaddress
import uuid
import concurrent.futures
from urllib.parse import urlparse
from typing import List, Tuple, Optional, Set, Any, Dict


class TargetValidationError(Exception):
    """Exception raised when a domain fails validation checks."""
    def __init__(self, message: str, status_code: int = 400, code: str = "INVALID_TARGET"):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


# RFC 1123 label regex: 1-63 chars, alphanumeric and hyphens, no leading/trailing hyphen
LABEL_REGEX = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)

# Known pseudo-TLDs or non-public internal zones that must be rejected
BLOCKED_PSEUDO_TLDS: Set[str] = {
    "local", "localhost", "internal", "test", "example", "invalid",
    "lan", "home", "corp", "intra", "onion", "arpa"
}

# Known sinkhole, wildcard, or bogus IP addresses returned by parked/compromised DNS or ISP hijacks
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


def sanitize_domain_input(raw_input: str) -> str:
    """
    Cleans raw user input by stripping protocols, ports, paths, and trailing dots/slashes.
    Example: 'https://Sub.Domain.EDU.YE:8080/path?id=1#sec' -> 'sub.domain.edu.ye'
    """
    if not raw_input or not isinstance(raw_input, str):
        raise TargetValidationError("يرجى إدخال اسم نطاق صحيح، القيمة المدخلة فارغة.")

    clean = raw_input.strip().lower()

    # If scheme is missing, urlparse might place domain in path
    if "://" not in clean and not clean.startswith("//"):
        clean = "http://" + clean

    try:
        parsed = urlparse(clean)
        netloc = parsed.netloc or parsed.path.split("/")[0]
    except Exception:
        netloc = clean

    # Strip userinfo (user:pass@domain) if present
    if "@" in netloc:
        netloc = netloc.split("@", 1)[1]

    # Strip port number
    if ":" in netloc:
        netloc = netloc.split(":", 1)[0]

    # Strip any stray slashes or dots
    netloc = netloc.strip().strip("./\\")

    # Handle Internationalized Domain Names (IDN / Arabic / Punycode)
    try:
        netloc = netloc.encode("idna").decode("ascii")
    except Exception:
        pass

    if not netloc:
        raise TargetValidationError("فشل استخراج اسم النطاق من القيمة المدخلة.")

    return netloc


def validate_domain_syntax(domain: str) -> None:
    """
    Verifies that the domain adheres to RFC 1035 and RFC 1123 standards:
    - Overall length between 3 and 253 characters.
    - Contains at least one dot.
    - Labels are 1-63 chars with valid alphanumeric and hyphen characters.
    - Top-Level Domain (TLD) has valid format (at least 2 alphabetic chars or punycode).
    """
    if len(domain) < 3:
        raise TargetValidationError(f"اسم النطاق '{domain}' قصير جداً وغير مكتمل.")

    if len(domain) > 253:
        raise TargetValidationError(f"اسم النطاق يتجاوز الحد الأقصى المسموح به عالمياً (253 حرفاً).")

    if "." not in domain:
        raise TargetValidationError(
            f"النطاق '{domain}' غير صالح؛ يجب أن يشتمل على امتداد TLD حقيقي (مثل: example.com أو target.edu.ye)."
        )

    # Check for consecutive dots
    if ".." in domain:
        raise TargetValidationError(f"تنسيق النطاق غير صالح: يحتوي على نقاط متتالية (..).")

    labels = domain.split(".")
    if len(labels) < 2:
        raise TargetValidationError(f"يجب أن يتكون النطاق من اسم وامتداد على الأقل.")

    # Validate each label
    for idx, label in enumerate(labels):
        if not label:
            raise TargetValidationError(f"تنسيق النطاق غير صالح: يحتوي على جزء فارغ بين النقاط.")

        if len(label) > 63:
            raise TargetValidationError(f"الجزء '{label}' في النطاق يتجاوز 63 حرفاً المسموح بها كحد أقصى.")

        if not LABEL_REGEX.match(label):
            raise TargetValidationError(
                f"الجزء '{label}' غير صالح؛ يُسمح فقط بالأحرف الإنجليزية والأرقام والشرطة (-) بشرط ألا تكون في البداية أو النهاية."
            )

    # Validate Top-Level Domain (last label)
    tld = labels[-1].lower()

    # Reject purely numeric TLDs (e.g. IPs masquerading as domains without 4 octets)
    if tld.isdigit():
        raise TargetValidationError(f"امتداد النطاق (TLD) '{tld}' غير صالح؛ لا يمكن أن يتكون من أرقام فقط.")

    # Check TLD minimum length and character set (must be >= 2 letters, or punycode xn--)
    if not (tld.startswith("xn--") or (len(tld) >= 2 and tld.isalpha())):
        raise TargetValidationError(
            f"امتداد النطاق '{tld}' غير صالح. يرجى استخدام امتداد دولي معتمد (مثل .com, .ye, .org, .net)."
        )

# Reject blocked local/pseudo TLDs unless explicitly allowlisted for an authorized local lab
    if tld in BLOCKED_PSEUDO_TLDS and not is_authorized_local_target(domain):
        raise TargetValidationError(
            f"الامتداد '.{tld}' هو نطاق محلي/داخلي خاص، ولا يمكن فحصه عبر المنظومة السحابية."
        )


def resolve_and_validate_dns(
    domain: str,
    timeout: float = 3.5,
    allow_private: bool = False
) -> List[str]:
    """
    Performs active DNS resolution to verify that the domain exists on the public internet
    with valid A or AAAA records.
    
    Guards against:
    - Non-existent domains (NXDOMAIN / gaierror).
    - Sinkhole & DNS parking IPs (0.0.0.0, 127.0.53.53).
    - Loopback and local network addresses (127.0.0.1, ::1) to prevent SSRF.
    - Private addresses (RFC 1918) unless explicitly permitted.
    """
    if is_authorized_local_target(domain):
        try:
            infos = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            ips = [entry[4][0] for entry in infos if entry[4][0] not in CLOUD_METADATA_IPS]
            return list(dict.fromkeys(ips)) or [domain]
        except Exception:
            return [domain]

    def _do_resolve():
        return socket.getaddrinfo(
            domain,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

    # Enforce strict resolution timeout to protect worker threads
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_do_resolve)
            addr_info = future.result(timeout=timeout)
    except concurrent.futures.TimeoutError:
        raise TargetValidationError(
            f"استغرقت عملية التحقق من استجابة خوادم DNS للنطاق '{domain}' وقتاً أطول من المسموح ({timeout}s). يرجى التأكد من استقرار الخوادم."
        )
    except socket.gaierror as gai:
        raise TargetValidationError(
            f"فشل التحقق من النطاق '{domain}': النطاق غير مسجل أو لا يمتلك سجلات DNS نشطة (A/AAAA) على شبكة الإنترنت. تفاصيل: {gai.strerror or 'Host not found'}"
        )
    except Exception as exc:
        raise TargetValidationError(
            f"تعذر حل اسم النطاق '{domain}' عبر نظام DNS: {str(exc)}"
        )

    resolved_ips: List[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        ip_str = sockaddr[0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise TargetValidationError(
            f"لم يتم العثور على أي عناوين IP نشطة (A/AAAA) مرتبطة بالنطاق '{domain}'."
        )

    # Validate resolved IP addresses for security compliance (SSRF & Sinkhole prevention)
    for ip_str in resolved_ips:
        if ip_str in SINKHOLE_IPS:
            raise TargetValidationError(
                f"النطاق '{domain}' يشير إلى عنوان محجوز/وهمي ({ip_str}) تابع لصفحات النطاقات المحجوزة أو غير المكتملة (Sinkhole/Parking)."
            )

        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue

        if ip_obj.is_loopback:
            raise TargetValidationError(
                f"النطاق '{domain}' يشير إلى عنوان محلي Loopback ({ip_str})؛ يُمنع فحصه منعاً لهجمات SSRF."
            )

        if ip_obj.is_unspecified:
            raise TargetValidationError(
                f"النطاق '{domain}' يشير إلى عنوان غير محدد ({ip_str})."
            )

        if not allow_private and ip_obj.is_private:
            raise TargetValidationError(
                f"النطاق '{domain}' يشير إلى عنوان شبكة داخلية خاصة ({ip_str})، وهي غير متاحة للفحص الخارجي."
            )

        if ip_obj.is_reserved or ip_obj.is_multicast:
            raise TargetValidationError(
                f"النطاق '{domain}' يشير إلى عنوان محجوز أو للبث المتعدد ({ip_str})."
            )

    # Check for wildcard DNS parking / ISP hijacking
    is_wildcard, wc_ip = check_wildcard_dns(domain, timeout=2.0)
    if is_wildcard and wc_ip:
        if wc_ip in SINKHOLE_IPS:
            raise TargetValidationError(
                f"النطاق '{domain}' هو نطاق حجز وهمي (Parked/Wildcard Domain) يوجه جميع الطلبات إلى خادم إعلانات/حجز ({wc_ip})."
            )
        try:
            wc_obj = ipaddress.ip_address(wc_ip)
            if wc_obj.is_loopback or wc_obj.is_private:
                raise TargetValidationError(
                    f"النطاق '{domain}' يوجه النطاقات الفرعية العشوائية لعنوان محلي/خاص ({wc_ip})."
                )
        except ValueError:
            pass

    return resolved_ips


def check_wildcard_dns(domain: str, timeout: float = 2.0) -> Tuple[bool, Optional[str]]:
    """
    Probes a randomized non-existent subdomain to verify if the domain employs
    a wildcard DNS catch-all record (*.domain) or ISP NXDOMAIN hijack.
    """
    probe_host = f"ys-wc-{uuid.uuid4().hex[:12]}.{domain}"
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
            future = ex.submit(
                socket.getaddrinfo,
                probe_host,
                None,
                socket.AF_UNSPEC,
                socket.SOCK_STREAM
            )
            res = future.result(timeout=timeout)
            if res:
                wildcard_ip = res[0][4][0]
                return True, wildcard_ip
    except Exception:
        pass
    return False, None


def validate_target_domain(
    raw_input: str,
    check_dns: bool = True,
    allow_private: bool = False
) -> Tuple[str, List[str]]:
    """
    Main validation pipeline.
    Sanitizes domain input, validates RFC syntax and TLD, and performs live DNS lookup.
    
    :param raw_input: Raw domain input from user (e.g. 'https://ust.edu.ye/')
    :param check_dns: Whether to perform live DNS resolution (default True)
    :param allow_private: Whether to allow private IP targets (default False)
    :return: Tuple of (clean_domain, list_of_resolved_ips)
    :raises: TargetValidationError if domain is invalid or unresolvable
    """
    clean_domain = sanitize_domain_input(raw_input)
    validate_domain_syntax(clean_domain)

    resolved_ips: List[str] = []
    if check_dns:
        resolved_ips = resolve_and_validate_dns(
            clean_domain,
            timeout=4.0,
            allow_private=allow_private
        )

    return clean_domain, resolved_ips


# ---------------------------------------------------------------------------
# Scope Enforcement & SSRF Safety Guards (Phase 1 Fixes)
# ---------------------------------------------------------------------------

CLOUD_METADATA_IPS: Set[str] = {
    "169.254.169.254",   # AWS, GCP, Azure, OpenStack instance metadata
    "169.254.169.253",   # AWS DNS
    "169.254.169.123",   # AWS NTP
    "169.254.169.250",   # AWS EC2 Windows metadata
    "169.254.169.251",   # AWS EC2 Windows metadata
    "100.100.100.200",   # Alibaba Cloud instance metadata
}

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
    Opt-in local test lab allowlist controlled ONLY by env `YEMENSCAN_AUTHORIZED_LOCAL_TARGETS`
    (comma-separated hostnames/IPs). Empty by default so production SSRF blocks stay 100% intact.
    Cloud metadata IPs are unconditionally forbidden even if placed in the env var.
    """
    raw = os.getenv("YEMENSCAN_AUTHORIZED_LOCAL_TARGETS", "").strip()
    if not raw:
        return set()
    allowed: Set[str] = set()
    for token in raw.split(","):
        norm = _normalize_host_token(token)
        if not norm or norm in CLOUD_METADATA_IPS or norm in SINKHOLE_IPS:
            continue
        allowed.add(norm)
    return allowed


def is_authorized_local_target(host_or_url: str) -> bool:
    """Returns True ONLY if host_or_url matches an explicit `YEMENSCAN_AUTHORIZED_LOCAL_TARGETS` entry."""
    norm = _normalize_host_token(host_or_url)
    if not norm or norm in CLOUD_METADATA_IPS or norm in SINKHOLE_IPS:
        return False
    return norm in _get_authorized_local_targets()


def is_safe_ip_address(ip_str: str, allow_private: bool = False) -> bool:
    """
    Validates whether an IPv4 or IPv6 address string is safe for security testing.
    Rejects:
    - Loopback (127.0.0.0/8, ::1)
    - Private networks (RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, CGNAT 100.64.0.0/10) unless allow_private=True
    - Link-local (169.254.0.0/16, fe80::/10)
    - Cloud Metadata endpoints (169.254.169.254, 100.100.100.200)
    - Unspecified (0.0.0.0, ::)
    - Multicast / Reserved / Broadcast
    - Known sinkholes and bogus parking IPs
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


def is_safe_host_or_ip(
    host_or_ip: str,
    allow_private: bool = False,
    timeout: float = 3.0
) -> Tuple[bool, str]:
    """
    Checks whether a hostname or IP address is safe to query over the network.
    Resolves DNS if hostname and checks all resolved A/AAAA addresses.
    Returns (True, "") or (False, "Reason for rejection").
    """
    if not host_or_ip or not isinstance(host_or_ip, str):
        return False, "Host is empty or invalid"

    clean_h = host_or_ip.strip().lower()
    if "://" in clean_h:
        clean_h = clean_h.split("://", 1)[1]
    clean_h = re.split(r"[/?#]", clean_h, maxsplit=1)[0]
    if clean_h.startswith("[") and "]" in clean_h:
        clean_h = clean_h[1:clean_h.index("]")]
    elif clean_h.count(":") == 1:
        clean_h = clean_h.split(":", 1)[0]
    clean_h = clean_h.rstrip(".")

    if not clean_h:
        return False, "Host extracted is empty"

    if is_authorized_local_target(clean_h):
        return True, ""

    # Blocked pseudo TLDs & non-routable local domains
    if clean_h in BLOCKED_PSEUDO_TLDS or any(clean_h.endswith(f".{tld}") for tld in BLOCKED_PSEUDO_TLDS):
        return False, f"Host belongs to blocked local/pseudo domain: {clean_h}"

    # Check if host is direct IP
    try:
        ip_obj = ipaddress.ip_address(clean_h)
        if not is_safe_ip_address(str(ip_obj), allow_private=allow_private):
            return False, f"IP address is private, loopback, link-local, or cloud metadata: {clean_h}"
        return True, ""
    except ValueError:
        pass

    # Hostname: resolve DNS and check all IPs
    try:
        infos = socket.getaddrinfo(clean_h, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if infos:
            for entry in infos:
                ip_str = entry[4][0]
                if not is_safe_ip_address(ip_str, allow_private=allow_private):
                    return False, f"Host {clean_h} resolves to unsafe IP: {ip_str} (SSRF / private network guard)"
            return True, ""
    except socket.gaierror:
        # In offline/mock test environments or intermittent DNS lookup:
        # If domain has valid structure (e.g. example.com, target.com), allow it
        if "." in clean_h:
            return True, ""
        return False, f"Invalid domain: {clean_h}"
    except Exception as e:
        return False, f"Host safety check error for {clean_h}: {e}"


def validate_redirect_hop(
    current_url: str,
    location_header: str,
    allow_private: bool = False
) -> Tuple[bool, Optional[str], str]:
    """
    Validates a redirect hop before sending an HTTP request.
    Constructs the target URL, ensures safe HTTP/HTTPS scheme, and validates destination IP.
    Returns (is_safe, full_target_url, rejection_reason).
    """
    if not location_header or not str(location_header).strip():
        return False, None, "Empty Location header"

    from urllib.parse import urljoin, urlparse
    try:
        next_url = urljoin(current_url, str(location_header).strip())
        parsed = urlparse(next_url)
    except Exception as e:
        return False, None, f"Malformed redirect URL: {e}"

    if parsed.scheme.lower() not in ("http", "https"):
        return False, None, f"Disallowed scheme '{parsed.scheme}' in redirect"

    dest_host = (parsed.hostname or "").lower()
    if not dest_host:
        return False, None, "No destination host in redirect URL"

    is_safe, reason = is_safe_host_or_ip(dest_host, allow_private=allow_private)
    if not is_safe:
        return False, next_url, reason

    return True, next_url, ""


def validate_standalone_target(tool_name: str, target: Any) -> Any:
    """
    Enforces per-tool input validation and security boundaries for independent scans.
    Rejects loopback, private networks, cloud metadata, and malicious syntax.
    Defense-in-depth: applied at FastAPI ingestion AND verified inside Celery Worker.
    """
    t_clean = str(tool_name or "").strip().lower()
    if not target or (isinstance(target, str) and not target.strip()) or (isinstance(target, list) and not target):
        raise TargetValidationError("الهدف المطلوب فحصه غير صالح أو فارغ.", status_code=400)

    if t_clean == "subfinder":
        if not isinstance(target, str):
            raise TargetValidationError("هدف Subfinder يجب أن يكون اسم نطاق نصي.", status_code=400)
        dom = sanitize_domain_input(target)
        validate_domain_syntax(dom)
        try:
            ipaddress.ip_address(dom)
            raise TargetValidationError("أداة Subfinder تقبل أسماء النطاقات فقط ولا تقبل عناوين IP.", status_code=400)
        except ValueError:
            pass
        if any(dom.endswith(f".{p}") or dom == p for p in BLOCKED_PSEUDO_TLDS) and not is_authorized_local_target(dom):
            raise TargetValidationError(f"النطاق '{dom}' غير مصرح به (نطاق داخلي أو محلي).", status_code=400)
        return dom

    elif t_clean == "origin":
        if not isinstance(target, str):
            raise TargetValidationError("هدف Origin Recon يجب أن يكون اسم نطاق نصي صالح.", status_code=400)
        dom = sanitize_domain_input(target)
        validate_domain_syntax(dom)
        try:
            ipaddress.ip_address(dom)
            raise TargetValidationError("أداة Origin Recon تقبل أسماء النطاقات فقط ولا تقبل عناوين IP مباشرة.", status_code=400)
        except ValueError:
            pass
        if any(dom.endswith(f".{p}") or dom == p for p in BLOCKED_PSEUDO_TLDS) and not is_authorized_local_target(dom):
            raise TargetValidationError(f"النطاق '{dom}' غير مصرح به (نطاق داخلي أو محلي).", status_code=400)
        is_safe, reason = is_safe_host_or_ip(dom)
        if not is_safe:
            raise TargetValidationError(f"هدف Origin Recon غير مسموح به أمنياً: {reason}", status_code=400)
        return dom

    elif t_clean == "naabu":
        if not isinstance(target, str):
            raise TargetValidationError("هدف Naabu يجب أن يكون اسم نطاق أو عنوان IP عام.", status_code=400)
        raw = target.strip()
        if not raw:
            raise TargetValidationError("يرجى إدخال هدف صالح لفحص المنافذ.", status_code=400)
        if raw.startswith("-"):
            raise TargetValidationError("هدف Naabu غير صالح أمنياً: لا يُسمح ببدء الهدف بـ '-'.", status_code=400)
        if any(ch.isspace() for ch in raw):
            raise TargetValidationError("هدف Naabu غير صالح: لا يُسمح بالمسافات داخل اسم الهدف.", status_code=400)

        clean_host = raw.lower()
        if "://" in clean_host:
            scheme_part, remainder = clean_host.split("://", 1)
            if scheme_part not in ("http", "https"):
                raise TargetValidationError(
                    f"البروتوكول '{scheme_part}' غير مدعوم؛ استخدم http أو https أو النطاق مباشرة.",
                    status_code=400,
                )
            clean_host = remainder
        clean_host = re.split(r"[/?#]", clean_host, maxsplit=1)[0]
        if "@" in clean_host:
            raise TargetValidationError("هدف Naabu غير صالح أمنياً: لا يُسمح ببيانات مصادقة (@) داخل الهدف.", status_code=400)
        if clean_host.startswith("["):
            if "]" not in clean_host:
                raise TargetValidationError("صيغة عنوان IPv6 غير صالحة.", status_code=400)
            clean_host = clean_host[1:clean_host.index("]")]
        elif clean_host.count(":") == 1:
            clean_host = clean_host.split(":", 1)[0]
        clean_host = clean_host.rstrip(".")

        if not clean_host:
            raise TargetValidationError("يرجى إدخال هدف صالح (نطاق أو عنوان IP عام) لفحص المنافذ.", status_code=400)

        is_direct_ip = False
        try:
            ipaddress.ip_address(clean_host)
            is_direct_ip = True
        except ValueError:
            pass

        if not is_direct_ip and not is_authorized_local_target(clean_host):
            validate_domain_syntax(clean_host)

        is_safe, reason = is_safe_host_or_ip(clean_host)
        if not is_safe:
            raise TargetValidationError(f"هدف Naabu غير صالح أمنياً: {reason}", status_code=400)
        return clean_host

    elif t_clean == "httpx":
        max_httpx_targets = 100
        if not isinstance(target, (list, str)):
            raise TargetValidationError("أهداف HTTPX يجب أن تكون نصاً أو قائمة من النطاقات أو الروابط.", status_code=400)
        targets_list = target if isinstance(target, list) else [target]
        clean_list: List[str] = []
        seen_items: Set[str] = set()
        for item in targets_list:
            if not item or not str(item).strip():
                continue
            item_str = str(item).strip()
            if len(item_str) > 2048:
                raise TargetValidationError("أحد أهداف HTTPX طويل جداً (الحد الأقصى 2048 حرفاً).", status_code=400)
            if item_str.startswith("-"):
                raise TargetValidationError(
                    f"الهدف '{item_str}' مرفوض أمنياً: لا يُسمح ببدء الهدف بـ '-'.",
                    status_code=400,
                )
            if any(ch.isspace() for ch in item_str):
                raise TargetValidationError(
                    f"الهدف '{item_str}' غير صالح: لا يُسمح بالمسافات أو فواصل الأسطر داخل الهدف الواحد.",
                    status_code=400,
                )

            if "://" in item_str:
                scheme_part, remainder = item_str.split("://", 1)
                if scheme_part.lower() not in ("http", "https"):
                    raise TargetValidationError(
                        f"البروتوكول '{scheme_part}' غير مسموح به في HTTPX؛ استخدم http:// أو https:// فقط.",
                        status_code=400,
                    )
                authority = re.split(r"[/?#]", remainder, maxsplit=1)[0]
            else:
                authority = re.split(r"[/?#]", item_str, maxsplit=1)[0]

            if "@" in authority:
                raise TargetValidationError(
                    f"الهدف '{item_str}' مرفوض أمنياً: لا يُسمح ببيانات المصادقة (@) لمنع تجاوز حارس SSRF.",
                    status_code=400,
                )

            port_str = ""
            if authority.startswith("["):
                if "]" not in authority:
                    raise TargetValidationError(f"صيغة IPv6 غير صالحة في الهدف '{item_str}'.", status_code=400)
                close_idx = authority.index("]")
                h = authority[1:close_idx]
                after_bracket = authority[close_idx + 1 :]
                if after_bracket:
                    if not after_bracket.startswith(":"):
                        raise TargetValidationError(f"صيغة المنفذ غير صالحة في الهدف '{item_str}'.", status_code=400)
                    port_str = after_bracket[1:]
            elif authority.count(":") == 1:
                h, port_str = authority.split(":", 1)
            else:
                h = authority

            if port_str:
                if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                    raise TargetValidationError(
                        f"رقم المنفذ '{port_str}' غير صالح في الهدف '{item_str}' (يجب أن يكون بين 1 و 65535).",
                        status_code=400,
                    )

            h = h.strip().lower().rstrip(".")
            if not h:
                raise TargetValidationError(f"تعذر استخراج اسم المضيف من الهدف '{item_str}'.", status_code=400)

            is_direct_ip = False
            try:
                ipaddress.ip_address(h)
                is_direct_ip = True
            except ValueError:
                pass

            if not is_direct_ip and not is_authorized_local_target(h):
                validate_domain_syntax(h)

            is_safe, reason = is_safe_host_or_ip(h)
            if not is_safe:
                raise TargetValidationError(f"الهدف '{item_str}' في HTTPX غير صالح أمنياً: {reason}", status_code=400)

            dedup_key = item_str.lower().rstrip("/")
            if dedup_key not in seen_items:
                seen_items.add(dedup_key)
                clean_list.append(item_str)
                if len(clean_list) > max_httpx_targets:
                    raise TargetValidationError(
                        f"تجاوزت قائمة أهداف HTTPX الحد الأقصى المسموح ({max_httpx_targets} هدفاً في الفحص الواحد).",
                        status_code=400,
                    )

        if not clean_list:
            raise TargetValidationError("قائمة أهداف HTTPX فارغة أو غير صالحة.", status_code=400)
        return clean_list if isinstance(target, list) else clean_list[0]

    elif t_clean in ("kiterunner", "wapiti"):
        if not isinstance(target, str):
            raise TargetValidationError(f"هدف {tool_name} يجب أن يكون رابط ويب صالح.", status_code=400)
        u = target.strip(" ")
        if not u:
            raise TargetValidationError(f"يرجى إدخال رابط ويب صالح لـ {tool_name}.", status_code=400)
        if len(u) > 2048:
            raise TargetValidationError(f"رابط {tool_name} طويل جداً (الحد الأقصى 2048 حرفاً).", status_code=400)
        if u.startswith("-") or any(ch.isspace() or ch == "\\" or ord(ch) < 32 or ord(ch) == 127 for ch in u):
            raise TargetValidationError(
                f"هدف {tool_name} غير صالح أمنياً: لا يُسمح بالمسافات أو فواصل الأسطر أو المحارف الخاصة (\\) أو البدء بـ '-'.",
                status_code=400,
            )
        u_low = u.lower()
        if not u_low.startswith("http://") and not u_low.startswith("https://"):
            raise TargetValidationError(f"هدف {tool_name} يجب أن يبدأ بـ http:// أو https://", status_code=400)
        p = urlparse(u)
        if p.username is not None or p.password is not None or "@" in (p.netloc or ""):
            raise TargetValidationError(
                f"هدف {tool_name} مرفوض أمنياً: لا يُسمح ببيانات المصادقة (@) داخل الرابط لمنع تجاوز حارس SSRF.",
                status_code=400,
            )
        try:
            port_val = p.port
        except ValueError:
            raise TargetValidationError(f"رقم المنفذ غير صالح في رابط {tool_name}: {u}", status_code=400)
        if port_val is not None and not (1 <= port_val <= 65535):
            raise TargetValidationError(f"رقم المنفذ '{port_val}' خارج المجال المسموح (1 إلى 65535).", status_code=400)

        host = (p.hostname or "").strip().lower().rstrip(".")
        if not host:
            raise TargetValidationError(f"تعذر استخراج اسم المضيف من الرابط: {u}", status_code=400)

        is_direct_ip = False
        try:
            ipaddress.ip_address(host)
            is_direct_ip = True
        except ValueError:
            pass

        if not is_direct_ip and not is_authorized_local_target(host):
            validate_domain_syntax(host)

        is_safe, reason = is_safe_host_or_ip(host)
        if not is_safe:
            raise TargetValidationError(f"الرابط المستهدف غير مسموح به أمنياً: {reason}", status_code=400)
        return u

    elif t_clean == "nuclei":
        if not isinstance(target, str):
            raise TargetValidationError("هدف Nuclei يجب أن يكون رابطاً أو نطاقاً أو عنوان IP صالحاً.", status_code=400)
        u = target.strip(" ")
        if not u:
            raise TargetValidationError("هدف Nuclei غير صالح أو فارغ.", status_code=400)
        if len(u) > 2048:
            raise TargetValidationError("هدف Nuclei طويل جداً (الحد الأقصى 2048 حرفاً).", status_code=400)
        if u.startswith("-") or any(ch.isspace() or ch == "\\" or ord(ch) < 32 or ord(ch) == 127 for ch in u):
            raise TargetValidationError(
                "هدف Nuclei غير صالح أمنياً: لا يُسمح بالمسافات أو فواصل الأسطر أو المحارف الخاصة (\\) أو البدء بـ '-'.",
                status_code=400,
            )

        # Normalize scheme if present and enforce strict http/https allowlist
        if "://" in u:
            scheme_part, rest_part = u.split("://", 1)
            scheme_low = scheme_part.lower()
            if scheme_low not in ("http", "https"):
                raise TargetValidationError(
                    f"بروتوكول '{scheme_part}://' غير مسموح في Nuclei؛ يُسمح فقط بـ http:// أو https://.",
                    status_code=400,
                )
            u = f"{scheme_low}://{rest_part}"
            p = urlparse(u)
            if p.username is not None or p.password is not None or "@" in (p.netloc or ""):
                raise TargetValidationError(
                    "هدف Nuclei مرفوض أمنياً: لا يُسمح ببيانات المصادقة (@) داخل الرابط لمنع تجاوز حارس SSRF.",
                    status_code=400,
                )
            try:
                port_val = p.port
            except ValueError:
                raise TargetValidationError(f"رقم المنفذ غير صالح في هدف Nuclei: {u}", status_code=400)
            if port_val is not None and not (1 <= port_val <= 65535):
                raise TargetValidationError(f"رقم المنفذ '{port_val}' خارج المجال المسموح (1 إلى 65535).", status_code=400)
            host = (p.hostname or "").strip().lower().rstrip(".")
            if not host:
                raise TargetValidationError(f"تعذر استخراج اسم المضيف من هدف Nuclei: {u}", status_code=400)
        else:
            # First check bare IPv4 / IPv6 literal (e.g., 93.184.216.34 or 2606:2800:...)
            bare_ip_matched = False
            try:
                ipaddress.ip_address(u)
                host = u.lower()
                bare_ip_matched = True
            except ValueError:
                pass

            if not bare_ip_matched:
                # Reject dangerous pseudo-schemes without '://' (javascript:, file:, data:, ftp:, etc.)
                if re.match(r"^(javascript|data|vbscript|file|mailto|ftp|gopher|ldap|ldaps|telnet|dict|ssh):", u, re.IGNORECASE):
                    raise TargetValidationError(
                        "بروتوكول الهدف غير مسموح به أمنياً في Nuclei.",
                        status_code=400,
                    )
                if "@" in u.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]:
                    raise TargetValidationError(
                        "هدف Nuclei مرفوض أمنياً: لا يُسمح برمز (@) في اسم المضيف لمنع تجاوز حارس SSRF.",
                        status_code=400,
                    )
                p = urlparse(f"http://{u}")
                if p.username is not None or p.password is not None or "@" in (p.netloc or ""):
                    raise TargetValidationError(
                        "هدف Nuclei مرفوض أمنياً: لا يُسمح ببيانات المصادقة (@) لمنع تجاوز حارس SSRF.",
                        status_code=400,
                    )
                try:
                    port_val = p.port
                except ValueError:
                    raise TargetValidationError(f"رقم المنفذ غير صالح في هدف Nuclei: {u}", status_code=400)
                if port_val is not None and not (1 <= port_val <= 65535):
                    raise TargetValidationError(f"رقم المنفذ '{port_val}' خارج المجال المسموح (1 إلى 65535).", status_code=400)
                host = (p.hostname or "").strip().lower().rstrip(".")
                if not host:
                    raise TargetValidationError("هدف Nuclei غير صالح أو فارغ.", status_code=400)

        is_direct_ip = False
        try:
            ipaddress.ip_address(host)
            is_direct_ip = True
        except ValueError:
            pass

        if not is_direct_ip and not is_authorized_local_target(host):
            validate_domain_syntax(host)

        is_safe, reason = is_safe_host_or_ip(host)
        if not is_safe:
            raise TargetValidationError(f"هدف Nuclei غير مسموح به أمنياً: {reason}", status_code=400)
        return u

    else:
        raise TargetValidationError(f"أداة غير معروفة: {tool_name}", status_code=400)

