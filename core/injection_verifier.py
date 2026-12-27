"""
Active Proof-Based Injection Verification Engine for YemenScan (Layer 3).

Eliminates false-positive active injection findings (LDAP Injection, SQLi, XSS,
LFI/Path Traversal, SSTI, CRLF, Command Injection) across all websites—including
Vercel/Nginx/Cloudflare redirect edges, React/Vue/Next SPAs, Soft-404 pages,
and double-URL-encoding proxies—without suppressing genuine vulnerabilities.

Three verification gates:
  1. Non-Executable Redirect Guard:
     Rejects injection findings claimed on 301/302/303/307/308 responses that
     contain no genuine backend engine error signature.
  2. Benign Canary & Structural DOM Diffing:
     Sends neutral control probes (clean URL, benign canary, double-encoded canary),
     performs recursive URL decoding and dynamic noise normalization, and compares
     HTML DOM skeleton similarity (>= 0.98 indicates invariant SPA / Soft-404 / redirect).
  3. Deterministic Proof Gate:
     Requires positive proof (engine error signature, real DOM structural differential
     not reproduced by benign canaries, or confirmed timing/execution proof) before
     allowing heuristic/QUERY_STRING injection findings to remain CRITICAL/HIGH.
"""

from __future__ import annotations

import difflib
import html
import os
import re
import time
import warnings
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urlencode, unquote, urlparse, urlunparse

import requests
import urllib3

from core.target_validator import is_safe_host_or_ip, validate_redirect_hop
from core.waf_false_positive_filter import is_real_database_error

# Active injection coverage families verified by Layer 3
ACTIVE_INJECTION_FAMILIES: Set[str] = {
    "sql_injection",
    "ldap_injection",
    "cross_site_scripting",
    "file_inclusion",
    "crlf_injection",
    "server_side_request_forgery",
    "command_execution",
    "xml_external_entity",
    "ssti",
}

REDIRECT_STATUS_CODES: Set[int] = {301, 302, 303, 307, 308}

# RFC 2606 / local test domains reserved for offline unit tests (never probed live)
_OFFLINE_TEST_HOSTS: Set[str] = {
    "example.com",
    "example.org",
    "example.net",
    "testphp.vulnweb.com",
}
_OFFLINE_TEST_SUFFIXES: Tuple[str, ...] = (
    ".example.com",
    ".example.org",
    ".example.net",
    ".example",
    ".test",
    ".invalid",
    ".localhost",
    ".local",
)

# Real backend error signatures proving actual parser/interpreter execution.
# Each entry is (regex_pattern_lowercase, human_label, engine_family).
REAL_ENGINE_ERROR_PATTERNS: List[Tuple[str, str, str]] = [
    # SQL database engine errors (supplements is_real_database_error)
    (r"sqlite3\.(?:operationalerror|programmingerror|databaseerror|integrityerror)", "SQLite Database Error", "sql_injection"),
    (r"sql syntax or execution error", "SQL Database Error", "sql_injection"),
    (r"psycopg2\.(?:errors|programmingerror|operationalerror)|pg_exec\(\)|postgresql.*syntax error", "PostgreSQL Database Error", "sql_injection"),
    (r"mysqli?_(?:query|fetch|prepare)|mariadb server version for the right syntax|sqlstate\[42000\]", "MySQL/MariaDB Database Error", "sql_injection"),
    (r"odbc sql server driver|sqlsrv_|mssql_query|incorrect syntax near", "MSSQL Database Error", "sql_injection"),
    (r"pdoexception.*sqlstate|oracle.*ora-\d{5}|oci_parse", "SQL Database Error", "sql_injection"),
    # LDAP engine errors
    (r"supplied argument is not a valid ldap", "LDAP Error", "ldap_injection"),
    (r"javax\.naming\.namenotfoundexception", "Java JNDI LDAP Exception", "ldap_injection"),
    (r"javax\.naming\.(?:directory\.invalidsearchfilterexception|invalidnameexception|namingexception)", "Java JNDI LDAP Exception", "ldap_injection"),
    (r"\bldapexception\b", "LDAP Exception", "ldap_injection"),
    (r"com\.sun\.jndi\.ldap", "Java LDAP Context Error", "ldap_injection"),
    (r"openldap|ldap_search\(\)|ldap_bind\(\)|ldap_list\(\)|ldap_read\(\)", "OpenLDAP Engine Error", "ldap_injection"),
    (r"ldap:\s*error\s+code\s+\d+", "LDAP Protocol Error", "ldap_injection"),
    (r"bad search filter", "LDAP Search Filter Error", "ldap_injection"),
    (r"invalid dn syntax", "OpenLDAP Invalid DN", "ldap_injection"),
    (r"the distinguished name has an invalid syntax", "Active Directory LDAP Error", "ldap_injection"),
    (r"the search filter (?:is incorrect|is invalid|cannot be recognized)", "Microsoft LDAP Error", "ldap_injection"),
    (r"ipworksasp\.ldap", "IPWorks LDAP Error", "ldap_injection"),
    # File inclusion signatures
    (r"root:[x*]:0:0:root:", "Unix /etc/passwd Disclosure", "file_inclusion"),
    (r"\[boot loader\]|\[operating systems\]", "Windows win.ini/boot.ini Disclosure", "file_inclusion"),
    # OS command execution signatures
    (r"uid=\d+\([a-z0-9_.-]+\)\s+gid=\d+", "OS Command id Output", "command_execution"),
    # Template injection (SSTI) signatures
    (
        r"jinja2\.exceptions\.templatesyntaxerror|freemarker\.core\.parseexception"
        r"|twig_error_syntax|velocity\.exception\.parseerrorexception|mako\.exceptions\.syntaxexception",
        "Template Injection Error",
        "ssti",
    ),
    # XML parser errors (XXE)
    (r"org\.xml\.sax\.saxparseexception|lxml\.etree\.xmlsyntaxerror|simplexml_load_string", "XML Parser Error", "xml_external_entity"),
    # Application/Runtime stacktraces (generic — never sufficient to prove LDAP/SQL alone)
    (r"traceback \(most recent call last\):", "Python Traceback", "runtime_generic"),
    (r"java\.lang\.(?:nullpointerexception|illegalargumentexception)", "Java Runtime Exception", "runtime_generic"),
    (r"fatal error:\s+uncaught", "PHP Fatal Error", "runtime_generic"),
]

# Strictly defines which engine error families are valid proof for each claimed vulnerability family.
_ALLOWED_ERROR_FAMILIES: Dict[str, Set[str]] = {
    "sql_injection": {"sql_injection"},
    "ldap_injection": {"ldap_injection"},
    "file_inclusion": {"file_inclusion"},
    "command_execution": {"command_execution"},
    "ssti": {"ssti"},
    "xml_external_entity": {"xml_external_entity", "file_inclusion"},
    "cross_site_scripting": set(),
    "crlf_injection": set(),
    "server_side_request_forgery": set(),
}

# Explicit contradictions: if the claimed family has NO matching error proof,
# seeing one of these engine error families disproves the claimed finding.
_CROSS_FAMILY_CONTRADICTION_MAP: Dict[str, Set[str]] = {
    "ldap_injection": {"sql_injection"},
    "ssti": {"sql_injection", "ldap_injection"},
    "command_execution": {"sql_injection", "ldap_injection"},
    "sql_injection": {"ldap_injection"},
}

# Arabic display names for vulnerability/engine families in suppression reasons.
_FAMILY_LABELS_AR: Dict[str, str] = {
    "sql_injection": "حقن SQL",
    "ldap_injection": "حقن LDAP",
    "file_inclusion": "تضمين/اجتياز الملفات (LFI)",
    "command_execution": "تنفيذ الأوامر",
    "ssti": "حقن القوالب (SSTI)",
    "xml_external_entity": "كيانات XML الخارجية (XXE)",
    "cross_site_scripting": "البرمجة النصية عبر المواقع (XSS)",
    "crlf_injection": "حقن CRLF",
    "server_side_request_forgery": "تزوير الطلبات من الخادم (SSRF)",
    "runtime_generic": "استثناء وقت تشغيل عام",
}

# Static / non-executable resource signatures
_VCS_OR_CONFIG_PATH_SEGMENTS: Tuple[str, ...] = ("/.git/", "/.svn/", "/.hg/", "/.bzr/")
_EXACT_STATIC_CONFIG_BASENAMES: Set[str] = {
    ".env",
    ".htaccess",
    ".htpasswd",
    ".ds_store",
    "robots.txt",
    "humans.txt",
    "security.txt",
    "ads.txt",
    "crossdomain.xml",
    "favicon.ico",
}
_STRICT_STATIC_ASSET_EXTENSIONS: Tuple[str, ...] = (
    ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".avif", ".tiff", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".webm", ".ogg", ".wav",
)
_TEXT_OR_SCRIPT_STATIC_EXTENSIONS: Tuple[str, ...] = (
    ".js", ".mjs", ".cjs", ".txt", ".md", ".ini", ".cfg", ".conf",
    ".yaml", ".yml", ".toml", ".lock", ".svg", ".pdf",
)
_STATIC_CONTENT_TYPE_PREFIXES: Tuple[str, ...] = (
    "text/plain",
    "text/css",
    "image/",
    "font/",
    "audio/",
    "video/",
    "application/javascript",
    "text/javascript",
    "application/font",
    "application/pdf",
    "application/octet-stream",
)
_XSS_DOM_PATTERN = re.compile(
    r"<(?:script|svg|iframe)[^>]*>.*?(?:alert|confirm|prompt)|on(?:error|load|mouseover|focus)\s*=",
    re.IGNORECASE | re.DOTALL,
)
_SPECIFIC_SQL_LABELS: Set[str] = {
    "SQLite Database Error",
    "PostgreSQL Database Error",
    "MySQL/MariaDB Database Error",
    "MSSQL Database Error",
}


class _DOMSkeletonParser(HTMLParser):
    """Extracts structural HTML tag sequence + visible normalized text skeleton."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tokens: List[str] = []
        self._skip_text_depth = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_keys = sorted(k.lower() for k, _ in attrs if k)
        id_val = next((v for k, v in attrs if k and k.lower() == "id" and v), "")
        if id_val:
            self.tokens.append(f"<{tag_l}#{id_val[:32]}>")
        elif attr_keys:
            self.tokens.append(f"<{tag_l}:{'/'.join(attr_keys[:4])}>")
        else:
            self.tokens.append(f"<{tag_l}>")
        if tag_l in ("script", "style"):
            self._skip_text_depth += 1

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        self.tokens.append(f"</{tag_l}>")
        if tag_l in ("script", "style") and self._skip_text_depth > 0:
            self._skip_text_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_text_depth > 0:
            return
        cleaned = " ".join(data.split())
        if cleaned:
            self.tokens.append(cleaned[:120])


def detect_engine_error_matches(text: str) -> List[Tuple[str, str]]:
    """
    Scans text for all authentic backend engine error signatures.
    Returns list of (label, engine_family) tuples.
    """
    if not text:
        return []
    matches: List[Tuple[str, str]] = []
    if is_real_database_error(text):
        matches.append(("SQL Database Error", "sql_injection"))
    t_low = text.lower()
    for pat, label, fam in REAL_ENGINE_ERROR_PATTERNS:
        if re.search(pat, t_low):
            matches.append((label, fam))
    return matches


def has_real_engine_error(text: str, expected_family: Optional[str] = None) -> Optional[str]:
    """
    Returns matched backend error label if text contains an authentic error proof.
    When expected_family is provided, enforces strict family scoping so e.g. SQLite/SQL
    errors or generic Python/Java/PHP tracebacks can NEVER confirm ldap_injection.
    When expected_family is None, preserves backward-compatible matching across all families.
    """
    if not text:
        return None
    matches = detect_engine_error_matches(text)
    if not matches:
        return None
    if expected_family is None or not str(expected_family).strip():
        return matches[0][0]
    fam_key = str(expected_family).strip().lower()
    allowed = _ALLOWED_ERROR_FAMILIES.get(fam_key, {fam_key})
    if not allowed:
        return None
    # Prefer specific SQL engine labels over generic "SQL Database Error" when matched
    if "sql_injection" in allowed:
        for label, fam in matches:
            if fam == "sql_injection" and label in _SPECIFIC_SQL_LABELS:
                return label
    for label, fam in matches:
        if fam in allowed:
            return label
    return None


def detect_cross_family_error_contradiction(expected_family: str, text: str) -> Optional[Dict[str, Any]]:
    """
    Detects when a response explicitly proves a DIFFERENT backend engine error family
    (e.g. SQLite ProgrammingError null-character refusal) while containing NO signature
    belonging to the claimed vulnerability family (e.g. ldap_injection).
    """
    fam_key = str(expected_family or "").strip().lower()
    if not fam_key or not text:
        return None
    if has_real_engine_error(text, expected_family=fam_key):
        return None
    contradictory_families = _CROSS_FAMILY_CONTRADICTION_MAP.get(fam_key)
    if not contradictory_families:
        return None
    matches = detect_engine_error_matches(text)
    if not matches:
        return None

    chosen_label: Optional[str] = None
    chosen_family: Optional[str] = None
    for label, fam in matches:
        if fam in contradictory_families:
            if fam == "sql_injection" and label in _SPECIFIC_SQL_LABELS:
                chosen_label = label
                chosen_family = fam
                break
            if chosen_label is None:
                chosen_label = label
                chosen_family = fam

    if not chosen_label or not chosen_family:
        return None

    t_low = text.lower()
    is_null_byte_error = any(
        tok in t_low for tok in ("null character", "null byte", "\\u0000", "\x00")
    )
    return {
        "detected_engine_family": chosen_family,
        "detected_engine_error": chosen_label,
        "is_null_byte_error": is_null_byte_error,
    }


def _resolve_injection_family(finding: Dict[str, Any]) -> str:
    """
    Resolves the canonical active injection family for a finding.
    Handles both Wapiti findings (coverage_family in ACTIVE_INJECTION_FAMILIES)
    and Nuclei findings (e.g. coverage_family='safe_signature_based_checks').
    """
    fam = str(finding.get("coverage_family") or "").strip().lower()
    if fam in ACTIVE_INJECTION_FAMILIES:
        return fam
    hint = " ".join(
        str(finding.get(k) or "") for k in ("title", "source_rule", "id")
    ).lower()
    if "ldap injection" in hint or "ldap-" in hint:
        return "ldap_injection"
    if "sql injection" in hint or "sqli" in hint or "timesql" in hint:
        return "sql_injection"
    if "cross-site scripting" in hint or "cross site scripting" in hint or "xss" in hint:
        return "cross_site_scripting"
    if any(k in hint for k in ("path traversal", "local file inclusion", "lfi", "file handling", "file inclusion")):
        return "file_inclusion"
    if "crlf injection" in hint or "crlf" in hint:
        return "crlf_injection"
    if "template injection" in hint or "ssti" in hint:
        return "ssti"
    if any(k in hint for k in ("command execution", "command injection", "os command", "rce")):
        return "command_execution"
    if "server-side request forgery" in hint or "ssrf" in hint:
        return "server_side_request_forgery"
    if "xml external entity" in hint or "xxe" in hint:
        return "xml_external_entity"
    return fam


def recursive_url_decode(text: str, max_passes: int = 3) -> str:
    """Iteratively decodes URL-encoded sequences (handles double/triple %25 encoding)."""
    if not text:
        return ""
    cur = text
    for _ in range(max_passes):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_reflection_tokens(text: str, tokens: Optional[List[str]]) -> str:
    """Removes raw, URL-encoded, double-encoded, and HTML-escaped forms of injected tokens."""
    out = text
    for tok in (tokens or []):
        if not tok or len(tok) < 2:
            continue
        variants = {
            tok,
            tok.lower(),
            html.escape(tok),
            recursive_url_decode(tok),
        }
        for v in variants:
            if v:
                out = out.replace(v, "")
    return out


def normalize_response_for_dom_diff(
    body: str,
    tokens_to_strip: Optional[List[str]] = None,
) -> str:
    """
    Normalizes an HTTP response body for accurate structural DOM comparison:
      1. Applies recursive URL decoding to eliminate double/triple %25 reflection diffs.
      2. Strips canary values, injected payloads, dynamic nonces, CSRF tokens, UUIDs,
         and HTTP timestamps / edge request IDs.
    """
    if not body:
        return ""
    decoded = recursive_url_decode(body)
    stripped = _strip_reflection_tokens(decoded, tokens_to_strip)

    # Strip dynamic per-request nonces, tokens, timestamps, ray/vercel IDs, UUIDs
    dynamic_patterns = [
        r'nonce=["\'][^"\']+["\']',
        r'(csrf[_-]?token|authenticity_token|_token)["\']?\s*[:=]\s*["\'][^"\']+["\']',
        r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b',
        r'\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b',
        r'\b[a-z]{3}\d+::[a-z0-9-]+-\d+-[0-9a-f]+\b',
    ]
    for pat in dynamic_patterns:
        stripped = re.sub(pat, "", stripped, flags=re.IGNORECASE)

    # Normalize query strings inside redirect anchor hrefs (e.g. Vercel <a href="...?...">)
    stripped = re.sub(r'\?[^"\'>\s]{1,256}', "?__QS__", stripped)
    return " ".join(stripped.split())


def extract_dom_skeleton(body: str) -> List[str]:
    """Parses HTML into structural tag and normalized text tokens for diffing."""
    if not body:
        return []
    parser = _DOMSkeletonParser()
    try:
        parser.feed(body)
        parser.close()
    except Exception:
        return body.split()
    return parser.tokens if parser.tokens else body.split()


def compute_dom_similarity(
    body_a: str,
    body_b: str,
    extra_strip_tokens: Optional[List[str]] = None,
) -> float:
    """
    Computes structural similarity in [0.0, 1.0] between two HTTP bodies after
    recursive URL decoding and dynamic noise stripping.
    """
    norm_a = normalize_response_for_dom_diff(body_a, extra_strip_tokens)
    norm_b = normalize_response_for_dom_diff(body_b, extra_strip_tokens)

    if not norm_a and not norm_b:
        return 1.0
    if not norm_a or not norm_b:
        return 0.0
    if norm_a == norm_b:
        return 1.0

    skel_a = extract_dom_skeleton(norm_a)
    skel_b = extract_dom_skeleton(norm_b)

    if not skel_a and not skel_b:
        return 1.0
    if skel_a == skel_b:
        return 1.0

    tag_ratio = difflib.SequenceMatcher(None, skel_a, skel_b).ratio()
    text_ratio = difflib.SequenceMatcher(None, norm_a[:12000], norm_b[:12000]).ratio()
    return round((0.6 * tag_ratio) + (0.4 * text_ratio), 4)


def is_active_injection_finding(finding: Dict[str, Any]) -> bool:
    """Identifies active dynamic injection findings eligible for Layer 3 proof gating."""
    fam = str(finding.get("coverage_family") or "").strip().lower()
    if fam in ACTIVE_INJECTION_FAMILIES:
        return True
    title = str(finding.get("title") or "").strip().lower()
    keywords = (
        "ldap injection",
        "sql injection",
        "cross-site scripting",
        "cross site scripting",
        "path traversal",
        "local file inclusion",
        "file handling",
        "crlf injection",
        "template injection",
        "command execution",
    )
    return any(kw in title for kw in keywords)


def _is_offline_test_url(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        if host in _OFFLINE_TEST_HOSTS:
            return True
        return any(host.endswith(suf) for suf in _OFFLINE_TEST_SUFFIXES)
    except Exception:
        return True


def _extract_response_evidence(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Safely extracts response status/headers/body captured during Stage 3 parsing."""
    re_ev = finding.get("response_evidence")
    if isinstance(re_ev, dict) and re_ev:
        return re_ev
    src_ev = finding.get("source_evidence")
    if isinstance(src_ev, dict):
        return {
            "status_code": src_ev.get("response_status_code"),
            "location": src_ev.get("response_location") or "",
            "content_type": src_ev.get("response_content_type") or "",
            "body_excerpt": src_ev.get("response_body_excerpt") or "",
        }
    return {}


def _extract_parameter_name(finding: Dict[str, Any]) -> str:
    src_ev = finding.get("source_evidence")
    if isinstance(src_ev, dict) and src_ev.get("parameter"):
        return str(src_ev["parameter"]).strip()
    ev_list = finding.get("evidence")
    if isinstance(ev_list, list):
        for ev in ev_list:
            if isinstance(ev, dict) and ev.get("parameter"):
                return str(ev["parameter"]).strip()
    return ""


def _extract_attack_url(finding: Dict[str, Any]) -> Optional[str]:
    """Reconstructs exact probe URL from finding's curl_command/http_request if available."""
    base_url = str(finding.get("url") or "").strip()
    src_ev = finding.get("source_evidence") if isinstance(finding.get("source_evidence"), dict) else {}
    curl_cmd = str(src_ev.get("curl_command") or finding.get("curl_command") or "")
    m = re.search(r'https?://[^\s"\']+', curl_cmd)
    if m:
        return m.group(0)
    http_req = str(src_ev.get("http_request") or "")
    req_match = re.match(r"^(?:GET|HEAD)\s+(/\S*)", http_req)
    if req_match and base_url:
        parsed = urlparse(base_url)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}{req_match.group(1)}"
    return None


def _collect_finding_corpus(finding: Dict[str, Any]) -> str:
    """Collects all text snippets from finding to check for genuine backend errors."""
    parts = [
        str(finding.get("title") or ""),
        str(finding.get("description") or ""),
        str(finding.get("response") or ""),
    ]
    re_ev = _extract_response_evidence(finding)
    parts.append(str(re_ev.get("body_excerpt") or ""))
    src_ev = finding.get("source_evidence")
    if isinstance(src_ev, dict):
        parts.append(str(src_ev.get("info") or ""))
    return "\n".join(parts)


def default_canary_probe(url: str, timeout: float = 6.0) -> Optional[Dict[str, Any]]:
    """
    SSRF-safe single-hop HTTP control probe returning status, headers, and body.
    Does not auto-follow redirects so pure 301/308 edges are accurately observed.
    Skips RFC 2606 / local offline test hosts cleanly.
    """
    if not url or _is_offline_test_url(url):
        return None
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().lower()
        if not host:
            return None
        safe, _ = is_safe_host_or_ip(host)
        if not safe:
            return None

        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        session = requests.Session()
        session.trust_env = False
        t0 = time.monotonic()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
            resp = session.get(url, headers=headers, timeout=timeout, verify=False, allow_redirects=False)
        elapsed_ms = (time.monotonic() - t0) * 1000.0

        loc = resp.headers.get("Location") or resp.headers.get("location") or ""
        if loc and resp.status_code in REDIRECT_STATUS_CODES:
            hop_safe, _, _ = validate_redirect_hop(url, loc)
            if not hop_safe:
                loc = ""

        return {
            "url": url,
            "status_code": int(resp.status_code),
            "headers": {k.lower(): v for k, v in resp.headers.items()},
            "location": loc,
            "body": (resp.text or "")[:65536],
            "elapsed_ms": round(elapsed_ms, 2),
        }
    except Exception:
        return None


def _build_control_urls(base_url: str, param_name: str) -> Tuple[str, str, str]:
    """Builds (clean_url, benign_canary_url, double_encoded_canary_url)."""
    parsed = urlparse(base_url)
    clean_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", "", ""))

    target_param = "ys_canary"
    if param_name and param_name.upper() != "QUERY_STRING" and "=" not in param_name:
        target_param = re.sub(r"[^a-zA-Z0-9_.-]", "", param_name) or "ys_canary"

    existing_qs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != target_param]
    benign_qs = urlencode(existing_qs + [(target_param, "7f3a9c12")])
    benign_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", benign_qs, ""))

    prefix_qs = urlencode(existing_qs)
    double_part = f"{target_param}=%252A%2529%25007f3a9c12"
    full_dbl_qs = f"{prefix_qs}&{double_part}" if prefix_qs else double_part
    double_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", full_dbl_qs, ""))

    return clean_url, benign_url, double_url


def _build_param_probe_url(
    base_url: str,
    param_name: str,
    raw_value: str,
    attack_url: Optional[str] = None,
    raw_percent_encoded: bool = False,
) -> str:
    """
    Constructs a control/differential probe URL targeting param_name while preserving
    sibling query parameters from attack_url (when on the same host and path).
    When raw_percent_encoded=True, appends raw_value verbatim so sequences like %00
    are NOT double-encoded into %2500.
    """
    base_parsed = urlparse(base_url)
    template_parsed = base_parsed
    if attack_url:
        try:
            atk_parsed = urlparse(attack_url)
            if (
                atk_parsed.scheme == base_parsed.scheme
                and atk_parsed.netloc == base_parsed.netloc
                and (atk_parsed.path or "/") == (base_parsed.path or "/")
            ):
                template_parsed = atk_parsed
        except Exception:
            template_parsed = base_parsed

    path = template_parsed.path or "/"
    if param_name and param_name.upper() != "QUERY_STRING" and "=" not in param_name:
        target_param = re.sub(r"[^a-zA-Z0-9_.-]", "", param_name) or "ys_canary"
        existing_qs = [
            (k, v)
            for k, v in parse_qsl(template_parsed.query, keep_blank_values=True)
            if k != target_param
        ]
        if raw_percent_encoded:
            prefix_qs = urlencode(existing_qs)
            pair = f"{target_param}={raw_value}"
            full_qs = f"{prefix_qs}&{pair}" if prefix_qs else pair
        else:
            full_qs = urlencode(existing_qs + [(target_param, raw_value)])
        return urlunparse((template_parsed.scheme, template_parsed.netloc, path, "", full_qs, ""))

    clean_base = urlunparse((base_parsed.scheme, base_parsed.netloc, path, "", "", ""))
    if raw_percent_encoded:
        return f"{clean_base}?{raw_value}"
    return f"{clean_base}?{urlencode([('ys_canary', raw_value)])}"


def _build_http500_control_urls(
    url: str,
    param_name: str,
    attack_url: Optional[str],
    corpus: str,
) -> List[Tuple[str, str]]:
    """
    Builds neutral control probes to verify whether an HTTP 500 is merely a generic
    input-handling error rather than a real injection flaw.
    """
    controls: List[Tuple[str, str]] = [
        (
            "wrong_type",
            _build_param_probe_url(url, param_name, "ys_type_ctrl_abcXYZ", attack_url=attack_url),
        )
    ]
    atk_low = (attack_url or "").lower()
    corpus_low = (corpus or "").lower()
    has_null_byte = (
        "%00" in atk_low
        or "\x00" in (attack_url or "")
        or "%00" in corpus_low
        or "\\u0000" in corpus_low
        or "\x00" in (corpus or "")
    )
    if has_null_byte:
        controls.append(
            (
                "null_byte",
                _build_param_probe_url(
                    url,
                    param_name,
                    "ys_null%00canary",
                    attack_url=attack_url,
                    raw_percent_encoded=True,
                ),
            )
        )
    return controls


def _verify_ldap_boolean_differential(
    url: str,
    param_name: str,
    attack_url: Optional[str],
    probe_cached_fn: Callable[[str], Optional[Dict[str, Any]]],
    clean_body: str,
    benign_body: str,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Performs an LDAP-specific boolean differential check:
    *(objectClass=*) vs *(objectClass=nonexistent).
    Returns (verification_status, verification_evidence) when confirmed, else (None, None).
    """
    ldap_true_url = _build_param_probe_url(
        url, param_name, "*(objectClass=*)", attack_url=attack_url
    )
    ldap_false_url = _build_param_probe_url(
        url, param_name, "*(objectClass=nonexistent)", attack_url=attack_url
    )
    p_true = probe_cached_fn(ldap_true_url)
    p_false = probe_cached_fn(ldap_false_url)

    for probe_resp in (p_true, p_false):
        if probe_resp is not None:
            ldap_err = has_real_engine_error(
                str(probe_resp.get("body") or ""), expected_family="ldap_injection"
            )
            if ldap_err:
                return "confirmed_error_proof", ldap_err

    if p_true is None or p_false is None:
        return None, None

    true_status = int(p_true.get("status_code") or 0)
    false_status = int(p_false.get("status_code") or 0)
    if true_status >= 500 or false_status >= 500:
        return None, None

    true_body = str(p_true.get("body") or "")
    false_body = str(p_false.get("body") or "")

    # Status differential where at least one branch succeeded (2xx)
    if true_status != false_status and (200 <= true_status < 300 or 200 <= false_status < 300):
        return (
            "confirmed_ldap_boolean_differential",
            "LDAP boolean filter differential: *(objectClass=*) vs *(objectClass=nonexistent)",
        )

    strip_tokens = [
        param_name,
        "objectClass",
        "nonexistent",
        "*(objectClass=*)",
        "*(objectClass=nonexistent)",
    ]
    if true_body.strip() != false_body.strip():
        sim_tf = compute_dom_similarity(true_body, false_body, extra_strip_tokens=strip_tokens)
        if sim_tf < 0.92:
            return (
                "confirmed_ldap_boolean_differential",
                "LDAP boolean filter differential: *(objectClass=*) vs *(objectClass=nonexistent)",
            )

    return None, None


def _has_injected_xss_payload(body: str) -> bool:
    """Returns True if body contains an unescaped script/svg/iframe/event XSS payload."""
    if not body:
        return False
    return bool(_XSS_DOM_PATTERN.search(body))


def _extract_content_type_from_probe(resp_or_ev: Dict[str, Any]) -> str:
    """Safely extracts lowercase Content-Type value from stored evidence or live probe dict."""
    ct = str(resp_or_ev.get("content_type") or "").strip().lower()
    if ct:
        return ct
    headers = resp_or_ev.get("headers") or {}
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).strip().lower() == "content-type":
                return str(v or "").strip().lower()
    return ""


def _looks_like_static_config_body(body: str) -> bool:
    """Detects common static configuration file contents (e.g. .git/config, .env, robots.txt)."""
    if not body:
        return False
    b_low = body.lower()
    if "[core]" in b_low and "repositoryformatversion" in b_low:
        return True
    if "user-agent:" in b_low and ("disallow:" in b_low or "allow:" in b_low):
        return True
    return False


def _has_text_or_config_extension(path_lower: str) -> bool:
    basename = path_lower.rsplit("/", 1)[-1]
    if basename in _EXACT_STATIC_CONFIG_BASENAMES or basename.startswith(".env."):
        return True
    if any(seg in path_lower for seg in _VCS_OR_CONFIG_PATH_SEGMENTS):
        return True
    return any(path_lower.endswith(ext) for ext in _TEXT_OR_SCRIPT_STATIC_EXTENSIONS)


def _classify_static_resource(
    url: str,
    content_type: str = "",
    body: str = "",
) -> Optional[str]:
    """
    Classifies a URL / response as a static non-executable resource.
    Returns category label string or None if the resource may be dynamically executed.
    """
    try:
        path_lower = (urlparse(url).path or "").lower()
    except Exception:
        path_lower = ""
    ct_low = (content_type or "").strip().lower()
    basename = path_lower.rsplit("/", 1)[-1]

    if (
        any(seg in path_lower for seg in _VCS_OR_CONFIG_PATH_SEGMENTS)
        or basename in _EXACT_STATIC_CONFIG_BASENAMES
        or basename.startswith(".env.")
    ):
        return "vcs_or_config_file"

    if any(path_lower.endswith(ext) for ext in _STRICT_STATIC_ASSET_EXTENSIONS):
        return "static_asset"

    if any(path_lower.endswith(ext) for ext in _TEXT_OR_SCRIPT_STATIC_EXTENSIONS):
        if not ct_low or any(ct_low.startswith(pref) for pref in _STATIC_CONTENT_TYPE_PREFIXES) or ct_low.startswith("image/svg"):
            return "static_script_or_text"

    if ct_low.startswith("text/plain") and (_has_text_or_config_extension(path_lower) or _looks_like_static_config_body(body)):
        return "plain_text_resource"

    if ct_low and any(
        ct_low.startswith(pref)
        for pref in ("text/css", "image/", "font/", "audio/", "video/", "application/javascript", "text/javascript", "application/font", "application/pdf")
    ):
        return "static_media_or_asset"

    return None


def _has_real_crlf_header_injection(probe_or_evidence: Dict[str, Any], raw_request_hint: str = "") -> bool:
    """Returns True only if CRLF injection proof exists beyond normal redirect headers."""
    body = str(probe_or_evidence.get("body_excerpt") or probe_or_evidence.get("body") or "")
    if re.search(r"(set-cookie:\s*wapiti|wapiti[_-]?header|x-crlf-test)", body, re.IGNORECASE):
        return True
    headers = probe_or_evidence.get("headers") or {}
    if isinstance(headers, dict):
        for k, v in headers.items():
            if "wapiti" in str(k).lower() or "wapiti" in str(v).lower():
                return True
    return False


def _is_time_based_finding(finding: Dict[str, Any], corpus: str) -> bool:
    """Identifies time-based blind injection findings where DOM text stays identical by design."""
    low = corpus.lower()
    src_rule = str(finding.get("source_rule") or finding.get("rule") or "").lower()
    if "time" in src_rule or "timesql" in src_rule:
        return True
    return any(tok in low for tok in ("time-based", "time based", "blind time", "sleep(", "waitfor delay", "pg_sleep("))


def verify_single_injection_finding(
    finding: Dict[str, Any],
    probe_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    probe_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
    allow_network_probes: bool = True,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """
    Runs the 3 deterministic verification gates on a single active injection finding.

    Returns:
        (is_verified_real, suppression_record_if_false_positive)
    """
    if not is_active_injection_finding(finding):
        return True, None

    url = str(finding.get("url") or "").strip()
    if not url:
        return True, None

    cov_family = _resolve_injection_family(finding)
    param_name = _extract_parameter_name(finding)
    corpus = _collect_finding_corpus(finding)

    # Deterministic Error-Based Proof check (family-strict):
    # SQL/SQLite/generic tracebacks can NEVER confirm ldap_injection (or unrelated families).
    real_err = has_real_engine_error(corpus, expected_family=cov_family or None)
    if real_err:
        finding["verification_status"] = "confirmed_error_proof"
        finding["verification_evidence"] = real_err
        return True, None

    # Cross-Family Error Contradiction Detector (runs both online and offline):
    # e.g. LDAP Injection claim backed only by sqlite3.ProgrammingError null-character refusal.
    contradiction = detect_cross_family_error_contradiction(cov_family, corpus)
    if contradiction is not None:
        claimed_ar = _FAMILY_LABELS_AR.get(cov_family, cov_family or "الحقن")
        det_fam = contradiction["detected_engine_family"]
        det_err = contradiction["detected_engine_error"]
        is_null_err = contradiction["is_null_byte_error"]
        null_note = " (رفض محارف صفرية Null-Byte في الاستعلام)" if is_null_err else ""
        return False, {
            "id": finding.get("id", ""),
            "title": finding.get("title", ""),
            "coverage_family": cov_family or "injection",
            "url": url,
            "parameter": param_name,
            "rule_gate": "cross_family_error_contradiction",
            "claimed_family": cov_family,
            "detected_engine_family": det_fam,
            "detected_engine_error": det_err,
            "reason": (
                f"تم استبعاد التنبيه الكاذب ({finding.get('title', 'Injection')}) على ({url}): "
                f"الاستجابة المخزّنة أرجعت خطأ محرك مختلف ({det_err}{null_note}) "
                f"ولا تحتوي على أي توقيع أو مؤشر ينتمي إلى عائلة ({claimed_ar}) — تناقض صريح بين العائلات."
            ),
        }

    # ── Gate 1: Non-Executable Redirect Guard (stored response evidence) ──
    resp_ev = _extract_response_evidence(finding)
    stored_status = resp_ev.get("status_code")
    try:
        stored_status_int = int(stored_status) if stored_status is not None else None
    except (TypeError, ValueError):
        stored_status_int = None

    if stored_status_int in REDIRECT_STATUS_CODES:
        if cov_family == "crlf_injection" and _has_real_crlf_header_injection(resp_ev):
            finding["verification_status"] = "confirmed_crlf"
            return True, None
        loc = str(resp_ev.get("location") or "")
        return False, {
            "id": finding.get("id", ""),
            "title": finding.get("title", ""),
            "coverage_family": cov_family or "injection",
            "url": url,
            "parameter": param_name,
            "rule_gate": "non_executable_redirect_guard",
            "status_code": stored_status_int,
            "location": loc,
            "reason": (
                f"تم التحقق واستبعاد الإنذار الآلي ({finding.get('title', 'Injection')}) على ({url}): "
                f"استجابة السيرفر الفعلية هي إعادة توجيه غير تنفيذية HTTP {stored_status_int} "
                f"(نحو {loc or 'وجهة أخرى'}) ولا تحتوي على أي خطأ من محرك قاعدة البيانات أو LDAP."
            ),
        }

    # ── Static / Non-Executable Resource Guard (stored/offline & pre-probe) ──
    # Note: non-injection findings (e.g. Information Disclosure / Exposed Configuration
    # for /.git/config) never enter verify_single_injection_finding and stay 100% preserved.
    stored_ct = _extract_content_type_from_probe(resp_ev)
    stored_body = str(resp_ev.get("body_excerpt") or finding.get("response") or "")
    if cov_family == "crlf_injection" and _has_real_crlf_header_injection(resp_ev):
        finding["verification_status"] = "confirmed_crlf"
        return True, None
    skip_static_guard = (
        (cov_family == "cross_site_scripting" and _has_injected_xss_payload(stored_body))
        or (stored_status_int is not None and stored_status_int >= 500)
    )
    if not skip_static_guard:
        try:
            url_path_lower = (urlparse(url).path or "").lower()
        except Exception:
            url_path_lower = ""
        url_basename = url_path_lower.rsplit("/", 1)[-1]
        is_vcs_or_config = (
            any(seg in url_path_lower for seg in _VCS_OR_CONFIG_PATH_SEGMENTS)
            or url_basename in _EXACT_STATIC_CONFIG_BASENAMES
            or url_basename.startswith(".env.")
        )
        is_strict_asset = any(url_path_lower.endswith(ext) for ext in _STRICT_STATIC_ASSET_EXTENSIONS)
        is_static_js = (
            any(url_path_lower.endswith(ext) for ext in (".js", ".mjs", ".cjs"))
            and cov_family != "cross_site_scripting"
            and (
                stored_ct.startswith("application/javascript")
                or stored_ct.startswith("text/javascript")
                or stored_ct.startswith("text/plain")
                or not allow_network_probes
            )
        )
        is_plain_text_static = (
            stored_status_int == 200
            and stored_ct.startswith("text/plain")
            and (
                _has_text_or_config_extension(url_path_lower)
                or param_name.upper() == "QUERY_STRING"
                or _looks_like_static_config_body(stored_body)
            )
            and not _is_time_based_finding(finding, corpus)
        )
        static_kind: Optional[str] = None
        if is_vcs_or_config:
            static_kind = "vcs_or_config_file"
        elif is_strict_asset:
            static_kind = "static_asset"
        elif is_static_js:
            static_kind = "static_script"
        elif is_plain_text_static:
            static_kind = "plain_text_resource"

        if static_kind is not None:
            return False, {
                "id": finding.get("id", ""),
                "title": finding.get("title", ""),
                "coverage_family": cov_family or "injection",
                "url": url,
                "parameter": param_name,
                "rule_gate": "static_non_executable_resource_guard",
                "resource_kind": static_kind,
                "status_code": stored_status_int,
                "content_type": stored_ct,
                "reason": (
                    f"تم استبعاد تنبيه الحقن الكاذب ({finding.get('title', 'Injection')}) على ({url}): "
                    f"المسار مورد ثابت/ملف إعداد غير تنفيذي ({static_kind}"
                    f"{', ' + stored_ct if stored_ct else ''}) لا ينفّذ استعلامات خلفية عند إرفاق Query String "
                    f"(تبقى نتائج كشف المعلومات مثل Information Disclosure سليمة وغير متأثرة)."
                ),
            }

    if not allow_network_probes:
        finding["verification_status"] = finding.get("verification_status") or "candidate_offline_finalization"
        return True, None

    # ── Gate 2 & 3: Active Canary & Double-Encoded Canary + Structural DOM Diffing ──
    prober = probe_fn or default_canary_probe
    cache = probe_cache if probe_cache is not None else {}

    def _cached_probe(target_u: str) -> Optional[Dict[str, Any]]:
        if target_u not in cache:
            cache[target_u] = prober(target_u)
        return cache[target_u]

    clean_url, benign_url, double_url = _build_control_urls(url, param_name)

    p_clean = _cached_probe(clean_url)
    # Fail-safe: if offline / mocked host / unreachable, preserve candidate unless proven false
    if p_clean is None:
        return True, None

    clean_status = int(p_clean.get("status_code") or 0)
    clean_body = str(p_clean.get("body") or "")

    # Check if clean URL itself returned a redirect and we had no stored body error
    if clean_status in REDIRECT_STATUS_CODES and not stored_status_int:
        p_benign = _cached_probe(benign_url)
        if p_benign and int(p_benign.get("status_code") or 0) in REDIRECT_STATUS_CODES:
            sim_redir = compute_dom_similarity(
                clean_body,
                str(p_benign.get("body") or ""),
                extra_strip_tokens=["ys_canary", "7f3a9c12"],
            )
            if sim_redir >= 0.98:
                loc = str(p_clean.get("location") or "")
                return False, {
                    "id": finding.get("id", ""),
                    "title": finding.get("title", ""),
                    "coverage_family": cov_family or "injection",
                    "url": url,
                    "parameter": param_name,
                    "rule_gate": "non_executable_redirect_guard",
                    "status_code": clean_status,
                    "location": loc,
                    "dom_similarity": sim_redir,
                    "reason": (
                        f"تم التحقق الشبكي المباشر واستبعاد الإنذار الآلي ({finding.get('title', 'Injection')}) على ({url}): "
                        f"المسار يرجع بوابة إعادة توجيه HTTP {clean_status} ثابتة (تطابق البنية {sim_redir*100:.1f}%) "
                        f"ولا ينفذ أي استعلامات تطبيق."
                    ),
                }

    p_benign = _cached_probe(benign_url)
    p_double = _cached_probe(double_url)
    if p_benign is None or p_double is None:
        return True, None

    benign_body = str(p_benign.get("body") or "")
    double_body = str(p_double.get("body") or "")

    # Never suppress if a control or double probe revealed an authentic backend error for THIS family
    ctrl_err = has_real_engine_error(benign_body, expected_family=cov_family or None) or has_real_engine_error(
        double_body, expected_family=cov_family or None
    )
    if ctrl_err:
        finding["verification_status"] = "confirmed_error_proof"
        finding["verification_evidence"] = ctrl_err
        return True, None

    strip_tokens = ["ys_canary", param_name, "7f3a9c12", "*))", "%252A%2529%25007f3a9c12"]
    sim_benign = compute_dom_similarity(clean_body, benign_body, extra_strip_tokens=strip_tokens)
    sim_double = compute_dom_similarity(clean_body, double_body, extra_strip_tokens=strip_tokens)

    # Probe exact attack URL if available to confirm identical DOM invariance directly
    attack_url = _extract_attack_url(finding)
    sim_attack: Optional[float] = None
    attack_body = ""
    p_attack: Optional[Dict[str, Any]] = None
    if attack_url:
        p_attack = _cached_probe(attack_url)
        if p_attack is not None:
            attack_status = int(p_attack.get("status_code") or 0)
            attack_body = str(p_attack.get("body") or "")
            atk_err = has_real_engine_error(attack_body, expected_family=cov_family or None)
            if atk_err:
                finding["verification_status"] = "confirmed_error_proof"
                finding["verification_evidence"] = atk_err
                return True, None
            # Live cross-family error contradiction check
            live_contradiction = detect_cross_family_error_contradiction(cov_family, attack_body)
            if live_contradiction is not None:
                claimed_ar = _FAMILY_LABELS_AR.get(cov_family, cov_family or "الحقن")
                det_fam = live_contradiction["detected_engine_family"]
                det_err = live_contradiction["detected_engine_error"]
                null_note = " (رفض محارف صفرية Null-Byte في الاستعلام)" if live_contradiction["is_null_byte_error"] else ""
                return False, {
                    "id": finding.get("id", ""),
                    "title": finding.get("title", ""),
                    "coverage_family": cov_family or "injection",
                    "url": url,
                    "parameter": param_name,
                    "rule_gate": "cross_family_error_contradiction",
                    "claimed_family": cov_family,
                    "detected_engine_family": det_fam,
                    "detected_engine_error": det_err,
                    "status_code": attack_status,
                    "reason": (
                        f"تم التحقق الشبكي المباشر واستبعاد التنبيه الكاذب ({finding.get('title', 'Injection')}) على ({url}): "
                        f"الاستجابة المباشرة أرجعت خطأ محرك مختلف ({det_err}{null_note}) "
                        f"ولا تحتوي على أي توقيع ينتمي إلى عائلة ({claimed_ar}) — تناقض صريح بين العائلات."
                    ),
                }
            if attack_status in REDIRECT_STATUS_CODES and cov_family != "crlf_injection":
                return False, {
                    "id": finding.get("id", ""),
                    "title": finding.get("title", ""),
                    "coverage_family": cov_family or "injection",
                    "url": url,
                    "parameter": param_name,
                    "rule_gate": "non_executable_redirect_guard",
                    "status_code": attack_status,
                    "reason": (
                        f"تم إعادة فحص رابط الهجوم مباشرة على ({url}) وتبين أنه يرجع إعادة توجيه HTTP {attack_status} "
                        f"بدون أي خطأ محرك خلفي — إنذار كاذب."
                    ),
                }
            if attack_status >= 500 and 200 <= clean_status < 500:
                benign_status = int(p_benign.get("status_code") or 0)
                if benign_status >= 500:
                    return False, {
                        "id": finding.get("id", ""),
                        "title": finding.get("title", ""),
                        "coverage_family": cov_family or "injection",
                        "url": url,
                        "parameter": param_name,
                        "rule_gate": "generic_http500_input_error",
                        "status_code": attack_status,
                        "control_probe_type": "benign_canary",
                        "control_status_code": benign_status,
                        "reason": (
                            f"تم استبعاد تنبيه ({finding.get('title', 'Injection')}) على ({url}): "
                            f"الشاهد البريء أعاد أيضاً HTTP {benign_status}، مما يثبت أن HTTP {attack_status} خطأ عام في معالجة المدخلات وليس حقناً مؤكداً."
                        ),
                    }

                ctrl_probes = _build_http500_control_urls(url, param_name, attack_url, corpus)
                atk_norm_tokens = strip_tokens + [
                    "nosuchvalue",
                    "ys_type_ctrl_abcXYZ",
                    "ys_null%00canary",
                    "ys_null\x00canary",
                    unquote(urlparse(attack_url).query),
                ]
                for ctrl_kind, ctrl_url in ctrl_probes:
                    p_ctrl = _cached_probe(ctrl_url)
                    if p_ctrl is None:
                        continue
                    ctrl_status = int(p_ctrl.get("status_code") or 0)
                    ctrl_body = str(p_ctrl.get("body") or "")
                    # Re-check cross-family contradiction on control response too
                    if cov_family == "ldap_injection":
                        ctrl_contradiction = detect_cross_family_error_contradiction(cov_family, ctrl_body)
                        if ctrl_contradiction is not None:
                            det_err = ctrl_contradiction["detected_engine_error"]
                            null_note = " (رفض محارف صفرية Null-Byte في الاستعلام)" if ctrl_contradiction["is_null_byte_error"] else ""
                            return False, {
                                "id": finding.get("id", ""),
                                "title": finding.get("title", ""),
                                "coverage_family": cov_family,
                                "url": url,
                                "parameter": param_name,
                                "rule_gate": "cross_family_error_contradiction",
                                "claimed_family": cov_family,
                                "detected_engine_family": ctrl_contradiction["detected_engine_family"],
                                "detected_engine_error": det_err,
                                "control_probe_type": ctrl_kind,
                                "control_status_code": ctrl_status,
                                "reason": (
                                    f"تم استبعاد تنبيه ({finding.get('title', 'LDAP Injection')}) على ({url}): "
                                    f"شاهد التحكم المحايد ({ctrl_kind}) أعاد خطأ محرك مختلف ({det_err}{null_note}) دون أي مؤشر LDAP."
                                ),
                            }
                    reproduced = ctrl_status >= 500 or (
                        ctrl_status >= 400
                        and bool(ctrl_body)
                        and bool(attack_body)
                        and compute_dom_similarity(ctrl_body, attack_body, extra_strip_tokens=atk_norm_tokens) >= 0.92
                    )
                    if reproduced:
                        ctrl_label_ar = "شاهد المحرف الصفري البريء (ys_null%00canary)" if ctrl_kind == "null_byte" else "شاهد النوع الخاطئ البريء"
                        return False, {
                            "id": finding.get("id", ""),
                            "title": finding.get("title", ""),
                            "coverage_family": cov_family or "injection",
                            "url": url,
                            "parameter": param_name,
                            "rule_gate": "generic_http500_input_error",
                            "status_code": attack_status,
                            "control_probe_type": ctrl_kind,
                            "control_status_code": ctrl_status,
                            "reason": (
                                f"تم استبعاد تنبيه ({finding.get('title', 'Injection')}) على ({url}): "
                                f"أعاد {ctrl_label_ar} نفس خطأ المعالجة (HTTP {ctrl_status}) مما يثبت أنه خطأ عام في معالجة المدخلات (generic HTTP 500) وليس ثغرة حقن مؤكدة."
                            ),
                        }

                # Strict LDAP rule: NEVER confirm ldap_injection from generic HTTP 500 alone.
                if cov_family == "ldap_injection":
                    ldap_status, ldap_ev = _verify_ldap_boolean_differential(
                        url, param_name, attack_url, _cached_probe, clean_body, benign_body
                    )
                    if ldap_status is not None:
                        finding["verification_status"] = ldap_status
                        finding["verification_evidence"] = ldap_ev or ""
                        return True, None
                    return False, {
                        "id": finding.get("id", ""),
                        "title": finding.get("title", ""),
                        "coverage_family": cov_family,
                        "url": url,
                        "parameter": param_name,
                        "rule_gate": "generic_http500_input_error",
                        "status_code": attack_status,
                        "reason": (
                            f"تم استبعاد تنبيه حقن LDAP الكاذب على ({url}): "
                            f"استجابة HTTP {attack_status} عامة لا تكفي لتأكيد LDAP Injection دون توقيع خطأ من محرك LDAP حقيقي "
                            f"أو فارق منطقي خاص بـ LDAP بين (*(objectClass=*)) و(*(objectClass=nonexistent))."
                        ),
                    }

                finding["verification_status"] = "confirmed_http500_anomaly"
                return True, None
            atk_tokens = strip_tokens + ["nosuchvalue", unquote(urlparse(attack_url).query)]
            sim_attack = compute_dom_similarity(clean_body, attack_body, extra_strip_tokens=atk_tokens)

    # Time-based blind injections retain identical DOM by design on non-redirect targets
    if _is_time_based_finding(finding, corpus) and clean_status not in REDIRECT_STATUS_CODES:
        finding["verification_status"] = "candidate_time_based"
        return True, None

    # For reflected XSS, verify upfront if unescaped script/svg/event payload was injected into DOM
    if cov_family == "cross_site_scripting" and attack_body:
        if _has_injected_xss_payload(attack_body) and not _has_injected_xss_payload(clean_body):
            finding["verification_status"] = "confirmed_dom_xss"
            return True, None

    # For CRLF injection, confirm when live attack response contains injected header proof
    if cov_family == "crlf_injection" and p_attack is not None and _has_real_crlf_header_injection(p_attack):
        finding["verification_status"] = "confirmed_crlf"
        return True, None

    # Check if control probes + attack probe prove DOM invariance (SPA Fallback / Soft-404 / Static)
    is_dom_invariant = sim_benign >= 0.98 and sim_double >= 0.98
    if sim_attack is not None:
        is_dom_invariant = is_dom_invariant and (sim_attack >= 0.98)

    if is_dom_invariant:
        clean_ct = _extract_content_type_from_probe(p_clean)
        static_live_kind = _classify_static_resource(url, clean_ct, clean_body)
        if static_live_kind is not None:
            return False, {
                "id": finding.get("id", ""),
                "title": finding.get("title", ""),
                "coverage_family": cov_family or "injection",
                "url": url,
                "parameter": param_name,
                "rule_gate": "static_non_executable_resource_guard",
                "resource_kind": static_live_kind,
                "status_code": clean_status,
                "content_type": clean_ct,
                "dom_similarity_benign": sim_benign,
                "dom_similarity_double_encoded": sim_double,
                "dom_similarity_attack": sim_attack,
                "reason": (
                    f"تم التحقق النشط واستبعاد تنبيه الحقن الكاذب ({finding.get('title', 'Injection')}) على ({url}): "
                    f"المسار مورد ثابت غير تنفيذي ({static_live_kind}"
                    f"{', ' + clean_ct if clean_ct else ''}) وتطابق المحتوى بنسبة "
                    f"({min(sim_benign, sim_double, sim_attack if sim_attack is not None else 1.0)*100:.1f}%) "
                    f"دون أي تنفيذ خلفي."
                ),
            }
        return False, {
            "id": finding.get("id", ""),
            "title": finding.get("title", ""),
            "coverage_family": cov_family or "injection",
            "url": url,
            "parameter": param_name,
            "rule_gate": "canary_dom_invariance_proof",
            "status_code": clean_status,
            "dom_similarity_benign": sim_benign,
            "dom_similarity_double_encoded": sim_double,
            "dom_similarity_attack": sim_attack,
            "reason": (
                f"تم التحقق النشط عبر اختبار الشاهد البريء والمشفّر مرتين على ({url}): "
                f"تطابق هيكل الـ DOM بنسبة ({min(sim_benign, sim_double, sim_attack if sim_attack is not None else 1.0)*100:.1f}%) "
                f"دون أي خطأ خلفي أو تغيّر في البيانات (صفحة ثابتة / SPA Fallback / Soft-404 تتجاهل الحقن) — إنذار كاذب مؤكد."
            ),
        }

    # Gate 3: Deterministic proof check
    if sim_attack is not None and sim_attack < 0.98 and sim_benign >= 0.98:
        finding["verification_status"] = "confirmed_structural_differential"
        return True, None

    if param_name.upper() == "QUERY_STRING":
        # If double-encoded benign canary shifted DOM identically to attack payload (double encoding artifact)
        if sim_double < 0.98 and sim_attack is not None and abs(sim_attack - sim_double) < 0.03:
            return False, {
                "id": finding.get("id", ""),
                "title": finding.get("title", ""),
                "coverage_family": cov_family or "injection",
                "url": url,
                "parameter": param_name,
                "rule_gate": "deterministic_proof_gate",
                "status_code": clean_status,
                "dom_similarity_double_encoded": sim_double,
                "dom_similarity_attack": sim_attack,
                "reason": (
                    f"أثبت فحص البرهان الحتمي على ({url}) أن التباين الظاهري في المعامل (QUERY_STRING) "
                    f"ناتج فقط عن انعكاس الترميز المزدوج بالرابط (مطابق لتأثير الشاهد البريء المشفر مرتين) "
                    f"وليس عن تنفيذ استعلام فعلي."
                ),
            }

    return True, None


def filter_unverified_injection_false_positives(
    findings: List[Dict[str, Any]],
    probe_fn: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None,
    allow_network_probes: bool = True,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Runs Layer 3 Proof-Based Verification over Stage 3 findings, isolating
    disproven injection false positives while keeping all real flaws intact.

    Returns:
        (verified_findings, suppressed_injection_items)
    """
    if not findings:
        return [], []

    if os.getenv("YEMENSCAN_DISABLE_INJECTION_VERIFIER", "false").lower() in ("true", "1", "yes"):
        return list(findings), []

    probe_cache: Dict[str, Optional[Dict[str, Any]]] = {}
    verified: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []

    for finding in findings:
        is_real, suppressed_rec = verify_single_injection_finding(
            finding, probe_fn=probe_fn, probe_cache=probe_cache, allow_network_probes=allow_network_probes
        )
        if is_real:
            verified.append(finding)
        elif suppressed_rec is not None:
            suppressed.append(suppressed_rec)

    return verified, suppressed
