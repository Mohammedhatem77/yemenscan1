"""
YemScan — Phase 7.2.4: Shared Authentication & Variables Execution Readiness Service.

Designed for shared reuse across Sequential and Independent scanning without adding
new tools, altering the 17-column PostgreSQL catalog schema, changing Policy v1.2.0,
or modifying scan runners (`stage3_vulnerabilities.py`, `nuclei_standalone.py`):

1. Exact Template Variable & Auth Classification (verified against 12,113 v10.5.1 templates
   & live `projectdiscovery/nuclei:v3.11.1` behavior):
   - Distinguishes all 9 variable/auth categories:
     1) Built-in Engine Variables (`BaseURL`, `Hostname`, `randstr`, `rand_int`, DSL builtins)
     2) Platform-Provided Variables (target host/URL/domain parts populated by YemScan)
     3) Template-Defined Static Variables (`variables:` with literal non-empty defaults)
     4) Constants and Default Values (`constants:` + safe fallback defaults)
     5) Payload-Defined Variables (`payloads:` keys)
     6) Runtime-Generated Variables (dynamic expressions, DSL helpers, `<proto>_<idx>_<field>`,
        headless `steps[].name`, JS `flow: set(...)` / iteration vars)
     7) Extractor-Generated Variables (`extractors[].name`, regex named capture groups;
        explicitly EXCLUDES `matchers[].name` because Nuclei v3.11.1 does NOT resolve
        `{{name}}` across requests from matchers alone)
     8) External Required Variables (un-defined `{{var}}`, self-referential `k: "{{k}}"`,
        empty `k: ""` / `k: null` without internal extractor/`set`, or DSL argument vars
        like `{{base64(username + ':' + password)}}`)
     9) Unresolved / Ambiguous Upstream Cases (e.g. `skip-variables-check` placeholders or
        matcher-only exports like `http/exposures/tokens/*`), NEVER assumed ready.
   - Distinguishes Auth classes:
     - `external_target_auth_required` (login credentials, bearer/API tokens, or session headers)
     - `external_credential_stuffing` (`credential-stuffing` external `username`/`password`)
     - `self_contained_default_login` (`default-login` hardcoded attempts, no external creds)
     - `self_contained_auth_flow_or_hardcoded` (self-signup `CVE-2023-47115`, hardcoded backdoor/Basic)
     - `auth_bypass_no_creds` (`auth-bypass` tests without valid credentials)
     - `passive_authenticated_vuln_fingerprint` (`authenticated` + `passive` fingerprint checks)
     - `auth_service_or_panel_detection` (`login` / `exposed-panels` discovery checks)
     - `unresolved_auth` (broken/missing cookie hash or matcher-only auth header)
     - `none_osint_user_input` (`http/osint` target handle var, not target portal auth)
     - `none_third_party_token_spray` (`http/token-spray` external API key var, not target auth)

2. Ephemeral Secret-Safe Credential Protection (`ProtectedSecret`, `AuthVarsContext`):
   - NEVER stores plaintext secret strings in dataclasses or serializes secrets to reports/logs.
   - XOR random-pad masking in `ProtectedSecret` is ephemeral in-memory obfuscation ONLY
     (never cryptographic storage encryption); zero persistent credential storage exists.
   - Binds credentials strictly to authorized `owner_id`, `bound_target`, and `authorized_scopes`.
   - SSRF checks are isolated per `(owner_id, authorized_scopes, host)` with short TTL and
     ALWAYS re-verified live (`fresh_ssrf_check=True`) at execution/config export time.
   - Shreds and deletes ephemeral config files on success, failure, and cancellation.
   - Enforces operational project policy tags (`dos,fuzz,bruteforce,intrusive,local`) and
     destination host scope checks without modifying catalog eligibility or Policy v1.2.0.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote_plus, urlsplit

import yaml
try:
    from yaml import CSafeLoader as _FastYAMLLoader
except ImportError:
    from yaml import SafeLoader as _FastYAMLLoader

from core.fs_utils import atomic_write_json
from core.nuclei_shared import NUCLEI_CACHE_DIR
from core.target_validator import extract_normalized_host, is_safe_host_or_ip

logger = logging.getLogger("yemenscan.auth_vars_readiness")

_AUTH_VARS_CACHE_SCHEMA_VERSION = "1.4"
_AUTH_VARS_CACHE_MTIME_SAFETY_NS = 2_000_000_000
_READINESS_CACHE_DIR = os.path.join(NUCLEI_CACHE_DIR, "readiness")
_GLOBAL_AUTH_VARS_LOCK = threading.Lock()
# snap_key -> {rel_norm: {"size": int, "mtime_ns": int, "sig": str, "data": dict}}
_GLOBAL_AUTH_VARS_CACHE: Dict[str, Dict[str, Dict[str, Any]]] = {}


# ---------------------------------------------------------------------------
# Nuclei v3.11.1 Empirical Built-in & Platform Variables
# ---------------------------------------------------------------------------

PLATFORM_PROVIDED_VARIABLES: frozenset[str] = frozenset({
    "BaseURL", "RootURL", "Host", "Hostname", "Port", "Path", "File", "Scheme",
    "DN", "SD", "RDN", "FQDN", "IP", "Target", "TemplateID",
})

NUCLEI_RUNTIME_HELPERS_AND_KEYWORDS: frozenset[str] = frozenset({
    "interactsh-url", "oast",
    "randstr", "ranstr",
    "rand_int", "rand_char", "rand_hex", "rand_base", "rand_text_alpha",
    "rand_text_numeric", "rand_text_alphanumeric", "rand_ip",
    "unix_time", "date_time", "iso8601", "timestamp",
    "body", "header", "headers", "all_headers", "status_code", "content_length",
    "content_type", "duration", "response", "raw", "request",
    "true", "false", "null",
})

NUCLEI_BUILTIN_VARIABLES: frozenset[str] = PLATFORM_PROVIDED_VARIABLES | NUCLEI_RUNTIME_HELPERS_AND_KEYWORDS

GENUINE_CREDENTIAL_VAR_NAMES: frozenset[str] = frozenset({
    "username", "password", "user", "token", "access_key_id",
    "secret", "api_key", "apikey", "auth_token", "client_id",
    "client_secret", "jwt", "session", "userkey", "auth_key",
    "pass", "email",
})

GENUINE_NON_CRED_EXTERNAL_VAR_NAMES: frozenset[str] = frozenset({
    "wordlist", "collection_wordlist", "bucket", "region", "company",
})

_GENUINE_EXPLICIT_EXTERNAL_NAMES = GENUINE_CREDENTIAL_VAR_NAMES | GENUINE_NON_CRED_EXTERNAL_VAR_NAMES

# Regex patterns (balanced-brace expression extraction handles nested {{...}})
_QUOTED_STR_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_FUNC_NAME_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_SIMPLE_VAR_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_\-]*)\s*$")
_SIMPLE_DSL_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
_NAMED_GROUP_RE = re.compile(r"\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>")
_DYNAMIC_EXPR_RE = re.compile(r"\{\{.*?\}\}")
_FLOW_SET_RE = re.compile(r"""\bset\s*\(\s*["']([A-Za-z_][A-Za-z0-9_\-]*)["']""")
_STEP_VAR_RE = re.compile(r"^(?:http|headless|dns|network|tcp|ssl|websocket|javascript|code)_(\d+)_(.+)$")
_RANDSTR_RE = re.compile(r"^randstr(?:_\d+)?$")
_TEMPLATE_ACCESS_RE = re.compile(r"""template\s*\[\s*["']([A-Za-z_][A-Za-z0-9_\-]*)["']\s*\]""")
_FOR_OF_RE = re.compile(r"""for\s*\(\s*(?:let|var|const)\s+([A-Za-z_][A-Za-z0-9_]*)\s+of\b""")
_NON_NUCLEI_EXPLOIT_LITERALS = re.compile(
    r"^(?:var\s+this\.|global\.process|7\*7|__builtins__|eval\(|require\(|cat\$IFS|wget\s|curl\s|nslookup\s)",
    re.IGNORECASE,
)
_EMBEDDED_PAYLOAD_EXPLOIT_RE = re.compile(
    r"(?:\balert\s*\(|\bvalue\.alert\b|\.reduce\s*\(\s*value\.|__init__|__globals__|\bcycler\.|"
    r"\bos\.system\s*\(|\bProcessBuilder\b|\bScriptEngineManager\b|\bIOUtils\b|\bRuntime\b|"
    r"\bjava\.lang\.|\borg\.apache\.|\bconstructors\b|\bNull\b[\s\S]{0,40}\bcat\b|"
    r"\bcat\b[\s\S]{0,40}\bNull\b|\bSRV\b[\s\S]{0,40}\bTYPE\b|\b__import__\s*\()",
    re.IGNORECASE,
)

# Sensitive header / variable name heuristics for automatic redaction
_SENSITIVE_KEY_RE = re.compile(
    r"(pass|pwd|secret|token|auth|cookie|session|bearer|api[_\-]?key|jwt|credential|private|cert|key)",
    re.IGNORECASE,
)

# Operational Nuclei safety exclusions matching NUCLEI_SAFE_FLAGS / build_standalone_nuclei_args
OPERATIONAL_ALWAYS_RESTRICTED_TAGS: frozenset[str] = frozenset({"dos", "fuzz", "bruteforce", "local"})
OPERATIONAL_INTRUSIVE_TAG: str = "intrusive"
OPERATIONAL_RESTRICTED_TAGS: frozenset[str] = OPERATIONAL_ALWAYS_RESTRICTED_TAGS | {OPERATIONAL_INTRUSIVE_TAG}

# Semantic Operational Safety Constants (Correction B: active exploitation / OS command / state mutation)
MUTATING_HTTP_METHODS: frozenset[str] = frozenset({
    "PUT", "DELETE", "PATCH", "MKCOL", "PROPPATCH", "COPY", "MOVE", "LOCK", "UNLOCK",
})
_READONLY_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
_ACTIVE_EXPLOIT_BEHAVIOR_TAGS: frozenset[str] = frozenset({
    "rce", "cmdi", "command-injection", "code-injection", "ssti",
    "deserialization", "file-upload", "priv-esc", "backdoor",
})
_ACTIVE_CMD_CODE_EXEC_RE = re.compile(
    r"(?i)("
    r"java\.lang\.Runtime|java\.lang\.ProcessBuilder|\bProcessBuilder\s*\("
    r"|\.getRuntime\(\)\.exec\s*\(|\bRuntime\.exec\s*\(|\bMethodUtils\.invoke"
    r"|\bInvoke-Expression\b|\bDownloadString\b|\bFromBase64String\b"
    r"|\bos\.system\s*\(|\bsubprocess\.(?:Popen|run|call|check_output)|__import__\s*\(\s*[\"']os[\"']\s*\)"
    r"|\b(?:shell_exec|passthru|proc_open|popen|pcntl_exec|create_function|file_put_contents|move_uploaded_file)\s*\("
    r"|\b(?:system|eval|assert)\s*\(\s*(?:[\"'][^\"']{1,120}[\"']|\$_(?:GET|POST|REQUEST|COOKIE)|base64_decode|compile\(|id\b|whoami\b|uname\b)"
    r"|<\?(?:php|=)\b[\s\S]{0,240}\b(?:system|exec|shell_exec|passthru|eval|phpinfo|echo|print|unlink|file_put_contents|fopen|move_uploaded_file|md5)\b"
    r"|\bphpinfo\s*\(\s*\)|<%[\s\S]{0,200}(?:Runtime\.getRuntime|ProcessBuilder|eval\(|Execute\()"
    r"|\b(?:utilCmdArgs|bsh\.script|groovyProgram)\s*[\"']?\s*[:=]"
    r"|/bin/(?:bash|sh|ash|zsh|dash)\b"
    r"|\b(?:cmd\.exe|powershell(?:\.exe)?)\s*(?:/c|-c|-e|-enc|-encodedcommand|&|\|)"
    r"|\$\{system\(|\$\{T\s*\(\s*java\.lang\.Runtime|\{\{(?:groovy|python)\}\}"
    r"|#(?:_memberAccess|context\.get\(|dm=@ognl\.OgnlContext)|\bfilter\[\]=system\b"
    r"|\bCommand=sysCommand\b|/webshell/|\bservice\s+ssh\s+disable\b|\bopen-files-in-pager\b|\bEXEC_CMD\b|\brun_cmd\b|\bworkContext\b"
    r"|/bin/(?:cat|ls|id|whoami|uname|curl|wget)\b|\$\{IFS\}"
    r"|(?:\bcat\s+/etc/(?:passwd|shadow)|\bcat(?:\+|%20)+/etc/(?:passwd|shadow))"
    r"|\bpillar_roots\.write\b"
    r"|(?:[;&|`]\s*(?:/(?:usr/)?bin/)?(?:id|whoami|uname(?:\s+-[a-z]+)?|ifconfig|ipconfig|cat\s+/etc/(?:passwd|shadow)|netstat|systeminfo)\b)(?!\s*=)"
    r"|(?:(?:[;`]|(?<=[\s'\"])[|&])\s*(?:/(?:usr/)?bin/)?pwd\b)(?!\s*=)"
    r"|\$\(\s*(?:id|whoami|uname|cat\s+/etc/|echo\s+|pwd|ls)\b[^)]*\)"
    r"|`\s*(?:id|whoami|uname|cat\s+/etc/|pwd|ls)\b[^`]*`"
    r"|\b-[ca]\s*['\"]?\s*(?:echo\s+\S+.*?\|\s*(?:rev|md5|md5sum|sha|base64)|id\b|whoami\b|uname\b|cat\s+/etc/)"
    r"|\becho\s+[A-Za-z0-9_\-\"']+\s*\|\s*(?:rev|md5sum|sha1sum|sha256sum|base64|tr)\b"
    r"|\becho(?:\s|\+|%20)+(?:md5|sha1|sha256)\s*\(|\becho(?:\s|\+|%20)+\{\{\s*(?:md5|sha1|sha256)\s*\("
    r"|\|\s*base64\s+-d\b|\bwidget_php\b"
    r"|(?:%0a|%0d|\n|;|&|\|)\s*(?:url_encode\(\s*['\"])?(?:cat|id|whoami|uname|echo|curl|wget|nc|sh|bash)(?:\s|\+|%20|/)"
    r"|\bcertutil\b[^&\n]{0,80}-urlcache\b|\bnc\s+-e\b|\bbash\s+-i\b"
    r")"
)
_STATE_MUTATING_SQL_RE = re.compile(
    r"(?i)\b(?:"
    r"INSERT\s+INTO\s+\S+"
    r"|UPDATE\s+[A-Za-z_][A-Za-z0-9_.\"`]*\s+SET\s+"
    r"|DELETE\s+FROM\s+[A-Za-z_]"
    r"|DROP\s+(?:TABLE|DATABASE|VIEW|PROCEDURE)\b"
    r"|CREATE\s+(?:USER|TABLE|DATABASE|FUNCTION|TRIGGER)\b"
    r"|ALTER\s+(?:TABLE|USER|DATABASE)\b"
    r"|TRUNCATE\s+TABLE\b"
    r"|INTO\s+(?:OUTFILE|DUMPFILE)\b"
    r")"
)
_TIME_DELAY_MAX_SAFE_SECONDS: float = 10.0
_TIME_DELAY_BENCHMARK_RE = re.compile(r"(?i)\bbenchmark\s*\(")
_TIME_DELAY_SLEEP_CALL_RE = re.compile(r"(?i)\b(?:pg_)?sleep\s*\(\s*([^)\s,;]+)")
_TIME_DELAY_WAITFOR_LITERAL_RE = re.compile(r"(?i)\bwaitfor\s+delay\s*[\"'](\d+):(\d+):(\d+(?:\.\d+)?)[\"']")
_TIME_DELAY_WAITFOR_ANY_RE = re.compile(r"(?i)\bwaitfor\s+delay\b")
_TIME_DELAY_SQL_RE = re.compile(
    r"(?i)(?:\bpg_sleep\s*\(\s*\d|\bsleep\s*\(\s*[2-9]\d*|\bbenchmark\s*\(\s*\d|\bwaitfor\s+delay\s*[\"']0:0:)"
)
_ACTIVE_WRITE_UPLOAD_RE = re.compile(
    r"(?i)(?:"
    r"filename\s*=\s*[\"'][^\"'\n]+\.(?:php\d*|phtml|phar|jsp|jspx|asp|aspx|cer|asa|war|cfm|sh|py|pl|cgi|exe|dll|jspf)[\"']"
    r"|Content-Disposition:\s*form-data[\s\S]{0,300}<\?(?:php|=)"
    r"|\bfile_put_contents\s*\(|\busers_can_register\b|\boutpath\s*=\s*[\./]|\bcms_changeDeviceContext\b"
    r"|\brank_math_capabilities\b|\bwp_capabilities\b|\buser_role\b|\b(?:adduser|useradd|create_user)\b"
    r"|/wp-comments-post\.php\b|\"base64\"\s*:\s*\"[^\"]+\"[\s\S]{0,120}\"filename\"\s*:"
    r")"
)
_ACTIVE_GADGET_RE = re.compile(
    r"(?:rO0AB|H4sIAAAAAAAA|AAEAAAD/////|"
    r"CommonsCollections\d*|BeanComparator|InvokerTransformer|AnnotationInvocationHandler|"
    r"TypeConfuseDelegate|ObjectDataProvider|WindowsPrincipal|"
    r"java\.beans\.XMLDecoder|javax\.script\.ScriptEngineManager|ObjectInputStream|__reduce__|"
    r"O:\d+:\"[A-Za-z0-9_\\\\]+\":\d+:\{)"
)
_SAFE_SSTI_MATH_PROBE_RE = re.compile(
    r"(?:\{\{|\$\{|#\{|<%)\s*\d+\s*[\*\+\-]\s*\d+\s*(?:\}\}|\}|%>)"
)
_ACTIVE_ALWAYS_BLOCK_POST_TAGS: frozenset[str] = frozenset({
    "file-upload", "deserialization", "priv-esc", "backdoor",
})


def _has_unsafe_time_delay_payload(joined_blob: str) -> bool:
    """
    Task 3.3: Distinguish bounded non-destructive Blind SQLi timing probes
    (`sleep(<=10)`, `pg_sleep(<=10)`, `WAITFOR DELAY '0:0:<=10'`) from DoS-risk
    delays (`> 10s`, dynamic/unbounded duration, or MySQL CPU-DoS `benchmark()`).
    """
    if not joined_blob:
        return False
    if _TIME_DELAY_BENCHMARK_RE.search(joined_blob):
        return True
    for m_sleep in _TIME_DELAY_SLEEP_CALL_RE.finditer(joined_blob):
        arg = m_sleep.group(1).strip().strip("'\"")
        try:
            secs = float(arg)
        except (TypeError, ValueError):
            # Unbounded/dynamic expression (e.g. sleep({{delay}})) -> fail closed
            return True
        if secs > _TIME_DELAY_MAX_SAFE_SECONDS:
            return True
    wf_any_count = len(_TIME_DELAY_WAITFOR_ANY_RE.findall(joined_blob))
    wf_lit_matches = list(_TIME_DELAY_WAITFOR_LITERAL_RE.finditer(joined_blob))
    if wf_any_count > len(wf_lit_matches):
        # Non-literal / unparseable WAITFOR DELAY -> fail closed
        return True
    for m_wf in wf_lit_matches:
        secs = int(m_wf.group(1)) * 3600 + int(m_wf.group(2)) * 60 + float(m_wf.group(3))
        if secs > _TIME_DELAY_MAX_SAFE_SECONDS:
            return True
    return False
_ACTIVE_COMMAND_VAR_RE = re.compile(
    r"(?i)\{\{[^}]*\b(?:cmd|command|os_cmd|shell_cmd|exploit|rce_payload|payload)\b[^}]*\}\}"
)

PLATFORM_TARGET_SCOPE_VARS: frozenset[str] = frozenset({
    "BaseURL", "RootURL", "Host", "Hostname", "FQDN", "DN", "RDN", "SD", "Target", "IP",
})

_SSRF_CACHE_TTL_SECONDS: float = 10.0


def _iter_top_level_template_exprs(text_val: str) -> List[str]:
    """Scan balanced `{{ ... }}` blocks without breaking on nested `{{...}}`."""
    exprs: List[str] = []
    i = 0
    n = len(text_val)
    while i < n - 1:
        if text_val[i] == "{" and text_val[i + 1] == "{":
            depth = 1
            j = i + 2
            while j < n - 1 and depth > 0:
                if text_val[j] == "{" and text_val[j + 1] == "{":
                    depth += 1
                    j += 2
                elif text_val[j] == "}" and text_val[j + 1] == "}":
                    depth -= 1
                    if depth == 0:
                        exprs.append(text_val[i + 2 : j])
                        i = j + 2
                        break
                    j += 2
                else:
                    j += 1
            else:
                i += 2
        else:
            i += 1
    return exprs


def _extract_vars_from_text_exprs(text_val: str) -> Tuple[Set[str], bool]:
    """
    Extract Nuclei variable identifiers referenced in `{{...}}` blocks, supporting
    direct references `{{var}}`, DSL expressions `{{base64(username + ':' + password)}}`,
    and nested `{{...}}` inside outer expressions while ignoring quoted literals.
    """
    vars_found: Set[str] = set()
    used_funcs = False

    def _scan_expr(expr: str) -> None:
        nonlocal used_funcs
        trimmed = expr.strip()
        if (
            not trimmed
            or _NON_NUCLEI_EXPLOIT_LITERALS.search(trimmed)
            or _EMBEDDED_PAYLOAD_EXPLOIT_RE.search(trimmed)
        ):
            return
        m_simple = _SIMPLE_VAR_RE.match(trimmed)
        if m_simple:
            vars_found.add(m_simple.group(1))
            return
        # Recursively capture any nested {{inner}} blocks inside compound expressions
        for inner in _iter_top_level_template_exprs(trimmed):
            _scan_expr(inner)
        # Strip quoted string literals (handling escaped quotes) before scanning DSL identifiers
        cleaned = _QUOTED_STR_RE.sub(" ", trimmed)
        if _FUNC_NAME_CALL_RE.search(cleaned):
            used_funcs = True
            if any(marker in cleaned for marker in ("generate_java_gadget", "mainModule", "__builtins__")):
                return
            cleaned_args = _FUNC_NAME_CALL_RE.sub(" ", cleaned)
            for ident in _SIMPLE_DSL_IDENT_RE.findall(cleaned_args):
                if not ident.isdigit() and ident not in ("http", "https"):
                    vars_found.add(ident)

    for top_expr in _iter_top_level_template_exprs(text_val):
        _scan_expr(top_expr)

    return vars_found, used_funcs


def _walk_strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_strings(item)
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _walk_strings(v)


def is_self_referential_placeholder(key: str, val: Any) -> bool:
    if val is None:
        return True
    if isinstance(val, str):
        s = val.strip()
        if s == "":
            return True
        if re.fullmatch(rf"\{{\{{\s*{re.escape(key)}\s*\}}\}}", s):
            return True
    return False


def _host_matches_scope(host: str, authorized_scopes: Sequence[str]) -> bool:
    clean_host = extract_normalized_host(host)
    if not clean_host:
        return False
    for raw_pat in authorized_scopes:
        pat_s = (raw_pat or "").strip().lower().rstrip(".")
        if not pat_s:
            continue
        if pat_s.startswith("*."):
            base = extract_normalized_host(pat_s[2:])
            if base and (clean_host == base or clean_host.endswith("." + base)):
                return True
            continue
        pat = extract_normalized_host(pat_s)
        if pat and clean_host == pat:
            return True
    return False


def _extract_host(target_or_url: str) -> str:
    return extract_normalized_host(target_or_url)


def _hardcoded_dest_matches_scope(dest_host: str, authorized_scopes: Sequence[str]) -> bool:
    """Match a concrete host or wildcard suffix pattern (`*.example.com`) against authorized scopes."""
    clean = (dest_host or "").strip().lower().rstrip(".")
    if not clean or not authorized_scopes:
        return False
    if clean.startswith("*."):
        base = clean[2:]
        return _host_matches_scope(base, authorized_scopes)
    return _host_matches_scope(clean, authorized_scopes)


def _secure_delete_file(path: Optional[str]) -> bool:
    """Overwrite file bytes with zeros before unlinking; idempotent on missing paths."""
    if not path:
        return False
    try:
        if not os.path.isfile(path):
            return False
        size = os.path.getsize(path)
        if size > 0:
            try:
                with open(path, "r+b") as fh:
                    zero_chunk = b"\x00" * min(size, 65536)
                    remaining = size
                    while remaining > 0:
                        to_write = zero_chunk if remaining >= len(zero_chunk) else (b"\x00" * remaining)
                        fh.write(to_write)
                        remaining -= len(to_write)
                    fh.flush()
                    try:
                        os.fsync(fh.fileno())
                    except Exception:
                        pass
            except Exception:
                pass
        os.unlink(path)
        return True
    except FileNotFoundError:
        return False
    except Exception:
        try:
            os.unlink(path)
            return True
        except Exception:
            return False


_HTTP_VERSION_TOKEN_RE = re.compile(r"^HTTP/\d+(?:\.\d+)?$", re.IGNORECASE)
_INTRUDER_PAYLOAD_TOKEN_RE = re.compile(r"^§([A-Za-z_][A-Za-z0-9_\-]*)§$")


def _expand_static_vars(val: str, static_vars: Dict[str, str]) -> str:
    """Resolve up to two passes of static template variables/constants inside a destination string."""
    out = val
    if static_vars and "{{" in out:
        for _ in range(2):
            def _sub_fn(m: re.Match[str]) -> str:
                k = m.group(1).strip()
                return static_vars.get(k, m.group(0))
            new_val = re.sub(r"\{\{\s*([A-Za-z_][A-Za-z0-9_\-]*)\s*\}\}", _sub_fn, out)
            if new_val == out:
                break
            out = new_val
    return out


def _classify_destination_authority(
    raw_dest: str,
    static_vars: Dict[str, str],
) -> Tuple[Optional[str], bool]:
    """
    Inspect a single destination string (URL, Host header value, network address)
    after resolving template-defined static constants/variables.
    Returns `(hardcoded_host_or_pattern, uses_target_placeholder)`.
    """
    val = (raw_dest or "").strip()
    if not val or val.startswith("/") or _HTTP_VERSION_TOKEN_RE.match(val):
        return None, False

    val = _expand_static_vars(val, static_vars)

    scheme_stripped = re.sub(r"^[A-Za-z][A-Za-z0-9+\-.]*://", "", val)
    authority = scheme_stripped.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()

    auth_toks, _ = _extract_vars_from_text_exprs(authority)
    if auth_toks & PLATFORM_TARGET_SCOPE_VARS:
        return None, True

    # Relative path after variable expansion means target-bound
    if val.startswith("/") or _HTTP_VERSION_TOKEN_RE.match(val):
        return None, False
    if "@" in authority and "{{" not in authority.split("@", 1)[0]:
        authority = authority.rsplit("@", 1)[1]
    # Strip trailing :port carefully (preserve IPv6 brackets if present)
    if authority.startswith("["):
        host_part = authority.split("]", 1)[0].lstrip("[").strip().lower().rstrip(".")
    else:
        host_part = authority.split(":", 1)[0].strip().lower().rstrip(".")

    if not host_part or "§" in host_part:
        return None, False

    if "{{" in host_part or "}}" in host_part:
        # Handle dynamic subdomain on concrete external suffix, e.g. `{{user}}.slack.com`
        labels = [lb for lb in host_part.split(".") if lb]
        while labels and ("{{" in labels[0] or "}}" in labels[0]):
            labels.pop(0)
        if len(labels) >= 2 and not any("{{" in lb or "}}" in lb for lb in labels):
            return "*." + ".".join(labels), False
        return None, False

    return host_part, False


def _resolve_intruder_payload_destinations(
    req_target: str,
    payloads_dict: Dict[str, Any],
) -> List[str]:
    """Inspect explicit payload entries for `§var§` request targets without treating markers as hostnames."""
    m = _INTRUDER_PAYLOAD_TOKEN_RE.match((req_target or "").strip())
    if not m:
        return []
    items = payloads_dict.get(m.group(1))
    if not isinstance(items, list):
        return []
    out: List[str] = []
    for item in items:
        s = str(item or "").strip()
        if not s or s.startswith("/"):
            continue
        if "://" in s or "{{" in s:
            out.append(s)
    return out


def _should_inspect_uri_as_dest(
    raw_uri: str,
    static_vars: Dict[str, str],
    is_self_contained: bool,
    has_explicit_socket_host: bool = False,
) -> bool:
    """
    Decide whether an HTTP `path:` or `raw:` request-target carries a network destination
    (explicit `scheme://`, target scope placeholder, or ambiguous `self-contained` URI)
    versus a relative path/query (even without leading `/`) against an already-chosen target.
    """
    expanded = _expand_static_vars((raw_uri or "").strip(), static_vars)
    if "://" in expanded:
        return True
    toks, _ = _extract_vars_from_text_exprs(expanded)
    if toks & PLATFORM_TARGET_SCOPE_VARS:
        return True
    if is_self_contained and not has_explicit_socket_host and not expanded.startswith("/"):
        return True
    return False


def _extract_destination_hosts(
    doc: Dict[str, Any],
    raw_vars: Dict[str, Any],
    raw_consts: Dict[str, Any],
) -> Tuple[List[str], bool]:
    """
    Extract concrete/hardcoded network destination hosts and target-placeholder usage ONLY
    from protocol transport destinations:
      - Explicit HTTP `path:` URLs, `@Host:` directives, `CONNECT` targets, and `scheme://` URLs
      - `Host:` HTTP headers ONLY when `self-contained: true`, `@Host:` overrides the socket,
        or an absolute URL overrides request-line authority (HTTP `Host:` headers on non-self-contained
        templates without `@Host:` dial strictly the authorized target socket in Nuclei v3.11.1)
      - Headless navigate URLs, DNS names, TCP/SSL/Network hosts, and JS network target args.
    Ignores HTTP version tokens (`HTTP/1.1`), scheme-less relative request-line URIs on
    target-bound templates, fuzz markers (`§...§`), bodies, matchers, extractors, and docs.
    """
    is_self_contained = bool(doc.get("self-contained", False))
    static_vars: Dict[str, str] = {}
    for src in (raw_consts, raw_vars):
        if isinstance(src, dict):
            for k, v in src.items():
                if isinstance(v, str) and v.strip() and "{{" not in v:
                    static_vars[str(k)] = v.strip()

    dest_candidates: List[str] = []

    for sec in ("http", "requests"):
        for entry in (doc.get(sec) or []):
            if not isinstance(entry, dict):
                continue
            payloads_dict = entry.get("payloads") if isinstance(entry.get("payloads"), dict) else {}
            entry_paths = [str(p) for p in (entry.get("path") or []) if p]
            for p in entry_paths:
                if _should_inspect_uri_as_dest(p, static_vars, is_self_contained):
                    dest_candidates.append(p)

            hdrs = entry.get("headers")
            if isinstance(hdrs, dict):
                for hk, hv in hdrs.items():
                    if str(hk).lower() == "host" and hv:
                        hv_s = str(hv).strip()
                        htoks, _ = _extract_vars_from_text_exprs(hv_s)
                        if is_self_contained or (htoks & PLATFORM_TARGET_SCOPE_VARS):
                            dest_candidates.append(hv_s)

            for raw_req in (entry.get("raw") or []):
                seen_req_line = False
                in_body = False
                req_method = ""
                req_target = ""
                expanded_req_target = ""
                req_at_hosts: List[str] = []
                req_host_headers: List[str] = []

                for line in str(raw_req).splitlines():
                    stripped = line.strip()
                    low = stripped.lower()
                    if stripped == "" and seen_req_line:
                        in_body = True
                        continue
                    if low.startswith("@host:"):
                        ah = stripped.split(":", 1)[1].strip()
                        if ah:
                            req_at_hosts.append(ah)
                        continue
                    if in_body or stripped.startswith("@"):
                        continue
                    if not seen_req_line and stripped:
                        seen_req_line = True
                        parts = stripped.split()
                        if parts:
                            req_method = parts[0].upper()
                        if len(parts) >= 2 and not _HTTP_VERSION_TOKEN_RE.match(parts[1]):
                            req_target = parts[1].strip()
                            expanded_req_target = _expand_static_vars(req_target, static_vars)
                        continue
                    if low.startswith("host:"):
                        hh = stripped.split(":", 1)[1].strip()
                        if hh:
                            req_host_headers.append(hh)

                dest_candidates.extend(req_at_hosts)

                if req_target:
                    if req_method == "CONNECT":
                        dest_candidates.append(req_target)
                    elif _INTRUDER_PAYLOAD_TOKEN_RE.match(req_target):
                        dest_candidates.extend(_resolve_intruder_payload_destinations(req_target, payloads_dict))
                    elif _should_inspect_uri_as_dest(
                        req_target,
                        static_vars,
                        is_self_contained,
                        has_explicit_socket_host=bool(req_at_hosts or req_host_headers),
                    ):
                        dest_candidates.append(req_target)

                for hh in req_host_headers:
                    htoks, _ = _extract_vars_from_text_exprs(hh)
                    if (
                        req_at_hosts
                        or is_self_contained
                        or "://" in expanded_req_target
                        or bool(htoks & PLATFORM_TARGET_SCOPE_VARS)
                    ):
                        dest_candidates.append(hh)

    for entry in (doc.get("headless") or []):
        if isinstance(entry, dict):
            for st in (entry.get("steps") or []):
                if isinstance(st, dict) and isinstance(st.get("args"), dict):
                    url_val = st["args"].get("url")
                    if url_val:
                        dest_candidates.append(str(url_val))

    for entry in (doc.get("dns") or []):
        if isinstance(entry, dict) and entry.get("name"):
            dest_candidates.append(str(entry["name"]))

    for sec in ("network", "tcp", "ssl", "websocket"):
        for entry in (doc.get(sec) or []):
            if isinstance(entry, dict):
                hosts_val = entry.get("host") or entry.get("address") or []
                if isinstance(hosts_val, list):
                    for h in hosts_val:
                        if h:
                            dest_candidates.append(str(h))
                elif hosts_val:
                    dest_candidates.append(str(hosts_val))

    for entry in (doc.get("javascript") or []):
        if isinstance(entry, dict) and isinstance(entry.get("args"), dict):
            for ak, av in entry["args"].items():
                if str(ak).lower() in ("host", "target", "url") and av:
                    dest_candidates.append(str(av))

    hardcoded_hosts: Set[str] = set()
    uses_target_placeholder = False
    for cand in dest_candidates:
        h, is_tgt = _classify_destination_authority(cand, static_vars)
        if is_tgt:
            uses_target_placeholder = True
        if h:
            hardcoded_hosts.add(h)

    return sorted(hardcoded_hosts), uses_target_placeholder


# ---------------------------------------------------------------------------
# Secret-Safe In-Memory Value & Scoped Auth Context
# ---------------------------------------------------------------------------

class ProtectedSecret:
    """
    Ephemeral memory-masked secret holder that NEVER exposes plaintext credentials
    in `__repr__`, `__str__`, logs, reports, JSON errors, or dataclass dicts.

    Note: The random-pad XOR masking here is STRICTLY an in-memory obfuscation
    measure to reduce accidental plaintext disclosure — it is NOT cryptographic
    storage encryption. YemScan does NOT persist credentials to disk or DB.
    """

    __slots__ = ("_cipher", "_pad", "_cleared")

    def __init__(self, raw_value: str) -> None:
        raw_bytes = (raw_value or "").encode("utf-8")
        pad = bytearray(os.urandom(len(raw_bytes)))
        cipher = bytearray(b ^ p for b, p in zip(raw_bytes, pad))
        self._pad: bytearray = pad
        self._cipher: bytearray = cipher
        self._cleared: bool = False

    @property
    def is_non_empty(self) -> bool:
        return (not self._cleared) and len(self._cipher) > 0

    def reveal(self) -> str:
        """Unmask solely at the ephemeral execution boundary (config/header write)."""
        if self._cleared:
            raise ValueError("ProtectedSecret has already been wiped")
        return bytes(c ^ p for c, p in zip(self._cipher, self._pad)).decode("utf-8")

    def clear(self) -> None:
        """Zero out XOR pad and cipher bytes in memory."""
        for i in range(len(self._cipher)):
            self._cipher[i] = 0
        for i in range(len(self._pad)):
            self._pad[i] = 0
        self._cleared = True

    def __bool__(self) -> bool:
        return self.is_non_empty

    def __repr__(self) -> str:
        return "***REDACTED***"

    def __str__(self) -> str:
        return "***REDACTED***"

    def __format__(self, format_spec: str) -> str:
        return "***REDACTED***"

    def __reduce__(self) -> Tuple[Any, ...]:
        raise TypeError("ProtectedSecret cannot be pickled or serialized")

    def __copy__(self) -> "ProtectedSecret":
        raise TypeError("ProtectedSecret cannot be copied")

    def __deepcopy__(self, memo: Any) -> "ProtectedSecret":
        raise TypeError("ProtectedSecret cannot be deep-copied")

    def __del__(self) -> None:
        try:
            self.clear()
        except Exception:
            pass


def _sanitize_header_component(val: str) -> str:
    return str(val or "").replace("\r", "").replace("\n", "").replace("\x00", "").strip()


class AuthVarsContext:
    """
    Shared ephemeral Auth & Variables context for Sequential & Independent scanning:
      - Bound to `owner_id`, `bound_target`, and `authorized_scopes`
      - Stores credentials inside XOR-masked `ProtectedSecret` wrappers (zero cleartext repr/logs)
      - Computes readiness purely server-side from actual non-empty values & valid bindings
      - Enforces redirect-leakage protection (`disable_redirects_with_auth=True` -> `-dr`)
    """

    def __init__(
        self,
        scan_mode: str = "sequential",
        owner_id: Optional[str] = None,
        bound_target: Optional[str] = None,
        authorized_scopes: Sequence[str] = (),
        secret_variables: Optional[Dict[str, ProtectedSecret]] = None,
        public_variables: Optional[Dict[str, str]] = None,
        auth_headers: Optional[Dict[str, ProtectedSecret]] = None,
        auth_cookies: Optional[Dict[str, ProtectedSecret]] = None,
        auth_type: str = "none",
        disable_redirects_with_auth: bool = True,
        binding_errors: Optional[List[str]] = None,
        allow_loopback_for_tests: bool = False,
        session_dir: Optional[str] = None,
    ) -> None:
        self.scan_mode = scan_mode
        self.owner_id = str(owner_id).strip() if owner_id else None
        self.bound_target = str(bound_target).strip() if bound_target else None
        self.authorized_scopes = [str(s).strip() for s in authorized_scopes if str(s).strip()]
        self.secret_variables: Dict[str, ProtectedSecret] = dict(secret_variables or {})
        self.public_variables: Dict[str, str] = dict(public_variables or {})
        self.auth_headers: Dict[str, ProtectedSecret] = dict(auth_headers or {})
        self.auth_cookies: Dict[str, ProtectedSecret] = dict(auth_cookies or {})
        self.auth_type = auth_type
        self.disable_redirects_with_auth = disable_redirects_with_auth
        self.binding_errors: List[str] = list(binding_errors or [])
        self.allow_loopback_for_tests = allow_loopback_for_tests
        self.session_dir = str(session_dir).strip() if session_dir else None
        self.server_verified = True
        # Instance-local SSRF cache ONLY, keyed by `(owner_key, sorted_scopes, host)` + monotonic timestamp.
        # Authorization decisions (owner, scope, target binding) are NEVER cached; execution enforces `fresh_ssrf_check=True`.
        self._ssrf_host_cache: Dict[Tuple[str, Tuple[str, ...], str], Tuple[bool, Optional[str], float]] = {}
        self._tracked_ephemeral_files: Set[str] = set()
        self._tracked_ephemeral_dirs: Set[str] = set()

    def __repr__(self) -> str:
        return (
            f"<AuthVarsContext mode={self.scan_mode!r} auth_type={self.auth_type!r} "
            f"owner_bound={bool(self.owner_id)} vars={sorted(self.available_variable_names())}>"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def __del__(self) -> None:
        try:
            self.cleanup_ephemeral_files()
        except Exception:
            pass

    @classmethod
    def for_sequential_scan(
        cls,
        target: str,
        authorized_scopes: Sequence[str] = (),
        owner_id: Optional[str] = None,
        allow_loopback_for_tests: bool = False,
        session_dir: Optional[str] = None,
    ) -> "AuthVarsContext":
        """
        Sequential mode constructor: user supplies target only.
        Never fabricates variables or guesses credentials; platform/builtin vars
        resolve automatically via Nuclei, while external creds remain unset.
        """
        scopes = list(authorized_scopes) or ([_extract_host(target)] if _extract_host(target) else [])
        ctx = cls(
            scan_mode="sequential",
            owner_id=owner_id,
            bound_target=target,
            authorized_scopes=scopes,
            auth_type="none",
            disable_redirects_with_auth=True,
            allow_loopback_for_tests=allow_loopback_for_tests,
            session_dir=session_dir,
        )
        ok_bind, err = ctx.validate_binding(request_owner_id=owner_id, target=target)
        if not ok_bind and err:
            ctx.binding_errors.append(err)
        return ctx

    @classmethod
    def from_independent_payload(
        cls,
        payload: Optional[Dict[str, Any]],
        owner_id: Optional[str],
        target: str,
        authorized_scopes: Sequence[str] = (),
        allow_loopback_for_tests: bool = False,
    ) -> "AuthVarsContext":
        """
        Shared Independent-scan data contract parser for UI/API callers.
        Never trusts client-supplied readiness booleans (`auth_credentials_provided`,
        `variables_ready`); validates owner + target scope + SSRF before enabling auth.
        """
        data = payload if isinstance(payload, dict) else {}
        scopes = list(authorized_scopes) or ([_extract_host(target)] if _extract_host(target) else [])
        errors: List[str] = []

        # Ignore client-supplied boolean flags — extract only concrete structured values
        raw_auth = data.get("auth") if isinstance(data.get("auth"), dict) else {}
        raw_vars = data.get("variables") if isinstance(data.get("variables"), dict) else {}

        secret_vars: Dict[str, ProtectedSecret] = {}
        public_vars: Dict[str, str] = {}
        auth_headers: Dict[str, ProtectedSecret] = {}
        auth_cookies: Dict[str, ProtectedSecret] = {}
        auth_modes_seen: List[str] = []

        # Auth structured fields (optional)
        u_val = str(raw_auth.get("username") or raw_auth.get("user") or "").strip()
        p_val = str(raw_auth.get("password") or raw_auth.get("pass") or "")
        if u_val:
            secret_vars["username"] = ProtectedSecret(u_val)
            secret_vars.setdefault("user", ProtectedSecret(u_val))
        if p_val:
            secret_vars["password"] = ProtectedSecret(p_val)
            secret_vars.setdefault("pass", ProtectedSecret(p_val))
        if u_val or p_val:
            auth_modes_seen.append("login_credentials")

        bearer = str(raw_auth.get("bearer_token") or raw_auth.get("token") or "").strip()
        if bearer:
            secret_vars["token"] = ProtectedSecret(bearer)
            secret_vars.setdefault("userkey", ProtectedSecret(bearer))
            auth_headers["Authorization"] = ProtectedSecret(f"Bearer {_sanitize_header_component(bearer)}")
            auth_modes_seen.append("bearer_token")

        api_key_val = str(raw_auth.get("api_key") or "").strip()
        api_key_hdr = _sanitize_header_component(str(raw_auth.get("api_key_header") or "X-API-Key"))
        if api_key_val:
            secret_vars["api_key"] = ProtectedSecret(api_key_val)
            secret_vars.setdefault("apikey", ProtectedSecret(api_key_val))
            if api_key_hdr:
                auth_headers[api_key_hdr] = ProtectedSecret(_sanitize_header_component(api_key_val))
            auth_modes_seen.append("api_key")

        if isinstance(raw_auth.get("headers"), dict):
            for hk, hv in raw_auth["headers"].items():
                clean_k = _sanitize_header_component(str(hk))
                clean_v = _sanitize_header_component(str(hv))
                if clean_k and clean_v:
                    auth_headers[clean_k] = ProtectedSecret(clean_v)
            if auth_headers and "session_headers" not in auth_modes_seen:
                auth_modes_seen.append("session_headers")

        if isinstance(raw_auth.get("cookies"), dict):
            for ck, cv in raw_auth["cookies"].items():
                clean_ck = _sanitize_header_component(str(ck)).rstrip("=")
                clean_cv = _sanitize_header_component(str(cv))
                if clean_ck and clean_cv:
                    auth_cookies[clean_ck] = ProtectedSecret(clean_cv)
            if auth_cookies and "session_headers" not in auth_modes_seen:
                auth_modes_seen.append("session_headers")

        # Variables (classify sensitive names into ProtectedSecret automatically!)
        for vk, vv in raw_vars.items():
            sk = _sanitize_header_component(str(vk))
            if not sk or vv is None:
                continue
            sv = str(vv)
            if sv == "":
                continue
            if _SENSITIVE_KEY_RE.search(sk):
                secret_vars[sk] = ProtectedSecret(sv)
            else:
                public_vars[sk] = sv

        has_any_creds = bool(auth_headers or auth_cookies or any(k in GENUINE_CREDENTIAL_VAR_NAMES for k in secret_vars))
        if has_any_creds and not owner_id:
            errors.append("auth_owner_id_required")

        auth_type = auth_modes_seen[0] if auth_modes_seen else ("token_var" if secret_vars else "none")
        ctx = cls(
            scan_mode="independent",
            owner_id=owner_id,
            bound_target=target,
            authorized_scopes=scopes,
            secret_variables=secret_vars,
            public_variables=public_vars,
            auth_headers=auth_headers,
            auth_cookies=auth_cookies,
            auth_type=auth_type,
            disable_redirects_with_auth=True,
            binding_errors=errors,
            allow_loopback_for_tests=allow_loopback_for_tests,
        )
        ok_bind, bind_err = ctx.validate_binding(request_owner_id=owner_id, target=target)
        if not ok_bind and bind_err and bind_err not in ctx.binding_errors:
            ctx.binding_errors.append(bind_err)
        # Never hold usable credentials if target/owner binding fails!
        if ctx.binding_errors and has_any_creds:
            ctx.clear_secrets()
        return ctx

    def validate_binding(
        self,
        request_owner_id: Optional[str],
        target: Optional[str],
        fresh_ssrf_check: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """
        Enforce owner isolation, authorized scope match, and SSRF protection.

        Authorization decisions (owner, bound target, scopes) are NEVER cached.
        SSRF DNS/IP checks are scoped per `(owner_id, authorized_scopes, host)` with short
        TTL for bulk readiness preview, and MUST pass `fresh_ssrf_check=True` at
        execution / credential config generation time to prevent DNS rebinding or stale cache use.
        """
        has_creds = self.has_any_credentials
        if has_creds:
            if not self.owner_id or not request_owner_id or str(request_owner_id).strip() != self.owner_id:
                return False, "auth_owner_mismatch"

        chk_target = (target or self.bound_target or "").strip()
        host = _extract_host(chk_target)
        if not host:
            return False, "auth_target_invalid"

        if self.bound_target:
            bound_host = _extract_host(self.bound_target)
            if bound_host and host != bound_host and not _host_matches_scope(host, self.authorized_scopes):
                return False, "auth_target_mismatch"

        if self.authorized_scopes and not _host_matches_scope(host, self.authorized_scopes):
            return False, "auth_target_out_of_scope"

        is_loopback = host in ("127.0.0.1", "localhost", "::1")
        if not (self.allow_loopback_for_tests and is_loopback):
            is_lab_verified = False
            if self.session_dir and os.path.isdir(self.session_dir):
                try:
                    from core.session import get_session_execution_context
                    from core.target_validator import is_host_authorized_for_session_assets

                    exec_ctx = get_session_execution_context(self.session_dir)
                    if isinstance(exec_ctx, dict) and exec_ctx.get("authorization_mode") == "local_lab":
                        ok_lab, _ = is_host_authorized_for_session_assets(
                            host,
                            target_domain=_extract_host(self.bound_target or "") or host,
                            authorized_scopes=self.authorized_scopes,
                            session_dir=self.session_dir,
                            exec_ctx=exec_ctx,
                            allow_loopback_for_tests=self.allow_loopback_for_tests,
                            verify_lab_network=True,
                            ssrf_check_fn=is_safe_host_or_ip,
                        )
                        is_safe = bool(ok_lab)
                        is_lab_verified = True
                except Exception:
                    is_safe = False
                    is_lab_verified = True

            if not is_lab_verified:
                owner_key = self.owner_id or ""
                scopes_key = tuple(sorted(s.lower().rstrip(".") for s in self.authorized_scopes))
                cache_key = (owner_key, scopes_key, host)
                now = time.monotonic()

                cached_entry = None if fresh_ssrf_check else self._ssrf_host_cache.get(cache_key)
                if cached_entry is not None and (now - cached_entry[2]) <= _SSRF_CACHE_TTL_SECONDS:
                    is_safe = cached_entry[0]
                else:
                    safe, ssrf_msg = is_safe_host_or_ip(host)
                    is_safe = bool(safe)
                    if is_safe:
                        self._ssrf_host_cache[cache_key] = (True, ssrf_msg, now)
                    else:
                        self._ssrf_host_cache.pop(cache_key, None)

            if not is_safe:
                return False, "auth_target_unsafe_or_internal"

        return True, None

    def validate_destination_host_for_execution(
        self,
        destination_host: str,
        request_owner_id: Optional[str],
    ) -> Tuple[bool, Optional[str]]:
        """Always perform a fresh live SSRF and scope/owner verification for an execution destination."""
        return self.validate_binding(
            request_owner_id=request_owner_id,
            target=destination_host,
            fresh_ssrf_check=True,
        )

    @property
    def has_any_credentials(self) -> bool:
        return bool(
            any(v.is_non_empty for v in self.auth_headers.values())
            or any(v.is_non_empty for v in self.auth_cookies.values())
            or any(v.is_non_empty for k, v in self.secret_variables.items() if k in GENUINE_CREDENTIAL_VAR_NAMES)
        )

    @property
    def has_session_headers_or_cookies(self) -> bool:
        return bool(
            any(v.is_non_empty for v in self.auth_headers.values())
            or any(v.is_non_empty for v in self.auth_cookies.values())
        )

    @property
    def is_binding_valid(self) -> bool:
        if self.binding_errors:
            return False
        ok, _ = self.validate_binding(self.owner_id, self.bound_target)
        return ok

    def has_variable(self, name: str) -> bool:
        if name in self.public_variables and str(self.public_variables[name]) != "":
            return True
        sec = self.secret_variables.get(name)
        return bool(sec is not None and sec.is_non_empty)

    def available_variable_names(self) -> Set[str]:
        names = {k for k, v in self.public_variables.items() if str(v) != ""}
        names.update(k for k, v in self.secret_variables.items() if v.is_non_empty)
        return names

    def redact_text(self, text_val: str) -> str:
        """Mask any live protected secrets that might appear inside diagnostic strings."""
        out = str(text_val or "")
        for sec in list(self.secret_variables.values()) + list(self.auth_headers.values()) + list(self.auth_cookies.values()):
            if sec.is_non_empty:
                raw = sec.reveal()
                if len(raw) >= 3:
                    out = out.replace(raw, "***REDACTED***")
        out = re.sub(r"(?i)(authorization:\s*(?:bearer|basic)\s+)[^\s\r\n|]+", r"\1***REDACTED***", out)
        out = re.sub(r"(?i)(cookie:\s*)[^\r\n]+", r"\1***REDACTED***", out)
        return out

    def write_ephemeral_nuclei_auth_config(
        self,
        output_path: str,
        target: str,
        request_owner_id: Optional[str],
    ) -> Dict[str, Any]:
        """
        Write an ephemeral YAML `-config` file (`0o600`) for Nuclei `v3.11.1`
        (`-config /in/ncfg.yaml -dr -rd ...`), keeping secrets off CLI `argv`.
        Always re-verifies the target destination live (`fresh_ssrf_check=True`),
        tracks the temp file for deterministic shredding, and cleans up immediately
        on failure or cancellation. Never reveals secrets in return metadata.
        """
        ok, err = self.validate_binding(
            request_owner_id=request_owner_id,
            target=target,
            fresh_ssrf_check=True,
        )
        if not ok or self.binding_errors:
            raise PermissionError(f"Refusing auth/var export: {err or self.binding_errors}")

        cfg: Dict[str, Any] = {}
        var_entries: List[str] = []
        for k, v in sorted(self.public_variables.items()):
            if str(v) != "":
                var_entries.append(f"{k}={v}")
        for k, sec in sorted(self.secret_variables.items()):
            if sec.is_non_empty:
                var_entries.append(f"{k}={sec.reveal()}")
        if var_entries:
            cfg["var"] = var_entries

        hdr_entries: List[str] = []
        for hk, hsec in sorted(self.auth_headers.items()):
            if hsec.is_non_empty:
                hdr_entries.append(f"{_sanitize_header_component(hk)}: {_sanitize_header_component(hsec.reveal())}")
        if self.auth_cookies:
            pairs = [
                f"{_sanitize_header_component(ck)}={_sanitize_header_component(cv.reveal())}"
                for ck, cv in sorted(self.auth_cookies.items())
                if cv.is_non_empty
            ]
            if pairs:
                hdr_entries.append("Cookie: " + "; ".join(pairs))
        if hdr_entries:
            cfg["header"] = hdr_entries

        abs_out = os.path.abspath(output_path)
        self._tracked_ephemeral_files.add(abs_out)
        try:
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            try:
                fd = os.open(abs_out, open_flags, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                    yaml.safe_dump(cfg, fh, allow_unicode=True, sort_keys=False)
            except Exception:
                with open(abs_out, "w", encoding="utf-8", newline="\n") as fh:
                    yaml.safe_dump(cfg, fh, allow_unicode=True, sort_keys=False)
            try:
                os.chmod(abs_out, 0o600)
            except Exception:
                pass
        except BaseException:
            # Wipe any partially written credential file on exception OR cancellation
            _secure_delete_file(abs_out)
            self._tracked_ephemeral_files.discard(abs_out)
            raise
        finally:
            cfg.clear()
            var_entries_count = len(var_entries)
            hdr_entries_count = len(hdr_entries)
            var_entries.clear()
            hdr_entries.clear()

        return {
            "config_written": True,
            "var_count": var_entries_count,
            "header_count": hdr_entries_count,
            "redirects_disabled": self.disable_redirects_with_auth and bool(hdr_entries_count),
        }

    def cleanup_ephemeral_files(self) -> List[str]:
        """Securely shred and delete all tracked ephemeral config files and temp directories."""
        cleaned: List[str] = []
        for fp in list(self._tracked_ephemeral_files):
            if _secure_delete_file(fp):
                cleaned.append(fp)
            self._tracked_ephemeral_files.discard(fp)
        for dp in list(self._tracked_ephemeral_dirs):
            try:
                if os.path.isdir(dp):
                    shutil.rmtree(dp, ignore_errors=True)
            except Exception:
                pass
            self._tracked_ephemeral_dirs.discard(dp)
        return cleaned

    @contextlib.contextmanager
    def ephemeral_nuclei_config_context(
        self,
        target: str,
        request_owner_id: Optional[str],
        config_dir: Optional[str] = None,
        filename: str = "ncfg.yaml",
        wipe_secrets_on_exit: bool = False,
    ) -> Iterator[Tuple[str, Dict[str, Any]]]:
        """
        Managed execution boundary for ephemeral Nuclei `-config` files.
        Guarantees live destination re-verification before writing, and deterministically
        shreds/deletes the temp config file + directory on success, failure, OR cancellation.
        """
        ok, err = self.validate_binding(
            request_owner_id=request_owner_id,
            target=target,
            fresh_ssrf_check=True,
        )
        if not ok or self.binding_errors:
            raise PermissionError(f"Refusing auth/var export: {err or self.binding_errors}")

        safe_name = os.path.basename(filename) or "ncfg.yaml"
        tmp_dir = tempfile.mkdtemp(prefix="yemenscan_ncfg_", dir=config_dir)
        try:
            os.chmod(tmp_dir, 0o700)
        except Exception:
            pass
        self._tracked_ephemeral_dirs.add(tmp_dir)
        cfg_path = os.path.join(tmp_dir, safe_name)

        try:
            meta = self.write_ephemeral_nuclei_auth_config(
                output_path=cfg_path,
                target=target,
                request_owner_id=request_owner_id,
            )
            yield cfg_path, meta
        finally:
            _secure_delete_file(cfg_path)
            self._tracked_ephemeral_files.discard(os.path.abspath(cfg_path))
            try:
                if os.path.isdir(tmp_dir):
                    shutil.rmtree(tmp_dir, ignore_errors=True)
            except Exception:
                pass
            self._tracked_ephemeral_dirs.discard(tmp_dir)
            if wipe_secrets_on_exit:
                self.clear_secrets()

    def clear_secrets(self) -> None:
        for sec in self.secret_variables.values():
            sec.clear()
        for sec in self.auth_headers.values():
            sec.clear()
        for sec in self.auth_cookies.values():
            sec.clear()
        self.cleanup_ephemeral_files()
        self._ssrf_host_cache.clear()

    def to_safe_summary_dict(self) -> Dict[str, Any]:
        """Serialize ONLY metadata/key names — never cleartext secrets."""
        return {
            "scan_mode": self.scan_mode,
            "owner_bound": bool(self.owner_id),
            "bound_target_host": _extract_host(self.bound_target or ""),
            "authorized_scopes_count": len(self.authorized_scopes),
            "binding_valid": self.is_binding_valid,
            "binding_errors": list(self.binding_errors),
            "auth_type": self.auth_type,
            "has_auth_context": self.has_any_credentials and self.is_binding_valid,
            "has_session_headers": self.has_session_headers_or_cookies and self.is_binding_valid,
            "provided_variable_names": sorted(self.available_variable_names()),
            "provided_auth_header_names": sorted(self.auth_headers.keys()),
            "provided_cookie_names": sorted(self.auth_cookies.keys()),
            "disable_redirects_with_auth": self.disable_redirects_with_auth,
        }


def build_nuclei_auth_var_args(
    config_file_path: Optional[str],
    auth_context: Optional[AuthVarsContext] = None,
) -> List[str]:
    """
    Construct verified Nuclei v3.11.1 flags for ephemeral auth/var execution:
      - Uses `-config <path>` instead of raw `-var pass=...` on argv
      - Enforces `-dr` (`-disable-redirects`) when auth headers/cookies exist so tokens
        never forward to third-party 302 targets
      - Adds `-rd` output redaction keys for sensitive parameters/headers
      - Never adds `-ev` (host environment variable exposure) or `-svd` (variable dump)
    """
    args: List[str] = []
    if config_file_path:
        args.extend(["-config", config_file_path])
    if auth_context is not None and auth_context.has_session_headers_or_cookies:
        if auth_context.disable_redirects_with_auth:
            args.append("-dr")
    args.extend(["-rd", "authorization,cookie,password,pass,token,secret,api_key,apikey,userkey,auth_key"])
    return args


# ---------------------------------------------------------------------------
# Template Auth & Variables Analyzer (All 12,113 Eligible Templates)
# ---------------------------------------------------------------------------

_HTTP_REQ_LINE_RE = re.compile(
    r"^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+\S+\s+HTTP/\d",
    re.IGNORECASE,
)
_HTTP_PORT_PATH_RE = re.compile(
    r"^(?:https?://)?(?:\{\{(?:BaseURL|RootURL|Host|Hostname)\}\}):(\d{1,5})(?:[/\?#]|$)",
    re.IGNORECASE,
)
_HTTP_AT_HOST_PORT_RE = re.compile(
    r"(?im)^@host:\s*(?:https?://)?(?:\{\{(?:Host|Hostname|BaseURL|RootURL)\}\}):(\d{1,5})\b"
)


@dataclass
class TemplateAuthVarsRequirements:
    """Comprehensive auth and variable classification extracted from a template YAML."""
    template_id: str
    relative_path: str
    # 9 variable / auth categories
    builtin_engine_vars: List[str] = field(default_factory=list)
    platform_provided_vars: List[str] = field(default_factory=list)
    template_defined_static_vars: List[str] = field(default_factory=list)
    constants_and_default_vars: List[str] = field(default_factory=list)
    payload_defined_vars: List[str] = field(default_factory=list)
    runtime_generated_vars: List[str] = field(default_factory=list)
    extractor_generated_vars: List[str] = field(default_factory=list)
    external_required_vars: List[str] = field(default_factory=list)
    optional_defaulted_vars: List[str] = field(default_factory=list)
    unresolved_ambiguous_vars: List[str] = field(default_factory=list)
    # Authentication details
    auth_category: str = "none"
    requires_external_auth: bool = False
    is_self_contained_auth: bool = False
    is_unresolved_auth: bool = False
    accepts_optional_auth_context: bool = False
    required_auth_input_types: List[str] = field(default_factory=list)
    required_var_input_types: List[str] = field(default_factory=list)
    has_skip_variables_check: bool = False
    is_self_contained: bool = False
    restricted_policy_tags: List[str] = field(default_factory=list)
    operational_safety_violations: List[str] = field(default_factory=list)
    hardcoded_destination_hosts: List[str] = field(default_factory=list)
    uses_target_placeholder: bool = False
    unresolved_destination_scope: bool = False
    is_global_matcher: bool = False
    has_malformed_raw_http: bool = False
    http_explicit_only_ports: List[int] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "relative_path": self.relative_path,
            "auth_category": self.auth_category,
            "requires_external_auth": self.requires_external_auth,
            "is_self_contained_auth": self.is_self_contained_auth,
            "is_unresolved_auth": self.is_unresolved_auth,
            "required_auth_input_types": list(self.required_auth_input_types),
            "required_var_input_types": list(self.required_var_input_types),
            "external_required_vars": list(self.external_required_vars),
            "optional_defaulted_vars": list(self.optional_defaulted_vars),
            "unresolved_ambiguous_vars": list(self.unresolved_ambiguous_vars),
            "template_defined_static_vars": list(self.template_defined_static_vars),
            "constants_and_default_vars": list(self.constants_and_default_vars),
            "payload_defined_vars": list(self.payload_defined_vars),
            "runtime_generated_vars": list(self.runtime_generated_vars),
            "extractor_generated_vars": list(self.extractor_generated_vars),
            "builtin_engine_vars": list(self.builtin_engine_vars),
            "platform_provided_vars": list(self.platform_provided_vars),
            "is_self_contained": self.is_self_contained,
            "restricted_policy_tags": list(self.restricted_policy_tags),
            "operational_safety_violations": list(self.operational_safety_violations),
            "hardcoded_destination_hosts": list(self.hardcoded_destination_hosts),
            "uses_target_placeholder": self.uses_target_placeholder,
            "unresolved_destination_scope": self.unresolved_destination_scope,
            "is_global_matcher": self.is_global_matcher,
            "has_malformed_raw_http": self.has_malformed_raw_http,
            "http_explicit_only_ports": list(self.http_explicit_only_ports),
        }

    def to_cache_dict(self) -> Dict[str, Any]:
        return {
            "template_id": self.template_id,
            "relative_path": self.relative_path,
            "builtin_engine_vars": list(self.builtin_engine_vars),
            "platform_provided_vars": list(self.platform_provided_vars),
            "template_defined_static_vars": list(self.template_defined_static_vars),
            "constants_and_default_vars": list(self.constants_and_default_vars),
            "payload_defined_vars": list(self.payload_defined_vars),
            "runtime_generated_vars": list(self.runtime_generated_vars),
            "extractor_generated_vars": list(self.extractor_generated_vars),
            "external_required_vars": list(self.external_required_vars),
            "optional_defaulted_vars": list(self.optional_defaulted_vars),
            "unresolved_ambiguous_vars": list(self.unresolved_ambiguous_vars),
            "auth_category": self.auth_category,
            "requires_external_auth": bool(self.requires_external_auth),
            "is_self_contained_auth": bool(self.is_self_contained_auth),
            "is_unresolved_auth": bool(self.is_unresolved_auth),
            "accepts_optional_auth_context": bool(self.accepts_optional_auth_context),
            "required_auth_input_types": list(self.required_auth_input_types),
            "required_var_input_types": list(self.required_var_input_types),
            "has_skip_variables_check": bool(self.has_skip_variables_check),
            "is_self_contained": bool(self.is_self_contained),
            "restricted_policy_tags": list(self.restricted_policy_tags),
            "operational_safety_violations": list(self.operational_safety_violations),
            "hardcoded_destination_hosts": list(self.hardcoded_destination_hosts),
            "uses_target_placeholder": bool(self.uses_target_placeholder),
            "unresolved_destination_scope": bool(self.unresolved_destination_scope),
            "is_global_matcher": bool(self.is_global_matcher),
            "has_malformed_raw_http": bool(self.has_malformed_raw_http),
            "http_explicit_only_ports": list(self.http_explicit_only_ports),
        }

    @classmethod
    def from_cache_dict(cls, d: Dict[str, Any]) -> "TemplateAuthVarsRequirements":
        return cls(
            template_id=str(d["template_id"]),
            relative_path=str(d["relative_path"]),
            builtin_engine_vars=list(d.get("builtin_engine_vars") or []),
            platform_provided_vars=list(d.get("platform_provided_vars") or []),
            template_defined_static_vars=list(d.get("template_defined_static_vars") or []),
            constants_and_default_vars=list(d.get("constants_and_default_vars") or []),
            payload_defined_vars=list(d.get("payload_defined_vars") or []),
            runtime_generated_vars=list(d.get("runtime_generated_vars") or []),
            extractor_generated_vars=list(d.get("extractor_generated_vars") or []),
            external_required_vars=list(d.get("external_required_vars") or []),
            optional_defaulted_vars=list(d.get("optional_defaulted_vars") or []),
            unresolved_ambiguous_vars=list(d.get("unresolved_ambiguous_vars") or []),
            auth_category=str(d.get("auth_category") or "none"),
            requires_external_auth=bool(d.get("requires_external_auth", False)),
            is_self_contained_auth=bool(d.get("is_self_contained_auth", False)),
            is_unresolved_auth=bool(d.get("is_unresolved_auth", False)),
            accepts_optional_auth_context=bool(d.get("accepts_optional_auth_context", False)),
            required_auth_input_types=list(d.get("required_auth_input_types") or []),
            required_var_input_types=list(d.get("required_var_input_types") or []),
            has_skip_variables_check=bool(d.get("has_skip_variables_check", False)),
            is_self_contained=bool(d.get("is_self_contained", False)),
            restricted_policy_tags=list(d.get("restricted_policy_tags") or []),
            operational_safety_violations=list(d.get("operational_safety_violations") or []),
            hardcoded_destination_hosts=list(d.get("hardcoded_destination_hosts") or []),
            uses_target_placeholder=bool(d.get("uses_target_placeholder", False)),
            unresolved_destination_scope=bool(d.get("unresolved_destination_scope", False)),
            is_global_matcher=bool(d.get("is_global_matcher", False)),
            has_malformed_raw_http=bool(d.get("has_malformed_raw_http", False)),
            http_explicit_only_ports=[int(p) for p in (d.get("http_explicit_only_ports") or [])],
        )


def _decode_request_views(expanded: str) -> List[str]:
    """Generate raw, percent-decoded, and Java-unicode-unescaped views for semantic static checks."""
    views = [expanded]
    try:
        unq = unquote_plus(expanded)
        if unq != expanded:
            views.append(unq)
    except Exception:
        pass
    if "\\u00" in expanded or "\\x" in expanded:
        try:
            u_dec = re.sub(
                r"\\u([0-9a-fA-F]{4})",
                lambda m: chr(int(m.group(1), 16)),
                expanded,
            )
            if u_dec != expanded:
                views.append(u_dec)
        except Exception:
            pass
    return views


def _analyze_operational_safety(
    doc: Dict[str, Any],
    tags_set: Set[str],
    raw_vars: Dict[str, Any],
    raw_consts: Dict[str, Any],
) -> List[str]:
    """
    Semantic behavioral analysis of template request definitions (Correction B).
    Distinguishes passive vulnerability indicator checks (e.g., GET version/exposure probes,
    even for Critical/RCE CVEs) from active exploitation (OS command execution, code injection,
    webshell uploads, mutating HTTP methods, state-mutating SQL, time-delay DoS, gadget execution).
    Does NOT rely on template_id rules or merely the presence/absence of an `intrusive` tag.
    """
    static_vars: Dict[str, str] = {}
    for src in (raw_consts, raw_vars):
        if isinstance(src, dict):
            for k, v in src.items():
                static_vars[str(k)] = "" if v is None else str(v)

    methods: Set[str] = set()
    non_ro_bodies: List[str] = []
    request_blobs: List[str] = []

    for vval in static_vars.values():
        if vval:
            request_blobs.extend(_decode_request_views(_expand_static_vars(vval, static_vars)))

    for sec in ("http", "requests", "headless", "tcp", "network", "javascript"):
        for entry in (doc.get(sec) or []):
            if not isinstance(entry, dict):
                continue
            m_explicit = str(entry.get("method") or "").strip().upper()
            if m_explicit:
                methods.add(m_explicit)
            body_val = entry.get("body")
            if body_val is not None and str(body_val).strip() and m_explicit not in _READONLY_HTTP_METHODS:
                non_ro_bodies.append(_expand_static_vars(str(body_val), static_vars))
            for fk in ("path", "body", "code", "init", "args", "data", "headers"):
                fv = entry.get(fk)
                if isinstance(fv, list):
                    for it in fv:
                        request_blobs.extend(_decode_request_views(_expand_static_vars(str(it), static_vars)))
                elif isinstance(fv, dict):
                    for hk, hv in fv.items():
                        request_blobs.extend(_decode_request_views(_expand_static_vars(f"{hk}: {hv}", static_vars)))
                elif fv is not None:
                    request_blobs.extend(_decode_request_views(_expand_static_vars(str(fv), static_vars)))
            pl = entry.get("payloads")
            if isinstance(pl, dict):
                for pv in pl.values():
                    items = pv if isinstance(pv, list) else [pv]
                    for it in items:
                        request_blobs.extend(_decode_request_views(_expand_static_vars(str(it), static_vars)))
            for raw_req in (entry.get("raw") or []):
                raw_exp = _expand_static_vars(str(raw_req), static_vars)
                request_blobs.extend(_decode_request_views(raw_exp))
                req_method = ""
                for ln in raw_exp.splitlines():
                    s = ln.strip()
                    if s and not s.startswith("@"):
                        req_method = s.split()[0].upper()
                        methods.add(req_method)
                        break
                if "\n\n" in raw_exp:
                    r_body = raw_exp.split("\n\n", 1)[1].strip()
                    if r_body and req_method not in _READONLY_HTTP_METHODS:
                        non_ro_bodies.append(r_body)

    joined_blob = "\n".join(request_blobs)
    violations: List[str] = []

    mut_methods = sorted(methods & MUTATING_HTTP_METHODS)
    if mut_methods:
        violations.append(f"operational_policy_mutating_http_method:{','.join(mut_methods)}")
    if _ACTIVE_CMD_CODE_EXEC_RE.search(joined_blob):
        violations.append("operational_policy_active_command_execution")
    if _STATE_MUTATING_SQL_RE.search(joined_blob):
        violations.append("operational_policy_mutating_sql_payload")
    if _has_unsafe_time_delay_payload(joined_blob):
        violations.append("operational_policy_time_delay_payload")
    if _ACTIVE_WRITE_UPLOAD_RE.search(joined_blob):
        violations.append("operational_policy_file_or_state_mutation")
    if _ACTIVE_GADGET_RE.search(joined_blob):
        violations.append("operational_policy_active_deserialization")

    # Task 3.3 refined precautionary gate (strict fail-closed on active RCE/upload/deser/priv-esc):
    # - Always block dynamic command/exploit vars (`{{cmd}}`, `{{exploit}}`, etc.).
    # - Always allow explicit `passive` / `login` / `default-login` / `auth-bypass` checks.
    # - Always allow safe mathematical/reflection SSTI detection probes (e.g. `{{7*7}}`, `#{16*8787}`)
    #   that passed every explicit command/code/upload/SQL-mutation/gadget check above.
    # - Block non-empty non-RO bodies on active-exploit tags UNLESS it is clearly a safe math/reflection
    #   or benign status/version probe (no raw exploit/exec/path-traversal/hex-payload/SOAP-action indicators).
    if not violations and (tags_set & _ACTIVE_EXPLOIT_BEHAVIOR_TAGS):
        if _ACTIVE_COMMAND_VAR_RE.search(joined_blob):
            violations.append("operational_policy_unresolved_active_safety")
        elif (methods - _READONLY_HTTP_METHODS):
            exempt_tags = {"passive", "login", "default-login", "auth-bypass"}
            if not (exempt_tags & tags_set):
                is_always_block_cat = bool(tags_set & _ACTIVE_ALWAYS_BLOCK_POST_TAGS)
                is_multipart_upload = bool(re.search(r"(?i)Content-Disposition:\s*form-data|multipart/form-data", joined_blob))
                non_trivial_bodies = [b.strip() for b in non_ro_bodies if b.strip() not in ("", "{}")]
                if non_trivial_bodies and (is_always_block_cat or is_multipart_upload):
                    violations.append("operational_policy_unresolved_active_safety")
                elif non_trivial_bodies and _SAFE_SSTI_MATH_PROBE_RE.search(joined_blob):
                    pass  # Safe mathematical/reflection SSTI probe allowed (all explicit exec checks already passed)
                elif non_trivial_bodies:
                    # Keep fail-closed for arbitrary exploit POST bodies; allow only clearly benign read-only probes
                    has_read_only_probe_hint = all(
                        bool(re.search(r"(?i)^(?:action(?:_step)?|query|verify|check|status|ping|version|info|method|op)=|^\{?\s*[\"']?(?:method|action|op|query|status|version)[\"']?\s*:", b))
                        for b in non_trivial_bodies
                    )
                    has_suspicious_payload = bool(re.search(
                        r"(?i)(?:etc/passwd|win\.ini|hex_decode|base64|soapenv|xmldecoder|workcontext|"
                        r"SAMLRequest|UNION\s+SELECT|\.\./|\b(?:cmd|command|exec|shell|system|eval|script|php|write|upload|delete|drop|remove|kill)\b)",
                        "\n".join(non_trivial_bodies),
                    ))
                    if not (has_read_only_probe_hint and not has_suspicious_payload):
                        violations.append("operational_policy_unresolved_active_safety")

    return sorted(set(violations))


def analyze_template_auth_and_vars(
    doc: Dict[str, Any],
    template_id: str,
    relative_path: str,
    protocols: Optional[Sequence[str]] = None,
    tags: Optional[Sequence[str]] = None,
    policy_details: Optional[Dict[str, Any]] = None,
) -> TemplateAuthVarsRequirements:
    """
    Analyze actual YAML structure + Nuclei v3.11.1 semantics for a single template.
    Never treats mere presence of `variables:`, `payloads:`, `Authorization:`, `Cookie:`,
    `default-login`, `auth-bypass`, `login` panel detection, or `passive` as proof of
    external input or pre-existing auth session requirements.
    """
    pd = policy_details if isinstance(policy_details, dict) else {}
    rel_norm = (relative_path or "").replace("\\", "/")
    path_parts = rel_norm.split("/")
    tags_set = {str(t).lower() for t in (tags or [])}
    protos_set = {str(p).lower() for p in (protocols or [])}

    is_self_contained = bool(doc.get("self-contained"))
    raw_vars = doc.get("variables") if isinstance(doc.get("variables"), dict) else {}
    raw_consts = doc.get("constants") if isinstance(doc.get("constants"), dict) else {}
    flow_str = str(doc.get("flow") or "")

    defined_defaults: Set[str] = set()
    self_ref_or_empty: Set[str] = set()
    static_defs: Set[str] = set()
    runtime_var_defs: Set[str] = set()

    for vk, vv in raw_vars.items():
        svk = str(vk)
        if is_self_referential_placeholder(svk, vv):
            self_ref_or_empty.add(svk)
        else:
            defined_defaults.add(svk)
            if isinstance(vv, str) and _DYNAMIC_EXPR_RE.search(vv):
                runtime_var_defs.add(svk)
            else:
                static_defs.add(svk)

    const_vars: Set[str] = set()
    const_runtime: Set[str] = set()
    for ck, cv in raw_consts.items():
        sck = str(ck)
        defined_defaults.add(sck)
        if isinstance(cv, str) and _DYNAMIC_EXPR_RE.search(cv):
            const_runtime.add(sck)
        else:
            const_vars.add(sck)

    flow_set_vars = set(_FLOW_SET_RE.findall(flow_str)) | set(_FOR_OF_RE.findall(flow_str))
    flow_read_vars = set(_TEMPLATE_ACCESS_RE.findall(flow_str))

    payload_vars: Set[str] = set()
    extractor_vars: Set[str] = set()
    matcher_only_names: Set[str] = set()
    step_vars: Set[str] = set()
    exec_tokens: Set[str] = set()
    has_func_calls = False
    auth_headers: List[str] = []
    cookie_headers: List[str] = []
    has_skip_var_check = False
    is_global_matcher = False
    has_malformed_raw_http = False
    http_explicit_ports_found: Set[int] = set()
    has_dynamic_http_port = False

    # Inspect non-self-referential variable values for nested external references (e.g. auth_code: "{{password}}")
    for vk, vv in raw_vars.items():
        svk = str(vk)
        if svk not in self_ref_or_empty and isinstance(vv, str) and "{{" in vv:
            vtoks, vuf = _extract_vars_from_text_exprs(vv)
            exec_tokens.update(vtoks)
            if vuf:
                has_func_calls = True

    proto_sections = (
        "http", "requests", "headless", "dns", "network", "tcp",
        "ssl", "websocket", "javascript", "code", "whois", "workflows",
    )
    for sec in proto_sections:
        entries = doc.get(sec)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if entry.get("skip-variables-check"):
                has_skip_var_check = True
            if isinstance(entry.get("payloads"), dict):
                payload_vars.update(str(pk) for pk in entry["payloads"].keys())
                for _pk, _pv in entry["payloads"].items():
                    _pitems = _pv if isinstance(_pv, list) else [_pv]
                    for _pit in _pitems:
                        if isinstance(_pit, str) and "{{" in _pit:
                            _ptoks, _puf = _extract_vars_from_text_exprs(_pit)
                            exec_tokens.update(_ptoks)
                            if _puf:
                                has_func_calls = True

            if sec in ("http", "requests"):
                if bool(entry.get("global-matchers")):
                    is_global_matcher = True
                for _p in (entry.get("path") or []):
                    _ps = str(_p or "").strip()
                    if not _ps:
                        continue
                    _mp = _HTTP_PORT_PATH_RE.match(_ps)
                    if _mp:
                        _pv_int = int(_mp.group(1))
                        if 1 <= _pv_int <= 65535:
                            http_explicit_ports_found.add(_pv_int)
                        else:
                            has_dynamic_http_port = True
                    else:
                        has_dynamic_http_port = True
                for _rr in (entry.get("raw") or []):
                    _rs = str(_rr or "")
                    _lines = [ln.strip() for ln in _rs.splitlines()]
                    _req_idxs = [idx for idx, ln in enumerate(_lines) if _HTTP_REQ_LINE_RE.match(ln)]
                    if len(_req_idxs) >= 2:
                        for _a, _b in zip(_req_idxs, _req_idxs[1:]):
                            if "" not in _lines[_a:_b]:
                                has_malformed_raw_http = True
                                break
                    _mr = _HTTP_AT_HOST_PORT_RE.search(_rs)
                    if _mr:
                        _pv_int = int(_mr.group(1))
                        if 1 <= _pv_int <= 65535:
                            http_explicit_ports_found.add(_pv_int)
                        else:
                            has_dynamic_http_port = True
                    else:
                        has_dynamic_http_port = True

            for ext in (entry.get("extractors") or []):
                if isinstance(ext, dict):
                    if ext.get("name"):
                        extractor_vars.add(str(ext["name"]))
                    for rx in (ext.get("regex") or []):
                        for grp in _NAMED_GROUP_RE.findall(str(rx)):
                            extractor_vars.add(grp)

            for mat in (entry.get("matchers") or []):
                if isinstance(mat, dict) and mat.get("name") and mat.get("internal"):
                    matcher_only_names.add(str(mat["name"]))

            for st in (entry.get("steps") or []):
                if isinstance(st, dict) and st.get("name"):
                    step_vars.add(str(st["name"]))

            hdrs = entry.get("headers")
            if isinstance(hdrs, dict):
                for hk, hv in hdrs.items():
                    hkl = str(hk).lower()
                    if hkl == "authorization":
                        auth_headers.append(f"{hk}: {hv}")
                    elif hkl == "cookie":
                        cookie_headers.append(f"{hk}: {hv}")

            for raw_req in (entry.get("raw") or []):
                for line in str(raw_req).splitlines():
                    low = line.lower().strip()
                    if low.startswith("authorization:"):
                        auth_headers.append(line.strip())
                    elif low.startswith("cookie:"):
                        cookie_headers.append(line.strip())

            for ek, ev in entry.items():
                if ek in ("payloads", "extractors", "matchers", "fuzzing"):
                    continue
                if sec in ("javascript", "code") and ek == "code":
                    continue
                for s in _walk_strings(ev):
                    toks, uf = _extract_vars_from_text_exprs(s)
                    exec_tokens.update(toks)
                    if uf:
                        has_func_calls = True

    step_derived = {f"{s}_message" for s in step_vars} | {f"{s}_url" for s in step_vars}
    runtime_used: Set[str] = set(runtime_var_defs) | const_runtime | step_vars | flow_set_vars
    builtin_used: Set[str] = set()
    platform_used: Set[str] = set()
    raw_unresolved: Set[str] = set()

    for tok in exec_tokens:
        if tok in PLATFORM_PROVIDED_VARIABLES:
            platform_used.add(tok)
            builtin_used.add(tok)
        elif tok in NUCLEI_RUNTIME_HELPERS_AND_KEYWORDS or _RANDSTR_RE.match(tok):
            builtin_used.add(tok)
        elif (
            _STEP_VAR_RE.match(tok)
            or tok in flow_set_vars
            or tok in step_derived
            or tok.endswith("_body")
            or tok.endswith("_status")
            or tok.endswith("_headers")
        ):
            runtime_used.add(tok)
        elif tok in defined_defaults or tok in payload_vars or tok in extractor_vars:
            pass
        else:
            raw_unresolved.add(tok)

    for sv in self_ref_or_empty:
        if sv not in extractor_vars and sv not in flow_set_vars:
            raw_unresolved.add(sv)

    for fr in flow_read_vars:
        if (
            fr in GENUINE_CREDENTIAL_VAR_NAMES
            and fr not in defined_defaults
            and fr not in extractor_vars
            and fr not in flow_set_vars
        ):
            raw_unresolved.add(fr)

    if has_func_calls and not runtime_used:
        runtime_used.add("<dsl_helper_expr>")

    external_required: Set[str] = set()
    unresolved_ambig: Set[str] = set()
    for t in raw_unresolved:
        if t in matcher_only_names and t not in self_ref_or_empty:
            # Proven in Nuclei v3.11.1: matchers[].name does NOT populate request {{var}}
            unresolved_ambig.add(t)
        elif t in _GENUINE_EXPLICIT_EXTERNAL_NAMES:
            external_required.add(t)
        else:
            unresolved_ambig.add(t)

    # Check auth headers/cookies for external vs self-contained
    all_self_vars = (
        defined_defaults | payload_vars | extractor_vars | flow_set_vars | runtime_used | NUCLEI_BUILTIN_VARIABLES
    )
    uses_ext_auth_header = False
    uses_self_or_static_auth_header = False
    for hdr in auth_headers + cookie_headers:
        htoks, _ = _extract_vars_from_text_exprs(hdr)
        if any(ht not in all_self_vars and not _RANDSTR_RE.match(ht) and not _STEP_VAR_RE.match(ht) for ht in htoks):
            uses_ext_auth_header = True
        else:
            uses_self_or_static_auth_header = True

    is_osint = "osint" in path_parts or "osint" in tags_set
    is_token_spray = "token-spray" in path_parts or "token-spray" in tags_set
    is_creds_stuffing = "credential-stuffing" in path_parts or "creds-stuffing" in tags_set
    is_default_login = "default-login" in tags_set or "default-logins" in path_parts
    is_auth_bypass = "auth-bypass" in tags_set
    is_authenticated_tag = "authenticated" in tags_set
    is_passive_tag = "passive" in tags_set
    cred_vars_used = external_required & GENUINE_CREDENTIAL_VAR_NAMES
    prev_auth = bool(pd.get("authentication_requirements"))

    if is_token_spray:
        auth_category = "none_third_party_token_spray"
    elif is_osint:
        auth_category = "none_osint_user_input"
    elif is_creds_stuffing:
        auth_category = "external_credential_stuffing"
    elif is_default_login:
        auth_category = "external_target_auth_required" if cred_vars_used else "self_contained_default_login"
    elif is_auth_bypass:
        auth_category = (
            "external_target_auth_required"
            if (cred_vars_used - {"username", "user", "email"})
            else "auth_bypass_no_creds"
        )
    elif is_authenticated_tag:
        if cred_vars_used or uses_ext_auth_header:
            auth_category = "external_target_auth_required"
        elif is_passive_tag:
            auth_category = "passive_authenticated_vuln_fingerprint"
        else:
            auth_category = "self_contained_auth_flow_or_hardcoded"
    elif cred_vars_used:
        auth_category = "external_target_auth_required"
    elif uses_ext_auth_header:
        auth_category = "unresolved_auth"
    elif uses_self_or_static_auth_header:
        auth_category = "self_contained_auth_flow_or_hardcoded"
    elif prev_auth:
        auth_category = "auth_service_or_panel_detection"
    else:
        auth_category = "none"

    requires_external_auth = auth_category in (
        "external_target_auth_required",
        "external_credential_stuffing",
    )
    is_self_contained_auth = auth_category in (
        "self_contained_default_login",
        "self_contained_auth_flow_or_hardcoded",
        "auth_bypass_no_creds",
        "passive_authenticated_vuln_fingerprint",
        "auth_service_or_panel_detection",
    )
    is_unresolved_auth = auth_category == "unresolved_auth"

    req_auth_types: List[str] = []
    if is_creds_stuffing:
        req_auth_types.append("credential_stuffing_login_pair")
    elif requires_external_auth:
        if cred_vars_used & {"userkey", "token", "api_key", "apikey", "access_key_id", "auth_token"}:
            req_auth_types.append("api_key_or_bearer_token")
        elif {"username", "password"} <= cred_vars_used or {"user", "pass"} <= cred_vars_used or "username" in cred_vars_used:
            req_auth_types.append("login_credentials_username_password")
        else:
            req_auth_types.append("session_header_or_cookie")

    req_var_types: List[str] = []
    if is_token_spray and external_required:
        req_var_types.append("third_party_token_spray_var")
    elif is_osint and external_required:
        req_var_types.append("osint_username_var")
    elif external_required & {"wordlist", "collection_wordlist"}:
        req_var_types.append("external_wordlist_var")
    elif external_required:
        req_var_types.append("target_specific_var")
    if unresolved_ambig:
        req_var_types.append("unresolved_upstream_reference")

    doc_tags = (doc.get("info") or {}).get("tags") if isinstance(doc.get("info"), dict) else None
    if isinstance(doc_tags, str):
        tags_set.update(t.strip().lower() for t in doc_tags.split(",") if t.strip())
    elif isinstance(doc_tags, list):
        tags_set.update(str(t).strip().lower() for t in doc_tags if str(t).strip())
    restricted_policy_tags = sorted(t for t in tags_set if t in OPERATIONAL_RESTRICTED_TAGS)
    operational_safety_violations = _analyze_operational_safety(
        doc=doc,
        tags_set=tags_set,
        raw_vars=raw_vars,
        raw_consts=raw_consts,
    )

    hardcoded_destination_hosts, uses_target_placeholder = _extract_destination_hosts(
        doc=doc,
        raw_vars=raw_vars,
        raw_consts=raw_consts,
    )
    unresolved_destination_scope = bool(
        is_self_contained and not uses_target_placeholder and not hardcoded_destination_hosts
    )

    http_explicit_only_ports = (
        sorted(http_explicit_ports_found)
        if http_explicit_ports_found and not has_dynamic_http_port
        else []
    )

    return TemplateAuthVarsRequirements(
        template_id=template_id,
        relative_path=rel_norm,
        builtin_engine_vars=sorted(builtin_used),
        platform_provided_vars=sorted(platform_used),
        template_defined_static_vars=sorted(static_defs),
        constants_and_default_vars=sorted(const_vars),
        payload_defined_vars=sorted(payload_vars),
        runtime_generated_vars=sorted(runtime_used),
        extractor_generated_vars=sorted(extractor_vars),
        external_required_vars=sorted(external_required),
        optional_defaulted_vars=sorted(defined_defaults),
        unresolved_ambiguous_vars=sorted(unresolved_ambig),
        auth_category=auth_category,
        requires_external_auth=requires_external_auth,
        is_self_contained_auth=is_self_contained_auth,
        is_unresolved_auth=is_unresolved_auth,
        accepts_optional_auth_context=bool({"http", "headless"} & protos_set),
        required_auth_input_types=req_auth_types,
        required_var_input_types=req_var_types,
        has_skip_variables_check=has_skip_var_check,
        is_self_contained=is_self_contained,
        restricted_policy_tags=restricted_policy_tags,
        operational_safety_violations=operational_safety_violations,
        hardcoded_destination_hosts=hardcoded_destination_hosts,
        uses_target_placeholder=uses_target_placeholder,
        unresolved_destination_scope=unresolved_destination_scope,
        is_global_matcher=is_global_matcher,
        has_malformed_raw_http=has_malformed_raw_http,
        http_explicit_only_ports=http_explicit_only_ports,
    )


def load_template_auth_vars_requirements(
    template_id: str,
    relative_path: str,
    snapshot_dir: Optional[str] = None,
    protocols: Optional[Sequence[str]] = None,
    tags: Optional[Sequence[str]] = None,
    policy_details: Optional[Dict[str, Any]] = None,
    raw_yaml_doc: Optional[Dict[str, Any]] = None,
) -> TemplateAuthVarsRequirements:
    """
    Load and analyze YAML from an immutable snapshot directory when available
    (or `raw_yaml_doc`), falling back conservatively to `policy_details` ONLY
    when snapshot files do not exist (e.g. unit-test DB rows).
    """
    if isinstance(raw_yaml_doc, dict):
        return analyze_template_auth_and_vars(
            doc=raw_yaml_doc,
            template_id=template_id,
            relative_path=relative_path,
            protocols=protocols,
            tags=tags,
            policy_details=policy_details,
        )

    if snapshot_dir:
        full_path = os.path.normpath(os.path.join(snapshot_dir, relative_path))
        snap_norm = os.path.normpath(snapshot_dir)
        if full_path.startswith(snap_norm + os.sep) and os.path.isfile(full_path):
            try:
                with open(full_path, "r", encoding="utf-8", errors="replace") as fh:
                    doc = yaml.load(fh.read(), Loader=_FastYAMLLoader)
                if isinstance(doc, dict):
                    return analyze_template_auth_and_vars(
                        doc=doc,
                        template_id=template_id,
                        relative_path=relative_path,
                        protocols=protocols,
                        tags=tags,
                        policy_details=policy_details,
                    )
            except Exception as exc:
                logger.warning("Failed parsing template %s for auth/vars: %s", relative_path, exc)

    # Conservative metadata-only fallback (synthetic/unit test fixtures without YAML on disk)
    pd = policy_details if isinstance(policy_details, dict) else {}
    exec_reqs = pd.get("execution_requirements") if isinstance(pd.get("execution_requirements"), dict) else {}
    raw_vars = [
        str(v)
        for v in (pd.get("required_variables") or exec_reqs.get("required_variables") or [])
        if str(v) and str(v) not in NUCLEI_BUILTIN_VARIABLES
    ]
    req_auth = bool(pd.get("authentication_requirements") or exec_reqs.get("authentication"))
    protos_set = {str(p).lower() for p in (protocols or [])}
    tags_set = {str(t).strip().lower() for t in (tags or []) if str(t).strip()}
    restricted_tags = sorted(t for t in tags_set if t in OPERATIONAL_RESTRICTED_TAGS)
    http_explicit_only_ports = (
        sorted(http_explicit_ports_found)
        if http_explicit_ports_found and not has_dynamic_http_port
        else []
    )

    return TemplateAuthVarsRequirements(
        template_id=template_id,
        relative_path=(relative_path or "").replace("\\", "/"),
        external_required_vars=sorted(set(raw_vars)),
        auth_category="external_target_auth_required" if req_auth else "none",
        requires_external_auth=req_auth,
        accepts_optional_auth_context=bool({"http", "headless"} & protos_set),
        required_auth_input_types=["login_credentials_username_password"] if req_auth else [],
        required_var_input_types=["target_specific_var"] if raw_vars else [],
        restricted_policy_tags=restricted_tags,
    )


# ---------------------------------------------------------------------------
# Shared Auth & Variables Readiness Evaluator
# ---------------------------------------------------------------------------

def evaluate_template_auth_and_vars(
    req: TemplateAuthVarsRequirements,
    auth_vars_context: Optional[AuthVarsContext] = None,
    legacy_auth_credentials_provided: bool = False,
    legacy_variables_provided: Optional[Dict[str, str]] = None,
    target: Optional[str] = None,
    request_owner_id: Optional[str] = None,
    authorized_scopes: Sequence[str] = (),
    allow_intrusive: bool = False,
    allow_active_exploitation: bool = False,
) -> Tuple[bool, List[str], Dict[str, Any]]:
    """
    Evaluate auth + variable readiness + operational policy/scope gates for a single template.
    Never modifies Policy v1.2.0 catalog eligibility; records precise non-secret blocking reasons.

    Returns `(ready, blocking_reasons, meta)`.
    """
    reasons: List[str] = []

    if req.is_global_matcher:
        reasons.append("incompatible_protocol_global_matchers_disabled")
    if req.has_malformed_raw_http:
        reasons.append("incompatible_protocol_malformed_raw_request")

    # Operational policy safety gate (matches NUCLEI_SAFE_FLAGS / build_standalone_nuclei_args + semantic behavior checks)
    restricted_tags = [
        t for t in req.restricted_policy_tags
        if t in OPERATIONAL_ALWAYS_RESTRICTED_TAGS or (t == OPERATIONAL_INTRUSIVE_TAG and not allow_intrusive)
    ]
    for rtag in restricted_tags:
        reasons.append(f"operational_policy_restricted_tag:{rtag}")
    if not allow_active_exploitation:
        for violation in (req.operational_safety_violations or []):
            if violation not in reasons:
                reasons.append(violation)

    # Destination host authorization scope gate (prevents third-party / out-of-scope traffic)
    effective_scopes: List[str] = [str(s).strip() for s in (authorized_scopes or []) if str(s).strip()]
    if not effective_scopes and auth_vars_context is not None and auth_vars_context.authorized_scopes:
        effective_scopes = list(auth_vars_context.authorized_scopes)
    if not effective_scopes and target:
        tgt_host = _extract_host(target)
        if tgt_host:
            effective_scopes = [tgt_host]

    if req.hardcoded_destination_hosts:
        disallowed_hosts = [
            h for h in req.hardcoded_destination_hosts
            if not effective_scopes or not _hardcoded_dest_matches_scope(h, effective_scopes)
        ]
        if disallowed_hosts:
            reasons.append(f"target_out_of_scope_hardcoded_host:{disallowed_hosts}")
    if req.unresolved_destination_scope:
        reasons.append("target_scope_unresolved")

    if auth_vars_context is not None:
        # Reject any spoofed or out-of-scope auth context cleanly
        if req.requires_external_auth:
            has_usable_auth = auth_vars_context.has_any_credentials and auth_vars_context.is_binding_valid
            if not has_usable_auth:
                reasons.append("auth_credentials_missing")
                if auth_vars_context.binding_errors and auth_vars_context.scan_mode == "independent":
                    reasons.append("auth_context_scope_or_owner_invalid")
            else:
                cred_ext_vars = [v for v in req.external_required_vars if v in GENUINE_CREDENTIAL_VAR_NAMES]
                if cred_ext_vars:
                    missing_cred_vars = [v for v in cred_ext_vars if not auth_vars_context.has_variable(v)]
                    if missing_cred_vars and not (
                        set(req.required_auth_input_types) == {"session_header_or_cookie"}
                        and auth_vars_context.has_session_headers_or_cookies
                    ):
                        reasons.append("auth_credentials_missing")
        elif req.is_unresolved_auth:
            # Explicit unresolved case — never assume ready unless all unresolved vars explicitly supplied
            if not (req.unresolved_ambiguous_vars and all(auth_vars_context.has_variable(v) for v in req.unresolved_ambiguous_vars)):
                reasons.append("auth_requirement_unresolved")

        missing_all_vars = [v for v in req.external_required_vars if not auth_vars_context.has_variable(v)]
        if missing_all_vars:
            reasons.append(f"required_variables_missing:{missing_all_vars}")

        # Ambiguous / unresolved upstream variables (e.g. skip-variables-check / broken matcher-only token)
        missing_ambig = [v for v in req.unresolved_ambiguous_vars if not auth_vars_context.has_variable(v)]
        if missing_ambig:
            reasons.append(f"unresolved_variables:{missing_ambig}")
    else:
        # Legacy path (when EnvironmentCapabilities passes booleans/dicts directly in existing callers/tests)
        provided_vars = legacy_variables_provided or {}
        if req.requires_external_auth and not legacy_auth_credentials_provided:
            reasons.append("auth_credentials_missing")
        elif req.is_unresolved_auth:
            reasons.append("auth_requirement_unresolved")

        missing_vars = [
            v for v in req.external_required_vars
            if v not in provided_vars or str(provided_vars.get(v, "")) == ""
        ]
        if missing_vars:
            reasons.append(f"required_variables_missing:{missing_vars}")

        missing_ambig = [
            v for v in req.unresolved_ambiguous_vars
            if v not in provided_vars or str(provided_vars.get(v, "")) == ""
        ]
        if missing_ambig:
            reasons.append(f"unresolved_variables:{missing_ambig}")

    # Deduplicate reasons deterministically (and apply secret redaction as defense-in-depth)
    unique_reasons: List[str] = []
    for r in reasons:
        clean_r = auth_vars_context.redact_text(r) if auth_vars_context is not None else r
        if clean_r not in unique_reasons:
            unique_reasons.append(clean_r)

    meta = {
        "auth_category": req.auth_category,
        "requires_external_auth": req.requires_external_auth,
        "is_self_contained_auth": req.is_self_contained_auth,
        "is_unresolved_auth": req.is_unresolved_auth,
        "required_auth_input_types": list(req.required_auth_input_types),
        "required_var_input_types": list(req.required_var_input_types),
        "external_required_vars": list(req.external_required_vars),
        "optional_defaulted_vars": list(req.optional_defaulted_vars),
        "unresolved_ambiguous_vars": list(req.unresolved_ambiguous_vars),
        "restricted_policy_tags": list(req.restricted_policy_tags),
        "operational_safety_violations": list(req.operational_safety_violations),
        "hardcoded_destination_hosts": list(req.hardcoded_destination_hosts),
        "unresolved_destination_scope": req.unresolved_destination_scope,
        "is_global_matcher": req.is_global_matcher,
        "has_malformed_raw_http": req.has_malformed_raw_http,
        "http_explicit_only_ports": list(req.http_explicit_only_ports),
    }
    return (len(unique_reasons) == 0), unique_reasons, meta


def _auth_vars_snap_key(snapshot_dir: Optional[str]) -> Optional[str]:
    if not snapshot_dir:
        return None
    real = os.path.realpath(snapshot_dir)
    return hashlib.sha256(real.encode("utf-8")).hexdigest()[:24]


def _auth_vars_input_sig(
    template_id: str,
    protocols: Optional[Sequence[str]],
    tags: Optional[Sequence[str]],
    policy_details: Optional[Dict[str, Any]],
) -> str:
    payload = {
        "tid": str(template_id or ""),
        "p": sorted({str(x).lower() for x in (protocols or []) if str(x).strip()}),
        "t": sorted({str(x).lower() for x in (tags or []) if str(x).strip()}),
        "pd": policy_details if isinstance(policy_details, dict) else {},
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


class AuthVarsReadinessService:
    """Shared service evaluating authentication & variable readiness across all templates."""

    def __init__(
        self,
        snapshot_dir: Optional[str] = None,
        precomputed_stat_map: Optional[Dict[str, Tuple[int, int]]] = None,
    ) -> None:
        self.snapshot_dir = snapshot_dir
        self._precomputed_stat_map: Optional[Dict[str, Tuple[int, int]]] = precomputed_stat_map
        self._cache: Dict[Tuple[Optional[str], str], TemplateAuthVarsRequirements] = {}
        self._snap_key: Optional[str] = _auth_vars_snap_key(snapshot_dir)
        self._disk_dirty: bool = False
        self._shared_bucket: Optional[Dict[str, Dict[str, Any]]] = self._load_shared_bucket()

    def _load_shared_bucket(self) -> Optional[Dict[str, Dict[str, Any]]]:
        if not self._snap_key:
            return None
        with _GLOBAL_AUTH_VARS_LOCK:
            existing = _GLOBAL_AUTH_VARS_CACHE.get(self._snap_key)
            if existing is not None:
                return existing
            cache_file = os.path.join(_READINESS_CACHE_DIR, f"auth_vars_{self._snap_key}.json")
            bucket: Dict[str, Dict[str, Any]] = {}
            if os.path.isfile(cache_file):
                try:
                    with open(cache_file, "r", encoding="utf-8") as fh:
                        loaded = json.load(fh)
                    if (
                        isinstance(loaded, dict)
                        and loaded.get("schema_version") == _AUTH_VARS_CACHE_SCHEMA_VERSION
                        and isinstance(loaded.get("entries"), dict)
                    ):
                        bucket = loaded["entries"]
                except Exception:
                    bucket = {}
            _GLOBAL_AUTH_VARS_CACHE[self._snap_key] = bucket
            return bucket

    def flush_disk_cache(self) -> None:
        """Persist newly analyzed template metadata once via atomic write outside snapshot dir."""
        if not self._snap_key or not self._disk_dirty or self._shared_bucket is None:
            return
        try:
            os.makedirs(_READINESS_CACHE_DIR, exist_ok=True)
            cache_file = os.path.join(_READINESS_CACHE_DIR, f"auth_vars_{self._snap_key}.json")
            with _GLOBAL_AUTH_VARS_LOCK:
                snapshot_copy = dict(self._shared_bucket)
            atomic_write_json(
                cache_file,
                {"schema_version": _AUTH_VARS_CACHE_SCHEMA_VERSION, "entries": snapshot_copy},
                ensure_ascii=False,
            )
            self._disk_dirty = False
        except Exception as exc:
            logger.debug("Could not persist auth_vars readiness cache: %s", type(exc).__name__)

    def inspect_template(
        self,
        template_id: str,
        relative_path: str,
        protocols: Optional[Sequence[str]] = None,
        tags: Optional[Sequence[str]] = None,
        policy_details: Optional[Dict[str, Any]] = None,
        raw_yaml_doc: Optional[Dict[str, Any]] = None,
        precomputed_stat_map: Optional[Dict[str, Tuple[int, int]]] = None,
    ) -> TemplateAuthVarsRequirements:
        rel_norm = (relative_path or "").replace("\\", "/")
        ck = (self.snapshot_dir, rel_norm)
        if raw_yaml_doc is None:
            cached = self._cache.get(ck)
            if cached is not None and cached.template_id == template_id:
                return cached

        stat_map = precomputed_stat_map if precomputed_stat_map is not None else self._precomputed_stat_map
        st_size: Optional[int] = None
        st_mtime_ns: Optional[int] = None
        is_mtime_safe = False
        sig: Optional[str] = None
        if (
            raw_yaml_doc is None
            and self.snapshot_dir
            and self._shared_bucket is not None
            and rel_norm
            and not os.path.isabs(rel_norm)
            and ".." not in rel_norm.split("/")
        ):
            full_path = os.path.normpath(os.path.join(self.snapshot_dir, relative_path))
            snap_norm = os.path.normpath(self.snapshot_dir)
            if full_path.startswith(snap_norm + os.sep):
                try:
                    if stat_map is not None and rel_norm in stat_map:
                        st_size, st_mtime_ns = stat_map[rel_norm]
                    else:
                        st = os.stat(full_path)
                        st_size = int(st.st_size)
                        st_mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000)))
                    is_mtime_safe = (time.time_ns() - st_mtime_ns) > _AUTH_VARS_CACHE_MTIME_SAFETY_NS
                    sig = _auth_vars_input_sig(template_id, protocols, tags, policy_details)
                    if is_mtime_safe:
                        ent = self._shared_bucket.get(rel_norm)
                        if (
                            isinstance(ent, dict)
                            and ent.get("size") == st_size
                            and ent.get("mtime_ns") == st_mtime_ns
                            and ent.get("sig") == sig
                            and isinstance(ent.get("data"), dict)
                        ):
                            res = TemplateAuthVarsRequirements.from_cache_dict(ent["data"])
                            self._cache[ck] = res
                            return res
                except OSError:
                    pass

        res = load_template_auth_vars_requirements(
            template_id=template_id,
            relative_path=relative_path,
            snapshot_dir=self.snapshot_dir,
            protocols=protocols,
            tags=tags,
            policy_details=policy_details,
            raw_yaml_doc=raw_yaml_doc,
        )
        if raw_yaml_doc is None:
            self._cache[ck] = res
            if (
                self._shared_bucket is not None
                and is_mtime_safe
                and st_size is not None
                and st_mtime_ns is not None
                and sig is not None
            ):
                with _GLOBAL_AUTH_VARS_LOCK:
                    self._shared_bucket[rel_norm] = {
                        "size": st_size,
                        "mtime_ns": st_mtime_ns,
                        "sig": sig,
                        "data": res.to_cache_dict(),
                    }
                self._disk_dirty = True
        return res

    def evaluate_template_readiness(
        self,
        req: TemplateAuthVarsRequirements,
        auth_vars_context: Optional[AuthVarsContext] = None,
        legacy_auth_credentials_provided: bool = False,
        legacy_variables_provided: Optional[Dict[str, str]] = None,
        target: Optional[str] = None,
        request_owner_id: Optional[str] = None,
        authorized_scopes: Sequence[str] = (),
        allow_intrusive: bool = False,
        allow_active_exploitation: bool = False,
    ) -> Tuple[bool, List[str], Dict[str, Any]]:
        return evaluate_template_auth_and_vars(
            req=req,
            auth_vars_context=auth_vars_context,
            legacy_auth_credentials_provided=legacy_auth_credentials_provided,
            legacy_variables_provided=legacy_variables_provided,
            target=target,
            request_owner_id=request_owner_id,
            authorized_scopes=authorized_scopes,
            allow_intrusive=allow_intrusive,
            allow_active_exploitation=allow_active_exploitation,
        )
