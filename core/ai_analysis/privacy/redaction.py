"""
Sensitive Data Redactor for YemScan ISAE (Phase 4 — Section 6).

Multi-layered redaction (NEVER regex-only):
1. Structured Field Inspection (sensitive key names across nested dicts/lists/tuples).
2. URL Parsing (`urllib.parse.urlsplit` + `parse_qsl` for userinfo credentials & secret query params).
3. HTTP Header Parsing (redacting Authorization/Cookie/Set-Cookie/API-key headers while preserving
   security-relevant headers like HSTS, CSP, X-Frame-Options, Server, Content-Type).
4. Secret & Credential Pattern Detection (JWTs, PEM private keys, DB connection strings,
   Bearer/Basic credentials, API keys, session IDs, passwords, PII, internal file paths).
5. Bounded Decoding (URL decoding + JSON string unescaping strictly capped at `max_decode_rounds`
   to catch common encoded secrets without DoS risk).
6. Size & Depth Limits (`max_text_bytes`, `max_depth`, `max_items`) with Fail-Closed `RedactionError`.

Guarantees:
- NEVER mutates original input objects.
- Preserves CVE, CWE, CVSS vectors/scores, OWASP IDs, ports, HTTP status codes, and tech versions.
- Produces a safe `RedactionReport` containing ZERO original secret values.
- Honest limitation: pattern/context redaction cannot guarantee detection of all unknown or
  unstructured secrets; uncertain/unredactable content fails closed or is blocked completely.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping
from typing import Any, Dict, List, Literal, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

from pydantic import Field

from core.ai_analysis.contracts.base import StrictImmutableModel
from core.ai_analysis.exceptions import RedactionError

REDACTION_POLICY_VERSION: str = "1.0.0"

# Strict resource bounds (DoS / ReDoS defense)
DEFAULT_MAX_TEXT_BYTES: int = 65_536
DEFAULT_MAX_DEPTH: int = 12
DEFAULT_MAX_ITEMS: int = 2_000
DEFAULT_MAX_DECODE_ROUNDS: int = 2

# Sensitive structured field names (case-insensitive substring / exact match)
_SENSITIVE_FIELD_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "x-api-key",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "token",
        "jwt",
        "bearer",
        "cookie",
        "cookies",
        "set-cookie",
        "session_id",
        "sessionid",
        "phpsessid",
        "jsessionid",
        "authorization",
        "proxy-authorization",
        "private_key",
        "privkey",
        "connection_string",
        "database_url",
        "db_url",
        "dsn",
        "ssn",
        "credit_card",
        "card_number",
    }
)

# Sensitive HTTP headers (exact lowercase)
_SENSITIVE_HTTP_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-refresh-token",
        "x-session-id",
        "x-csrf-token",
        "x-xsrf-token",
        "api-key",
        "apikey",
    }
)

# Sensitive URL query parameter keys (exact lowercase or keyword)
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "auth",
        "authorization",
        "password",
        "passwd",
        "pwd",
        "secret",
        "session",
        "session_id",
        "sid",
        "jwt",
        "signature",
        "sig",
        "credential",
        "email",
    }
)

# Ordered detection rules: (category, reason_code, regex, placeholder)
_TEXT_SECRET_RULES: Tuple[Tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "private_key",
        "PEM_PRIVATE_KEY_REDACTED",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{0,8192}?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "private_key",
        "PEM_PRIVATE_KEY_HEADER_REDACTED",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "db_connection_string",
        "DB_CONNECTION_STRING_REDACTED",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?(?:\+\w+)?|mysql(?:\+\w+)?|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|amqp)://[^\s'\"<>]+"
        ),
        "[REDACTED_DB_CONNECTION_STRING]",
    ),
    (
        "jwt",
        "JWT_REDACTED",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "authorization_header",
        "AUTH_HEADER_REDACTED",
        re.compile(r"(?im)^((?:proxy-)?authorization\s*:\s*)(?:bearer|basic|digest|token)\s+[^\r\n]+"),
        r"\1[REDACTED_AUTH_CREDENTIAL]",
    ),
    (
        "authorization_header",
        "BEARER_OR_BASIC_TOKEN_REDACTED",
        re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
        "[REDACTED_AUTH_CREDENTIAL]",
    ),
    (
        "cookie",
        "COOKIE_HEADER_REDACTED",
        re.compile(r"(?im)^((?:set-)?cookie\s*:\s*)[^\r\n]+"),
        r"\1[REDACTED_COOKIE]",
    ),
    (
        "cookie",
        "INLINE_COOKIE_REDACTED",
        re.compile(
            r"(?i)(\b(?:set-)?cookie\s*:\s*)[^\r\n;]+(?:;\s*(?:HttpOnly|Secure|SameSite=\w+|Path=[^\s;]+|Domain=[^\s;]+|Max-Age=\d+|Expires=[^;]+))*"
        ),
        r"\1[REDACTED_COOKIE]",
    ),
    (
        "api_key",
        "VENDOR_API_KEY_REDACTED",
        re.compile(
            r"\b(?:AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{16,})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "credential",
        "INLINE_SECRET_ASSIGNMENT_REDACTED",
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|session[_-]?id|phpsessid|jsessionid|secret[_-]?key|private[_-]?key)\b\s*[:=]\s*['\"]?)(?!\[REDACTED_|\[BLOCKED_)([^'\"\s,;&}\]]{3,})(['\"]?)"
        ),
        r"\1[REDACTED_SECRET]\3",
    ),
    (
        "pii",
        "PII_EMAIL_REDACTED",
        re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "pii",
        "PII_SSN_REDACTED",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_PII]",
    ),
    (
        "internal_file_path",
        "INTERNAL_FILE_PATH_REDACTED",
        re.compile(
            r"(?:[A-Za-z]:\\(?:Users|Windows|Program Files|inetpub|var|opt|srv)\\[^\s'\"<>]+|/(?:home|root|etc|var|srv|opt|app/scans)/[^\s'\"<>]+|internal://[^\s'\"<>]+)"
        ),
        "[REDACTED_INTERNAL_PATH]",
    ),
)

_URL_IN_TEXT_RE = re.compile(
    r"https?://(?:(?:\[(?:REDACTED|BLOCKED)_[A-Z0-9_]+\])|(?:\[[0-9A-Fa-f:]+\])|[^\s'\"<>\]\)\\])+",
    re.IGNORECASE,
)
_JSON_ESCAPED_HINT_RE = re.compile(r"\\u[0-9a-fA-F]{4}|\\\"")


class RedactionAuditEntry(StrictImmutableModel):
    """Safe audit entry describing a redaction operation — NEVER includes original secret values."""

    field_path: str = Field(..., min_length=1, max_length=256)
    data_category: str = Field(..., min_length=1, max_length=64)
    action: Literal["redacted", "blocked_completely", "failed"]
    reason_code: str = Field(..., min_length=2, max_length=128)
    count: int = Field(..., ge=1)


class RedactionReport(StrictImmutableModel):
    """Audit report emitted by `SensitiveDataRedactor` — guaranteed free of raw secrets."""

    redaction_policy_version: str = REDACTION_POLICY_VERSION
    total_redactions: int = Field(default=0, ge=0)
    blocked_field_paths: Tuple[str, ...] = ()
    failed_field_paths: Tuple[str, ...] = ()
    entries: Tuple[RedactionAuditEntry, ...] = ()


class RedactionResult(StrictImmutableModel):
    """Immutable result wrapping redacted text and its safe `RedactionReport`."""

    redacted_text: str
    was_modified: bool
    blocked_completely: bool
    report: RedactionReport


class SensitiveDataRedactor:
    """
    Context-aware, resource-bounded Sensitive Data Redactor.
    Never mutates original inputs; preserves CVE/CWE/CVSS/tech/security headers.
    """

    def __init__(
        self,
        *,
        max_text_bytes: int = DEFAULT_MAX_TEXT_BYTES,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_items: int = DEFAULT_MAX_ITEMS,
        max_decode_rounds: int = DEFAULT_MAX_DECODE_ROUNDS,
        policy_version: str = REDACTION_POLICY_VERSION,
    ) -> None:
        if max_text_bytes <= 0 or max_depth <= 0 or max_items <= 0 or max_decode_rounds < 0 or max_decode_rounds > 3:
            raise RedactionError("Invalid redactor resource limits.")
        self._max_text_bytes = max_text_bytes
        self._max_depth = max_depth
        self._max_items = max_items
        self._max_decode_rounds = max_decode_rounds
        self._policy_version = policy_version

    @property
    def policy_version(self) -> str:
        return self._policy_version

    def _record(
        self,
        entries: List[RedactionAuditEntry],
        *,
        field_path: str,
        category: str,
        action: Literal["redacted", "blocked_completely", "failed"],
        reason_code: str,
        count: int = 1,
    ) -> None:
        entries.append(
            RedactionAuditEntry(
                field_path=field_path,
                data_category=category,
                action=action,
                reason_code=reason_code,
                count=count,
            )
        )

    def _redact_url_value(
        self,
        url: str,
        *,
        field_path: str,
        entries: List[RedactionAuditEntry],
    ) -> str:
        """Parses URL structure to scrub embedded credentials (`user:pass@`) and secret query params."""
        try:
            parsed = urlsplit(url)
        except ValueError:
            self._record(
                entries,
                field_path=field_path,
                category="url",
                action="blocked_completely",
                reason_code="MALFORMED_URL_BLOCKED",
            )
            return "[REDACTED_MALFORMED_URL]"

        netloc = parsed.netloc
        changed = False

        # 1. Userinfo credentials inside URL (e.g. https://admin:pass@host)
        if "@" in netloc:
            _, host_part = netloc.rsplit("@", 1)
            netloc = f"[REDACTED_CREDENTIAL]@{host_part}"
            changed = True
            self._record(
                entries,
                field_path=field_path,
                category="url_credential",
                action="redacted",
                reason_code="URL_USERINFO_CREDENTIAL_REDACTED",
            )

        # 2. Sensitive query parameters (handles URL-encoded keys/values)
        query = parsed.query
        if query:
            pairs = parse_qsl(query, keep_blank_values=True)
            new_pairs: List[Tuple[str, str]] = []
            redacted_q = 0
            for k, v in pairs:
                k_norm = unquote(k).strip().lower()
                v_decoded = self._bounded_url_unquote(v)
                if (
                    k_norm in _SENSITIVE_QUERY_KEYS
                    or any(sk in k_norm for sk in ("token", "secret", "password", "passwd", "apikey", "api_key", "session", "auth"))
                    or self._contains_secret_pattern(v_decoded)
                ):
                    new_pairs.append((k, "[REDACTED_PARAM]"))
                    redacted_q += 1
                    changed = True
                else:
                    new_pairs.append((k, v))
            if redacted_q:
                query = urlencode(new_pairs, safe="[]_")
                self._record(
                    entries,
                    field_path=field_path,
                    category="url_query_param",
                    action="redacted",
                    reason_code="URL_SENSITIVE_QUERY_PARAM_REDACTED",
                    count=redacted_q,
                )

        if not changed:
            return url
        return urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))

    def _bounded_url_unquote(self, text: str) -> str:
        current = text
        for _ in range(self._max_decode_rounds):
            decoded = unquote(current)
            if decoded == current:
                break
            current = decoded
        return current

    def _bounded_json_unescape(self, text: str) -> Optional[str]:
        if not _JSON_ESCAPED_HINT_RE.search(text):
            return None
        candidate = text
        for _ in range(self._max_decode_rounds):
            try:
                unescaped = json.loads(f'"{candidate}"') if not (candidate.startswith('"') and candidate.endswith('"')) else json.loads(candidate)
            except (json.JSONDecodeError, ValueError):
                break
            if not isinstance(unescaped, str) or unescaped == candidate:
                break
            candidate = unescaped
        return candidate if candidate != text else None

    def _contains_secret_pattern(self, text: str) -> bool:
        return any(pattern.search(text) for _, _, pattern, _ in _TEXT_SECRET_RULES)

    def _redact_http_header_lines(
        self,
        text: str,
        *,
        field_path: str,
        entries: List[RedactionAuditEntry],
    ) -> str:
        lines = text.splitlines(keepends=True)
        out_lines: List[str] = []
        redacted_headers = 0
        for line in lines:
            if ":" in line:
                name, rest = line.split(":", 1)
                if name.strip().lower() in _SENSITIVE_HTTP_HEADERS:
                    ending = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                    out_lines.append(f"{name}: [REDACTED_HEADER]{ending}")
                    redacted_headers += 1
                    continue
            out_lines.append(line)
        if redacted_headers:
            self._record(
                entries,
                field_path=field_path,
                category="http_header",
                action="redacted",
                reason_code="SENSITIVE_HTTP_HEADER_REDACTED",
                count=redacted_headers,
            )
        return "".join(out_lines)

    def redact_url(self, url: str, *, field_path: str = "url") -> RedactionResult:
        """Redacts credentials/secrets inside a standalone URL while preserving target structure."""
        if not isinstance(url, str):
            raise RedactionError(f"Expected string URL at {field_path}.")
        if len(url.encode("utf-8")) > self._max_text_bytes:
            raise RedactionError(f"URL at {field_path} exceeds max_text_bytes ({self._max_text_bytes}).")
        entries: List[RedactionAuditEntry] = []
        redacted = self._redact_url_value(url, field_path=field_path, entries=entries)
        # Also apply text rules in case a secret is embedded in the URL path itself
        redacted, blocked = self._apply_text_rules(redacted, field_path=field_path, entries=entries)
        return self._build_result(original=url, redacted=redacted, blocked=blocked, entries=entries)

    def redact_headers(
        self,
        headers: Mapping[str, str],
        *,
        field_path: str = "headers",
    ) -> Tuple[Dict[str, str], RedactionReport]:
        """Redacts sensitive HTTP headers while preserving security-relevant headers (HSTS, CSP, Server, etc.)."""
        if not isinstance(headers, Mapping):
            raise RedactionError(f"Expected mapping for HTTP headers at {field_path}.")
        if len(headers) > self._max_items:
            raise RedactionError(f"Header count at {field_path} exceeds max_items ({self._max_items}).")
        entries: List[RedactionAuditEntry] = []
        clean: Dict[str, str] = {}
        for k, v in headers.items():
            k_str = str(k)
            if k_str.strip().lower() in _SENSITIVE_HTTP_HEADERS:
                clean[k_str] = "[REDACTED_HEADER]"
                self._record(
                    entries,
                    field_path=f"{field_path}.{k_str}",
                    category="http_header",
                    action="redacted",
                    reason_code="SENSITIVE_HTTP_HEADER_REDACTED",
                )
            else:
                res = self.redact_text(str(v), field_path=f"{field_path}.{k_str}")
                clean[k_str] = res.redacted_text
                entries.extend(res.report.entries)
        return clean, self._build_report(entries)

    def _apply_text_rules(
        self,
        text: str,
        *,
        field_path: str,
        entries: List[RedactionAuditEntry],
    ) -> Tuple[str, bool]:
        # 1. URL parsing pass for embedded URLs
        current = _URL_IN_TEXT_RE.sub(
            lambda m: self._redact_url_value(m.group(0), field_path=field_path, entries=entries),
            text,
        )
        # 2. HTTP header parsing pass
        current = self._redact_http_header_lines(current, field_path=field_path, entries=entries)

        # 3. Direct secret/PII/internal-path pattern pass
        for category, reason_code, pattern, replacement in _TEXT_SECRET_RULES:
            new_text, count = pattern.subn(replacement, current)
            if count > 0:
                current = new_text
                self._record(
                    entries,
                    field_path=field_path,
                    category=category,
                    action="redacted",
                    reason_code=reason_code,
                    count=count,
                )

        # 4. Bounded URL-decoded & JSON-unescaped hidden-secret check (Fail-Closed block if secret hides in encoding!)
        url_decoded = self._bounded_url_unquote(current)
        if url_decoded != current and self._contains_secret_pattern(url_decoded):
            self._record(
                entries,
                field_path=field_path,
                category="encoded_secret",
                action="blocked_completely",
                reason_code="URL_ENCODED_SECRET_BLOCKED",
            )
            return "[BLOCKED_ENCODED_SENSITIVE_CONTENT]", True

        json_unescaped = self._bounded_json_unescape(current)
        if json_unescaped is not None and self._contains_secret_pattern(json_unescaped):
            self._record(
                entries,
                field_path=field_path,
                category="encoded_secret",
                action="blocked_completely",
                reason_code="JSON_ESCAPED_SECRET_BLOCKED",
            )
            return "[BLOCKED_ENCODED_SENSITIVE_CONTENT]", True

        return current, False

    def redact_text(self, text: str, *, field_path: str = "text") -> RedactionResult:
        """Redacts secrets, credentials, cookies, PII, and internal paths from text without mutating inputs."""
        if not isinstance(text, str):
            raise RedactionError(f"Expected string text at {field_path}, got {type(text).__name__}.")
        if len(text.encode("utf-8")) > self._max_text_bytes:
            raise RedactionError(
                f"Text at {field_path} exceeds max_text_bytes ({self._max_text_bytes}); fail-closed."
            )
        entries: List[RedactionAuditEntry] = []
        redacted, blocked = self._apply_text_rules(text, field_path=field_path, entries=entries)
        return self._build_result(original=text, redacted=redacted, blocked=blocked, entries=entries)

    def redact_structured(
        self,
        data: Any,
        *,
        field_path: str = "root",
    ) -> Tuple[Any, RedactionReport]:
        """
        Recursively redacts nested dicts/lists/tuples using structured field inspection
        + URL/header/pattern redaction under strict depth and item bounds. Never mutates input.
        """
        entries: List[RedactionAuditEntry] = []
        item_counter = [0]

        def _walk(node: Any, path: str, depth: int) -> Any:
            if depth > self._max_depth:
                raise RedactionError(f"Structured data at {path} exceeds max_depth ({self._max_depth}); fail-closed.")
            item_counter[0] += 1
            if item_counter[0] > self._max_items:
                raise RedactionError(f"Structured data exceeds max_items ({self._max_items}); fail-closed.")

            if isinstance(node, Mapping):
                out: Dict[str, Any] = {}
                for k, v in node.items():
                    k_str = str(k)
                    child_path = f"{path}.{k_str}"
                    k_norm = k_str.strip().lower()
                    if (
                        k_norm in _SENSITIVE_FIELD_KEYS
                        or any(sk in k_norm for sk in ("password", "passwd", "secret", "api_key", "apikey", "private_key", "cookie", "session_id", "access_token", "refresh_token"))
                    ):
                        out[k_str] = "[REDACTED_FIELD]"
                        self._record(
                            entries,
                            field_path=child_path,
                            category="sensitive_field",
                            action="redacted",
                            reason_code="STRUCTURED_SECRET_FIELD_REDACTED",
                        )
                    else:
                        out[k_str] = _walk(v, child_path, depth + 1)
                return out

            if isinstance(node, list):
                return [_walk(item, f"{path}[{idx}]", depth + 1) for idx, item in enumerate(node)]
            if isinstance(node, tuple):
                return tuple(_walk(item, f"{path}[{idx}]", depth + 1) for idx, item in enumerate(node))
            if isinstance(node, str):
                res = self.redact_text(node, field_path=path)
                entries.extend(res.report.entries)
                return res.redacted_text
            return copy.deepcopy(node)

        cleaned = _walk(data, field_path, 0)
        return cleaned, self._build_report(entries)

    def _build_report(self, entries: List[RedactionAuditEntry]) -> RedactionReport:
        blocked = tuple(sorted({e.field_path for e in entries if e.action == "blocked_completely"}))
        failed = tuple(sorted({e.field_path for e in entries if e.action == "failed"}))
        total = sum(e.count for e in entries)
        return RedactionReport(
            redaction_policy_version=self._policy_version,
            total_redactions=total,
            blocked_field_paths=blocked,
            failed_field_paths=failed,
            entries=tuple(entries),
        )

    def _build_result(
        self,
        *,
        original: str,
        redacted: str,
        blocked: bool,
        entries: List[RedactionAuditEntry],
    ) -> RedactionResult:
        return RedactionResult(
            redacted_text=redacted,
            was_modified=(redacted != original),
            blocked_completely=blocked,
            report=self._build_report(entries),
        )

    def contains_residual_secret(self, text: str) -> Tuple[bool, Tuple[str, ...]]:
        """
        Independent verification check used by Final Privacy Policy Gate to detect residual
        secrets, credentials, cookies, PII, internal paths, or encoded secrets in outbound text.
        """
        if not isinstance(text, str):
            return True, ("NON_STRING_CONTENT_UNINSPECTABLE",)
        if len(text.encode("utf-8")) > self._max_text_bytes:
            return True, ("CONTENT_EXCEEDS_MAX_INSPECTION_SIZE",)

        reasons: List[str] = []
        # Check embedded URLs
        for m in _URL_IN_TEXT_RE.finditer(text):
            url_str = m.group(0)
            parsed = urlsplit(url_str)
            if "@" in parsed.netloc and "[REDACTED_CREDENTIAL]@" not in parsed.netloc:
                reasons.append("RESIDUAL_URL_USERINFO_CREDENTIAL")
            for k, v in parse_qsl(parsed.query, keep_blank_values=True):
                k_norm = unquote(k).strip().lower()
                if (
                    k_norm in _SENSITIVE_QUERY_KEYS
                    and not (v.startswith("[REDACTED_") and v.endswith("]"))
                    and v != ""
                ):
                    reasons.append("RESIDUAL_URL_SENSITIVE_QUERY_PARAM")

        # Check HTTP headers
        for line in text.splitlines():
            if ":" in line:
                name, val = line.split(":", 1)
                if name.strip().lower() in _SENSITIVE_HTTP_HEADERS:
                    v_clean = val.strip()
                    if v_clean and not v_clean.startswith("[REDACTED_"):
                        reasons.append("RESIDUAL_SENSITIVE_HTTP_HEADER")

        # Check patterns directly
        for _, reason_code, pattern, _ in _TEXT_SECRET_RULES:
            for m in pattern.finditer(text):
                matched = m.group(0)
                if "[REDACTED_" in matched or "[BLOCKED_" in matched:
                    continue
                reasons.append(f"RESIDUAL_{reason_code}")

        # Bounded decoded check
        decoded = self._bounded_url_unquote(text)
        if decoded != text and self._contains_secret_pattern(decoded):
            reasons.append("RESIDUAL_URL_ENCODED_SECRET")

        json_unesc = self._bounded_json_unescape(text)
        if json_unesc is not None and self._contains_secret_pattern(json_unesc):
            reasons.append("RESIDUAL_JSON_ESCAPED_SECRET")

        unique_reasons = tuple(sorted(set(reasons)))
        return bool(unique_reasons), unique_reasons
