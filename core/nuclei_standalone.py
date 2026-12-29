"""
Standalone Independent Nuclei Execution Engine for YemenScan.

Provides:
1. Catalog-driven independent execution (`run_catalog_nuclei_scan`) strictly bound to
   a frozen PostgreSQL repository version, verified ready templates, SHA-256 snapshot
   integrity verification, isolated Docker execution, honest 7-state lifecycle tracking,
   and full provenance/classification enrichment.
2. Backward-compatible legacy `run_standalone_nuclei` helper preserved for regression tests.
"""

from __future__ import annotations

import contextvars
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from core.fs_utils import atomic_write_json
from core.nuclei_shared import (
    BASE_DIR,
    NUCLEI_DOCKER_IMAGE,
    NUCLEI_RUNTIME_TEMPLATES_DIR,
    NUCLEI_TEMPLATES_OFFICIAL_DIR,
    normalize_matched_url,
    normalize_target_origin,
    parse_nuclei_json_output,
)
from core.runner import ScanCancelledException, is_scan_cancelled, run_docker_tool
from core.session import get_session_dir, update_status


# Nuclei v3 CLI `-pt` uses `tcp` rather than the catalog's canonical `network` label.
_PROTOCOL_CLI_MAP: Dict[str, str] = {
    "network": "tcp",
}
_SAFE_PROTOCOL_SET = {"http", "dns", "ssl", "tcp", "websocket", "whois", "headless"}
_ALLOWED_LEGACY_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical", "unknown", "all", "*"})
_SAFE_LEGACY_CATEGORY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SAFE_LEGACY_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_MAX_LEGACY_TAGS = 30

_LEGACY_SCAN_ID_CTX: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "yemenscan_legacy_nuclei_scan_id", default=None
)
_LEGACY_RAISE_ON_ERROR_CTX: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "yemenscan_legacy_nuclei_raise_on_error", default=False
)


class StandaloneNucleiExecutionError(RuntimeError):
    """Raised when standalone Nuclei Docker execution fails in task mode."""


def sanitize_legacy_nuclei_options(
    severity: Optional[str] = None,
    category: Optional[str] = None,
    tags: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Strictly validates and normalizes legacy `/api/tools/nuclei` options (`severity`,
    `category`, `tags`) against tight allowlists to prevent CLI argument injection,
    shell metacharacter injection, and template directory path traversal (`../`).
    """
    clean_sev: Optional[str] = None
    if severity is not None:
        raw_sev = str(severity).strip(" ")
        if raw_sev:
            if any(ch.isspace() or ch in "\\;|$`<>&" or ord(ch) < 32 or ord(ch) == 127 for ch in raw_sev):
                raise ValueError("قيمة مستوى الخطورة (severity) تحتوي على محارف غير مسموحة أمنياً.")
            tokens = [tok.strip().lower() for tok in raw_sev.replace("،", ",").split(",") if tok.strip()]
            if not tokens:
                raise ValueError("قيمة مستوى الخطورة (severity) غير صالحة.")
            invalid_sevs = [t for t in tokens if t not in _ALLOWED_LEGACY_SEVERITIES]
            if invalid_sevs:
                raise ValueError(
                    f"مستوى خطورة غير مسموح في Nuclei: {', '.join(invalid_sevs)}. "
                    "القيم المسموحة: info, low, medium, high, critical, unknown, all."
                )
            if "all" in tokens or "*" in tokens:
                clean_sev = "info,low,medium,high,critical"
            else:
                clean_sev = ",".join(dict.fromkeys(tokens))

    clean_cat: Optional[str] = None
    if category is not None:
        raw_cat = str(category).strip(" ")
        if raw_cat and raw_cat.lower() not in ("all", "*", "none"):
            cat_low = raw_cat.lower()
            if (
                "/" in cat_low
                or "\\" in cat_low
                or ".." in cat_low
                or cat_low.startswith("-")
                or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cat_low)
                or not _SAFE_LEGACY_CATEGORY_RE.match(cat_low)
            ):
                raise ValueError(
                    f"فئة القوالب (category) '{raw_cat}' غير صالحة أمنياً؛ يُسمح فقط بأسماء فئات أبجدية رقمية (a-z, 0-9, _, -)."
                )
            clean_cat = cat_low

    clean_tags: Optional[str] = None
    if tags is not None:
        raw_tags = str(tags).strip(" ")
        if raw_tags:
            if any(ch in "\\;|$`<>&/" or ord(ch) < 32 or ord(ch) == 127 for ch in raw_tags):
                raise ValueError("وسوم القوالب (tags) تحتوي على محارف غير مسموحة أمنياً.")
            raw_list = [t.strip().lower() for t in raw_tags.replace("،", ",").split(",") if t.strip()]
            if len(raw_list) > _MAX_LEGACY_TAGS:
                raise ValueError(f"تجاوز عدد الوسوم الحد الأقصى المسموح به ({_MAX_LEGACY_TAGS}).")
            deduped_tags: List[str] = []
            seen_tags: Set[str] = set()
            for tg in raw_list:
                if (
                    ".." in tg
                    or tg.startswith("-")
                    or any(ch.isspace() for ch in tg)
                    or not _SAFE_LEGACY_TAG_RE.match(tg)
                ):
                    raise ValueError(f"الوسم '{tg}' غير صالح أمنياً في فحص Nuclei.")
                if tg not in seen_tags:
                    seen_tags.add(tg)
                    deduped_tags.append(tg)
            if deduped_tags:
                clean_tags = ",".join(deduped_tags)

    return clean_sev, clean_cat, clean_tags


def verify_and_stage_template_bundle(
    source_dir: str,
    bundle_dir: str,
    template_specs: Dict[str, Dict[str, Any]],
) -> List[str]:
    """
    Verifies every selected template file on disk against its authoritative
    PostgreSQL SHA-256 content_hash and stages only verified templates (plus
    referenced helpers/ and .nuclei-ignore) into bundle_dir.
    Fails closed on path traversal, missing files, or checksum mismatch.
    """
    if not source_dir or not os.path.isdir(source_dir):
        raise FileNotFoundError(f"مسار مستودع القوالب غير موجود على الخادم: {source_dir}")

    os.makedirs(bundle_dir, exist_ok=True)
    abs_source_root = os.path.abspath(source_dir)
    abs_bundle_root = os.path.abspath(bundle_dir)
    needs_helpers = False
    verified_ids: List[str] = []

    for tid, spec in template_specs.items():
        raw_rel = str(spec.get("relative_path") or "").strip().replace("\\", "/").lstrip("/")
        expected_hash = str(spec.get("content_hash") or "").strip().lower()
        if (
            not raw_rel
            or ".." in raw_rel.split("/")
            or raw_rel.startswith("/")
            or len(expected_hash) != 64
        ):
            raise ValueError(f"بيانات المسار أو بصمة التحقق للقالب '{tid}' غير صالحة.")

        src_file = os.path.abspath(os.path.join(abs_source_root, raw_rel))
        if not src_file.startswith(abs_source_root + os.sep) or not os.path.isfile(src_file):
            raise FileNotFoundError(f"ملف القالب المعتمد '{raw_rel}' غير موجود في اللقطة المجمّدة.")

        hasher = hashlib.sha256()
        content_bytes: bytes
        with open(src_file, "rb") as fh:
            content_bytes = fh.read()
            hasher.update(content_bytes)
        actual_hash = hasher.hexdigest().lower()
        if actual_hash != expected_hash:
            raise ValueError(
                f"فشل التحقق من سلامة القالب '{tid}' ({raw_rel}): عدم تطابق بصمة SHA-256."
            )

        if b"helpers/" in content_bytes:
            needs_helpers = True

        dst_file = os.path.abspath(os.path.join(abs_bundle_root, raw_rel))
        if not dst_file.startswith(abs_bundle_root + os.sep):
            raise ValueError(f"وجهة نسخ غير صالحة للقالب '{tid}'.")
        os.makedirs(os.path.dirname(dst_file), exist_ok=True)
        shutil.copy2(src_file, dst_file)
        verified_ids.append(tid)

    # Copy helper templates only if referenced by verified templates
    helpers_src = os.path.join(abs_source_root, "helpers")
    if needs_helpers and os.path.isdir(helpers_src):
        helpers_dst = os.path.join(abs_bundle_root, "helpers")
        if os.path.abspath(helpers_src) != os.path.abspath(helpers_dst):
            shutil.copytree(helpers_src, helpers_dst, dirs_exist_ok=True)

    # Preserve official .nuclei-ignore exclusions if present
    ignore_src = os.path.join(abs_source_root, ".nuclei-ignore")
    if os.path.isfile(ignore_src):
        ignore_dst = os.path.join(abs_bundle_root, ".nuclei-ignore")
        if os.path.abspath(ignore_src) != os.path.abspath(ignore_dst):
            shutil.copy2(ignore_src, ignore_dst)

    return verified_ids


def _extract_host_for_dns(clean_target: str) -> str:
    """Extracts canonical hostname/IP from a validated Nuclei target (supports URL, domain, IPv4, IPv6)."""
    t = str(clean_target or "").strip()
    if not t:
        return ""
    if "://" in t:
        return (urlparse(t).hostname or "").strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(t)
        return t.lower()
    except ValueError:
        pass
    return (urlparse(f"http://{t}").hostname or "").strip().lower().rstrip(".")


def _is_ipv6_target(clean_target: str) -> bool:
    host = _extract_host_for_dns(clean_target)
    if not host:
        return False
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address)
    except ValueError:
        return False


def _check_target_dns_resolvable(host: str, timeout: float = 4.0) -> Tuple[bool, Optional[str]]:
    """
    Bounded-time DNS resolution probe so NXDOMAIN / unreachable hosts are honestly
    reported as `dns_unresolved` instead of looking like a clean 0-finding scan.
    """
    if not host:
        return False, "empty_host"
    try:
        ipaddress.ip_address(host)
        return True, None
    except ValueError:
        pass

    result: Dict[str, Any] = {"ok": False, "err": None, "done": False}

    def _resolve() -> None:
        try:
            socket.getaddrinfo(host, None)
            result["ok"] = True
        except Exception as exc:
            result["err"] = str(exc)
        finally:
            result["done"] = True

    t = threading.Thread(target=_resolve, daemon=True)
    t.start()
    t.join(timeout=max(0.5, float(timeout)))
    if not result["done"]:
        return False, "dns_timeout"
    return bool(result["ok"]), result["err"]


def _derive_nuclei_category(relative_path: Optional[str], protocols: Optional[Sequence[str]] = None) -> str:
    """Derives an accurate human-readable category from the official template repository path."""
    rel = str(relative_path or "").strip().replace("\\", "/").lstrip("/").lower()
    parts = [p for p in rel.split("/") if p]
    category_map = {
        "cves": "CVEs",
        "vulnerabilities": "Vulnerabilities",
        "misconfiguration": "Misconfiguration",
        "exposures": "Exposures",
        "exposed-panels": "Exposed Panels",
        "technologies": "Technology Detection",
        "default-logins": "Default Logins",
        "takeovers": "Subdomain Takeover",
        "fuzzing": "Fuzzing",
        "cnvd": "CNVD",
        "iot": "IoT",
        "dns": "DNS Security",
        "ssl": "SSL/TLS",
        "network": "Network",
        "headless": "Headless / DOM",
        "dast": "DAST",
        "javascript": "JavaScript",
    }
    if len(parts) >= 2 and parts[0] == "http" and parts[1] in category_map:
        return category_map[parts[1]]
    if parts and parts[0] in category_map:
        return category_map[parts[0]]
    proto_set = {str(p).strip().lower() for p in (protocols or []) if str(p).strip()}
    if "dns" in proto_set and "http" not in proto_set:
        return "DNS Security"
    if "ssl" in proto_set and "http" not in proto_set:
        return "SSL/TLS"
    if "network" in proto_set and "http" not in proto_set:
        return "Network"
    if "headless" in proto_set:
        return "Headless / DOM"
    return "Vulnerability"


def _compute_severity_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for f in findings:
        sev = str(f.get("severity") or "unknown").strip().lower()
        if sev == "informational":
            sev = "info"
        if sev not in counts:
            sev = "unknown"
        counts[sev] += 1
    return counts


def build_catalog_nuclei_args(
    targets_path: str,
    bundle_dir: str,
    output_path: str,
    protocols: Optional[List[str]] = None,
    rate_limit: int = 150,
    concurrency: int = 25,
    interactsh_enabled: bool = False,
    ip_version: str = "4",
    isolated_lab_network: bool = False,
    egress_proxy_url: Optional[str] = None,
    resolvers_path: Optional[str] = None,
) -> List[str]:
    """
    Constructs strict CLI arguments for catalog-selected Nuclei execution inside Docker.
    Notice: Does NOT filter out selected info/low templates or force -pt http only;
    executes the exact verified bundle using dynamic approved protocols.
    Restricts local/private network access (`-lna`) by default for public targets,
    omitting it ONLY when inside an externally verified isolated lab network (`isolated_lab_network=True`).
    """
    bounded_rl = max(1, min(300, int(rate_limit or 150)))
    bounded_c = max(1, min(50, int(concurrency or 25)))
    clean_iv = str(ip_version or "4").strip()
    if clean_iv not in ("4", "6", "4,6"):
        clean_iv = "4"
    # IAM.5.5 / IAM.6.5: Enforce admin-managed platform Nuclei ceilings
    try:
        from core.platform_settings import apply_nuclei_platform_ceilings
        bounded_rl, bounded_c = apply_nuclei_platform_ceilings(bounded_rl, bounded_c)
    except Exception:
        pass

    clean_protos = sorted({
        _PROTOCOL_CLI_MAP.get(str(p).strip().lower(), str(p).strip().lower())
        for p in (protocols or [])
        if _PROTOCOL_CLI_MAP.get(str(p).strip().lower(), str(p).strip().lower()) in _SAFE_PROTOCOL_SET
    })

    args: List[str] = [
        "-l", targets_path,
        "-t", bundle_dir,
        "-jsonl",
        "-o", output_path,
        "-stats",
        "-sj",
        "-si", "1",
        "-dut",
    ]
    if not isolated_lab_network and not egress_proxy_url:
        args.append("-lna")
    args.extend([
        "-iv", clean_iv,
        "-rl", str(bounded_rl),
        "-c", str(bounded_c),
        "-bs", str(bounded_c),
        "-timeout", "10" if isolated_lab_network else "6",
        "-retries", "1",
        "-duc",
        "-nc",
        "-silent",
    ])
    if clean_protos:
        args.extend(["-pt", ",".join(clean_protos)])
    if not interactsh_enabled:
        args.append("-ni")
    if egress_proxy_url:
        args.extend(["-p", str(egress_proxy_url), "-pi"])
    if resolvers_path:
        args.extend(["-r", str(resolvers_path)])

    return args


def _parse_nuclei_stats_from_output(output_text: str) -> Dict[str, Optional[int]]:
    """
    Extracts execution counters emitted by Nuclei `-stats -sj` when available.
    Returns counts or None if stats lines were not emitted.
    """
    parsed_stats: Dict[str, Optional[int]] = {
        "templates": None,
        "requests": None,
        "total": None,
        "matched": None,
        "errors": None,
    }
    if not output_text:
        return parsed_stats

    for raw_line in str(output_text).splitlines():
        line = raw_line.strip()
        if not line.startswith("{") or not line.endswith("}"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        for key in ("templates", "requests", "total", "matched", "errors"):
            val = obj.get(key)
            if val is not None:
                try:
                    parsed_stats[key] = int(val)
                except (TypeError, ValueError):
                    pass
    return parsed_stats


def _build_nuclei_target_inputs(
    clean_target: str,
    protocols: Optional[Sequence[str]] = None,
) -> Tuple[List[str], Set[str]]:
    """
    Prepares canonical target strings and accepted host origins for provenance checking.
    - Case-insensitive scheme handling (HTTPS:// -> https://)
    - Full IPv6 bracketing ([2606:...])
    - Avoids 3x duplicate HTTP requests on bare domains when only web protocols are selected
    """
    t = clean_target.strip()
    t_low = t.lower()
    targets: List[str] = []
    valid_origins: Set[str] = set()
    proto_set = {str(p).strip().lower() for p in (protocols or []) if str(p).strip()}
    needs_bare_host = (not proto_set) or bool(proto_set - {"http", "headless"})

    if t_low.startswith("http://") or t_low.startswith("https://"):
        scheme_part, rest_part = t.split("://", 1)
        norm_t = f"{scheme_part.lower()}://{rest_part}"
        norm = normalize_target_origin(norm_t)
        parsed = urlparse(norm_t)
        host = (parsed.hostname or "").lower().rstrip(".")
        fmt_host = f"[{host}]" if ":" in host else host
        if norm:
            targets.append(norm_t)
            valid_origins.add(norm)
        if fmt_host:
            valid_origins.update({
                f"https://{fmt_host}",
                f"http://{fmt_host}",
                f"http://{fmt_host}:443",
                f"http://{fmt_host}:80",
            })
            if parsed.port:
                valid_origins.add(f"http://{fmt_host}:{parsed.port}")
                valid_origins.add(f"https://{fmt_host}:{parsed.port}")
    else:
        host = ""
        port_val: Optional[int] = None
        try:
            ipaddress.ip_address(t)
            host = t.lower()
        except ValueError:
            parsed_bare = urlparse(f"http://{t}")
            host = (parsed_bare.hostname or "").strip().lower().rstrip(".")
            try:
                port_val = parsed_bare.port
            except ValueError:
                port_val = None

        if host:
            fmt_host = f"[{host}]" if ":" in host else host
            if port_val:
                https_origin = f"https://{fmt_host}" if port_val == 443 else f"https://{fmt_host}:{port_val}"
                http_origin = f"http://{fmt_host}" if port_val == 80 else f"http://{fmt_host}:{port_val}"
                bare_entry = f"{fmt_host}:{port_val}"
            else:
                https_origin = f"https://{fmt_host}"
                http_origin = f"http://{fmt_host}"
                bare_entry = host

            targets = [https_origin, http_origin]
            if needs_bare_host:
                targets.append(bare_entry)

            valid_origins.update({
                f"https://{fmt_host}",
                f"http://{fmt_host}",
                https_origin,
                http_origin,
                f"http://{fmt_host}:443",
                f"http://{fmt_host}:80",
            })
            if port_val:
                valid_origins.add(f"http://{fmt_host}:{port_val}")
                valid_origins.add(f"https://{fmt_host}:{port_val}")

    return targets, valid_origins


def _read_raw_jsonl_records(raw_file: str) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """Indexes raw Nuclei JSONL lines by exact and normalized (template_id, url, matcher_name)."""
    raw_map: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    if not os.path.isfile(raw_file):
        return raw_map
    with open(raw_file, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
                if not isinstance(rec, dict):
                    continue
                tid = str(rec.get("template-id") or rec.get("template_id") or "").strip()
                mat = str(rec.get("matched-at") or rec.get("matched_at") or rec.get("host") or "").strip()
                mname = str(rec.get("matcher-name") or rec.get("matcher_name") or "").strip()
                if tid and mat:
                    raw_map[(tid, mat, mname)] = rec
                    norm_mat = normalize_matched_url(mat)
                    if norm_mat:
                        raw_map.setdefault((tid, norm_mat, mname), rec)
            except Exception:
                continue
    return raw_map


def _deduplicate_bare_domain_scheme_findings(
    findings: List[Dict[str, Any]],
    clean_target: str,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    When a user scans a bare domain/IP (without explicit http:// or https://), Nuclei receives
    both https://<host> and http://<host>. If the exact same (template_id, host, path+query,
    matcher_name) triggers on both default-port HTTPS (443) and HTTP (80) — e.g. via 301 redirect
    or identical missing headers — collapse the redundant HTTP copy while preferring HTTPS and
    strictly preserving any finding unique to HTTP or non-standard ports.
    """
    if not findings or "://" in str(clean_target or ""):
        return findings, 0

    def _scheme_key(item: Dict[str, Any]) -> Tuple[Optional[Tuple[str, str, str, str]], str]:
        tid = str(item.get("template_id") or item.get("id") or "").strip()
        mat = str(item.get("matched_at") or item.get("url") or item.get("affected_url") or "").strip()
        mname = str(item.get("matcher_name") or "").strip().lower()
        if not tid or not mat or "://" not in mat:
            return None, ""
        try:
            p = urlparse(mat)
            scheme = (p.scheme or "").lower()
            host = (p.hostname or "").lower().rstrip(".")
            port = p.port
        except Exception:
            return None, ""
        if not host:
            return None, ""
        is_default_web_port = (
            (scheme == "https" and port in (None, 443))
            or (scheme == "http" and port in (None, 80))
        )
        if not is_default_web_port:
            return None, scheme
        path_q = (p.path or "").rstrip("/") + (f"?{p.query}" if p.query else "")
        return (tid, host, path_q, mname), scheme

    # Identify all keys that have a confirmed HTTPS match
    https_keys: Set[Tuple[str, str, str, str]] = set()
    for f in findings:
        key, scheme = _scheme_key(f)
        if key is not None and scheme == "https":
            https_keys.add(key)

    deduped: List[Dict[str, Any]] = []
    seen_collapsed: Set[Tuple[str, str, str, str]] = set()
    removed = 0
    for f in findings:
        key, scheme = _scheme_key(f)
        if key is None:
            deduped.append(f)
            continue
        if scheme == "http" and key in https_keys:
            removed += 1
            continue
        if key in seen_collapsed:
            removed += 1
            continue
        seen_collapsed.add(key)
        deduped.append(f)

    return deduped, removed


def _enrich_catalog_findings(
    findings: List[Dict[str, Any]],
    raw_map: Dict[Tuple[str, str, str], Dict[str, Any]],
    db_rows_by_tid: Dict[str, Any],
    repo_ver_id: str,
    upstream_version: str,
    policy_version: str,
    scan_id: str,
    owner_id: Optional[int],
    upstream_commit: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Enriches parsed Nuclei findings with catalog provenance, accurate repository category,
    split CVE/CWE lists, canonical relative template_path, validated scanner_cvss_* metadata
    (strictly separated from Reference CVSS), and safe evidence.
    """
    from core.cvss_validator import validate_scanner_published_cvss

    enriched: List[Dict[str, Any]] = []
    for item in findings:
        f = dict(item)
        tid = str(f.get("template_id") or f.get("id") or "").strip()
        mat = str(f.get("matched_at") or f.get("url") or "").strip()
        mname = str(f.get("matcher_name") or "").strip()

        raw_rec = raw_map.get((tid, mat, mname)) or raw_map.get((tid, normalize_matched_url(mat), mname)) or {}
        info = raw_rec.get("info") if isinstance(raw_rec.get("info"), dict) else {}
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        db_row = db_rows_by_tid.get(tid)
        db_meta = db_row.template_metadata if (db_row and isinstance(db_row.template_metadata, dict)) else {}

        # References (strictly from template info/catalog, never fabricated)
        raw_refs = info.get("reference") or info.get("references")
        if isinstance(raw_refs, list):
            refs = [str(r).strip() for r in raw_refs if str(r).strip()]
        elif isinstance(raw_refs, str) and raw_refs.strip():
            refs = [r.strip() for r in raw_refs.splitlines() if r.strip()]
        elif db_meta:
            db_refs = db_meta.get("references") or []
            refs = [str(r).strip() for r in db_refs if str(r).strip()] if isinstance(db_refs, list) else []
        else:
            refs = []

        # Preserve full CVE / CWE lists (handling comma-separated strings cleanly) without inventing IDs
        cve_ids: List[str] = []
        raw_cves = classification.get("cve-id") or classification.get("cve_id")
        if isinstance(raw_cves, list):
            cve_ids = [str(c).strip().upper() for c in raw_cves if str(c).strip()]
        elif isinstance(raw_cves, str) and raw_cves.strip():
            cve_ids = [c.strip().upper() for c in raw_cves.replace("،", ",").split(",") if c.strip()]
        elif db_row and db_row.cve_ids:
            cve_ids = [str(c).strip().upper() for c in db_row.cve_ids if str(c).strip()]
        if not cve_ids and f.get("cve_id"):
            cve_ids = [str(f["cve_id"]).strip().upper()]
        cve_ids = list(dict.fromkeys(cve_ids))

        cwe_ids: List[str] = []
        raw_cwes = classification.get("cwe-id") or classification.get("cwe_id")
        if isinstance(raw_cwes, list):
            cwe_ids = [str(c).strip().upper() for c in raw_cwes if str(c).strip()]
        elif isinstance(raw_cwes, str) and raw_cwes.strip():
            cwe_ids = [c.strip().upper() for c in raw_cwes.replace("،", ",").split(",") if c.strip()]
        elif db_row and db_row.cwe_ids:
            cwe_ids = [str(c).strip().upper() for c in db_row.cwe_ids if str(c).strip()]
        if not cwe_ids and f.get("cwe_id"):
            cwe_ids = [str(f["cwe_id"]).strip().upper()]
        cwe_ids = list(dict.fromkeys(cwe_ids))

        # Backfill scanner-published CVSS metadata from catalog DB row ONLY if missing from JSONL
        # (NEVER promoted into authoritative Reference `cvss_score`)
        if f.get("scanner_cvss_score") is None and db_meta.get("cvss_score") is not None:
            rechecked = validate_scanner_published_cvss(
                db_meta.get("cvss_score"),
                db_meta.get("cvss_vector"),
                template_id=tid,
                template_path=db_row.relative_path if db_row else f.get("template_path"),
                template_source="official-nuclei-templates",
                template_version=upstream_version,
                templates_commit=upstream_commit,
                template_signed=True,
                scanner_severity=f.get("severity"),
                source="nuclei",
            )
            f["scanner_cvss_score"] = rechecked["scanner_cvss_score"]
            f["scanner_cvss_vector"] = rechecked["scanner_cvss_vector"]
            f["scanner_cvss_version"] = rechecked["scanner_cvss_version"]
            f["scanner_cvss_source"] = rechecked["scanner_cvss_source"]
            f["scanner_cvss_reference_url"] = rechecked["scanner_cvss_reference_url"]
            f["scanner_cvss_trusted"] = rechecked["scanner_cvss_trusted"]
            f["scanner_cvss_display_eligible"] = rechecked["scanner_cvss_display_eligible"]
            f["scanner_cvss_validation_status"] = rechecked["scanner_cvss_validation_status"]

        # Supporting evidence (safe fields; never emit arbitrary credentials)
        extracted = f.get("extracted_results")
        curl_cmd = f.get("curl_command")
        evidence_parts: List[str] = []
        if mname:
            evidence_parts.append(f"matcher={mname}")
        if extracted:
            evidence_parts.append(f"extracted={extracted}")
        if curl_cmd:
            evidence_parts.append(str(curl_cmd))
        elif mat:
            evidence_parts.append(f"matched_at={mat}")
        evidence_str = " | ".join(evidence_parts)[:2000]

        canonical_rel_path = db_row.relative_path if db_row and db_row.relative_path else f.get("template_path")
        derived_category = _derive_nuclei_category(
            canonical_rel_path,
            protocols=(db_row.protocols if db_row else None),
        )

        f["category"] = derived_category
        if canonical_rel_path:
            f["template_path"] = canonical_rel_path
        f["cve_ids"] = cve_ids
        f["cwe_ids"] = cwe_ids
        f["cve_id"] = cve_ids[0] if cve_ids else f.get("cve_id")
        f["cwe_id"] = cwe_ids[0] if cwe_ids else f.get("cwe_id")
        f["references"] = refs
        f["reference"] = refs
        f["affected_url"] = mat
        f["evidence"] = evidence_str
        f["detection_status"] = "confirmed" if (extracted or mname or curl_cmd) else "scanner_match"
        f["scan_id"] = scan_id
        f["owner_id"] = owner_id
        f["repository_version_id"] = repo_ver_id
        f["upstream_version"] = upstream_version
        f["template_version"] = upstream_version
        f["templates_version"] = upstream_version
        if upstream_commit:
            f["templates_commit"] = upstream_commit
        f["policy_version"] = policy_version
        enriched.append(f)

    return enriched


def _persist_lifecycle_to_status(scan_id: str, lifecycle: Dict[str, int], log_message: Optional[str] = None) -> None:
    """Safely updates status.json template_lifecycle counters alongside standard session status."""
    status_file = os.path.join(get_session_dir(scan_id), "status.json")
    try:
        if os.path.isfile(status_file):
            with open(status_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            data["template_lifecycle"] = dict(lifecycle)
            if isinstance(data.get("stats"), dict):
                data["stats"]["executed_templates"] = lifecycle.get("executed", 0)
                data["stats"]["failed_templates"] = lifecycle.get("failed", 0)
                data["stats"]["with_findings_templates"] = lifecycle.get("with_findings", 0)
            atomic_write_json(
                status_file,
                data,
                indent=2,
                ensure_ascii=False,
                prefix=".status.",
                suffix=".tmp",
            )
    except Exception:
        pass
    if log_message:
        update_status(scan_id, log_message=log_message)


def run_catalog_nuclei_scan(
    session_dir: str,
    scan_id: str,
    db: Optional[Any] = None,
    run_docker_tool_fn: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Executes a verified, catalog-bound independent Nuclei scan:
    - Loads frozen selection manifest (`nuclei_frozen_selection.json`).
    - Re-validates repository version (`active` only), target security, policy eligibility,
      target compatibility, scope authorization, and server capabilities right before execution.
    - Verifies SHA-256 checksums of every template file before launching Docker.
    - Tracks all 7 template lifecycle states accurately without false-success claims.
    """
    from core.standalone_nuclei_service import resolve_server_environment_capabilities
    from core.target_validator import TargetValidationError, evaluate_target_policy, validate_standalone_target
    from core.template_selection_service import ScanMode, TemplateSelectionService
    from database import SessionLocal
    from models.template_catalog import NucleiTemplate

    manifest_path = os.path.join(session_dir, "nuclei_frozen_selection.json")
    if not os.path.isfile(manifest_path):
        err = "ملف تجميد الاختيارات (nuclei_frozen_selection.json) غير موجود؛ يُمنع التراجع للتنفيذ العشوائي."
        return {
            "tool": "nuclei",
            "status": "failed",
            "scan_id": scan_id,
            "error_message": err,
            "total_findings": 0,
            "findings": [],
            "template_lifecycle": {
                "selected": 0, "compatible": 0, "ready": 0,
                "dispatched": 0, "executed": 0, "failed": 0, "with_findings": 0,
            },
        }

    with open(manifest_path, "r", encoding="utf-8") as mf:
        manifest = json.load(mf)

    repo_ver_id = str(manifest.get("repository_version_id") or "")
    raw_target = str(manifest.get("target") or "")
    owner_id = manifest.get("owner_id")
    frozen_selected_ids = list(manifest.get("frozen_selected_ids") or [])
    frozen_ready_ids = list(manifest.get("frozen_ready_ids") or [])
    rate_limit = int(manifest.get("rate_limit") or 150)
    concurrency = int(manifest.get("concurrency") or 25)
    lifecycle = dict(manifest.get("template_lifecycle") or {
        "selected": len(frozen_selected_ids),
        "compatible": len(frozen_ready_ids),
        "ready": len(frozen_ready_ids),
        "dispatched": 0,
        "executed": 0,
        "failed": 0,
        "with_findings": 0,
    })

    started_at = time.monotonic()

    def _fail_result(msg: str, ready_cnt: int = 0) -> Dict[str, Any]:
        dur = round(time.monotonic() - started_at, 2)
        lifecycle["dispatched"] = lifecycle.get("dispatched", 0)
        lifecycle["executed"] = 0
        lifecycle["failed"] = max(ready_cnt, lifecycle.get("dispatched", 0))
        _persist_lifecycle_to_status(scan_id, lifecycle, log_message=f"❌ {msg}")
        return {
            "tool": "nuclei",
            "status": "failed",
            "diagnosis_status": "failed",
            "dns_unresolved": False,
            "execution_duration_seconds": dur,
            "summary": msg,
            "severity_counts": _compute_severity_counts([]),
            "scan_id": scan_id,
            "target": raw_target,
            "repository_version_id": repo_ver_id,
            "upstream_version": manifest.get("upstream_version"),
            "policy_version": manifest.get("policy_version"),
            "error_message": msg,
            "total_findings": 0,
            "findings": [],
            "template_lifecycle": lifecycle,
        }

    def _stopped_result(target_val: str, findings_list: Optional[List[Dict[str, Any]]] = None, raw_cnts: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
        dur = round(time.monotonic() - started_at, 2)
        f_list = findings_list or []
        with_f = len({str(item.get("template_id")) for item in f_list if item.get("template_id")})
        lifecycle["executed"] = min(lifecycle.get("dispatched", 0), max(with_f, lifecycle.get("executed", 0)))
        lifecycle["failed"] = max(0, lifecycle.get("dispatched", 0) - lifecycle["executed"])
        lifecycle["with_findings"] = with_f
        _persist_lifecycle_to_status(scan_id, lifecycle, log_message="🛑 تم إيقاف الفحص بواسطة المستخدم.")
        return {
            "tool": "nuclei",
            "status": "stopped",
            "diagnosis_status": "stopped",
            "dns_unresolved": False,
            "execution_duration_seconds": dur,
            "summary": f"تم إيقاف فحص Nuclei للهدف {target_val} بواسطة المستخدم (نتائج محفوظة: {len(f_list)}).",
            "severity_counts": _compute_severity_counts(f_list),
            "scan_id": scan_id,
            "target": target_val,
            "repository_version_id": repo_ver_id,
            "upstream_version": manifest.get("upstream_version"),
            "policy_version": manifest.get("policy_version"),
            "template_lifecycle": lifecycle,
            "raw_counts": raw_cnts or {"raw_count": 0, "valid_count": 0, "invalid_count": 0, "duplicate_count": 0, "out_of_scope_count": 0},
            "total_findings": len(f_list),
            "findings": f_list,
            "error_message": "تم إيقاف الفحص بواسطة المستخدم.",
        }

    if is_scan_cancelled(scan_id):
        return _stopped_result(raw_target)

    owns_db = db is None
    if db is None:
        db = SessionLocal()

    try:
        # 1. Re-validate target safety in worker (defense-in-depth)
        try:
            clean_target = validate_standalone_target("nuclei", raw_target)
            pol_decision = evaluate_target_policy(raw_target, check_dns=False, verify_lab_network=True)
        except TargetValidationError as ve:
            return _fail_result(f"فشل التحقق الأمني للهدف: {ve}", len(frozen_ready_ids))

        if is_scan_cancelled(scan_id):
            return _stopped_result(clean_target)

        is_lab_mode = pol_decision.authorization.authorization_mode == "local_lab"
        lab_egress_network: Optional[str] = None
        ext_egress_handle = None
        ext_egress_result = None
        if is_lab_mode:
            from core.nuclei_execution_engine import EgressControllerSpec, EgressIsolationVerifier
            lab_egress_net = (os.getenv("YEMENSCAN_LAB_EGRESS_NETWORK") or "").strip()
            ctrl_id = (os.getenv("YEMENSCAN_EGRESS_CONTROLLER_ID") or "").strip()
            ctrl_ep = (os.getenv("YEMENSCAN_EGRESS_CONTROL_ENDPOINT") or "").strip()
            if not (lab_egress_net and ctrl_id and ctrl_ep):
                return _fail_result(
                    "فشل العزل الشبكي للمختبر: لم يتم تكوين وحدة التحكم بالخروج الشبكي المعزولة (YEMENSCAN_LAB_EGRESS_NETWORK).",
                    len(frozen_ready_ids),
                )
            eg_spec = EgressControllerSpec(
                network_name=lab_egress_net,
                proxy_endpoint=ctrl_ep,
                enforced_protocols=("http", "dns", "javascript", "ssl", "network", "headless"),
                controller_id=ctrl_id,
            )
            eg_res = EgressIsolationVerifier().verify_posture(
                scan_job_id=scan_id,
                all_loopback_contract=False,
                allow_loopback_for_tests=False,
                require_egress_isolation=True,
                isolated_egress_network=lab_egress_net,
                egress_controller=eg_spec,
                contract_protocols=["http"],
                authorized_scopes=pol_decision.authorization.authorized_scopes,
                is_real_docker_backend=True,
            )
            if not eg_res.verified:
                return _fail_result(
                    f"فشل التحقق الحي من العزل الشبكي للمختبر ({eg_res.reason}).",
                    len(frozen_ready_ids),
                )
            lab_egress_network = eg_res.network_mode
        elif run_docker_tool_fn is None:
            from core.external_egress_controller import (
                start_external_egress_controller,
                stop_external_egress_controller,
            )
            from core.nuclei_execution_engine import EgressIsolationVerifier
            try:
                ext_egress_handle = start_external_egress_controller(
                    scan_id,
                    pol_decision.authorization.authorized_scopes,
                )
                ext_egress_result = EgressIsolationVerifier().verify_posture(
                    scan_job_id=scan_id,
                    all_loopback_contract=False,
                    allow_loopback_for_tests=False,
                    require_egress_isolation=True,
                    isolated_egress_network=ext_egress_handle.spec.network_name,
                    egress_controller=ext_egress_handle.spec,
                    contract_protocols=["http"],
                    authorized_scopes=pol_decision.authorization.authorized_scopes,
                    is_real_docker_backend=True,
                )
                if not ext_egress_result.verified:
                    stop_external_egress_controller(ext_egress_handle)
                    return _fail_result(
                        f"فشل التحقق الحي من العزل الشبكي الخارجي ({ext_egress_result.reason}).",
                        len(frozen_ready_ids),
                    )
            except Exception as eg_exc:
                stop_external_egress_controller(ext_egress_handle)
                return _fail_result(
                    f"فشل تشغيل وحدة التحكم بالخروج الشبكي الخارجي ({eg_exc}).",
                    len(frozen_ready_ids),
                )

        # 2. Re-validate repository version state (never execute staging)
        svc = TemplateSelectionService(session=db)
        v_info = svc.get_version_info(repo_ver_id)
        if not v_info or v_info.status != "active" or not v_info.is_usable_for_scan:
            st_lbl = v_info.status if v_info else "missing"
            return _fail_result(
                f"إصدار مستودع القوالب '{repo_ver_id}' غير معتمد للتنفيذ الفعلي (الحالة: {st_lbl}).",
                len(frozen_ready_ids),
            )

        # 3. Re-validate policy eligibility & server execution readiness before run
        val = svc.validate_selection(repo_ver_id, frozen_selected_ids, ScanMode.INDEPENDENT)
        if not val.eligible_ids:
            return _fail_result("لا توجد قوالب مؤهلة بعد إعادة التحقق في العامل.", len(frozen_ready_ids))

        caps = resolve_server_environment_capabilities()
        eval_res = svc.evaluate_target_and_readiness(
            repository_version_id=repo_ver_id,
            template_ids=val.eligible_ids,
            target=clean_target,
            scan_mode=ScanMode.INDEPENDENT,
            environment_caps=caps,
        )
        frozen_set = set(frozen_ready_ids)
        verified_ready_ids = [
            item.template_id
            for item in eval_res.templates
            if item.overall_ready and item.template_id in frozen_set
        ]
        lifecycle["selected"] = len(val.eligible_ids)
        lifecycle["compatible"] = max(0, eval_res.total_evaluated - eval_res.incompatible_target_count)
        lifecycle["ready"] = len(verified_ready_ids)

        if not verified_ready_ids:
            return _fail_result("لم تعد أي من القوالب المختارة متوافقة أو جاهزة عند إعادة التقييم.", len(frozen_ready_ids))

        # 4. Load authoritative DB hashes & protocols (chunked for large selections up to 5000)
        db_rows = []
        for idx in range(0, len(verified_ready_ids), 500):
            chunk = verified_ready_ids[idx : idx + 500]
            db_rows.extend(
                db.query(NucleiTemplate)
                .filter(
                    NucleiTemplate.repository_version_id == repo_ver_id,
                    NucleiTemplate.template_id.in_(chunk),
                )
                .all()
            )
        db_rows_by_tid = {r.template_id: r for r in db_rows}
        template_specs: Dict[str, Dict[str, Any]] = {}
        proto_set: Set[str] = set()
        for tid in verified_ready_ids:
            row = db_rows_by_tid.get(tid)
            if not row:
                return _fail_result(f"القالب '{tid}' مفقود من الكتالوج المركزي.", len(verified_ready_ids))
            template_specs[tid] = {
                "relative_path": row.relative_path,
                "content_hash": row.content_hash,
            }
            for p in (row.protocols or []):
                proto_set.add(str(p).strip().lower())

        # Resolve physical template source (repository_path or session_dir/nuclei_bundle)
        staged_session_bundle = os.path.join(session_dir, "nuclei_bundle")
        resolved_repo_path = ""
        if v_info.repository_path:
            cand_repo = (
                v_info.repository_path
                if os.path.isabs(v_info.repository_path)
                else os.path.join(BASE_DIR, v_info.repository_path)
            )
            if os.path.isdir(cand_repo):
                resolved_repo_path = cand_repo
            elif os.path.isdir(v_info.repository_path):
                resolved_repo_path = v_info.repository_path
        source_dir = (
            resolved_repo_path
            if resolved_repo_path
            else (staged_session_bundle if os.path.isdir(staged_session_bundle) else "")
        )
        if not source_dir:
            return _fail_result(
                "تعذر الوصول إلى ملفات لقطة القوالب المجمّدة أو حزمة الجلسة في العامل (تحقق من ربط /app/storage).",
                len(verified_ready_ids),
            )

        # 5. Prepare isolated work directory inside session_dir (DooD safe)
        if is_scan_cancelled(scan_id):
            return _stopped_result(clean_target)

        temp_dir = tempfile.mkdtemp(prefix=".tmp_nuc_exec_", dir=session_dir)
        runner_fn = run_docker_tool_fn or run_docker_tool
        exec_bundle_dir = os.path.join(temp_dir, "nuclei_bundle")

        try:
            verified_ids = verify_and_stage_template_bundle(source_dir, exec_bundle_dir, template_specs)
            if is_scan_cancelled(scan_id):
                return _stopped_result(clean_target)
            targets_list, valid_origins = _build_nuclei_target_inputs(
                clean_target,
                protocols=sorted(proto_set),
            )
            if not targets_list:
                return _fail_result("تعذر تجهيز قائمة الأهداف الصالحة للتنفيذ.", len(verified_ids))

            tf_path = os.path.join(temp_dir, "nuclei_targets.txt")
            with open(tf_path, "w", encoding="utf-8") as tf:
                for tgt in targets_list:
                    tf.write(f"{tgt}\n")

            ip_ver = "6" if _is_ipv6_target(clean_target) else "4"
            egress_proxy_url = None
            resolvers_container_path = None
            if ext_egress_result is not None and ext_egress_result.verified:
                if proto_set & {"network", "ssl", "javascript", "websocket", "whois"}:
                    egress_proxy_url = ext_egress_result.socks5_proxy_endpoint or ext_egress_result.http_proxy_endpoint
                else:
                    egress_proxy_url = ext_egress_result.http_proxy_endpoint or ext_egress_result.socks5_proxy_endpoint
                if "dns" in proto_set and ext_egress_result.dns_resolver_endpoint:
                    res_local = os.path.join(temp_dir, "resolvers.txt")
                    with open(res_local, "w", encoding="utf-8", newline="\n") as rf:
                        rf.write(f"{ext_egress_result.dns_resolver_endpoint}\n")
                    resolvers_container_path = "/data/resolvers.txt"
            args = build_catalog_nuclei_args(
                targets_path="/data/nuclei_targets.txt",
                bundle_dir="/data/nuclei_bundle",
                output_path="/data/nuclei_raw.jsonl",
                protocols=sorted(proto_set),
                rate_limit=rate_limit,
                concurrency=concurrency,
                interactsh_enabled=caps.interactsh_available,
                ip_version=ip_ver,
                isolated_lab_network=bool(is_lab_mode and lab_egress_network),
                egress_proxy_url=egress_proxy_url,
                resolvers_path=resolvers_container_path,
            )

            lifecycle["dispatched"] = len(verified_ids)
            _persist_lifecycle_to_status(
                scan_id,
                lifecycle,
                log_message=f"🚀 إرسال {len(verified_ids)} قالب متحقق منه ببصمة SHA-256 إلى محرك Nuclei.",
            )

            cancelled = False
            success = False
            proc_output = ""
            try:
                run_kwargs: Dict[str, Any] = {
                    "image": NUCLEI_DOCKER_IMAGE,
                    "args": args,
                    "volume_dir": temp_dir,
                    "timeout": 600,
                    "scan_id": scan_id,
                }
                if is_lab_mode and lab_egress_network:
                    run_kwargs["network_mode"] = lab_egress_network
                elif ext_egress_result is not None and ext_egress_result.verified:
                    run_kwargs["network_mode"] = ext_egress_result.network_mode
                if run_docker_tool_fn is None:
                    run_kwargs["enforce_timeout"] = True
                    run_kwargs["total_budget_seconds"] = 600.0
                    run_kwargs["retries"] = 0
                    run_kwargs["combine_stderr_on_success"] = True
                success, proc_output = runner_fn(**run_kwargs)
            except ScanCancelledException as ce:
                cancelled = True
                proc_output = str(ce)

            # Copy raw JSONL output safely into session_dir for auditability & partial recovery
            raw_exec_file = os.path.join(temp_dir, "nuclei_raw.jsonl")
            persisted_raw_file = os.path.join(session_dir, "nuclei_raw.jsonl")
            if os.path.isfile(raw_exec_file):
                shutil.copy2(raw_exec_file, persisted_raw_file)

            raw_target_file = persisted_raw_file if os.path.isfile(persisted_raw_file) else raw_exec_file
            raw_map = _read_raw_jsonl_records(raw_target_file)

            # For network/tcp/ssl templates, Nuclei may match non-80/443 ports on the exact target host
            # (e.g. target:21, target:22). Allow those exact-host origins without weakening host provenance.
            if proto_set & {"network", "tcp", "ssl"}:
                target_host = (
                    (urlparse(clean_target).hostname or "").lower().rstrip(".")
                    if "://" in clean_target
                    else clean_target.split("/")[0].split(":")[0].strip().lower().rstrip(".")
                )
                if target_host:
                    for raw_rec in raw_map.values():
                        rec_type = str(raw_rec.get("type") or "").strip().lower()
                        if rec_type not in ("tcp", "network", "ssl"):
                            continue
                        rec_mat = str(raw_rec.get("matched-at") or raw_rec.get("matched_at") or raw_rec.get("host") or "").strip()
                        rec_origin = normalize_target_origin(rec_mat)
                        if rec_origin:
                            rec_host = (urlparse(rec_origin).hostname or "").lower().rstrip(".")
                            if rec_host == target_host:
                                valid_origins.add(rec_origin)

            parsed_findings, raw_counts = parse_nuclei_json_output(
                raw_target_file,
                valid_target_origins=valid_origins,
            )
            parsed_findings, scheme_dups = _deduplicate_bare_domain_scheme_findings(parsed_findings, clean_target)
            if scheme_dups > 0:
                raw_counts["scheme_duplicate_count"] = scheme_dups
            enriched_findings = _enrich_catalog_findings(
                findings=parsed_findings,
                raw_map=raw_map,
                db_rows_by_tid=db_rows_by_tid,
                repo_ver_id=repo_ver_id,
                upstream_version=v_info.upstream_version,
                policy_version=v_info.policy_version or manifest.get("policy_version") or "unknown",
                scan_id=scan_id,
                owner_id=owner_id,
                upstream_commit=v_info.upstream_commit,
            )

            with_findings_cnt = len({str(item.get("template_id")) for item in enriched_findings if item.get("template_id")})
            stats = _parse_nuclei_stats_from_output(proc_output)
            dispatched_cnt = len(verified_ids)
            sev_counts = _compute_severity_counts(enriched_findings)
            duration_sec = round(time.monotonic() - started_at, 2)

            if cancelled or is_scan_cancelled(scan_id):
                exec_cnt = stats["templates"] if stats["templates"] is not None else with_findings_cnt
                exec_cnt = min(dispatched_cnt, max(with_findings_cnt, exec_cnt or 0))
                lifecycle["executed"] = exec_cnt
                lifecycle["failed"] = max(0, dispatched_cnt - exec_cnt)
                lifecycle["with_findings"] = with_findings_cnt
                _persist_lifecycle_to_status(scan_id, lifecycle, log_message="🛑 تم إيقاف الفحص مع حفظ النتائج المتاحة.")
                return {
                    "tool": "nuclei",
                    "status": "stopped",
                    "diagnosis_status": "stopped",
                    "dns_unresolved": False,
                    "execution_duration_seconds": duration_sec,
                    "summary": f"تم إيقاف فحص Nuclei للهدف {clean_target} مع حفظ {len(enriched_findings)} نتيجة متاحة.",
                    "severity_counts": sev_counts,
                    "scan_id": scan_id,
                    "target": clean_target,
                    "repository_version_id": repo_ver_id,
                    "upstream_version": v_info.upstream_version,
                    "policy_version": v_info.policy_version,
                    "template_lifecycle": lifecycle,
                    "raw_counts": raw_counts,
                    "total_findings": len(enriched_findings),
                    "findings": enriched_findings,
                    "error_message": "تم إيقاف الفحص بواسطة المستخدم.",
                }

            if not success:
                if enriched_findings:
                    exec_cnt = max(with_findings_cnt, stats["templates"] or 0)
                    lifecycle["executed"] = min(dispatched_cnt, exec_cnt)
                    lifecycle["failed"] = max(1, dispatched_cnt - lifecycle["executed"])
                    lifecycle["with_findings"] = with_findings_cnt
                    _persist_lifecycle_to_status(
                        scan_id,
                        lifecycle,
                        log_message=f"⚠️ انتهى الفحص بشكل جزئي ({proc_output[:200]}).",
                    )
                    return {
                        "tool": "nuclei",
                        "status": "partial",
                        "diagnosis_status": "partial",
                        "dns_unresolved": False,
                        "execution_duration_seconds": duration_sec,
                        "summary": f"انتهى فحص Nuclei بشكل جزئي للهدف {clean_target} ({lifecycle['executed']}/{dispatched_cnt} قالب، {len(enriched_findings)} ثغرة).",
                        "severity_counts": sev_counts,
                        "scan_id": scan_id,
                        "target": clean_target,
                        "repository_version_id": repo_ver_id,
                        "upstream_version": v_info.upstream_version,
                        "policy_version": v_info.policy_version,
                        "template_lifecycle": lifecycle,
                        "raw_counts": raw_counts,
                        "total_findings": len(enriched_findings),
                        "findings": enriched_findings,
                        "error_message": proc_output or "توقف التنفيذ جزئياً قبل إتمام كل القوالب.",
                    }
                return _fail_result(proc_output or "فشل حاوية محرك Nuclei أثناء التنفيذ.", dispatched_cnt)

            # Container succeeded (exit 0): verify stats never report 0 loaded templates or absent execution evidence
            if stats["templates"] is not None and stats["templates"] == 0 and dispatched_cnt > 0:
                return _fail_result("محرك Nuclei لم يحمّل أو ينفّذ أي قالب فعلياً من الحزمة المرسلة.", dispatched_cnt)
            if stats["templates"] is None and with_findings_cnt == 0 and dispatched_cnt > 0:
                return _fail_result(
                    "لم يُصدر محرك Nuclei إحصاءات تنفيذ أو نتائج تُثبت تشغيل القوالب المرسلة.",
                    dispatched_cnt,
                )

            stat_errors = stats["errors"] or 0
            executed_cnt = stats["templates"] if stats["templates"] is not None else max(0, dispatched_cnt - stat_errors)
            executed_cnt = min(dispatched_cnt, max(with_findings_cnt, executed_cnt))
            failed_cnt = max(0, dispatched_cnt - executed_cnt)

            lifecycle["executed"] = executed_cnt
            lifecycle["failed"] = failed_cnt
            lifecycle["with_findings"] = with_findings_cnt

            # Honest zero-finding DNS diagnosis (only runs when 0 findings & 0/unknown requests)
            dns_unresolved = False
            if not enriched_findings and stats["requests"] in (None, 0):
                dns_host = _extract_host_for_dns(clean_target)
                from core.target_validator import is_authorized_local_target
                if dns_host and not is_authorized_local_target(dns_host):
                    dns_ok, _dns_err = _check_target_dns_resolvable(dns_host, timeout=4.0)
                    if not dns_ok:
                        dns_unresolved = True

            final_status = "partial" if failed_cnt > 0 else "success"
            if enriched_findings:
                diag_status = "partial" if final_status == "partial" else "findings_found"
                summary_txt = (
                    f"اكتمل فحص Nuclei ({v_info.upstream_version}) للهدف {clean_target} خلال {duration_sec}s: "
                    f"تم تنفيذ {executed_cnt}/{dispatched_cnt} قالب ورصد {len(enriched_findings)} ثغرة."
                )
            elif dns_unresolved:
                diag_status = "dns_unresolved"
                summary_txt = (
                    f"تعذر حل اسم النطاق (DNS) للهدف {clean_target} — نتيجة 0 ثغرة غير حاسمة ولا تعني سلامة الهدف."
                )
            elif final_status == "partial":
                diag_status = "partial"
                summary_txt = (
                    f"انتهى فحص Nuclei بشكل جزئي للهدف {clean_target} ({executed_cnt}/{dispatched_cnt} قالب، تعذر {failed_cnt} قالب)."
                )
            else:
                diag_status = "clean_no_findings"
                summary_txt = (
                    f"اكتمل فحص Nuclei ({v_info.upstream_version}) للهدف {clean_target} خلال {duration_sec}s "
                    f"بتنفيذ {executed_cnt}/{dispatched_cnt} قالب دون رصد ثغرات مطابقة."
                )

            _persist_lifecycle_to_status(
                scan_id,
                lifecycle,
                log_message=f"✅ {summary_txt}",
            )
            return {
                "tool": "nuclei",
                "status": final_status,
                "diagnosis_status": diag_status,
                "dns_unresolved": dns_unresolved,
                "execution_duration_seconds": duration_sec,
                "summary": summary_txt,
                "severity_counts": sev_counts,
                "scan_id": scan_id,
                "target": clean_target,
                "repository_version_id": repo_ver_id,
                "upstream_version": v_info.upstream_version,
                "policy_version": v_info.policy_version,
                "template_lifecycle": lifecycle,
                "raw_counts": raw_counts,
                "total_findings": len(enriched_findings),
                "findings": enriched_findings,
                "error_message": "تعذر تنفيذ بعض القوالب المختارة." if final_status == "partial" else None,
            }
        except Exception as stage_err:
            return _fail_result(str(stage_err), len(verified_ready_ids))
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)
    finally:
        if ext_egress_handle is not None:
            from core.external_egress_controller import stop_external_egress_controller
            stop_external_egress_controller(ext_egress_handle)
        if owns_db:
            db.close()


# ---------------------------------------------------------------------------
# Backward-Compatible Legacy Wrapper (Preserved for existing standalone tests)
# ---------------------------------------------------------------------------

def build_standalone_nuclei_args(
    targets_path: str,
    selected_template_arg: str,
    output_path: str,
    severity: Optional[str] = None,
    tags: Optional[str] = None,
    rate_limit: int = 150,
    concurrency: int = 25,
    additional_tags: Optional[List[str]] = None,
    ip_version: str = "4",
    isolated_lab_network: bool = False,
    egress_proxy_url: Optional[str] = None,
) -> List[str]:
    """
    Constructs the CLI argument vector for standalone Nuclei Docker container execution.
    Restricts local network access (`-lna`) by default, omitting it ONLY when inside
    an externally verified isolated Docker laboratory network (`isolated_lab_network=True`).
    """
    clean_sev, _, clean_tags = sanitize_legacy_nuclei_options(severity=severity, tags=tags)
    effective_severity = clean_sev or "medium,high,critical"
    bounded_rl = max(1, min(300, int(rate_limit or 150)))
    bounded_c = max(1, min(50, int(concurrency or 25)))
    clean_iv = str(ip_version or "4").strip()
    if clean_iv not in ("4", "6", "4,6"):
        clean_iv = "4"

    args = [
        "-l", targets_path,
        "-t", selected_template_arg,
        "-jsonl",
        "-o", output_path,
        "-severity", effective_severity,
        "-pt", "http",
        "-etags", "dos,fuzz,bruteforce,intrusive,local",
        "-dut",
        "-ni",
    ]
    if not isolated_lab_network and not egress_proxy_url:
        args.append("-lna")
    args.extend([
        "-iv", clean_iv,
        "-irr",
        "-rl", str(bounded_rl),
        "-c", str(bounded_c),
        "-bs", str(bounded_c),
        "-timeout", "6",
        "-retries", "1",
        "-duc",
        "-nc",
        "-silent"
    ])

    # Deduplicate tags cleanly across additional_tags and tags (prevents `-tags cve,cve`)
    merged_tags: List[str] = []
    seen_tags: Set[str] = set()
    for raw_group in list(additional_tags or []) + ([clean_tags] if clean_tags else []):
        if not raw_group:
            continue
        _, _, norm_grp = sanitize_legacy_nuclei_options(tags=str(raw_group))
        if not norm_grp:
            continue
        for tg in norm_grp.split(","):
            if tg and tg not in seen_tags:
                seen_tags.add(tg)
                merged_tags.append(tg)

    if merged_tags:
        args.extend(["-tags", ",".join(merged_tags)])

    return args


def run_standalone_nuclei(
    target_url: str,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    tags: Optional[str] = None,
    rate_limit: int = 150,
    concurrency: int = 25,
    run_docker_tool_fn: Optional[Any] = None,
    scan_id: Optional[str] = None,
    network_mode: Optional[str] = None,
    execution_status_out: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Legacy targeted Nuclei scan kept for backward-compatible endpoint callers.
    Hardened with SSRF/IPv6/CLI allowlists, cancellation, error signaling, and
    fail-closed Docker network isolation for registered lab targets.
    """
    from core.target_validator import (
        TargetErrorCode,
        TargetValidationError,
        parse_and_normalize_target,
    )
    if not target_url or not str(target_url).strip():
        raise TargetValidationError(
            "الهدف المطلوب لأداة Nuclei فارغ أو غير صالح.",
            status_code=400,
            code=TargetErrorCode.INVALID_TARGET_FORMAT,
            stage="parsing",
        )

    from core.target_validator import validate_standalone_target

    eff_scan_id = scan_id or _LEGACY_SCAN_ID_CTX.get()
    raise_on_error = _LEGACY_RAISE_ON_ERROR_CTX.get()

    if eff_scan_id and is_scan_cancelled(eff_scan_id):
        raise ScanCancelledException(f"Scan {eff_scan_id} was cancelled by user.")

    # Defense-in-depth: validate target SSRF/injection and sanitize CLI options directly
    clean_target = validate_standalone_target("nuclei", target_url)
    clean_sev, clean_cat, clean_tags = sanitize_legacy_nuclei_options(
        severity=severity,
        category=category,
        tags=tags,
    )

    runner_fn = run_docker_tool_fn or run_docker_tool
    parsed_t = parse_and_normalize_target(clean_target)

    if parsed_t.target_kind == "ipv6":
        # Legacy Nuclei container runs strictly with `-iv 4` (IPv4-only): explicitly surface unsupported IPv6.
        raise TargetValidationError(
            f"أداة Nuclei مقيدة حالياً بعناوين IPv4/النطاقات (-iv 4) ولا تدعم أهداف IPv6 ({parsed_t.normalized_host}).",
            status_code=400,
            code=TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
            stage="tool_adaptation",
            target_kind="ipv6",
        )

    targets, valid_origins = _build_nuclei_target_inputs(clean_target, protocols=["http"])
    if not targets:
        return []

    tmp_base = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scans", ".tmp"))
    os.makedirs(tmp_base, exist_ok=True)
    temp_dir = tempfile.mkdtemp(prefix="nuclei_single_", dir=tmp_base)
    try:
        tf = os.path.join(temp_dir, "nuclei_targets.txt")
        with open(tf, "w", encoding="utf-8") as f:
            for t in targets:
                f.write(f"{t}\n")

        target_templates_dir = NUCLEI_RUNTIME_TEMPLATES_DIR if os.path.exists(NUCLEI_RUNTIME_TEMPLATES_DIR) else NUCLEI_TEMPLATES_OFFICIAL_DIR
        abs_tpl_root = os.path.abspath(target_templates_dir)
        extra_vols = [(target_templates_dir, "/opt/nuclei-templates")]

        selected_t_arg = "/opt/nuclei-templates"
        additional_tags: List[str] = []

        if clean_cat:
            cat_http_path = os.path.abspath(os.path.join(abs_tpl_root, "http", clean_cat))
            cat_direct_path = os.path.abspath(os.path.join(abs_tpl_root, clean_cat))
            if cat_http_path.startswith(abs_tpl_root + os.sep) and os.path.isdir(cat_http_path):
                selected_t_arg = f"/opt/nuclei-templates/http/{clean_cat}"
            elif cat_direct_path.startswith(abs_tpl_root + os.sep) and os.path.isdir(cat_direct_path):
                selected_t_arg = f"/opt/nuclei-templates/{clean_cat}"
            else:
                http_sub = os.path.join(abs_tpl_root, "http")
                selected_t_arg = "/opt/nuclei-templates/http" if os.path.exists(http_sub) else "/opt/nuclei-templates"
                additional_tags.append(clean_cat)
        else:
            http_sub = os.path.join(abs_tpl_root, "http")
            if os.path.exists(http_sub):
                selected_t_arg = "/opt/nuclei-templates/http"

        ip_ver = "6" if _is_ipv6_target(clean_target) else "4"
        args = build_standalone_nuclei_args(
            targets_path="/data/nuclei_targets.txt",
            selected_template_arg=selected_t_arg,
            output_path="/data/nuclei_raw.jsonl",
            severity=clean_sev,
            tags=clean_tags,
            rate_limit=rate_limit,
            concurrency=concurrency,
            additional_tags=additional_tags,
            ip_version=ip_ver,
            isolated_lab_network=bool(network_mode),
        )

        if eff_scan_id and is_scan_cancelled(eff_scan_id):
            raise ScanCancelledException(f"Scan {eff_scan_id} was cancelled by user.")

        docker_kwargs: Dict[str, Any] = {
            "image": NUCLEI_DOCKER_IMAGE,
            "args": args,
            "volume_dir": temp_dir,
            "timeout": 300,
            "extra_volumes": extra_vols,
        }
        if eff_scan_id is not None:
            docker_kwargs["scan_id"] = eff_scan_id
        if network_mode is not None:
            docker_kwargs["network_mode"] = network_mode
        if run_docker_tool_fn is None:
            docker_kwargs["retries"] = 0

        success, proc_output = runner_fn(**docker_kwargs)
        if eff_scan_id and is_scan_cancelled(eff_scan_id):
            raise ScanCancelledException(f"Scan {eff_scan_id} was cancelled by user.")
        if not success:
            err_detail = str(proc_output or "").strip() or "فشل تشغيل حاوية محرك Nuclei."
            if execution_status_out is not None:
                execution_status_out["status"] = "failed"
                execution_status_out["error"] = err_detail
            if raise_on_error:
                raise StandaloneNucleiExecutionError(err_detail)
            return []
        raw_file = os.path.join(temp_dir, "nuclei_raw.jsonl")
        findings, _ = parse_nuclei_json_output(raw_file, valid_target_origins=valid_origins)
        findings, _ = _deduplicate_bare_domain_scheme_findings(findings, clean_target)
        if execution_status_out is not None:
            execution_status_out["status"] = "success"
            execution_status_out["findings_count"] = len(findings)
        return findings
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
