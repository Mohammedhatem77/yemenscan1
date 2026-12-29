"""
Isolated Standalone Subfinder Execution Engine for YemenScan.

Executes passive subdomain discovery independently inside Docker, validates and
deduplicates findings with accurate per-host source attribution, enriches
discovered assets with parallel DNS liveness & security-priority classification,
and persists isolated artifacts without importing any sequential pipeline module
(`stage1_discovery`, `stage2_web_probing`, `stage3_vulnerabilities`,
`origin_recon`, `scope_classifier`, `security_scan_planner`,
`sequential_execution_planner`, `waf_evasion`, `pipeline`, or `execution_engine`).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import logging
import os
import re
import socket
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from core.runner import ScanCancelledException, is_scan_cancelled, run_docker_tool
from core.session import get_session_execution_context
from core.standalone_tools.common import (
    SUBFINDER_DOCKER_IMAGE,
    resolve_standalone_work_dir,
    update_standalone_status,
)
from core.target_prioritizer import prioritize_hosts
from core.target_validator import (
    TargetErrorCode,
    TargetValidationError,
    parse_and_normalize_target,
    redact_target_string,
)

logger = logging.getLogger("yemenscan.standalone.subfinder")

_HOSTNAME_LABEL_REGEX = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

MAX_STANDALONE_SUBFINDER_DNS_CHECKS = 150

# Security-oriented passive classification rules (keyword tokens matched on subdomain labels)
_CATEGORY_RULES: Tuple[Tuple[str, str, str, frozenset], ...] = (
    (
        "admin",
        "high",
        "إداري / دخول",
        frozenset({
            "admin", "administrator", "panel", "cpanel", "whm", "plesk", "portal",
            "manage", "management", "dashboard", "console", "sso", "auth", "login",
            "signin", "oauth", "id", "identity", "vpn", "remote", "citrix", "rdp",
            "bastion", "jump", "webadmin", "sysadmin", "control",
        }),
    ),
    (
        "api",
        "high",
        "واجهة API",
        frozenset({
            "api", "apis", "graphql", "rest", "gateway", "gw", "webhook",
            "webhooks", "rpc", "grpc", "backend", "service", "services",
            "microservice", "ws", "wss",
        }),
    ),
    (
        "dev_internal",
        "high",
        "تطوير / داخلي",
        frozenset({
            "dev", "develop", "development", "stage", "staging", "stg", "test",
            "testing", "qa", "uat", "beta", "alpha", "sandbox", "demo", "internal",
            "intranet", "corp", "corporate", "private", "db", "database", "sql",
            "mysql", "postgres", "redis", "elastic", "kibana", "grafana", "jenkins",
            "gitlab", "git", "jira", "confluence", "ci", "cd", "backup", "old", "legacy",
        }),
    ),
    (
        "mail_infra",
        "medium",
        "بريد / بنية تحتية",
        frozenset({
            "mail", "smtp", "imap", "pop", "pop3", "webmail", "mx", "autodiscover",
            "ftp", "sftp", "files", "storage", "s3", "cdn", "static", "assets",
            "media", "img", "ns", "ns1", "ns2", "dns",
        }),
    ),
    (
        "app_commerce",
        "medium",
        "تطبيق / متجر",
        frozenset({
            "app", "apps", "mobile", "m", "shop", "store", "checkout", "pay",
            "payment", "billing", "account", "accounts", "client", "clients",
            "customer", "crm", "erp", "my",
        }),
    ),
)

_PRIORITY_RANK: Dict[str, int] = {"high": 0, "medium": 1, "normal": 2}


def _is_ip_address(val: str) -> bool:
    """Checks whether the value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def _is_internal_or_private_ip(ip_str: str) -> bool:
    """Passively flags RFC1918/loopback/link-local/reserved IPs leaked in public DNS."""
    try:
        ip = ipaddress.ip_address(str(ip_str).strip())
        return bool(
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
        )
    except ValueError:
        return False


def _clean_root_domain(domain: str) -> str:
    """Normalizes a target root domain string, stripping scheme, path, query, fragment, and port."""
    clean = str(domain or "").strip().lower()
    if "://" in clean:
        clean = clean.split("://", 1)[1]
    clean = re.split(r"[/?#]", clean, maxsplit=1)[0]
    return clean.split(":", 1)[0].rstrip(".")


def normalize_and_validate_subdomain(raw: str, root_domain: str) -> Optional[str]:
    """
    Validates and normalizes a candidate subdomain discovered by Subfinder:
    - Trims whitespace, lowercases, and strips trailing dots.
    - Rejects empty values, wildcards (*.domain), URLs, paths, ports, and IP addresses.
    - Enforces RFC 1123 hostname label validity.
    - Enforces strict subdomain ownership (`host.endswith("." + root_domain)` and `host != root_domain`).
    """
    if not raw or not isinstance(raw, str):
        return None

    clean_root = _clean_root_domain(root_domain)
    if not clean_root:
        return None

    candidate = raw.strip().lower().rstrip(".")
    if not candidate:
        return None

    if "*" in candidate:
        return None

    if (
        "://" in candidate
        or "/" in candidate
        or "?" in candidate
        or "#" in candidate
        or ":" in candidate
        or "@" in candidate
        or "\\" in candidate
    ):
        return None

    if _is_ip_address(candidate):
        return None

    if candidate == clean_root:
        return None

    expected_suffix = "." + clean_root
    if not candidate.endswith(expected_suffix):
        return None

    subdomain_prefix = candidate[: -len(expected_suffix)]
    if not subdomain_prefix:
        return None

    labels = candidate.split(".")
    if len(labels) < 2 or len(candidate) > 253:
        return None

    for label in labels:
        if not label or len(label) > 63:
            return None
        if not _HOSTNAME_LABEL_REGEX.match(label):
            return None

    return candidate


def classify_subdomain(host: str, root_domain: str) -> Dict[str, str]:
    """
    Classifies a discovered subdomain into a security category and priority
    tier (`high`, `medium`, `normal`) based on its subdomain prefix tokens.
    """
    clean_host = _clean_root_domain(host)
    clean_root = _clean_root_domain(root_domain)
    suffix = "." + clean_root if clean_root else ""

    if suffix and clean_host.endswith(suffix):
        prefix = clean_host[: -len(suffix)]
    else:
        prefix = clean_host.split(".", 1)[0]

    tokens: Set[str] = set()
    for label in prefix.split("."):
        lbl = label.strip().lower()
        if not lbl:
            continue
        tokens.add(lbl)
        for part in lbl.split("-"):
            if part:
                tokens.add(part)
                # Also strip trailing digits (e.g. "api2", "dev01" -> "api", "dev")
                alpha = re.sub(r"\d+$", "", part)
                if alpha:
                    tokens.add(alpha)

    for cat_key, prio, label_ar, keywords in _CATEGORY_RULES:
        if tokens & keywords:
            return {
                "category": cat_key,
                "priority": prio,
                "category_label": label_ar,
            }

    return {
        "category": "web",
        "priority": "normal",
        "category_label": "عام / ويب",
    }


def resolve_subdomain_dns(host: str) -> List[str]:
    """Resolves DNS A (IPv4) records for a single subdomain cleanly."""
    ips: List[str] = []
    try:
        for info in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips


def parse_subfinder_output(raw_lines: List[str], clean_domain: str) -> Dict[str, Any]:
    """
    Parses raw Subfinder JSONL or plain-text lines into deduplicated, validated,
    and prioritized subdomains with accurate per-host source attribution and
    clean source statistics (computed strictly from valid unique subdomains).
    """
    seen: Set[str] = set()
    valid_subdomains: List[str] = []
    host_sources: Dict[str, Set[str]] = {}
    invalid_count = 0
    duplicate_count = 0

    for raw_line in raw_lines:
        line = str(raw_line or "").strip()
        if not line:
            continue

        candidate_host = line
        line_sources: List[str] = []

        if line.startswith("{"):
            try:
                data = json.loads(line)
                if isinstance(data, dict):
                    candidate_host = str(data.get("host") or "").strip() or line
                    raw_srcs = data.get("sources")
                    if isinstance(raw_srcs, list):
                        for src in raw_srcs:
                            s_clean = str(src).strip().lower()
                            if s_clean:
                                line_sources.append(s_clean)
                    single_src = data.get("source")
                    if isinstance(single_src, str) and single_src.strip():
                        s_clean = single_src.strip().lower()
                        if s_clean not in line_sources:
                            line_sources.append(s_clean)
            except Exception:
                candidate_host = line

        # Validate BEFORE recording sources so rejected/wildcard/foreign lines never pollute sources_summary
        norm = normalize_and_validate_subdomain(candidate_host, clean_domain)
        if not norm:
            invalid_count += 1
            continue

        if norm in seen:
            duplicate_count += 1
            if line_sources:
                host_sources.setdefault(norm, set()).update(line_sources)
            continue

        seen.add(norm)
        valid_subdomains.append(norm)
        host_sources[norm] = set(line_sources)

    valid_subdomains = prioritize_hosts(valid_subdomains, clean_domain, include_root=False)

    subdomain_sources: Dict[str, List[str]] = {
        h: sorted(host_sources.get(h, set())) for h in valid_subdomains
    }

    source_counts: Dict[str, int] = {}
    for srcs in subdomain_sources.values():
        for src in srcs:
            source_counts[src] = source_counts.get(src, 0) + 1

    sources_summary = dict(
        sorted(source_counts.items(), key=lambda item: (-item[1], item[0]))
    )

    return {
        "subdomains": valid_subdomains,
        "subdomain_sources": subdomain_sources,
        "raw_count": len(raw_lines),
        "valid_count": len(valid_subdomains),
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "sources_summary": sources_summary,
    }


def enrich_subdomains_with_dns(
    subdomains: List[str],
    clean_domain: str,
    subdomain_sources: Dict[str, List[str]],
    *,
    max_dns_checks: int = MAX_STANDALONE_SUBFINDER_DNS_CHECKS,
    scan_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Classifies all validated subdomains by security priority and performs bounded,
    parallel DNS A-record liveness resolution (`ThreadPoolExecutor`) so users can
    immediately distinguish active DNS assets from stale historical records.
    """
    if not subdomains:
        return {
            "subdomain_details": [],
            "live_count": 0,
            "unresolved_count": 0,
            "wildcard_count": 0,
            "wildcard_dns_detected": False,
            "wildcard_ips": [],
            "dns_checked_count": 0,
            "dns_skipped_count": 0,
            "high_priority_count": 0,
            "internal_ip_leaks_count": 0,
        }

    classified: List[Dict[str, Any]] = []
    for host in subdomains:
        cls = classify_subdomain(host, clean_domain)
        classified.append({
            "host": host,
            "category": cls["category"],
            "category_label": cls["category_label"],
            "priority": cls["priority"],
            "sources": list(subdomain_sources.get(host, [])),
        })

    # Prioritize high/medium security assets and multi-source consensus before alphabetical order
    # so genuine subdomains (confirmed by multiple sources) beat single-source historical noise.
    ordered_for_dns = sorted(
        classified,
        key=lambda item: (
            _PRIORITY_RANK.get(item["priority"], 2),
            -len(item["sources"]),
            item["host"],
        ),
    )
    to_check = ordered_for_dns[:max_dns_checks]
    skipped = ordered_for_dns[max_dns_checks:]

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    hosts_to_resolve = [item["host"] for item in to_check]
    resolved_map: Dict[str, List[str]] = {}
    wildcard_ips: Set[str] = set()

    if hosts_to_resolve:
        # Single fast canary DNS query to detect wildcard DNS (`*.domain -> IP`)
        canary_host = f"yemenscan-wc-probe-{uuid.uuid4().hex[:10]}.{clean_domain}"
        wildcard_ips = set(resolve_subdomain_dns(canary_host))

        workers = min(12, max(1, len(hosts_to_resolve)))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            ips_results = list(executor.map(resolve_subdomain_dns, hosts_to_resolve))
        for host, ips in zip(hosts_to_resolve, ips_results):
            resolved_map[host] = ips

    wildcard_detected = len(wildcard_ips) > 0
    details: List[Dict[str, Any]] = []
    live_count = 0
    unresolved_count = 0
    wildcard_count = 0
    high_priority_count = 0
    internal_ip_leaks_count = 0

    for item in to_check:
        ips = resolved_map.get(item["host"], [])
        is_wildcard_only = bool(ips and wildcard_detected and set(ips).issubset(wildcard_ips))
        is_live = bool(ips) and not is_wildcard_only
        is_internal = any(_is_internal_or_private_ip(ip) for ip in ips) and not is_wildcard_only

        if is_live:
            dns_status = "live"
            live_count += 1
        elif is_wildcard_only:
            dns_status = "wildcard"
            wildcard_count += 1
        else:
            dns_status = "unresolved"
            unresolved_count += 1

        if item["priority"] == "high":
            high_priority_count += 1
        if is_internal:
            internal_ip_leaks_count += 1

        details.append({
            **item,
            "dns_status": dns_status,
            "is_live": is_live,
            "resolved_ips": ips,
            "is_internal_ip": is_internal,
        })

    for item in skipped:
        if item["priority"] == "high":
            high_priority_count += 1
        details.append({
            **item,
            "dns_status": "skipped_limit",
            "is_live": None,
            "resolved_ips": [],
            "is_internal_ip": False,
        })

    # Final smart presentation ordering: Live High -> Live Medium -> Live Normal (most sources first) -> Wildcard -> Skipped -> Unresolved
    _status_rank_map = {"live": 0, "wildcard": 1, "skipped_limit": 2, "unresolved": 3}

    def _detail_sort_key(entry: Dict[str, Any]) -> Tuple[int, int, int, str]:
        status_rank = _status_rank_map.get(entry["dns_status"], 3)
        prio_rank = _PRIORITY_RANK.get(entry["priority"], 2)
        return (status_rank, prio_rank, -len(entry["sources"]), entry["host"])

    details.sort(key=_detail_sort_key)

    return {
        "subdomain_details": details,
        "live_count": live_count,
        "unresolved_count": unresolved_count,
        "wildcard_count": wildcard_count,
        "wildcard_dns_detected": wildcard_detected,
        "wildcard_ips": sorted(wildcard_ips),
        "dns_checked_count": len(to_check),
        "dns_skipped_count": len(skipped),
        "high_priority_count": high_priority_count,
        "internal_ip_leaks_count": internal_ip_leaks_count,
    }


def run_standalone_subfinder(
    domain: str,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Runs Subfinder independently against a target domain inside Docker,
    validates & enriches subdomains with per-host source attribution and
    parallel DNS liveness/priority analysis, writes isolated artifacts,
    and returns the standalone Subfinder payload.
    """
    run_id, work_dir = resolve_standalone_work_dir(
        "subfinder",
        session_dir=session_dir,
        scan_id=scan_id,
    )
    if not domain or not str(domain).strip():
        raise ValueError("يرجى إدخال نطاق صالح لاستكشاف النطاقات الفرعية (Subfinder).")

    safe_target = redact_target_string(domain)
    try:
        exec_ctx: Dict[str, Any] = {}
        if session_dir or os.path.exists(os.path.join(work_dir, "status.json")):
            exec_ctx = get_session_execution_context(work_dir)
        parsed_t = parse_and_normalize_target(domain)
    except TargetValidationError as ve:
        status_str = (
            "unsupported"
            if ve.code
            in (
                TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
                TargetErrorCode.UNSUPPORTED_TARGET_SCHEME,
                TargetErrorCode.UNSUPPORTED_TARGET_TYPE,
            )
            else "blocked"
        )
        return {
            "tool": "subfinder",
            "status": status_str,
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "target_domain": safe_target,
            "subdomains_count": 0,
            "subdomains": [],
        }

    if (
        parsed_t.target_kind in ("ipv4", "ipv6", "localhost", "lab_host")
        or exec_ctx.get("authorization_mode") == "local_lab"
    ):
        return {
            "tool": "subfinder",
            "status": "not_applicable",
            "error_code": TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
            "reason": (
                f"Subfinder applies only to public domain names "
                f"(got target_kind={parsed_t.target_kind})."
            ),
            "scan_id": run_id,
            "target_domain": safe_target,
            "subdomains_count": 0,
            "subdomains": [],
        }

    clean_domain = _clean_root_domain(domain)

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    update_standalone_status(
        scan_id,
        "subfinder",
        status="running",
        progress=25,
        log_message=f"بدء استكشاف النطاقات الفرعية المستقل (Subfinder) للنطاق: {clean_domain}...",
        tool_status={"subfinder": "running"},
    )

    raw_file = os.path.join(work_dir, "subfinder_raw.jsonl")
    old_raw_txt = os.path.join(work_dir, "subfinder_raw.txt")
    subdomains_file = os.path.join(work_dir, "subdomains.txt")
    meta_file = os.path.join(work_dir, "subfinder_metadata.json")

    for stale in (raw_file, old_raw_txt, subdomains_file, meta_file):
        if os.path.exists(stale):
            try:
                os.remove(stale)
            except Exception:
                pass

    args = [
        "-d", clean_domain,
        "-all",
        "-silent",
        "-duc",
        "-timeout", "15",
        "-max-time", "5",
        "-cs",
        "-json",
        "-o", "/data/subfinder_raw.jsonl",
    ]

    ok, output = run_docker_tool(
        image=SUBFINDER_DOCKER_IMAGE,
        args=args,
        volume_dir=work_dir,
        timeout=330,
        scan_id=scan_id,
    )

    if scan_id and is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} cancelled.")

    if not ok:
        err_msg = output.strip() if output else "Subfinder tool execution failed"
        logger.warning("[Standalone Subfinder] Execution failed for %s: %s", clean_domain, err_msg)
        metadata = {
            "tool": "subfinder",
            "mode": "standalone",
            "status": "failed",
            "target_domain": clean_domain,
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "live_count": 0,
            "unresolved_count": 0,
            "error": err_msg,
            "error_message": err_msg,
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as mf:
                json.dump(metadata, mf, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_standalone_status(
            scan_id,
            "subfinder",
            status="failed",
            progress=85,
            has_error=True,
            error=err_msg,
            log_message=f"فشل تشغيل Subfinder المستقل: {err_msg}",
            tool_status={"subfinder": "failed"},
            stats_update={"subdomains_count": 0},
        )
        return {
            "tool": "subfinder",
            "status": "failed",
            "scan_id": run_id,
            "target_domain": clean_domain,
            "subdomains_count": 0,
            "subdomains": [],
            "subdomain_sources": {},
            "subdomain_details": [],
            "sources_summary": {},
            "raw_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "live_count": 0,
            "unresolved_count": 0,
            "wildcard_count": 0,
            "wildcard_dns_detected": False,
            "wildcard_ips": [],
            "dns_checked_count": 0,
            "dns_skipped_count": 0,
            "high_priority_count": 0,
            "internal_ip_leaks_count": 0,
            "diagnosis_status": "failed",
            "summary": f"فشل تشغيل Subfinder للنطاق {clean_domain}: {err_msg}",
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

    parsed = parse_subfinder_output(raw_lines, clean_domain)
    valid_subdomains: List[str] = parsed["subdomains"]
    valid_count: int = parsed["valid_count"]

    if valid_count > 0:
        update_standalone_status(
            scan_id,
            "subfinder",
            status="running",
            progress=65,
            log_message=f"تم رصد {valid_count} نطاق فرعي صالح؛ جاري فحص حيوية DNS وتصنيف الأولوية الأمنية...",
            tool_status={"subfinder": "running"},
        )

    enrichment = enrich_subdomains_with_dns(
        valid_subdomains,
        clean_domain,
        parsed["subdomain_sources"],
        scan_id=scan_id,
    )

    with open(subdomains_file, "w", encoding="utf-8", newline="\n") as sf:
        for sub in valid_subdomains:
            sf.write(f"{sub}\n")

    if valid_count > 0:
        diagnosis_status = "subdomains_found"
        summary = (
            f"اكتشف Subfinder عدد {valid_count} نطاق فرعي صالح للنطاق {clean_domain} "
            f"({enrichment['live_count']} نشط في DNS، و {enrichment['high_priority_count']} عالي الأهمية) "
            f"عبر {len(parsed['sources_summary'])} مصدر استطلاع سلبي."
        )
    else:
        diagnosis_status = "no_subdomains_found"
        if parsed["raw_count"] > 0:
            summary = (
                f"اكتمل فحص Subfinder للنطاق {clean_domain} بنجاح؛ تم فحص {parsed['raw_count']} سطراً خاماً "
                f"واستبعاد {parsed['invalid_count']} (مثل النطاق الجذري أو wildcards) دون وجود نطاقات فرعية مسجّلة."
            )
        else:
            summary = (
                f"اكتمل فحص Subfinder السلبي للنطاق {clean_domain} بنجاح عبر المصادر العامة "
                "ولم تُسجَّل أي نطاقات فرعية عامة لهذا النطاق."
            )

    metadata = {
        "tool": "subfinder",
        "mode": "standalone",
        "status": "completed",
        "target_domain": clean_domain,
        "raw_count": parsed["raw_count"],
        "valid_count": valid_count,
        "invalid_count": parsed["invalid_count"],
        "duplicate_count": parsed["duplicate_count"],
        "live_count": enrichment["live_count"],
        "unresolved_count": enrichment["unresolved_count"],
        "wildcard_count": enrichment["wildcard_count"],
        "wildcard_dns_detected": enrichment["wildcard_dns_detected"],
        "wildcard_ips": enrichment["wildcard_ips"],
        "dns_checked_count": enrichment["dns_checked_count"],
        "dns_skipped_count": enrichment["dns_skipped_count"],
        "high_priority_count": enrichment["high_priority_count"],
        "internal_ip_leaks_count": enrichment["internal_ip_leaks_count"],
        "diagnosis_status": diagnosis_status,
        "sources_summary": parsed["sources_summary"],
    }
    try:
        with open(meta_file, "w", encoding="utf-8") as mf:
            json.dump(metadata, mf, ensure_ascii=False, indent=2)
    except Exception:
        pass

    update_standalone_status(
        scan_id,
        "subfinder",
        status="running",
        progress=85,
        log_message=summary,
        tool_status={"subfinder": "success"},
        stats_update={
            "subdomains_count": valid_count,
            "live_subdomains_count": enrichment["live_count"],
        },
    )

    return {
        "tool": "subfinder",
        "status": "success",
        "scan_id": run_id,
        "target_domain": clean_domain,
        "subdomains_count": valid_count,
        "subdomains": valid_subdomains,
        "subdomain_sources": parsed["subdomain_sources"],
        "subdomain_details": enrichment["subdomain_details"],
        "sources_summary": parsed["sources_summary"],
        "raw_count": parsed["raw_count"],
        "invalid_count": parsed["invalid_count"],
        "duplicate_count": parsed["duplicate_count"],
        "live_count": enrichment["live_count"],
        "unresolved_count": enrichment["unresolved_count"],
        "wildcard_count": enrichment["wildcard_count"],
        "wildcard_dns_detected": enrichment["wildcard_dns_detected"],
        "wildcard_ips": enrichment["wildcard_ips"],
        "dns_checked_count": enrichment["dns_checked_count"],
        "dns_skipped_count": enrichment["dns_skipped_count"],
        "high_priority_count": enrichment["high_priority_count"],
        "internal_ip_leaks_count": enrichment["internal_ip_leaks_count"],
        "diagnosis_status": diagnosis_status,
        "summary": summary,
    }
