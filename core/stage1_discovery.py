import os
import json
import socket
import ipaddress
import re
from typing import List, Tuple, Dict, Optional, Any, Set, Sequence, Union
from concurrent.futures import ThreadPoolExecutor
from core.runner import run_docker_tool
from core.session import update_status
from core.target_prioritizer import prioritize_hosts, prioritize_ports
from core.target_validator import extract_normalized_host

_HOSTNAME_LABEL_REGEX = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

def is_ip_address(val: str) -> bool:
    """Checks if the given string is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False

def normalize_and_validate_subdomain(raw: str, root_domain: str) -> Optional[str]:
    """
    Validates and normalizes a candidate subdomain string discovered by Subfinder.
    Rules:
    - Trim whitespace, lowercase, remove trailing dot.
    - Reject empty values, wildcards (*.domain), URLs (http://..., path /), IP addresses, ports (:8080).
    - Accept valid hostnames only (RFC 1123).
    - Enforce that host belongs to root_domain: host.endswith("." + root_domain)
    - Exclude root_domain itself: host != root_domain.
    """
    if not raw or not isinstance(raw, str):
        return None

    # 1. Normalize root domain
    clean_root = extract_normalized_host(root_domain)
    if not clean_root:
        return None

    # 2. Trim whitespace, lowercase, remove trailing dot
    candidate = raw.strip().lower().rstrip(".")
    if not candidate:
        return None

    # 3. Reject wildcards
    if "*" in candidate:
        return None

    # 4. Reject URLs, paths, userinfo, colons (ports)
    if "://" in candidate or "/" in candidate or ":" in candidate or "@" in candidate or "\\" in candidate:
        return None

    # 5. Reject IP addresses (IPv4 & IPv6)
    if is_ip_address(candidate):
        return None

    # 6. Reject if it is exactly the root domain
    if candidate == clean_root:
        return None

    # 7. Must end with "." + root_domain
    expected_suffix = "." + clean_root
    if not candidate.endswith(expected_suffix):
        return None

    # 8. Must have at least one valid subdomain prefix before root domain
    subdomain_prefix = candidate[:-len(expected_suffix)]
    if not subdomain_prefix:
        return None

    # 9. Validate all hostname labels (RFC 1123)
    labels = candidate.split(".")
    if len(labels) < 2 or len(candidate) > 253:
        return None

    for label in labels:
        if not label or len(label) > 63:
            return None
        if not _HOSTNAME_LABEL_REGEX.match(label):
            return None

    return candidate

def run_subfinder(domain: str, session_dir: str, scan_id: str) -> Tuple[bool, List[str]]:
    """
    Runs Subfinder to passively enumerate subdomains.
    Outputs raw findings to subfinder_raw.txt, then validates, normalizes,
    and deduplicates findings into subdomains.txt.
    Does not use DNS brute-forcing or default lists, and never considers the root domain as a subdomain.
    """
    # Clean root domain / host string via central extractor (preserving IPv6)
    from core.target_validator import extract_normalized_host, parse_and_normalize_target, TargetValidationError
    from core.session import get_session_execution_context

    clean_domain = extract_normalized_host(domain) or domain.strip().lower().rstrip(".")
    exec_ctx = get_session_execution_context(session_dir)
    is_lab = exec_ctx.get("authorization_mode") == "local_lab"
    t_kind = "domain"
    try:
        t_kind = parse_and_normalize_target(domain).target_kind
    except TargetValidationError:
        if is_ip_address(clean_domain):
            t_kind = "ipv6" if ":" in clean_domain else "ipv4"
        elif clean_domain == "localhost":
            t_kind = "localhost"
        elif "." not in clean_domain:
            t_kind = "lab_host"

    subdomains_file = os.path.join(session_dir, "subdomains.txt")
    meta_file = os.path.join(session_dir, "subfinder_metadata.json")
    raw_file = os.path.join(session_dir, "subfinder_raw.jsonl")
    old_raw_txt = os.path.join(session_dir, "subfinder_raw.txt")

    if is_lab or t_kind in ("ipv4", "ipv6", "localhost", "lab_host"):
        for old_file in (raw_file, old_raw_txt, subdomains_file, meta_file):
            if os.path.exists(old_file):
                try:
                    os.remove(old_file)
                except Exception:
                    pass
        with open(subdomains_file, "w", encoding="utf-8") as f:
            pass
        reason_s = f"subfinder_not_applicable_to_target_type:{t_kind if not is_lab else 'local_lab'}"
        metadata = {
            "tool": "subfinder",
            "status": "not_applicable",
            "target_kind": t_kind,
            "authorization_mode": "local_lab" if is_lab else "public",
            "reason": reason_s,
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "sources_summary": {},
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as f:
                json.dump(metadata, f, ensure_ascii=False, indent=2)
        except Exception:
            pass
        update_status(
            scan_id,
            stage="phase1_discovery",
            tool="subfinder",
            progress=10,
            tool_status={"subfinder": "not_applicable"},
            stage_output_counts={"subfinder": 0},
            log_message=f"تم تجاوز Subfinder بأمان ({reason_s})؛ المتابعة بالهدف الرئيسي: {clean_domain}.",
            stats_update={"subdomains_count": 0},
        )
        return True, []

    print(f"[1/4] Discovering subdomains (Subfinder Engine) for: {clean_domain}...", flush=True)
    update_status(
        scan_id,
        stage="phase1_discovery",
        tool="subfinder",
        progress=6,
        tool_status={"subfinder": "running"},
        log_message=f"بدء استكشاف النطاقات الفرعية السلبي للنطاق: {clean_domain} (Subfinder)..."
    )

    # Clean slate: ensure previous scan files are not reused
    for old_file in (raw_file, old_raw_txt, subdomains_file, meta_file):
        if os.path.exists(old_file):
            try:
                os.remove(old_file)
            except Exception:
                pass

    # Run Subfinder with comprehensive enumeration flags
    args = [
        "-d", clean_domain,
        "-all",
        "-silent",
        "-duc",
        "-timeout", "15",
        "-max-time", "5",
        "-cs",
        "-json",
        "-o", "/data/subfinder_raw.jsonl"
    ]

    ok, output = run_docker_tool(
        image="projectdiscovery/subfinder:v2.17.0",
        args=args,
        volume_dir=session_dir,
        timeout=330,
        scan_id=scan_id
    )

    # Handle Subfinder failure: do not fake success or inject fallbacks
    if not ok:
        err_msg = output.strip() if output else "Subfinder tool execution failed"
        print(f"[!] Subfinder execution failed: {err_msg}", flush=True)
        metadata = {
            "tool": "subfinder",
            "status": "failed",
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "error": err_msg
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as f:
                json.dump(metadata, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_status(
            scan_id,
            progress=10,
            tool_status={"subfinder": "failed"},
            stage_output_counts={"subfinder": 0},
            log_message=f"فشل استكشاف النطاقات الفرعية (Subfinder): {err_msg}",
            stats_update={"subdomains_count": 0}
        )
        return False, []

    # Ensure raw output file exists as evidence
    target_raw = raw_file if os.path.exists(raw_file) else (old_raw_txt if os.path.exists(old_raw_txt) else raw_file)
    if not os.path.exists(target_raw):
        with open(target_raw, "w", encoding="utf-8") as f:
            if output and output.strip():
                f.write(output.strip() + "\n")
            else:
                f.write("")
    elif os.path.getsize(target_raw) == 0 and output and output.strip():
        with open(target_raw, "w", encoding="utf-8") as f:
            f.write(output.strip() + "\n")

    # Read and process raw tool output
    raw_lines: List[str] = []
    if os.path.exists(target_raw):
        with open(target_raw, "r", encoding="utf-8", errors="replace") as f:
            raw_lines = [line.strip() for line in f if line.strip()]

    raw_count = len(raw_lines)
    seen: Set[str] = set()
    valid_subdomains: List[str] = []
    invalid_count = 0
    duplicate_count = 0
    sources_summary: Dict[str, int] = {}

    for line in raw_lines:
        candidate_host = line
        if line.startswith("{"):
            try:
                data = json.loads(line)
                candidate_host = data.get("host") or line
                srcs = data.get("sources")
                if isinstance(srcs, list):
                    for s in srcs:
                        s_clean = str(s).strip().lower()
                        if s_clean:
                            sources_summary[s_clean] = sources_summary.get(s_clean, 0) + 1
            except Exception:
                candidate_host = line
        norm = normalize_and_validate_subdomain(candidate_host, clean_domain)
        if not norm:
            invalid_count += 1
            continue

        if norm in seen:
            duplicate_count += 1
            continue

        seen.add(norm)
        valid_subdomains.append(norm)

    # Sort discovered subdomains without injecting the root domain
    valid_subdomains = prioritize_hosts(valid_subdomains, clean_domain, include_root=False)

    # valid_count must always match the actual count of subdomains written to subdomains.txt
    valid_count = len(valid_subdomains)

    # Write cleaned subdomains to subdomains.txt
    with open(subdomains_file, "w", encoding="utf-8") as f:
        for s in valid_subdomains:
            f.write(f"{s}\n")

    # Save tool execution metadata
    metadata = {
        "tool": "subfinder",
        "status": "completed",
        "raw_count": raw_count,
        "valid_count": valid_count,
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "sources_summary": sources_summary
    }
    try:
        with open(meta_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

    # Print discovered subdomains directly to stdout
    for s in valid_subdomains:
        print(s, flush=True)
    if valid_subdomains:
        print("", flush=True)

    update_status(
        scan_id,
        progress=10,
        tool_status={"subfinder": "success" if valid_count > 0 else "empty"},
        stage_output_counts={"subfinder": valid_count},
        log_message=f"اكتمل استكشاف النطاقات الفرعية: تم العثور على {valid_count} نطاق فرعي بواسطة Subfinder.",
        stats_update={"subdomains_count": valid_count}
    )

    return True, valid_subdomains

NAABU_PORTS = "80,81,82,443,444,2082,2083,2086,2087,3000,3001,4000,4200,4433,5000,5001,7001,8000,8008,8080,8081,8082,8083,8090,8181,8443,8500,8834,8888,9000,9090,9200,9443,10000"
ORIGIN_SENSITIVE_PORTS = "21,22,25,80,81,82,110,143,443,444,2082,2083,2086,2087,3000,3001,3306,3389,4000,4200,4433,5000,5001,5432,6379,7001,8000,8008,8080,8081,8082,8083,8090,8181,8443,8500,8834,8888,9000,9090,9200,9443,10000,27017"
SCANNED_PORTS = [80, 81, 82, 443, 444, 2082, 2083, 2086, 2087, 3000, 3001, 4000, 4200, 4433, 5000, 5001, 7001, 8000, 8008, 8080, 8081, 8082, 8083, 8090, 8181, 8443, 8500, 8834, 8888, 9000, 9090, 9200, 9443, 10000]
DEFAULT_NAABU_MAX_CREDIBLE_PORTS_PER_HOST = 100
SPOOFING_FALLBACK_WEB_PORTS = frozenset(SCANNED_PORTS) | frozenset({2052, 2053, 2095, 2096, 8880})


def get_naabu_spoofing_threshold() -> int:
    """Returns the per-host open port threshold above which a broad TCP scan is flagged as spoofed."""
    raw = (os.getenv("YEMENSCAN_NAABU_MAX_CREDIBLE_PORTS_PER_HOST") or "").strip()
    if raw:
        try:
            return max(50, int(raw))
        except ValueError:
            pass
    return DEFAULT_NAABU_MAX_CREDIBLE_PORTS_PER_HOST


def split_host_port_endpoint(endpoint: str) -> Optional[Tuple[str, int]]:
    """Splits a `host:port` or `[ipv6]:port` endpoint into `(normalized_host, port_int)`."""
    if not endpoint or not isinstance(endpoint, str) or ":" not in endpoint:
        return None
    host_part, port_part = endpoint.strip().rsplit(":", 1)
    host_clean = host_part.strip().strip("[]").lower().rstrip(".")
    if not host_clean:
        return None
    try:
        port_num = int(port_part)
    except ValueError:
        return None
    if not (1 <= port_num <= 65535):
        return None
    return host_clean, port_num


def detect_and_filter_spoofed_ports(
    discovered_ports: List[str],
    *,
    scanned_mode: str = "top-1000",
    scanned_ports_volume: int = 1000,
    is_lab: bool = False,
) -> Tuple[List[str], Dict[str, Any]]:
    """
    Detects per-host TCP SYN-ACK floods caused by router/ISP/captive-portal interception
    or firewall tarpits during broad port scans (e.g. 600..1000 ports open on one host).
    Non-spoofed hosts remain completely untouched; spoofed hosts are trimmed to candidate
    standard web ports so HTTPX can quickly verify whether any real Layer-7 HTTP/TLS service exists.
    """
    total_raw_valid = len(discovered_ports)
    default_info: Dict[str, Any] = {
        "port_spoofing_detected": False,
        "unfiltered_valid_count": total_raw_valid,
        "spoofed_ports_filtered_count": 0,
        "spoofed_hosts": [],
    }
    if is_lab or scanned_mode == "explicit-authorized-ports" or scanned_ports_volume < 100 or not discovered_ports:
        return list(discovered_ports), default_info

    base_thresh = get_naabu_spoofing_threshold()
    effective_thresh = min(base_thresh, max(50, int(scanned_ports_volume * 0.8)))

    counts_by_host: Dict[str, int] = {}
    host_order: List[str] = []
    parsed_entries: List[Tuple[str, Optional[str], Optional[int]]] = []
    for ep in discovered_ports:
        sp = split_host_port_endpoint(ep)
        if sp is None:
            parsed_entries.append((ep, None, None))
            continue
        h_key, p_num = sp
        if h_key not in counts_by_host:
            counts_by_host[h_key] = 0
            host_order.append(h_key)
        counts_by_host[h_key] += 1
        parsed_entries.append((ep, h_key, p_num))

    spoofed_host_set = {h for h, cnt in counts_by_host.items() if cnt >= effective_thresh}
    if not spoofed_host_set:
        return list(discovered_ports), default_info

    kept_counts_by_spoofed_host: Dict[str, int] = {h: 0 for h in spoofed_host_set}
    filtered_ports: List[str] = []
    for ep, h_key, p_num in parsed_entries:
        if h_key is None or h_key not in spoofed_host_set:
            filtered_ports.append(ep)
        elif p_num in SPOOFING_FALLBACK_WEB_PORTS:
            filtered_ports.append(ep)
            kept_counts_by_spoofed_host[h_key] += 1

    spoofed_hosts_meta = [
        {
            "host": h,
            "raw_open_count": counts_by_host[h],
            "retained_web_candidates_count": kept_counts_by_spoofed_host[h],
        }
        for h in host_order
        if h in spoofed_host_set
    ]
    return filtered_ports, {
        "port_spoofing_detected": True,
        "unfiltered_valid_count": total_raw_valid,
        "spoofed_ports_filtered_count": total_raw_valid - len(filtered_ports),
        "spoofed_hosts": spoofed_hosts_meta,
    }

def normalize_target_host(target: str) -> Optional[str]:
    """
    Normalizes a target hostname or IP address via the central target parser
    (preserves IPv4/IPv6 without truncation).
    """
    if not target or not isinstance(target, str):
        return None
    from core.target_validator import extract_normalized_host
    t = extract_normalized_host(target)
    return t if t else None

def _test_tcp_port(host: str, port: int) -> bool:
    """Fast non-blocking socket test to check if a TCP port is open (retained for backward compatibility)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.75)
            res = s.connect_ex((host, port))
            return res == 0
    except Exception:
        return False

def _resolve_host_entry(clean_s: str) -> Tuple[str, str]:
    """Helper to resolve host to IP (retained for backward compatibility)."""
    try:
        ip = socket.gethostbyname(clean_s)
        return clean_s, ip
    except Exception:
        return clean_s, ""

def run_naabu(
    subdomains: List[str],
    session_dir: str,
    scan_id: str,
    scan_profile: str = "comprehensive",
    target_ports: Optional[Union[str, Sequence[int]]] = None,
    network_mode: Optional[str] = None,
) -> Tuple[bool, List[str]]:
    """
    Runs Naabu to discover open ports across enumerated targets under the unified
    comprehensive sequential policy (Top 1000 ports by default, or explicit authorized ports).
    Reads current execution targets without reusing stale targets files or injecting raw origin IPs.
    Respects authorized ports & fail-closed Docker network isolation in local_lab mode, and rejects IPv6 execution (-iv 4).
    Outputs: naabu_raw.jsonl (evidence), ports.txt (validated host:port), and naabu_metadata.json.
    """
    from core.session import get_session_execution_context
    exec_ctx = get_session_execution_context(session_dir)
    is_lab = exec_ctx.get("authorization_mode") == "local_lab"
    eff_network_mode = network_mode if network_mode is not None else exec_ctx.get("network_mode")

    if target_ports is None and exec_ctx.get("authorized_ports"):
        target_ports = ",".join(str(int(p)) for p in exec_ctx["authorized_ports"] if 1 <= int(p) <= 65535)

    _ = scan_profile  # Unified comprehensive policy applies regardless of legacy safe/deep hints
    naabu_start_log = "بدء فحص المنافذ الموسعة (Top 1000 Ports) وفق السياسة الشاملة الموحدة (Naabu)..."
    print("[2/4] Scanning open ports (Top 1000 Ports)...", flush=True)
    update_status(
        scan_id,
        stage="phase1_discovery",
        tool="naabu",
        progress=12,
        tool_status={"naabu": "running"},
        log_message=naabu_start_log,
        stats_update={"open_ports_count": 0}
    )

    ports_file = os.path.join(session_dir, "ports.txt")
    naabu_targets_file = os.path.join(session_dir, "naabu_targets.txt")
    raw_file = os.path.join(session_dir, "naabu_raw.jsonl")
    meta_file = os.path.join(session_dir, "naabu_metadata.json")

    # Clean slate: clear prior execution artifacts for Naabu only (including stale naabu_targets.txt)
    for f_path in (raw_file, ports_file, meta_file, naabu_targets_file):
        if os.path.exists(f_path):
            try:
                os.remove(f_path)
            except Exception:
                pass

    # Normalize and deduplicate input targets for current execution, preserving order of first appearance
    seen_targets: Set[str] = set()
    valid_targets: List[str] = []
    skipped_ipv6: List[str] = []
    for s in (subdomains or []):
        norm = normalize_target_host(s)
        if not norm:
            continue
        try:
            if ipaddress.ip_address(norm).version == 6:
                skipped_ipv6.append(norm)
                continue
        except ValueError:
            pass
        if norm not in seen_targets:
            seen_targets.add(norm)
            valid_targets.append(norm)

    if not valid_targets and skipped_ipv6:
        with open(ports_file, "w", encoding="utf-8") as f:
            pass
        metadata = {
            "tool": "naabu",
            "status": "unsupported",
            "error_code": "tool_target_type_unsupported",
            "reason": "tool_target_type_unsupported:ipv6_with_iv4",
            "input_count": len(skipped_ipv6),
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "open_endpoint_count": 0,
            "unique_port_count": 0,
            "scanned_ports": [],
            "engine": "naabu",
            "version": "v2.6.1",
        }
        with open(meta_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)
        update_status(
            scan_id,
            progress=20,
            log_message="أداة Naabu مقيدة بـ IPv4 (-iv 4) ولا تدعم عناوين IPv6.",
            tool_status={"naabu": "unsupported"},
            stage_output_counts={"naabu": 0},
            stats_update={"open_ports_count": 0},
        )
        return False, []

    # Write naabu_targets.txt strictly from current valid targets (using newline="\n" for Linux Docker compatibility)
    if valid_targets:
        with open(naabu_targets_file, "w", encoding="utf-8", newline="\n") as f:
            for t in valid_targets:
                f.write(f"{t}\n")
    else:
        # Zero targets provided: valid run with zero ports, do not run Naabu or reuse previous targets
        metadata = {
            "tool": "naabu",
            "status": "completed",
            "input_count": 0,
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "open_endpoint_count": 0,
            "unique_port_count": 0,
            "scanned_ports": SCANNED_PORTS,
            "engine": "naabu",
            "version": "v2.6.1"
        }
        with open(meta_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)

        with open(ports_file, "w", encoding="utf-8") as f:
            pass

        update_status(
            scan_id,
            progress=20,
            log_message="اكتمل فحص المنافذ: لم يتم تحديد أهداف للفحص (0 منافذ).",
            tool_status={"naabu": "empty"},
            stage_output_counts={"naabu": 0},
            stats_update={"open_ports_count": 0}
        )
        return True, []

    # Configure ports, rate limits, and timeouts based on explicit authorization or scan profile
    normalized_target_ports: Optional[str] = None
    if isinstance(target_ports, (list, tuple, set)):
        port_ints = [str(int(p)) for p in target_ports if 1 <= int(p) <= 65535]
        normalized_target_ports = ",".join(port_ints) if port_ints else None
    elif target_ports is not None:
        normalized_target_ports = str(target_ports).strip() or None

    if normalized_target_ports:
        port_flags = ["-p", normalized_target_ports]
        calc_timeout = max(240, len(valid_targets) * 5)
        rate_val = "100"
        scanned_mode = "explicit-authorized-ports"
        scanned_ports_meta = [int(p.strip()) for p in normalized_target_ports.split(",") if p.strip().isdigit()]
    else:
        port_flags = ["-tp", "1000"]
        calc_timeout = max(360, len(valid_targets) * 15)
        rate_val = "150"
        scanned_mode = "top-1000"
        scanned_ports_meta = "top-1000"

    args = [
        "-list", "/data/naabu_targets.txt",
        "-silent"
    ] + port_flags + [
        "-s", "c",
        "-duc",
        "-iv", "4",
        "-Pn",
        "-timeout", "5s",
        "-retries", "3",
        "-rate", rate_val,
        "-verify",
        "-json",
        "-o", "/data/naabu_raw.jsonl"
    ]

    # Inside Docker --internal lab networks, container hostnames resolve only via Docker's
    # embedded DNS (127.0.0.11:53); keep production Naabu resolver behavior completely unchanged.
    has_hostname_target = any(not is_ip_address(t) for t in valid_targets)
    if is_lab and eff_network_mode and has_hostname_target:
        args.extend(["-r", "127.0.0.11:53"])

    docker_kwargs: Dict[str, Any] = {
        "image": "projectdiscovery/naabu:v2.6.1",
        "args": args,
        "volume_dir": session_dir,
        "timeout": calc_timeout,
        "scan_id": scan_id,
    }
    if eff_network_mode is not None:
        docker_kwargs["network_mode"] = eff_network_mode

    ok, output = run_docker_tool(**docker_kwargs)

    # Handle Naabu failure: do not fabricate fallback open ports
    if not ok:
        err_msg = output.strip() if output else "Naabu tool execution failed"
        print(f"[!] Naabu execution failed: {err_msg}", flush=True)
        metadata = {
            "tool": "naabu",
            "status": "failed",
            "input_count": len(valid_targets),
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "open_endpoint_count": 0,
            "unique_port_count": 0,
            "scanned_ports": SCANNED_PORTS,
            "engine": "naabu",
            "version": "v2.6.1",
            "error": err_msg
        }
        try:
            with open(meta_file, "w", encoding="utf-8") as f:
                json.dump(metadata, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

        update_status(
            scan_id,
            progress=20,
            log_message=f"فشل فحص المنافذ بواسطة Naabu: {err_msg}",
            tool_status={"naabu": "failed"},
            stage_output_counts={"naabu": 0},
            stats_update={"open_ports_count": 0}
        )
        return False, []

    # Ensure raw output file exists as evidence
    if not os.path.exists(raw_file):
        with open(raw_file, "w", encoding="utf-8") as f:
            if output and output.strip():
                f.write(output.strip() + "\n")
            else:
                f.write("")
    elif os.path.getsize(raw_file) == 0 and output and output.strip():
        with open(raw_file, "w", encoding="utf-8") as f:
            f.write(output.strip() + "\n")

    # Read and parse raw JSONL output line by line
    raw_lines: List[str] = []
    if os.path.exists(raw_file):
        with open(raw_file, "r", encoding="utf-8", errors="replace") as f:
            raw_lines = [line.strip() for line in f if line.strip()]

    raw_count = len(raw_lines)
    seen_endpoints: Set[Tuple[str, int]] = set()
    discovered_ports: List[str] = []
    invalid_count = 0
    duplicate_count = 0

    for line in raw_lines:
        try:
            data = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            invalid_count += 1
            continue

        if not isinstance(data, dict):
            invalid_count += 1
            continue

        # Extract host or ip directly from Naabu without arbitrary mapping
        # Prefer the actual host if present, non-empty, and valid
        host_val = data.get("host")
        ip_val = data.get("ip")

        target_host = ""
        if host_val and isinstance(host_val, str) and host_val.strip():
            candidate = extract_normalized_host(host_val)
            if candidate:
                target_host = candidate

        # Fallback to IP if host is absent, empty, or IP-only JSON
        if not target_host and ip_val and isinstance(ip_val, str) and ip_val.strip():
            candidate = extract_normalized_host(ip_val)
            if candidate:
                target_host = candidate

        if not target_host:
            invalid_count += 1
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
        fmt_host = f"[{target_host}]" if ":" in target_host else target_host
        discovered_ports.append(f"{fmt_host}:{port_num}")

    # Prioritize ports for primary target at top without creating synthetic ports
    root_domain = valid_targets[0] if valid_targets else ""
    discovered_ports = prioritize_ports(discovered_ports, root_domain)

    scanned_ports_volume = len(scanned_ports_meta) if isinstance(scanned_ports_meta, list) else 1000
    discovered_ports, spoofing_info = detect_and_filter_spoofed_ports(
        discovered_ports,
        scanned_mode=scanned_mode,
        scanned_ports_volume=scanned_ports_volume,
        is_lab=is_lab,
    )

    valid_count = len(discovered_ports)
    open_endpoint_count = valid_count
    unique_ports = {int(p.rsplit(":", 1)[-1]) for p in discovered_ports if ":" in p}
    unique_port_count = len(unique_ports)

    # Save final verified ports
    with open(ports_file, "w", encoding="utf-8") as f:
        for p in discovered_ports:
            f.write(f"{p}\n")

    # Write Naabu metadata
    metadata = {
        "tool": "naabu",
        "status": "completed",
        "scan_profile": "comprehensive",
        "scanned_ports_mode": scanned_mode,
        "input_count": len(valid_targets),
        "raw_count": raw_count,
        "valid_count": valid_count,
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "open_endpoint_count": open_endpoint_count,
        "unique_port_count": unique_port_count,
        "scanned_ports": scanned_ports_meta,
        "rate": int(rate_val),
        "retries": 3,
        "timeout": "5s",
        "skip_host_discovery": True,
        "origin_ip": None,
        "origin_ports": [],
        "waf_routing_policy": "direct_unmodified",
        "engine": "naabu",
        "version": "v2.6.1",
        **spoofing_info,
    }
    try:
        with open(meta_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

    if spoofing_info["port_spoofing_detected"]:
        print(
            f"[!] [Naabu Port-Spoofing Guard] Detected {spoofing_info['unfiltered_valid_count']} raw TCP SYN-ACK responses "
            f"across {len(spoofing_info['spoofed_hosts'])} host(s); filtered {spoofing_info['spoofed_ports_filtered_count']} "
            f"suspected spoofed port(s), retaining {open_endpoint_count} candidate web port(s) for HTTPX verification.",
            flush=True,
        )

    # Print discovered ports directly to stdout
    for p in discovered_ports:
        print(p, flush=True)
    if discovered_ports:
        print("", flush=True)

    if spoofing_info["port_spoofing_detected"]:
        log_msg = (
            f"تنبيه شبكي (Naabu): تم رصد استجابة TCP مضخمة غير اعتيادية "
            f"({spoofing_info['unfiltered_valid_count']} منفذاً عبر {len(spoofing_info['spoofed_hosts'])} مضيف — "
            f"يُشتبه باعتراض الشبكة/الراوتر أو TCP Port Spoofing)؛ تم استبعاد "
            f"{spoofing_info['spoofed_ports_filtered_count']} منفذاً وهمياً والإبقاء على "
            f"{open_endpoint_count} منفذ ويب مرشح للتحقق البروتوكولي عبر HTTPX."
        )
        tool_res = "success" if open_endpoint_count > 0 else "empty"
    elif open_endpoint_count > 0:
        log_msg = f"اكتمل فحص المنافذ: تم اكتشاف {open_endpoint_count} نقطة نهاية مفتوحة ({unique_port_count} منفذاً فريداً) بواسطة Naabu."
        tool_res = "success"
    else:
        log_msg = "اكتمل فحص المنافذ: لم يتم اكتشاف أي منافذ مفتوحة بواسطة Naabu (0 منافذ)."
        tool_res = "empty"

    update_status(
        scan_id,
        progress=20,
        log_message=log_msg,
        tool_status={"naabu": tool_res},
        stage_output_counts={"naabu": open_endpoint_count},
        stats_update={"open_ports_count": open_endpoint_count}
    )

    return True, discovered_ports
