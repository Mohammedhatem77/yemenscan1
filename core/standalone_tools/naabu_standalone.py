"""
Isolated Standalone Naabu Port Scanning Engine for YemenScan.

Executes high-speed TCP port discovery independently inside Docker without
importing any sequential pipeline or Stage 0 modules (`stage1_discovery`,
`origin_recon`, `stage2_web_probing`, `stage3_vulnerabilities`, `pipeline`,
`sequential_execution_planner`, or `execution_engine`).

Fixes the legacy standalone bug where user-provided `ports` were accepted by
the API and silently discarded, and enforces a strict allowlist validator
against flag injection and resource-exhaustion (DoS) port ranges.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from core.runner import run_docker_tool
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

    raw = ports.strip()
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
    strips whitespace, scheme, path, trailing port, and trailing dots.
    """
    if not target or not isinstance(target, str):
        return None
    t = target.strip().lower()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0]
    if t.startswith("["):
        # Bracketed IPv6 literal, e.g. [2001:db8::1]:8080
        if "]" in t:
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


def parse_naabu_output(raw_lines: List[str], primary_target: str) -> Dict[str, Any]:
    """
    Parses raw Naabu JSONL lines into deduplicated, validated, and prioritized
    `host:port` endpoints.
    """
    seen_endpoints: Set[Tuple[str, int]] = set()
    discovered_ports: List[str] = []
    invalid_count = 0
    duplicate_count = 0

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

        target_host = ""
        if host_val and isinstance(host_val, str) and host_val.strip():
            candidate = host_val.strip().rstrip(".").lower()
            if candidate.count(":") == 1:
                candidate = candidate.split(":", 1)[0]
            if candidate:
                target_host = candidate

        if not target_host and ip_val and isinstance(ip_val, str) and ip_val.strip():
            candidate = ip_val.strip()
            if candidate.count(":") == 1:
                candidate = candidate.split(":", 1)[0]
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
        discovered_ports.append(f"{target_host}:{port_num}")

    discovered_ports = prioritize_ports(discovered_ports, primary_target or "")
    unique_ports = {int(p.rsplit(":", 1)[-1]) for p in discovered_ports if ":" in p}

    return {
        "open_ports": discovered_ports,
        "raw_count": len(raw_lines),
        "valid_count": len(discovered_ports),
        "invalid_count": invalid_count,
        "duplicate_count": duplicate_count,
        "unique_port_count": len(unique_ports),
    }


def _estimate_ports_volume(mode_label: str, ports_spec: str) -> int:
    """Returns approximate number of ports requested for timeout/rate tuning."""
    if mode_label == "top-1000":
        return 1000
    if mode_label == "top-100":
        return 100
    if mode_label == "curated-34":
        return len(DEFAULT_STANDALONE_SCANNED_PORTS)
    total = 0
    for token in ports_spec.split(","):
        if "-" in token:
            s, e = token.split("-", 1)
            total += int(e) - int(s) + 1
        else:
            total += 1
    return total


def run_standalone_naabu(
    target: str,
    ports: Optional[str] = None,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Runs Naabu independently against a single host or IP inside Docker,
    honoring validated custom ports or presets and returning the standalone payload.
    """
    clean_target = normalize_target_host(target)
    if not clean_target:
        raise ValueError("يرجى إدخال هدف صالح (نطاق أو عنوان IP) لفحص المنافذ.")

    # Defense-in-depth validation even when invoked directly outside the HTTP router
    port_flags, mode_label, ports_spec = validate_and_normalize_ports(ports)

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
        log_message=f"بدء فحص المنافذ المستقل (Naabu) للهدف {clean_target} (النطاق: {mode_label})...",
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

    port_volume = _estimate_ports_volume(mode_label, ports_spec)
    rate_val = "150" if port_volume > 200 else "100"
    calc_timeout = 360 if port_volume > 200 else 240

    args: List[str] = [
        "-list", "/data/naabu_targets.txt",
        "-silent",
        *port_flags,
        "-s", "c",
        "-duc",
        "-iv", "4",
        "-Pn",
        "-timeout", "5s",
        "-retries", "3",
        "-rate", rate_val,
        "-verify",
        "-json",
        "-o", "/data/naabu_raw.jsonl",
    ]

    if is_authorized_local_target(clean_target):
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

    ok, output = run_docker_tool(**docker_kwargs)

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
            "input_count": 1,
            "raw_count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "duplicate_count": 0,
            "open_endpoint_count": 0,
            "unique_port_count": 0,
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
            progress=85,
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
            "open_ports_count": 0,
            "unique_port_count": 0,
            "open_ports": [],
            "error": err_msg,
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

    parsed = parse_naabu_output(raw_lines, clean_target)
    open_ports: List[str] = parsed["open_ports"]
    valid_count: int = parsed["valid_count"]
    unique_port_count: int = parsed["unique_port_count"]

    with open(ports_file, "w", encoding="utf-8", newline="\n") as pf:
        for ep in open_ports:
            pf.write(f"{ep}\n")

    metadata = {
        "tool": "naabu",
        "mode": "standalone",
        "status": "completed",
        "target": clean_target,
        "ports_mode": mode_label,
        "ports_spec": ports_spec,
        "input_count": 1,
        "raw_count": parsed["raw_count"],
        "valid_count": valid_count,
        "invalid_count": parsed["invalid_count"],
        "duplicate_count": parsed["duplicate_count"],
        "open_endpoint_count": valid_count,
        "unique_port_count": unique_port_count,
        "rate": int(rate_val),
        "retries": 3,
        "timeout": "5s",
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
            f"({unique_port_count} منفذاً فريداً)."
        )
        tool_res = "success"
    else:
        log_msg = "اكتمل Naabu المستقل: لم يتم اكتشاف أي منافذ مفتوحة ضمن النطاق المحدد (0 منافذ)."
        tool_res = "empty"

    update_standalone_status(
        scan_id,
        "naabu",
        status="running",
        progress=85,
        log_message=log_msg,
        tool_status={"naabu": tool_res},
        stats_update={"open_ports_count": valid_count},
    )

    return {
        "tool": "naabu",
        "status": "success",
        "scan_id": run_id,
        "target": clean_target,
        "ports_scanned": ports_spec,
        "ports_mode": mode_label,
        "open_ports_count": valid_count,
        "unique_port_count": unique_port_count,
        "open_ports": open_ports,
    }
