"""
YemScan — Phase 7.2.1: Shared Secure Headless Execution Readiness Service.

Provides:
  1. Hardened Docker + Chromium runtime builders shared across sequential and
     independent scanning layers without duplicating security controls.
  2. Strict browser sandbox preservation (NO `--no-sandbox`, NO `--privileged`,
     NO `seccomp=unconfined`, NO root container UID, NO Docker socket mounts).
  3. Server-verified `HeadlessReadinessService` verifying:
       - Chromium availability & version inside pinned Nuclei Docker image
       - Nuclei engine headless compatibility (`-lha` & `-headless -cdpe`)
       - Real isolated container execution with JavaScript DOM evaluation
       - Browser & container isolation invariants (`uid!=0`, `CapEff=0`,
         `NoNewPrivs=1`, `Seccomp=2`, `--read-only` `/`, nested PID/User NS,
         blocked unauthorized syscalls & external egress)
       - `/dev/shm` sizing, memory/PID limits, and clean process/temp teardown
  4. Never trusts user-supplied flags to assert headless availability.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple

from core.nuclei_shared import (
    NUCLEI_DOCKER_IMAGE,
    NUCLEI_ENGINE_DIGEST,
    NUCLEI_ENGINE_VERSION,
    NUCLEI_HEADLESS_BROWSER_PATH,
    NUCLEI_HEADLESS_CDP_HOST,
    NUCLEI_HEADLESS_CDP_PORT,
    NUCLEI_HEADLESS_MEMORY_LIMIT,
    NUCLEI_HEADLESS_MIN_SHM_BYTES,
    NUCLEI_HEADLESS_PIDS_LIMIT,
    NUCLEI_HEADLESS_SECCOMP_PROFILE,
    NUCLEI_HEADLESS_SHM_SIZE,
    NUCLEI_HEADLESS_TMPFS_SPEC,
    NUCLEI_HEADLESS_UID_GID,
)
from core.runner import (
    check_active_lifecycle,
    get_active_execution_context,
    get_docker_cmd,
    get_docker_volume_path,
    is_lifecycle_abort_exception,
    register_attempt_subprocess,
    report_lifecycle_liveness,
    unregister_attempt_subprocess,
)
from core.runtime_diagnostics import (
    GLOBAL_RESOURCE_MANAGER,
    OperationalErrorCategory,
    classify_operational_error,
    finalize_container_termination,
    is_protected_container_name,
    redact_diagnostic_text,
)

logger = logging.getLogger("yemenscan.headless_readiness")
_ORIG_SUBPROCESS_RUN = subprocess.run

_SIZE_RE = re.compile(r"^(\d+)([kmgKMG]?)$")
_SAFE_SCOPE_RE = re.compile(r"^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9\-.*]*[a-zA-Z0-9])?$")
_DANGEROUS_SECCOMP_SYSCALLS_FOR_ANYONE = frozenset({
    "mount",
    "umount",
    "umount2",
    "bpf",
    "ptrace",
    "kexec_load",
    "init_module",
    "finit_module",
    "perf_event_open",
    "reboot",
    "swapon",
    "swapoff",
    "open_by_handle_at",
})
_FORBIDDEN_MOUNT_SNIPPETS = (
    "docker.sock",
    "/etc/shadow",
    "/etc/passwd",
    ".env",
)


class HeadlessConfigurationError(ValueError):
    """Raised when Headless container or browser isolation configuration violates policy."""


def parse_size_bytes(size_spec: str) -> int:
    """Parse Docker size notation (`512m`, `1g`, `1073741824`) into bytes."""
    m = _SIZE_RE.match((size_spec or "").strip())
    if not m:
        raise HeadlessConfigurationError(f"Invalid size specification: {size_spec!r}")
    val = int(m.group(1))
    unit = m.group(2).lower()
    mult = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[unit]
    return val * mult


def validate_seccomp_profile(profile_path: str) -> Dict[str, Any]:
    """
    Validate that the scoped seccomp profile exists, defaults to SCMP_ACT_ERRNO,
    and does not allow dangerous container-escape syscalls unconditionally.
    """
    if not profile_path or not os.path.isfile(profile_path):
        raise HeadlessConfigurationError(f"Seccomp profile missing: {profile_path}")

    try:
        with open(profile_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        raise HeadlessConfigurationError(f"Invalid seccomp JSON ({profile_path}): {exc}") from exc

    if data.get("defaultAction") != "SCMP_ACT_ERRNO":
        raise HeadlessConfigurationError(
            f"Seccomp defaultAction must be SCMP_ACT_ERRNO (got {data.get('defaultAction')!r})"
        )

    for rule in data.get("syscalls", []):
        if rule.get("action") == "SCMP_ACT_ALLOW" and not rule.get("includes"):
            unconditional = set(rule.get("names") or []) & _DANGEROUS_SECCOMP_SYSCALLS_FOR_ANYONE
            if unconditional:
                raise HeadlessConfigurationError(
                    f"Seccomp profile unconditionally allows restricted syscalls: {sorted(unconditional)}"
                )

    return data


def _default_headless_probe_timeout_seconds() -> int:
    try:
        val = int(os.getenv("YEMENSCAN_HEADLESS_PROBE_TIMEOUT_SECONDS", "150"))
        return max(30, val)
    except (TypeError, ValueError):
        return 150


@dataclass
class HeadlessEnvironmentConfig:
    """Immutable hardened runtime configuration for isolated Headless Nuclei containers."""
    docker_image: str = NUCLEI_DOCKER_IMAGE
    engine_version: str = NUCLEI_ENGINE_VERSION
    engine_digest: str = NUCLEI_ENGINE_DIGEST
    browser_path: str = NUCLEI_HEADLESS_BROWSER_PATH
    seccomp_profile_path: str = NUCLEI_HEADLESS_SECCOMP_PROFILE
    container_user: str = NUCLEI_HEADLESS_UID_GID
    shm_size: str = NUCLEI_HEADLESS_SHM_SIZE
    tmpfs_spec: str = NUCLEI_HEADLESS_TMPFS_SPEC
    memory_limit: str = NUCLEI_HEADLESS_MEMORY_LIMIT
    pids_limit: int = NUCLEI_HEADLESS_PIDS_LIMIT
    cdp_host: str = NUCLEI_HEADLESS_CDP_HOST
    cdp_port: int = NUCLEI_HEADLESS_CDP_PORT
    startup_timeout_seconds: int = 30
    probe_timeout_seconds: int = field(default_factory=_default_headless_probe_timeout_seconds)
    cpu_limit: Optional[float] = 2.0
    diagnostics_dir: Optional[str] = None

    def validate(self) -> None:
        """Fail closed if any container or sandbox security control is weakened."""
        if not self.docker_image or "@" not in self.docker_image:
            raise HeadlessConfigurationError("Docker image must be pinned with sha256 digest")

        parts = (self.container_user or "").strip().split(":")
        if len(parts) != 2 or not all(p.isdigit() for p in parts):
            raise HeadlessConfigurationError(
                f"container_user must be numeric uid:gid (got {self.container_user!r})"
            )
        uid, gid = int(parts[0]), int(parts[1])
        if uid <= 0 or gid <= 0:
            raise HeadlessConfigurationError(
                f"container_user must be non-root (got uid={uid}, gid={gid})"
            )

        if parse_size_bytes(self.shm_size) < NUCLEI_HEADLESS_MIN_SHM_BYTES:
            raise HeadlessConfigurationError(
                f"shm_size must be >= 512m for Chromium sandboxed stability (got {self.shm_size!r})"
            )

        if self.pids_limit <= 0 or self.pids_limit > 2048:
            raise HeadlessConfigurationError(f"pids_limit out of safe range: {self.pids_limit}")

        if self.cpu_limit is not None and float(self.cpu_limit) <= 0.0:
            raise HeadlessConfigurationError(f"cpu_limit must be positive (got {self.cpu_limit!r})")

        raw_env_cpu = (os.getenv("YEMENSCAN_TOOL_NUCLEI_HEADLESS_CPUS") or "").strip()
        if raw_env_cpu:
            try:
                parsed_env_cpu = float(raw_env_cpu)
            except ValueError as exc:
                raise HeadlessConfigurationError(
                    f"Invalid YEMENSCAN_TOOL_NUCLEI_HEADLESS_CPUS value: {raw_env_cpu!r}"
                ) from exc
            if not (parsed_env_cpu > 0.0):
                raise HeadlessConfigurationError(
                    f"YEMENSCAN_TOOL_NUCLEI_HEADLESS_CPUS must be positive (got {raw_env_cpu!r})"
                )

        if self.cdp_host != "127.0.0.1":
            raise HeadlessConfigurationError(
                f"CDP debugging endpoint must bind loopback 127.0.0.1 only (got {self.cdp_host!r})"
            )

        if not (1024 <= self.cdp_port <= 65535):
            raise HeadlessConfigurationError(f"Invalid CDP port: {self.cdp_port}")

        validate_seccomp_profile(self.seccomp_profile_path)


def build_host_resolver_rules(authorized_scopes: Sequence[str] = ()) -> str:
    """
    Build Chromium `--host-resolver-rules` blocking all DNS resolution except
    loopback and explicitly authorized scan scope hosts.
    """
    excludes = ["localhost", "127.0.0.1"]
    seen = set(excludes)

    for raw in authorized_scopes:
        item = (raw or "").strip().lower().rstrip(".")
        if not item:
            continue
        # Strip scheme/port if caller passed URL or host:port
        if "://" in item:
            item = item.split("://", 1)[1].split("/", 1)[0]
        item = item.split(":", 1)[0]
        if not item or not _SAFE_SCOPE_RE.match(item):
            continue
        if item not in seen:
            seen.add(item)
            excludes.append(item)
        if item.startswith("*."):
            bare = item[2:]
            if bare and bare not in seen and _SAFE_SCOPE_RE.match(bare):
                seen.add(bare)
                excludes.append(bare)

    exclude_clauses = ", ".join(f"EXCLUDE {h}" for h in excludes)
    return f"MAP * ~NOTFOUND, {exclude_clauses}"


def build_chromium_launch_args(
    config: Optional[HeadlessEnvironmentConfig] = None,
    authorized_scopes: Sequence[str] = (),
    user_data_dir: str = "/tmp/chrome-profile",
    proxy_server: Optional[str] = None,
) -> List[str]:
    """
    Construct hardened Chromium flags preserving the Renderer/Zygote/Utility
    User-Namespace + Chroot + Seccomp-BPF sandbox (`--no-sandbox` NEVER emitted).

    Note: `--disable-gpu-sandbox` applies solely to the disabled `--disable-gpu`
    helper subprocess because Alpine 3.24 Chromium 150's Vulkan/SwANGLE probe hits
    an internal GPU BPF trap (`nr=0x148`) before fallback; all untrusted web
    content renderers, zygotes, and utility services stay strictly sandboxed.
    """
    cfg = config or HeadlessEnvironmentConfig()
    cfg.validate()

    resolver_rules = build_host_resolver_rules(authorized_scopes)
    args = [
        cfg.browser_path,
        "--headless",
        "--disable-gpu",
        "--use-gl=disabled",
        "--disable-gpu-sandbox",
        "--disable-crash-reporter",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-domain-reliability",
        "--disable-sync",
        "--disable-default-apps",
        "--disable-client-side-phishing-detection",
        "--metrics-recording-only",
        "--mute-audio",
        f"--host-resolver-rules={resolver_rules}",
        f"--remote-debugging-address={cfg.cdp_host}",
        f"--remote-debugging-port={cfg.cdp_port}",
        f"--user-data-dir={user_data_dir}",
    ]
    if proxy_server:
        args.extend([
            f"--proxy-server={proxy_server}",
            "--proxy-bypass-list=127.0.0.1;localhost",
        ])
    if "--no-sandbox" in args:
        raise HeadlessConfigurationError("Refusing to emit --no-sandbox flag")
    return args


def build_hardened_docker_run_args(
    config: Optional[HeadlessEnvironmentConfig] = None,
    volume_mounts: Sequence[Tuple[str, str, str]] = (),
    network_mode: str = "none",
    container_name: Optional[str] = None,
    extra_labels: Optional[Dict[str, str]] = None,
    auto_remove: bool = True,
    cpu_limit: Optional[float] = None,
) -> List[str]:
    """
    Construct `docker run` arguments enforcing least privilege, read-only rootfs,
    scoped Moby-derived seccomp, non-root user, `/dev/shm` sizing, and resource limits.
    """
    cfg = config or HeadlessEnvironmentConfig()
    cfg.validate()

    docker_cmd = get_docker_cmd()
    args: List[str] = [
        docker_cmd,
        "run",
    ]
    if auto_remove:
        args.append("--rm")
    args.extend([
        "--init",
        "--network",
        network_mode,
    ])
    if container_name:
        safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", container_name)
        args.extend(["--name", safe_name])

    if extra_labels:
        for lk, lv in extra_labels.items():
            k_clean = re.sub(r"[^a-zA-Z0-9_.-]", "", str(lk or ""))
            v_clean = re.sub(r"[^a-zA-Z0-9_.:-]", "", str(lv or ""))
            if k_clean and v_clean:
                args.extend(["--label", f"{k_clean}={v_clean}"])

    eff_cpu = cpu_limit if cpu_limit is not None else cfg.cpu_limit
    raw_env_cpu = (os.getenv("YEMENSCAN_TOOL_NUCLEI_HEADLESS_CPUS") or "").strip()
    if cpu_limit is None and raw_env_cpu:
        eff_cpu = float(raw_env_cpu)

    args.extend([
        "-w", "/tmp",
        "--user", cfg.container_user,
        "--cap-drop=ALL",
        "--security-opt", "no-new-privileges:true",
        "--security-opt", f"seccomp={os.path.abspath(cfg.seccomp_profile_path)}",
        "--read-only",
        "--tmpfs", cfg.tmpfs_spec,
        "--shm-size", cfg.shm_size,
        "--pids-limit", str(cfg.pids_limit),
        "--ulimit", "core=0",
        "--memory", cfg.memory_limit,
        "-e", "HOME=/tmp/h",
        "-e", "XDG_CONFIG_HOME=/tmp/cfg",
        "-e", "XDG_CACHE_HOME=/tmp/cache",
    ])
    if eff_cpu is not None and float(eff_cpu) > 0.0:
        args.extend(["--cpus", f"{float(eff_cpu):.2f}"])

    for host_path, cont_path, mode in volume_mounts:
        norm_host = (host_path or "").replace("\\", "/").lower()
        norm_cont = (cont_path or "").replace("\\", "/").lower()
        for forbidden in _FORBIDDEN_MOUNT_SNIPPETS:
            if forbidden in norm_host or forbidden in norm_cont:
                raise HeadlessConfigurationError(
                    f"Forbidden mount path rejected ({host_path} -> {cont_path})"
                )
        if mode not in ("ro", "rw"):
            raise HeadlessConfigurationError(f"Invalid mount mode: {mode!r}")
        if norm_cont in ("/", "/etc", "/root", "/var", "/var/run"):
            raise HeadlessConfigurationError(f"Forbidden sensitive container mount target: {cont_path}")
        args.extend(["-v", f"{get_docker_volume_path(host_path)}:{cont_path}:{mode}"])

    return args


def build_cdp_container_entrypoint_script(
    nuclei_args: Sequence[str],
    config: Optional[HeadlessEnvironmentConfig] = None,
    authorized_scopes: Sequence[str] = (),
    user_data_dir: str = "/tmp/chrome-profile",
    proxy_server: Optional[str] = None,
) -> str:
    """
    Build container shell script that:
      1. Launches pre-installed Chromium with sandbox preserved (`-cdpe` mode).
      2. Fails fast (`exit 70`) if CDP endpoint never becomes ready, preventing
         Nuclei from attempting to download an unpinned browser over the network.
      3. Runs `nuclei -no-stdin -duc -nc -headless -cdpe "$WS_URL" ...`.
      4. Cleans up Chromium processes and temporary user-data-dir on exit.
    """
    cfg = config or HeadlessEnvironmentConfig()
    cfg.validate()

    for arg in nuclei_args:
        if arg in ("-sc", "-system-chrome"):
            # We intentionally forbid auto-spawning via go-rod in container because
            # go-rod hardcodes --no-sandbox whenever /.dockerenv exists.
            raise HeadlessConfigurationError("Do not pass -sc/-system-chrome with -cdpe entrypoint")

    chr_args = build_chromium_launch_args(
        config=cfg,
        authorized_scopes=authorized_scopes,
        user_data_dir=user_data_dir,
        proxy_server=proxy_server,
    )
    quoted_chr = " ".join(shlex.quote(a) for a in chr_args)
    quoted_nuc = " ".join(shlex.quote(a) for a in nuclei_args)
    wait_iters = max(4, cfg.startup_timeout_seconds * 4)

    return "\n".join([
        "set -u",
        f"mkdir -p /tmp/h /tmp/cfg /tmp/cache {shlex.quote(user_data_dir)}",
        "cd /tmp || true",
        "cleanup() {",
        '  if [ -n "${CHR_PID:-}" ]; then',
        '    kill "$CHR_PID" 2>/dev/null || true',
        '    wait "$CHR_PID" 2>/dev/null || true',
        "  fi",
        "  killall -TERM chromium chrome chrome_crashpad_handler 2>/dev/null || true",
        "  sleep 0.3",
        "  killall -KILL chromium chrome chrome_crashpad_handler 2>/dev/null || true",
        f"  rm -rf {shlex.quote(user_data_dir)}",
        "}",
        "trap cleanup EXIT INT TERM",
        f"{quoted_chr} >/tmp/chrome.log 2>&1 &",
        "CHR_PID=$!",
        'WS_URL=""',
        f"for i in $(seq 1 {wait_iters}); do",
        f"  JSON=$(wget -qO- http://{cfg.cdp_host}:{cfg.cdp_port}/json/version 2>/dev/null || true)",
        '  if [ -n "$JSON" ]; then',
        '    WS_URL=$(printf \'%s\' "$JSON" | sed -n \'s/.*"webSocketDebuggerUrl"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p\')',
        '    if [ -n "$WS_URL" ]; then break; fi',
        "  fi",
        "  if ! kill -0 \"$CHR_PID\" 2>/dev/null; then break; fi",
        "  sleep 0.25",
        "done",
        'if [ -z "$WS_URL" ]; then',
        '  echo "HEADLESS_BROWSER_START_FAILED" >&2',
        "  cat /tmp/chrome.log >&2 2>/dev/null || true",
        "  exit 70",
        "fi",
        f'nuclei -no-stdin -duc -nc -headless -cdpe "$WS_URL" {quoted_nuc}',
    ])


# ---------------------------------------------------------------------------
# Readiness Probe Models & Executor
# ---------------------------------------------------------------------------

@dataclass
class HeadlessProbeOutcome:
    """Raw structured diagnostics from isolated Headless readiness probe."""
    docker_available: bool
    browser_available: bool
    browser_binary_path: Optional[str]
    browser_version: Optional[str]
    engine_compatible: bool
    nuclei_headless_actions_ok: bool
    browser_launch_ok: bool
    js_execution_ok: bool
    nuclei_cdpe_scan_ok: bool
    non_root_ok: bool
    capabilities_dropped_ok: bool
    no_new_privs_ok: bool
    seccomp_active_ok: bool
    readonly_rootfs_ok: bool
    no_docker_sock_ok: bool
    dangerous_syscalls_blocked_ok: bool
    egress_blocked_ok: bool
    browser_sandbox_active_ok: bool
    no_sandbox_flag_absent_ok: bool
    shm_size_bytes: int
    resources_ok: bool
    cleanup_ok: bool
    blocking_reasons: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    raw_details: Dict[str, Any] = field(default_factory=dict)
    failed_stage: Optional[str] = None
    failure_category: Optional[str] = None
    missing_dependencies: List[str] = field(default_factory=list)
    redacted_browser_log: Optional[str] = None
    diagnostic_log_path: Optional[str] = None
    container_termination: Optional[Dict[str, Any]] = None
    probe_labels: Dict[str, str] = field(default_factory=dict)


@dataclass
class HeadlessReadinessReport:
    """Server-side verified Headless execution readiness verdict."""
    ready: bool
    checked_at: str
    elapsed_seconds: float
    engine_version: str
    engine_image: str
    engine_image_digest: str
    browser_available: bool
    browser_binary_path: Optional[str]
    browser_version: Optional[str]
    engine_compatible: bool
    browser_launch_ok: bool
    isolation_verified: bool
    resources_ok: bool
    blocking_reasons: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    security_evidence: Dict[str, Any] = field(default_factory=dict)
    functional_evidence: Dict[str, Any] = field(default_factory=dict)
    diagnostics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ready": self.ready,
            "checked_at": self.checked_at,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "engine_version": self.engine_version,
            "engine_image": self.engine_image,
            "engine_image_digest": self.engine_image_digest,
            "browser_available": self.browser_available,
            "browser_binary_path": self.browser_binary_path,
            "browser_version": self.browser_version,
            "engine_compatible": self.engine_compatible,
            "browser_launch_ok": self.browser_launch_ok,
            "isolation_verified": self.isolation_verified,
            "resources_ok": self.resources_ok,
            "blocking_reasons": list(self.blocking_reasons),
            "warnings": list(self.warnings),
            "security_evidence": dict(self.security_evidence),
            "functional_evidence": dict(self.functional_evidence),
            "diagnostics": dict(self.diagnostics),
        }


def cleanup_headless_probe_containers(probe_id: Optional[str] = None) -> List[str]:
    """
    Removes ONLY ephemeral Headless readiness probe containers (`yemenscan.role=headless_readiness_probe`).
    Never removes permanent infrastructure containers or scan-attempt containers.
    """
    docker_cmd = get_docker_cmd()
    filters = [
        "--filter", "label=yemenscan.managed=true",
        "--filter", "label=yemenscan.ephemeral=true",
        "--filter", "label=yemenscan.role=headless_readiness_probe",
    ]
    if probe_id:
        filters.extend(["--filter", f"label=yemenscan.probe_id={probe_id}"])

    removed: List[str] = []
    try:
        res = subprocess.run(
            [docker_cmd, "ps", "-a", "--format", "{{.ID}}\t{{.Names}}\t{{.Labels}}\t{{.State}}"] + filters,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5.0,
        )
        if res.returncode != 0 or not (res.stdout or "").strip():
            return []
        for line in res.stdout.strip().splitlines():
            parts = line.split("\t")
            cid = parts[0].strip() if len(parts) > 0 else ""
            cname = parts[1].strip() if len(parts) > 1 else cid
            labels_str = parts[2] if len(parts) > 2 else ""
            cstate = parts[3].strip().lower() if len(parts) > 3 else ""
            if not cid or is_protected_container_name(cname):
                continue
            if "yemenscan.scan_id=" in labels_str or "yemenscan.attempt_id=" in labels_str:
                continue
            # When sweeping orphaned probe containers without a specific probe_id, NEVER stop active probes.
            if not probe_id and cstate in ("running", "restarting", "paused"):
                continue
            try:
                rm_res = subprocess.run(
                    [docker_cmd, "rm", "-f", cid],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5.0,
                )
                if rm_res.returncode == 0:
                    removed.append(cname)
            except Exception:
                pass
    except Exception:
        pass
    return removed


class HeadlessProbeExecutor(Protocol):
    """Protocol for probing Headless readiness (enables deterministic unit testing)."""

    def run_probe(self, config: HeadlessEnvironmentConfig) -> HeadlessProbeOutcome:
        ...


class DockerHeadlessProbeExecutor:
    """
    Executes an isolated `--network none` Docker self-test against the pinned
    Nuclei image, proving browser availability, JS execution, Nuclei `-cdpe`
    compatibility, container/browser sandbox isolation, and resource cleanup.
    """

    def run_probe(self, config: HeadlessEnvironmentConfig) -> HeadlessProbeOutcome:
        _act_ctx = get_active_execution_context()
        _active_scan_id = _act_ctx.get("scan_id")
        _active_attempt_id = _act_ctx.get("attempt_id")
        check_active_lifecycle(_active_scan_id)

        config.validate()
        docker_cmd = get_docker_cmd()

        # Check pinned Docker image availability first (20s timeout handles slow Windows Docker Desktop)
        try:
            insp = subprocess.run(
                [docker_cmd, "image", "inspect", config.docker_image],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20.0,
            )
            if insp.returncode != 0:
                err = (insp.stderr or "").strip() or f"exit {insp.returncode}"
                return _failed_outcome(
                    docker_available=False,
                    reason=f"Pinned Docker image unavailable ({config.docker_image}): {err}",
                )
        except Exception as exc:
            return _failed_outcome(
                docker_available=False,
                reason=f"Docker daemon unreachable: {exc}",
            )

        probe_tmpl = """id: probe-headless-readiness
info:
  name: YemScan Headless Readiness Self-Test
  author: yemenscan
  severity: info
headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}"
      - action: waitload
      - action: script
        name: jsval
        args:
          code: |
            () => document.getElementById('r') ? document.getElementById('r').textContent : ''
    matchers:
      - type: word
        words:
          - "YEMSCAN_HEADLESS_JS_6X7=42"
    extractors:
      - type: kval
        part: jsval
        kval:
          - jsval
"""

        probe_parent: Optional[str] = None
        if os.getenv("HOST_PROJECT_DIR", "").strip():
            # Inside DooD worker/web containers, only shared project subdirs (like /app/scans)
            # map via HOST_PROJECT_DIR to the host filesystem for sibling docker run mounts.
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            shared_scans = os.path.join(base_dir, "scans")
            if os.path.isdir(shared_scans):
                probe_parent = os.path.join(shared_scans, ".headless_probe_tmp")
                os.makedirs(probe_parent, mode=0o755, exist_ok=True)
                try:
                    os.chmod(probe_parent, 0o755)
                except Exception:
                    pass

        with tempfile.TemporaryDirectory(prefix="yemenscan_headless_probe_", dir=probe_parent) as tmp_dir:
            try:
                os.chmod(tmp_dir, 0o755)
            except Exception:
                pass
            probe_yaml_path = os.path.join(tmp_dir, "probe.yaml")
            targets_txt_path = os.path.join(tmp_dir, "targets.txt")
            with open(probe_yaml_path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(probe_tmpl)
            with open(targets_txt_path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("http://127.0.0.1:18080/\n")
            for p_file in (probe_yaml_path, targets_txt_path):
                try:
                    os.chmod(p_file, 0o644)
                except Exception:
                    pass

            probe_id = uuid.uuid4().hex[:8]
            container_name = f"ys_headless_probe_{probe_id}"
            probe_labels = {
                "yemenscan.managed": "true",
                "yemenscan.ephemeral": "true",
                "yemenscan.role": "headless_readiness_probe",
                "yemenscan.probe_id": probe_id,
            }
            if _active_scan_id:
                probe_labels["yemenscan.scan_id"] = str(_active_scan_id)
            if _active_attempt_id:
                probe_labels["yemenscan.attempt_id"] = str(_active_attempt_id)
            diag_mount_dir = os.path.join(tmp_dir, "diag")
            os.makedirs(diag_mount_dir, exist_ok=True)
            try:
                os.chmod(diag_mount_dir, 0o777)
            except Exception:
                pass
            host_chrome_log = os.path.join(diag_mount_dir, "chrome.log")

            adm = GLOBAL_RESOURCE_MANAGER.admit_and_reserve(
                allocation_id=container_name,
                image=config.docker_image,
                volume_dir=tmp_dir,
                tool_profile="nuclei_headless",
                overrides={
                    "memory_limit": config.memory_limit,
                    "cpu_limit": config.cpu_limit,
                    "pids_limit": config.pids_limit,
                    "shm_size": config.shm_size,
                },
                docker_cmd=docker_cmd,
            )
            if not adm.admitted:
                return _failed_outcome(
                    docker_available=True,
                    reason=f"Insufficient runtime resources for headless probe: {adm.reason}",
                    failed_stage="resource_check",
                    failure_category=OperationalErrorCategory.RESOURCE_EXHAUSTION.value,
                    probe_labels=probe_labels,
                )

            try:
                eff_cpu_limit = adm.limits.cpu_limit if adm.limits is not None else config.cpu_limit
                docker_args = build_hardened_docker_run_args(
                    config=config,
                    volume_mounts=[(tmp_dir, "/in", "ro"), (diag_mount_dir, "/diag", "rw")],
                    network_mode="none",
                    container_name=container_name,
                    extra_labels=probe_labels,
                    auto_remove=False,
                    cpu_limit=eff_cpu_limit,
                )
                chr_args = build_chromium_launch_args(
                    config=config,
                    authorized_scopes=(),
                    user_data_dir="/tmp/prof",
                )
                quoted_chr = " ".join(shlex.quote(a) for a in chr_args)

                container_sh = "\n".join([
                    "set -u",
                    "mkdir -p /tmp/h /tmp/cfg /tmp/cache /tmp/prof",
                    "CHR_LOG=/diag/chrome.log",
                    "touch \"$CHR_LOG\" 2>/dev/null || CHR_LOG=/tmp/chrome.log",
                    "echo 'PROBE_STAGE=dependency_check'",
                    "MISSING_DEPS=''",
                    f"if [ -x {shlex.quote(config.browser_path)} ]; then echo \"PROBE_BIN={config.browser_path}\"; else echo \"PROBE_BIN=\"; MISSING_DEPS=\"$MISSING_DEPS chromium\"; fi",
                    "command -v nuclei >/dev/null 2>&1 || MISSING_DEPS=\"$MISSING_DEPS nuclei\"",
                    "command -v nc >/dev/null 2>&1 || MISSING_DEPS=\"$MISSING_DEPS nc\"",
                    "command -v wget >/dev/null 2>&1 || MISSING_DEPS=\"$MISSING_DEPS wget\"",
                    "echo \"PROBE_MISSING_DEPS=$(echo $MISSING_DEPS | xargs)\"",
                    f"VER_OUT=$({shlex.quote(config.browser_path)} --version 2>/dev/null || true)",
                    "echo \"PROBE_CHR_VER=$VER_OUT\"",
                    "LHA_OUT=$(nuclei -no-stdin -duc -nc -lha 2>&1 || true)",
                    "if printf '%s' \"$LHA_OUT\" | grep -q 'navigate' && printf '%s' \"$LHA_OUT\" | grep -q 'script'; then echo 'PROBE_LHA=OK'; else echo 'PROBE_LHA=FAIL'; fi",
                    "echo 'PROBE_STAGE=isolation_check'",
                    # Static container security inspection
                    "echo \"PROBE_UID=$(id -u):$(id -g)\"",
                    "grep -E '^(CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/self/status | sed 's/^/PROBE_STATUS_/'",
                    "mount | grep ' on / ' | head -n 1 | sed 's/^/PROBE_ROOTFS=/'",
                    "if [ ! -e /var/run/docker.sock ]; then echo 'PROBE_NO_SOCK=OK'; else echo 'PROBE_NO_SOCK=FAIL'; fi",
                    "SHM_KB=$(df -k /dev/shm | awk 'NR==2 {print $2}')",
                    "echo \"PROBE_SHM_KB=${SHM_KB:-0}\"",
                    "if unshare -m true 2>/dev/null; then echo 'PROBE_SYSCALL_BLOCK=FAIL'; else echo 'PROBE_SYSCALL_BLOCK=OK'; fi",
                    "if wget -T 2 -qO- http://example.com >/dev/null 2>&1; then echo 'PROBE_EGRESS_BLOCK=FAIL'; else echo 'PROBE_EGRESS_BLOCK=OK'; fi",
                    "echo 'PROBE_STAGE=browser_launch'",
                    # Local loopback HTTP server inside isolated container
                    "cat << 'EOF' > /tmp/handler.sh",
                    "while IFS= read -r line; do",
                    "  line=$(printf '%s' \"$line\" | tr -d '\\r')",
                    "  [ -z \"$line\" ] && break",
                    "done",
                    "BODY=\"<html><body><div id='r'>loading</div><script>document.getElementById('r').textContent='YEMSCAN_HEADLESS_JS_6X7='+(6*7);</script></body></html>\"",
                    "LEN=$(printf '%s' \"$BODY\" | wc -c)",
                    "printf 'HTTP/1.1 200 OK\\r\\nContent-Type: text/html\\r\\nContent-Length: %s\\r\\nConnection: close\\r\\n\\r\\n%s' \"$LEN\" \"$BODY\"",
                    "EOF",
                    "nc -lk -p 18080 -e /bin/sh /tmp/handler.sh &",
                    "SRV_PID=$!",
                    "cleanup() {",
                    "  if [ -n \"${CHR_PID:-}\" ]; then kill \"$CHR_PID\" 2>/dev/null || true; wait \"$CHR_PID\" 2>/dev/null || true; fi",
                    "  if [ -n \"${SRV_PID:-}\" ]; then kill \"$SRV_PID\" 2>/dev/null || true; wait \"$SRV_PID\" 2>/dev/null || true; fi",
                    "  rm -rf /tmp/prof",
                    "}",
                    "trap cleanup EXIT INT TERM",
                    f"{quoted_chr} >\"$CHR_LOG\" 2>&1 &",
                    "CHR_PID=$!",
                    "echo 'PROBE_STAGE=cdp_handshake'",
                    "WS_URL=\"\"",
                    "for i in $(seq 1 40); do",
                    f"  JSON=$(wget -qO- http://{config.cdp_host}:{config.cdp_port}/json/version 2>/dev/null || true)",
                    "  if [ -n \"$JSON\" ]; then",
                    "    WS_URL=$(printf '%s' \"$JSON\" | sed -n 's/.*\"webSocketDebuggerUrl\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p')",
                    "    [ -n \"$WS_URL\" ] && break",
                    "  fi",
                    "  if ! kill -0 \"$CHR_PID\" 2>/dev/null; then break; fi",
                    "  sleep 0.25",
                    "done",
                    "echo \"PROBE_WS_READY=$([ -n \"$WS_URL\" ] && echo OK || echo FAIL)\"",
                    "echo \"PROBE_WS_URL=$WS_URL\"",
                    # Inspect running Chromium children for active user/PID sandbox and absence of --no-sandbox
                    "NESTED_NS=0",
                    "NOSB_FOUND=0",
                    "for p in /proc/[0-9]*; do",
                    "  [ -r \"$p/status\" ] || continue",
                    "  NSPID=$(grep '^NSpid:' \"$p/status\" 2>/dev/null || true)",
                    "  CNT=$(printf '%s' \"$NSPID\" | wc -w)",
                    "  SC=$(grep '^Seccomp:' \"$p/status\" 2>/dev/null | awk '{print $2}')",
                    "  if [ \"$CNT\" -ge 3 ] && [ \"${SC:-0}\" = \"2\" ]; then NESTED_NS=$((NESTED_NS + 1)); fi",
                    "  if [ -r \"$p/cmdline\" ]; then",
                    "    CMDLINE=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null || true)",
                    "    case \"$CMDLINE\" in",
                    "      /usr/lib/chromium/*)",
                    "        case \"$CMDLINE\" in *--no-sandbox*) NOSB_FOUND=1 ;; esac",
                    "        ;;",
                    "    esac",
                    "  fi",
                    "done",
                    "echo \"PROBE_SANDBOX_NS_PROCS=$NESTED_NS\"",
                    "echo \"PROBE_NO_SANDBOX_ABSENT=$([ \"$NOSB_FOUND\" -eq 0 ] && echo OK || echo FAIL)\"",
                    "NUC_RC=70",
                    "if [ -n \"$WS_URL\" ]; then",
                    "  echo 'PROBE_STAGE=nuclei_cdpe_scan'",
                    "  NUC_OUT=$(nuclei -no-stdin -duc -nc -headless -cdpe \"$WS_URL\" -l /in/targets.txt -t /in/probe.yaml 2>&1)",
                    "  NUC_RC=$?",
                    "  echo \"PROBE_NUC_RC=$NUC_RC\"",
                    "  if printf '%s' \"$NUC_OUT\" | grep -q 'probe-headless-readiness' && printf '%s' \"$NUC_OUT\" | grep -q 'YEMSCAN_HEADLESS_JS_6X7=42'; then",
                    "    echo 'PROBE_JS_MATCH=OK'",
                    "  else",
                    "    echo 'PROBE_JS_MATCH=FAIL'",
                    "  fi",
                    "  printf '%s\\n' \"$NUC_OUT\" | sed 's/^/PROBE_NUC_LINE=/'",
                    "else",
                    "  echo 'PROBE_NUC_RC=70'",
                    "  echo 'PROBE_JS_MATCH=FAIL'",
                    "fi",
                    "if [ -z \"$WS_URL\" ] || [ \"$NUC_RC\" -ne 0 ]; then",
                    "  echo 'PROBE_CHROME_LOG_BEGIN'",
                    "  tail -n 80 \"$CHR_LOG\" 2>/dev/null || true",
                    "  echo 'PROBE_CHROME_LOG_END'",
                    "fi",
                    "echo 'PROBE_STAGE=teardown'",
                    # Explicit teardown verification
                    "kill \"$CHR_PID\" 2>/dev/null || true",
                    "wait \"$CHR_PID\" 2>/dev/null || true",
                    "CHR_PID=\"\"",
                    "killall -TERM chromium chrome chrome_crashpad_handler 2>/dev/null || true",
                    "for _k in 1 2 3 4 5 6; do",
                    "  REM=$(ps -o comm | grep -E '^(chromium|chrome)' || true)",
                    "  [ -z \"$REM\" ] && break",
                    "  sleep 0.25",
                    "done",
                    "if [ -n \"${REM:-}\" ]; then",
                    "  killall -KILL chromium chrome chrome_crashpad_handler 2>/dev/null || true",
                    "  sleep 0.25",
                    "  REM=$(ps -o comm | grep -E '^(chromium|chrome)' || true)",
                    "fi",
                    "rm -rf /tmp/prof",
                    "echo \"PROBE_CLEANUP=$([ -z \"${REM:-}\" ] && echo OK || echo FAIL)\"",
                    "echo 'PROBE_STAGE=complete'",
                ])

                cmd = docker_args + ["--entrypoint", "sh", config.docker_image, "-c", container_sh]
                check_active_lifecycle(_active_scan_id)
                started_iso = datetime.now(timezone.utc).isoformat()
                t0 = time.monotonic()
                proc = None
                timed_out_exc: Optional[subprocess.TimeoutExpired] = None
                exec_exc: Optional[Exception] = None
                _pop: Optional[subprocess.Popen] = None
                try:
                    use_interruptible_popen = (
                        subprocess.run is _ORIG_SUBPROCESS_RUN
                        and isinstance(getattr(subprocess, "Popen", None), type)
                    )
                    if use_interruptible_popen:
                        _pop = subprocess.Popen(
                            cmd,
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                        )
                        register_attempt_subprocess(_active_scan_id, _active_attempt_id, _pop)
                        _out_chunks: List[str] = []
                        _err_chunks: List[str] = []

                        def _drain_pipe(pipe_obj, bucket: List[str]) -> None:
                            try:
                                if pipe_obj is not None:
                                    bucket.append(pipe_obj.read() or "")
                            except Exception:
                                pass

                        _t_out = threading.Thread(target=_drain_pipe, args=(_pop.stdout, _out_chunks), daemon=True)
                        _t_err = threading.Thread(target=_drain_pipe, args=(_pop.stderr, _err_chunks), daemon=True)
                        _t_out.start()
                        _t_err.start()
                        _deadline = time.monotonic() + float(config.probe_timeout_seconds)
                        while _pop.poll() is None:
                            check_active_lifecycle(_active_scan_id)
                            report_lifecycle_liveness(
                                _active_scan_id,
                                state="running_silent",
                            )
                            if time.monotonic() >= _deadline:
                                try:
                                    _pop.kill()
                                except Exception:
                                    pass
                                _t_out.join(timeout=2.0)
                                _t_err.join(timeout=2.0)
                                raise subprocess.TimeoutExpired(
                                    cmd=cmd,
                                    timeout=config.probe_timeout_seconds,
                                    output="".join(_out_chunks),
                                    stderr="".join(_err_chunks),
                                )
                            time.sleep(0.25)
                        _t_out.join(timeout=2.0)
                        _t_err.join(timeout=2.0)
                        check_active_lifecycle(_active_scan_id)
                        proc = subprocess.CompletedProcess(
                            args=cmd,
                            returncode=int(_pop.returncode if _pop.returncode is not None else 0),
                            stdout="".join(_out_chunks),
                            stderr="".join(_err_chunks),
                        )
                    else:
                        proc = subprocess.run(
                            cmd,
                            stdin=subprocess.DEVNULL,
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            timeout=config.probe_timeout_seconds,
                        )
                        check_active_lifecycle(_active_scan_id)
                except subprocess.TimeoutExpired as exc:
                    timed_out_exc = exc
                except Exception as exc:
                    exec_exc = exc
                    if _pop is not None and _pop.poll() is None:
                        try:
                            _pop.kill()
                            _pop.wait(timeout=2.0)
                        except Exception:
                            pass
                finally:
                    unregister_attempt_subprocess(_active_scan_id, _active_attempt_id, _pop)
                    term_info, op_err = finalize_container_termination(
                        container_name=container_name,
                        tool_name="headless_readiness_probe",
                        expected_role="headless_readiness_probe",
                        proc_returncode=proc.returncode if proc is not None else None,
                        timed_out=(timed_out_exc is not None),
                        started_at_iso=started_iso,
                        finished_at_iso=datetime.now(timezone.utc).isoformat(),
                        elapsed_seconds=round(time.monotonic() - t0, 3),
                        stderr=(proc.stderr if proc is not None else None),
                        error_message=(str(timed_out_exc) if timed_out_exc else (str(exec_exc) if exec_exc else None)),
                        exception=timed_out_exc or exec_exc,
                        docker_cmd=docker_cmd,
                        kill_first=(timed_out_exc is not None or exec_exc is not None),
                    )
                if exec_exc is not None and is_lifecycle_abort_exception(exec_exc):
                    raise exec_exc

                host_chrome_redacted: Optional[str] = None
                if os.path.isfile(host_chrome_log):
                    try:
                        with open(host_chrome_log, "r", encoding="utf-8", errors="replace") as clf:
                            clines = clf.read().splitlines()[-80:]
                        raw_cl = "\n".join(clines).strip()
                        if raw_cl:
                            host_chrome_redacted = redact_diagnostic_text(raw_cl, max_chars=4000)
                    except Exception:
                        pass

                if timed_out_exc is not None:
                    p_out = getattr(timed_out_exc, "stdout", None) or getattr(timed_out_exc, "output", None) or ""
                    if isinstance(p_out, bytes):
                        p_out = p_out.decode("utf-8", errors="replace")
                    p_err = getattr(timed_out_exc, "stderr", None) or ""
                    if isinstance(p_err, bytes):
                        p_err = p_err.decode("utf-8", errors="replace")
                    parsed_partial = _parse_probe_output(
                        term_info.exit_code or 124,
                        p_out,
                        p_err,
                        container_termination=term_info.to_dict(),
                        probe_labels=probe_labels,
                        timed_out=True,
                    )
                    if not parsed_partial.redacted_browser_log:
                        if host_chrome_redacted:
                            parsed_partial.redacted_browser_log = host_chrome_redacted
                        else:
                            parsed_partial.raw_details["browser_log_unavailable_reason"] = (
                                "chrome_log_empty_or_not_created_before_termination"
                            )
                    timeout_reason = f"Headless readiness probe timed out after {config.probe_timeout_seconds}s: {timed_out_exc}"
                    parsed_partial.blocking_reasons.insert(0, timeout_reason)
                    if not parsed_partial.failed_stage or parsed_partial.failed_stage == "complete":
                        parsed_partial.failed_stage = "probe_timeout"
                    parsed_partial.failure_category = (
                        op_err.category.value if op_err is not None else OperationalErrorCategory.PROCESS_TIMEOUT.value
                    )
                    return parsed_partial

                if exec_exc is not None:
                    return _failed_outcome(
                        docker_available=True,
                        reason=f"Headless readiness probe execution failed: {exec_exc}",
                        failed_stage="container_execution",
                        failure_category=(
                            op_err.category.value if op_err is not None else OperationalErrorCategory.UNKNOWN_CAUSE.value
                        ),
                        redacted_browser_log=host_chrome_redacted,
                        container_termination=term_info.to_dict(),
                        probe_labels=probe_labels,
                    )

                out_res = _parse_probe_output(
                    proc.returncode,
                    proc.stdout or "",
                    proc.stderr or "",
                    container_termination=term_info.to_dict(),
                    probe_labels=probe_labels,
                )
                if not out_res.redacted_browser_log:
                    if host_chrome_redacted:
                        out_res.redacted_browser_log = host_chrome_redacted
                    elif not out_res.browser_launch_ok or not out_res.nuclei_cdpe_scan_ok:
                        out_res.raw_details["browser_log_unavailable_reason"] = (
                            "chrome_log_empty_or_not_created_before_termination"
                        )
                return out_res
            finally:
                GLOBAL_RESOURCE_MANAGER.release(container_name)


def _failed_outcome(
    docker_available: bool,
    reason: str,
    *,
    failed_stage: str = "pre_flight",
    failure_category: Optional[str] = None,
    missing_dependencies: Optional[List[str]] = None,
    redacted_browser_log: Optional[str] = None,
    container_termination: Optional[Dict[str, Any]] = None,
    probe_labels: Optional[Dict[str, str]] = None,
) -> HeadlessProbeOutcome:
    cat = failure_category or classify_operational_error(
        dependency_missing=(not docker_available),
        error_message=reason,
    ).category.value
    return HeadlessProbeOutcome(
        docker_available=docker_available,
        browser_available=False,
        browser_binary_path=None,
        browser_version=None,
        engine_compatible=False,
        nuclei_headless_actions_ok=False,
        browser_launch_ok=False,
        js_execution_ok=False,
        nuclei_cdpe_scan_ok=False,
        non_root_ok=False,
        capabilities_dropped_ok=False,
        no_new_privs_ok=False,
        seccomp_active_ok=False,
        readonly_rootfs_ok=False,
        no_docker_sock_ok=False,
        dangerous_syscalls_blocked_ok=False,
        egress_blocked_ok=False,
        browser_sandbox_active_ok=False,
        no_sandbox_flag_absent_ok=False,
        shm_size_bytes=0,
        resources_ok=False,
        cleanup_ok=False,
        blocking_reasons=[redact_diagnostic_text(reason, max_chars=500)],
        failed_stage=failed_stage,
        failure_category=cat,
        missing_dependencies=list(missing_dependencies or []),
        redacted_browser_log=redact_diagnostic_text(redacted_browser_log, max_chars=4000) if redacted_browser_log else None,
        container_termination=container_termination,
        probe_labels=dict(probe_labels or {}),
    )


def _parse_probe_output(
    returncode: int,
    stdout: str,
    stderr: str,
    *,
    container_termination: Optional[Dict[str, Any]] = None,
    probe_labels: Optional[Dict[str, str]] = None,
    timed_out: bool = False,
) -> HeadlessProbeOutcome:
    kv: Dict[str, str] = {}
    nuc_lines: List[str] = []
    chrome_log_lines: List[str] = []
    in_chrome_log = False
    for raw in stdout.splitlines():
        line = raw.strip()
        if line == "PROBE_CHROME_LOG_BEGIN":
            in_chrome_log = True
            continue
        if line == "PROBE_CHROME_LOG_END":
            in_chrome_log = False
            continue
        if in_chrome_log:
            chrome_log_lines.append(raw)
            continue
        if line.startswith("PROBE_NUC_LINE="):
            nuc_lines.append(line[len("PROBE_NUC_LINE="):])
        elif line.startswith("PROBE_STATUS_"):
            rest = line[len("PROBE_STATUS_"):]
            if ":" in rest:
                k, v = rest.split(":", 1)
                kv[f"STATUS_{k.strip()}"] = v.strip()
        elif line.startswith("PROBE_") and "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()

    browser_bin = kv.get("PROBE_BIN") or None
    browser_ver = kv.get("PROBE_CHR_VER") or None
    browser_available = bool(
        browser_bin
        and browser_ver
        and re.match(r"^(?:chromium|google chrome)\s+\d+\.", browser_ver.strip(), re.IGNORECASE)
    )

    lha_ok = kv.get("PROBE_LHA") == "OK"
    ws_ready = kv.get("PROBE_WS_READY") == "OK"
    js_match = kv.get("PROBE_JS_MATCH") == "OK"
    nuc_rc = kv.get("PROBE_NUC_RC")
    nuc_scan_ok = (nuc_rc == "0") and js_match

    non_root_ok = False
    uid_gid = kv.get("PROBE_UID", "")
    if ":" in uid_gid:
        u_s, g_s = uid_gid.split(":", 1)
        non_root_ok = u_s.isdigit() and g_s.isdigit() and int(u_s) > 0 and int(g_s) > 0

    cap_eff_ok = kv.get("STATUS_CapEff") == "0000000000000000"
    cap_bnd_ok = kv.get("STATUS_CapBnd") == "0000000000000000"
    caps_dropped_ok = cap_eff_ok and cap_bnd_ok
    no_new_privs_ok = kv.get("STATUS_NoNewPrivs") == "1"
    seccomp_active_ok = kv.get("STATUS_Seccomp") == "2"

    rootfs = kv.get("PROBE_ROOTFS", "")
    readonly_ok = "(ro," in rootfs or ",ro," in rootfs or ",ro)" in rootfs

    no_sock_ok = kv.get("PROBE_NO_SOCK") == "OK"
    syscalls_blocked_ok = kv.get("PROBE_SYSCALL_BLOCK") == "OK"
    egress_blocked_ok = kv.get("PROBE_EGRESS_BLOCK") == "OK"

    ns_procs = int(kv.get("PROBE_SANDBOX_NS_PROCS", "0") or "0")
    browser_sandbox_ok = ns_procs >= 1
    no_sandbox_absent_ok = kv.get("PROBE_NO_SANDBOX_ABSENT") == "OK"

    shm_kb = int(kv.get("PROBE_SHM_KB", "0") or "0")
    shm_bytes = shm_kb * 1024
    resources_ok = shm_bytes >= NUCLEI_HEADLESS_MIN_SHM_BYTES
    cleanup_ok = kv.get("PROBE_CLEANUP") == "OK"

    engine_compatible = browser_available and lha_ok and ws_ready
    browser_launch_ok = ws_ready and nuc_scan_ok and js_match

    reasons: List[str] = []
    if returncode != 0 and not kv:
        reasons.append(f"Container probe failed (exit {returncode}): {(stderr or '').strip()[:300]}")
    if not browser_available:
        reasons.append("Chromium binary missing or failed version check")
    if not lha_ok:
        reasons.append("Nuclei headless action support check (-lha) failed")
    if not ws_ready:
        reasons.append("Chromium CDP WebSocket endpoint failed to start cleanly")
    if not nuc_scan_ok:
        reasons.append(f"Nuclei -headless -cdpe JS execution probe failed (rc={nuc_rc})")
    if not non_root_ok:
        reasons.append(f"Container did not run as non-root user (uid:gid={uid_gid})")
    if not caps_dropped_ok:
        reasons.append("Linux capabilities not fully dropped inside container")
    if not no_new_privs_ok:
        reasons.append("no-new-privileges flag is inactive inside container")
    if not seccomp_active_ok:
        reasons.append("Docker seccomp filtering is not active (Seccomp != 2)")
    if not readonly_ok:
        reasons.append("Container root filesystem is not mounted read-only")
    if not no_sock_ok:
        reasons.append("Docker socket unexpectedly accessible inside Headless container")
    if not syscalls_blocked_ok:
        reasons.append("Restricted namespace/mount syscalls were not blocked by seccomp")
    if not egress_blocked_ok:
        reasons.append("Unauthorized outbound network egress was not blocked")
    if not browser_sandbox_ok:
        reasons.append("Chromium renderer/zygote user+PID namespace sandbox processes not detected")
    if not no_sandbox_absent_ok:
        reasons.append("Insecure --no-sandbox flag detected on Chromium command line")
    if not resources_ok:
        reasons.append(f"Insufficient /dev/shm size ({shm_bytes} bytes < {NUCLEI_HEADLESS_MIN_SHM_BYTES})")
    if not cleanup_ok:
        reasons.append("Leftover Chromium child processes remained after teardown")

    last_stage = kv.get("PROBE_STAGE") or None
    post_dep_stage = last_stage in (
        "isolation_check",
        "browser_launch",
        "cdp_handshake",
        "nuclei_cdpe_scan",
    )
    missing_deps = [d for d in (kv.get("PROBE_MISSING_DEPS") or "").split() if d]
    if not browser_available and "chromium" not in missing_deps:
        if not (timed_out and post_dep_stage and "PROBE_BIN" not in kv):
            missing_deps.append("chromium")

    raw_chrome_log = "\n".join(chrome_log_lines).strip()
    redacted_chrome_log = redact_diagnostic_text(raw_chrome_log, max_chars=4000) if raw_chrome_log else None
    redacted_stderr = redact_diagnostic_text(stderr or "", max_chars=2000)

    oom_killed = (
        container_termination.get("oom_killed")
        if isinstance(container_termination, dict)
        else None
    )

    failed_stage: Optional[str] = None
    failure_category: Optional[str] = None
    if oom_killed is True:
        failed_stage = last_stage or "container_execution"
        failure_category = OperationalErrorCategory.OOM_KILL.value
    elif timed_out:
        failed_stage = last_stage or "probe_timeout"
        failure_category = OperationalErrorCategory.PROCESS_TIMEOUT.value
    elif not browser_available or missing_deps:
        failed_stage = "dependency_check"
        failure_category = OperationalErrorCategory.RUNTIME_DEPENDENCY_MISSING.value
    elif not lha_ok:
        failed_stage = "dependency_check"
        failure_category = OperationalErrorCategory.RUNTIME_DEPENDENCY_MISSING.value
    elif not resources_ok:
        failed_stage = "resource_check"
        failure_category = OperationalErrorCategory.RESOURCE_EXHAUSTION.value
    elif not (
        non_root_ok
        and caps_dropped_ok
        and no_new_privs_ok
        and seccomp_active_ok
        and readonly_ok
        and no_sock_ok
        and syscalls_blocked_ok
        and egress_blocked_ok
    ):
        failed_stage = "isolation_check"
        failure_category = OperationalErrorCategory.EGRESS_POLICY_DENIAL.value
    elif not ws_ready:
        failed_stage = "browser_launch"
        failure_category = classify_operational_error(
            exit_code=returncode,
            oom_killed=oom_killed,
            error_message="Chromium CDP WebSocket endpoint failed to start cleanly",
            stderr="\n".join(p for p in (redacted_chrome_log or "", redacted_stderr) if p),
        ).category.value
    elif not (browser_sandbox_ok and no_sandbox_absent_ok):
        failed_stage = "isolation_check"
        failure_category = OperationalErrorCategory.EGRESS_POLICY_DENIAL.value
    elif not nuc_scan_ok:
        failed_stage = "nuclei_cdpe_scan"
        failure_category = classify_operational_error(
            exit_code=int(nuc_rc) if (nuc_rc and nuc_rc.isdigit()) else returncode,
            oom_killed=oom_killed,
            error_message=f"Nuclei -headless -cdpe JS execution probe failed (rc={nuc_rc})",
            stderr="\n".join(p for p in (redacted_chrome_log or "", redacted_stderr) if p),
        ).category.value
    elif not cleanup_ok:
        failed_stage = "teardown"
        failure_category = OperationalErrorCategory.UNEXPECTED_TERMINATION.value
    elif reasons:
        failed_stage = last_stage or "probe_execution"
        failure_category = classify_operational_error(
            exit_code=returncode,
            oom_killed=oom_killed,
            error_message="; ".join(reasons[:2]),
            stderr=redacted_stderr,
        ).category.value

    return HeadlessProbeOutcome(
        docker_available=True,
        browser_available=browser_available,
        browser_binary_path=browser_bin,
        browser_version=browser_ver,
        engine_compatible=engine_compatible,
        nuclei_headless_actions_ok=lha_ok,
        browser_launch_ok=browser_launch_ok,
        js_execution_ok=js_match,
        nuclei_cdpe_scan_ok=nuc_scan_ok,
        non_root_ok=non_root_ok,
        capabilities_dropped_ok=caps_dropped_ok,
        no_new_privs_ok=no_new_privs_ok,
        seccomp_active_ok=seccomp_active_ok,
        readonly_rootfs_ok=readonly_ok,
        no_docker_sock_ok=no_sock_ok,
        dangerous_syscalls_blocked_ok=syscalls_blocked_ok,
        egress_blocked_ok=egress_blocked_ok,
        browser_sandbox_active_ok=browser_sandbox_ok,
        no_sandbox_flag_absent_ok=no_sandbox_absent_ok,
        shm_size_bytes=shm_bytes,
        resources_ok=resources_ok,
        cleanup_ok=cleanup_ok,
        blocking_reasons=reasons,
        warnings=[
            "GPU subprocess uses --disable-gpu-sandbox alongside --disable-gpu --use-gl=disabled due to Alpine 3.24 Chromium 150 Vulkan/BPF trap (nr=0x148); all Renderer/Zygote/Utility sandboxes remain enforced."
        ],
        raw_details={
            "ws_url_present": bool(kv.get("PROBE_WS_URL")),
            "sandbox_nested_ns_procs": ns_procs,
            "nuclei_output": [redact_diagnostic_text(ln, max_chars=400) for ln in nuc_lines],
            "last_probe_stage": last_stage,
            "redacted_stderr": redacted_stderr or None,
        },
        failed_stage=failed_stage,
        failure_category=failure_category,
        missing_dependencies=missing_deps,
        redacted_browser_log=redacted_chrome_log,
        container_termination=container_termination,
        probe_labels=dict(probe_labels or {}),
    )


def _persist_headless_failure_diagnostics(
    report: HeadlessReadinessReport,
    outcome: Optional[HeadlessProbeOutcome],
    diagnostics_dir: Optional[str] = None,
) -> Optional[str]:
    try:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        target_dir = diagnostics_dir or os.path.join(base_dir, "scans", ".headless_diagnostics")
        os.makedirs(target_dir, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        fname = f"headless_failure_{ts}_{uuid.uuid4().hex[:6]}.json"
        fpath = os.path.join(target_dir, fname)
        diag_section = report.diagnostics if isinstance(report.diagnostics, dict) else {}
        payload = {
            "checked_at": report.checked_at,
            "elapsed_seconds": round(report.elapsed_seconds, 3),
            "ready": False,
            "engine_image": report.engine_image,
            "failed_stage": (outcome.failed_stage if outcome else None) or diag_section.get("failed_stage") or "configuration_validation",
            "failure_category": (outcome.failure_category if outcome else None) or diag_section.get("failure_category") or "unknown_cause",
            "missing_dependencies": list(outcome.missing_dependencies) if outcome else list(diag_section.get("missing_dependencies") or []),
            "blocking_reasons": [redact_diagnostic_text(r, max_chars=500) for r in report.blocking_reasons],
            "redacted_browser_log": outcome.redacted_browser_log if outcome else diag_section.get("redacted_browser_log"),
            "redacted_stderr": (outcome.raw_details.get("redacted_stderr") if outcome else None),
            "container_termination": (outcome.container_termination if outcome else diag_section.get("container_termination")),
            "probe_labels": (dict(outcome.probe_labels) if outcome else dict(diag_section.get("probe_labels") or {})),
        }
        with open(fpath, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)

        # Retain at most 20 recent diagnostic snapshots
        existing = sorted(
            (
                os.path.join(target_dir, fn)
                for fn in os.listdir(target_dir)
                if fn.startswith("headless_failure_") and fn.endswith(".json")
            ),
            key=os.path.getmtime,
        )
        for stale in existing[:-20]:
            try:
                os.remove(stale)
            except Exception:
                pass
        return fpath
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Readiness Service
# ---------------------------------------------------------------------------

_GLOBAL_HEADLESS_READY_LOCK = threading.Lock()
_GLOBAL_HEADLESS_READY_CACHE: Dict[Tuple[str, str, str, str], Tuple["HeadlessReadinessReport", float]] = {}


class HeadlessReadinessService:
    """
    Shared server-side verifier determining whether Headless Nuclei templates
    have a compatible, sandboxed, resource-backed execution environment.
    """

    def __init__(
        self,
        config: Optional[HeadlessEnvironmentConfig] = None,
        executor: Optional[HeadlessProbeExecutor] = None,
        cache_ttl_seconds: Optional[float] = None,
    ) -> None:
        self.config = config or HeadlessEnvironmentConfig()
        self.executor: HeadlessProbeExecutor = executor or DockerHeadlessProbeExecutor()
        if cache_ttl_seconds is None:
            try:
                cache_ttl_seconds = float(os.getenv("YEMENSCAN_HEADLESS_CACHE_TTL_SECONDS", "900.0"))
            except (TypeError, ValueError):
                cache_ttl_seconds = 900.0
        self.cache_ttl_seconds = max(0.0, float(cache_ttl_seconds))
        self._lock = threading.Lock()
        self._cached_report: Optional[HeadlessReadinessReport] = None
        self._cached_at_mono: float = 0.0

    def _global_cache_key(self) -> Optional[Tuple[str, str, str, str]]:
        # Only share readiness across instances for the real Docker executor;
        # never share across custom/mock executors used by tests.
        if not isinstance(self.executor, DockerHeadlessProbeExecutor):
            return None
        return (
            str(self.config.docker_image or ""),
            str(self.config.engine_digest or ""),
            os.path.abspath(str(self.config.seccomp_profile_path or "")),
            str(self.config.browser_path or ""),
        )

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cached_report = None
            self._cached_at_mono = 0.0
        gkey = self._global_cache_key()
        if gkey is not None:
            with _GLOBAL_HEADLESS_READY_LOCK:
                _GLOBAL_HEADLESS_READY_CACHE.pop(gkey, None)

    def has_fresh_ready_report(self) -> bool:
        now_m = time.monotonic()
        with self._lock:
            if (
                self._cached_report is not None
                and bool(getattr(self._cached_report, "ready", False))
                and (now_m - self._cached_at_mono) < self.cache_ttl_seconds
            ):
                return True
        gkey = self._global_cache_key()
        if gkey is not None:
            with _GLOBAL_HEADLESS_READY_LOCK:
                g_ent = _GLOBAL_HEADLESS_READY_CACHE.get(gkey)
                if g_ent is not None and bool(getattr(g_ent[0], "ready", False)) and (now_m - g_ent[1]) < self.cache_ttl_seconds:
                    return True
        return False

    def check_readiness(self, force_refresh: bool = False) -> HeadlessReadinessReport:
        """
        Verify browser, compatibility, launch, isolation, and resources.
        Never trusts client-supplied readiness booleans.
        """
        with self._lock:
            now_m = time.monotonic()
            if (
                not force_refresh
                and self._cached_report is not None
                and (now_m - self._cached_at_mono) < self.cache_ttl_seconds
            ):
                return self._cached_report
        gkey = self._global_cache_key()
        if not force_refresh and gkey is not None:
            with _GLOBAL_HEADLESS_READY_LOCK:
                g_ent = _GLOBAL_HEADLESS_READY_CACHE.get(gkey)
                if (
                    g_ent is not None
                    and bool(getattr(g_ent[0], "ready", False))
                    and (time.monotonic() - g_ent[1]) < self.cache_ttl_seconds
                ):
                    with self._lock:
                        self._cached_report = g_ent[0]
                        self._cached_at_mono = g_ent[1]
                    return g_ent[0]

        t0 = time.monotonic()
        try:
            self.config.validate()
        except HeadlessConfigurationError as exc:
            report = HeadlessReadinessReport(
                ready=False,
                checked_at=datetime.now(timezone.utc).isoformat(),
                elapsed_seconds=time.monotonic() - t0,
                engine_version=self.config.engine_version,
                engine_image=self.config.docker_image,
                engine_image_digest=self.config.engine_digest,
                browser_available=False,
                browser_binary_path=None,
                browser_version=None,
                engine_compatible=False,
                browser_launch_ok=False,
                isolation_verified=False,
                resources_ok=False,
                blocking_reasons=[f"Invalid Headless security configuration: {exc}"],
                diagnostics={
                    "failed_stage": "configuration_validation",
                    "failure_category": OperationalErrorCategory.EGRESS_POLICY_DENIAL.value,
                    "missing_dependencies": [],
                    "diagnostic_log_path": None,
                    "elapsed_seconds": round(time.monotonic() - t0, 3),
                },
            )
            diag_path = _persist_headless_failure_diagnostics(
                report,
                None,
                diagnostics_dir=self.config.diagnostics_dir,
            )
            report.diagnostics["diagnostic_log_path"] = diag_path
            with self._lock:
                self._cached_report = report
                self._cached_at_mono = time.monotonic()
            return report

        outcome = self.executor.run_probe(self.config)
        elapsed = time.monotonic() - t0

        isolation_verified = (
            outcome.non_root_ok
            and outcome.capabilities_dropped_ok
            and outcome.no_new_privs_ok
            and outcome.seccomp_active_ok
            and outcome.readonly_rootfs_ok
            and outcome.no_docker_sock_ok
            and outcome.dangerous_syscalls_blocked_ok
            and outcome.egress_blocked_ok
            and outcome.browser_sandbox_active_ok
            and outcome.no_sandbox_flag_absent_ok
        )
        resources_ok = outcome.resources_ok and outcome.cleanup_ok

        ready = (
            outcome.docker_available
            and outcome.browser_available
            and outcome.engine_compatible
            and outcome.browser_launch_ok
            and isolation_verified
            and resources_ok
            and len(outcome.blocking_reasons) == 0
        )

        eff_failed_stage = outcome.failed_stage
        eff_failure_category = outcome.failure_category
        if not ready and not eff_failed_stage:
            if not outcome.docker_available:
                eff_failed_stage = "docker_availability"
                eff_failure_category = OperationalErrorCategory.RUNTIME_DEPENDENCY_MISSING.value
            elif not outcome.browser_available or not outcome.nuclei_headless_actions_ok:
                eff_failed_stage = "dependency_check"
                eff_failure_category = OperationalErrorCategory.RUNTIME_DEPENDENCY_MISSING.value
            elif not outcome.resources_ok:
                eff_failed_stage = "resource_check"
                eff_failure_category = OperationalErrorCategory.RESOURCE_EXHAUSTION.value
            elif not isolation_verified:
                eff_failed_stage = "isolation_check"
                eff_failure_category = OperationalErrorCategory.EGRESS_POLICY_DENIAL.value
            elif not outcome.browser_launch_ok:
                eff_failed_stage = "browser_launch"
                eff_failure_category = OperationalErrorCategory.UNEXPECTED_TERMINATION.value
            elif not outcome.cleanup_ok:
                eff_failed_stage = "teardown"
                eff_failure_category = OperationalErrorCategory.UNEXPECTED_TERMINATION.value

        diag_dict: Dict[str, Any] = {
            "elapsed_seconds": round(elapsed, 3),
            "failed_stage": None if ready else eff_failed_stage,
            "failure_category": None if ready else eff_failure_category,
            "missing_dependencies": list(outcome.missing_dependencies),
            "redacted_browser_log": outcome.redacted_browser_log,
            "container_termination": outcome.container_termination,
            "probe_labels": dict(outcome.probe_labels),
            "diagnostic_log_path": outcome.diagnostic_log_path,
        }

        report = HeadlessReadinessReport(
            ready=ready,
            checked_at=datetime.now(timezone.utc).isoformat(),
            elapsed_seconds=elapsed,
            engine_version=self.config.engine_version,
            engine_image=self.config.docker_image,
            engine_image_digest=self.config.engine_digest,
            browser_available=outcome.browser_available,
            browser_binary_path=outcome.browser_binary_path,
            browser_version=outcome.browser_version,
            engine_compatible=outcome.engine_compatible,
            browser_launch_ok=outcome.browser_launch_ok,
            isolation_verified=isolation_verified,
            resources_ok=resources_ok,
            blocking_reasons=list(outcome.blocking_reasons),
            warnings=list(outcome.warnings),
            security_evidence={
                "non_root_ok": outcome.non_root_ok,
                "capabilities_dropped_ok": outcome.capabilities_dropped_ok,
                "no_new_privs_ok": outcome.no_new_privs_ok,
                "seccomp_active_ok": outcome.seccomp_active_ok,
                "readonly_rootfs_ok": outcome.readonly_rootfs_ok,
                "no_docker_sock_ok": outcome.no_docker_sock_ok,
                "dangerous_syscalls_blocked_ok": outcome.dangerous_syscalls_blocked_ok,
                "egress_blocked_ok": outcome.egress_blocked_ok,
                "browser_sandbox_active_ok": outcome.browser_sandbox_active_ok,
                "no_sandbox_flag_absent_ok": outcome.no_sandbox_flag_absent_ok,
                "sandbox_nested_ns_procs": outcome.raw_details.get("sandbox_nested_ns_procs", 0),
                "cleanup_ok": outcome.cleanup_ok,
            },
            functional_evidence={
                "docker_available": outcome.docker_available,
                "nuclei_headless_actions_ok": outcome.nuclei_headless_actions_ok,
                "js_execution_ok": outcome.js_execution_ok,
                "nuclei_cdpe_scan_ok": outcome.nuclei_cdpe_scan_ok,
                "shm_size_bytes": outcome.shm_size_bytes,
                "nuclei_output": outcome.raw_details.get("nuclei_output", []),
            },
            diagnostics=diag_dict,
        )
        if not ready:
            persisted_path = _persist_headless_failure_diagnostics(
                report,
                outcome,
                diagnostics_dir=self.config.diagnostics_dir,
            )
            report.diagnostics["diagnostic_log_path"] = persisted_path
            outcome.diagnostic_log_path = persisted_path

        now_done = time.monotonic()
        with self._lock:
            self._cached_report = report
            self._cached_at_mono = now_done
        if gkey is not None and ready:
            with _GLOBAL_HEADLESS_READY_LOCK:
                _GLOBAL_HEADLESS_READY_CACHE[gkey] = (report, now_done)
        elif gkey is not None and not ready:
            with _GLOBAL_HEADLESS_READY_LOCK:
                _GLOBAL_HEADLESS_READY_CACHE.pop(gkey, None)
        return report
