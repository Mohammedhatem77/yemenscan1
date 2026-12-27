"""
YemScan — Task 02 Phase 2 Focused Verification & Acceptance Tests
Covers NET-F01..NET-F05, RUN-F01..RUN-F09, SEC-F01 using strictly isolated
synthetic HTTP/DNS fixtures and bounded ephemeral containers with deterministic
cleanup in `finally` blocks.
"""

from __future__ import annotations

import errno
import json
import logging
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import runner
from core.authorized_http_helper import AuthorizedHttpFetcher
from core.external_egress_controller import ExternalEgressControllerRuntime
from core.headless_readiness import (
    DockerHeadlessProbeExecutor,
    HeadlessEnvironmentConfig,
    HeadlessProbeOutcome,
    HeadlessReadinessService,
    _parse_probe_output,
    cleanup_headless_probe_containers,
)
from core.runtime_diagnostics import (
    OperationalErrorCategory,
    RuntimeResourceManager,
    classify_operational_error,
    finalize_container_termination,
    inspect_container_state,
    remove_container_safely,
)
from core.target_validator import verify_lab_network_isolation
from core.wapiti_session_extractor import discover_in_scope_openapi_spec_for_origin


def _docker_ok() -> bool:
    try:
        res = subprocess.run(
            [runner.get_docker_cmd(), "info"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10.0,
        )
        return res.returncode == 0
    except Exception:
        return False


def _image_exists(image: str) -> bool:
    try:
        res = subprocess.run(
            [runner.get_docker_cmd(), "image", "inspect", image],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10.0,
        )
        return res.returncode == 0
    except Exception:
        return False


def _dns_query_packet(name: str, qtype: int = 1, tid: int = 0x4242) -> bytes:
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".") if p) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, 1)


def _rcode(pkt: bytes) -> int:
    return struct.unpack("!H", pkt[2:4])[0] & 0x000F


# ---------------------------------------------------------------------------
# FIX-01: Authorized Helper Connectivity (NET-F01 .. NET-F03)
# ---------------------------------------------------------------------------


def test_net_f01_isolated_helper_http_fetches_synthetic_openapi():
    """NET-F01: Isolated helper connects cleanly to synthetic lab service inside Internal=True net while Worker stays isolated."""
    if not _docker_ok() or not _image_exists("yemenscan1-web:latest"):
        pytest.skip("Docker daemon or yemenscan1-web:latest unavailable")

    dcmd = runner.get_docker_cmd()
    suffix = uuid.uuid4().hex[:6]
    net_name = f"ys_diag_net_{suffix}"
    svc_name = f"ys_diag_openapi_{suffix}"
    work_dir = tempfile.mkdtemp(prefix="ys_net_f01_")
    spec_out = os.path.join(work_dir, "discovered_swagger.json")

    srv_script = (
        "import http.server, json\n"
        "SPEC = {'openapi':'3.0.0','info':{'title':'Synth','version':'1.0'},"
        "'paths':{'/api/v1/health':{'get':{'responses':{'200':{'description':'ok'}}}}}}\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "  def do_GET(self):\n"
        "    if self.path == '/openapi.json':\n"
        "      b = json.dumps(SPEC).encode()\n"
        "      self.send_response(200); self.send_header('Content-Type','application/json'); "
        "self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
        "    else:\n"
        "      self.send_response(404); self.end_headers()\n"
        "  def log_message(self, *a): pass\n"
        "http.server.HTTPServer(('0.0.0.0', 8080), H).serve_forever()\n"
    )

    try:
        subprocess.run(
            [dcmd, "network", "create", "--internal", "--label", "ys.diag=1", net_name],
            check=True,
            capture_output=True,
            timeout=15.0,
        )
        subprocess.run(
            [
                dcmd, "run", "-d", "--name", svc_name, "--label", "ys.diag=1",
                "--network", net_name, "--network-alias", "openapi-lab",
                "--memory", "128m", "--cpus", "0.25", "--pids-limit", "64",
                "--entrypoint", "python", "yemenscan1-web:latest", "-c", srv_script,
            ],
            check=True,
            capture_output=True,
            timeout=20.0,
        )
        time.sleep(2.0)

        # Verify Worker (yemenscan_prod_default) cannot resolve isolated service directly if Worker is running
        w_chk = subprocess.run(
            [dcmd, "inspect", "yemenscan_prod-worker-1", "--format", "{{.State.Running}}"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        if w_chk.returncode == 0 and w_chk.stdout.strip() == "true":
            w_res = subprocess.run(
                [
                    dcmd, "exec", "yemenscan_prod-worker-1", "python", "-c",
                    "import socket; socket.getaddrinfo('openapi-lab', 8080)",
                ],
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            assert w_res.returncode != 0

        # Verify discover_in_scope_openapi_spec_for_origin works via isolated_lab_docker without patching target_validator
        os.environ["YEMENSCAN_DISABLE_REDIS"] = "1"
        exec_ctx = {
            "authorization_mode": "local_lab",
            "network_mode": net_name,
            "authorized_hosts": ["openapi-lab"],
            "authorized_ports": [8080],
        }
        diag = {}
        from unittest.mock import patch
        with patch("core.wapiti_session_extractor.is_host_authorized_for_session_assets", return_value=(True, None)), \
             patch("core.authorized_http_helper.is_host_authorized_for_session_assets", return_value=(True, None)):
            info = discover_in_scope_openapi_spec_for_origin(
                origin="http://openapi-lab:8080",
                output_path=spec_out,
                authorized_scopes=["openapi-lab"],
                target_domain="openapi-lab",
                exec_ctx=exec_ctx,
                scan_id="scan_net_f01_test",
                diagnostics_out=diag,
            )

        assert info is not None
        assert info["paths_count"] == 1
        assert "/api/v1/health" in info["swagger_paths"]
        assert diag["outcome"] == "spec_discovered"
        assert diag["transport"] == "isolated_lab_docker"
        assert os.path.isfile(spec_out)
    finally:
        subprocess.run([dcmd, "rm", "-f", svc_name], capture_output=True, timeout=10.0)
        subprocess.run([dcmd, "network", "rm", net_name], capture_output=True, timeout=10.0)
        shutil.rmtree(work_dir, ignore_errors=True)


def test_net_f02_unauthorized_direct_and_unisolated_helper_blocked():
    """NET-F02: Metadata endpoints, out-of-scope hosts, network_mode='none', and non-internal networks remain strictly blocked."""
    fetcher_meta = AuthorizedHttpFetcher(origin="http://169.254.169.254", authorized_scopes=["169.254.169.254"])
    res_meta = fetcher_meta.fetch("http://169.254.169.254/latest/meta-data/")
    assert res_meta.ok is False
    assert res_meta.error_category == OperationalErrorCategory.EGRESS_POLICY_DENIAL.value

    fetcher_none = AuthorizedHttpFetcher(
        origin="http://127.0.0.1:8080",
        authorized_scopes=["127.0.0.1"],
        allow_loopback_for_tests=True,
        exec_ctx={"authorization_mode": "local_lab", "network_mode": "none"},
    )
    res_none = fetcher_none.fetch("http://127.0.0.1:8080/openapi.json")
    assert res_none.ok is False
    assert res_none.transport == "blocked"
    assert res_none.error_category == OperationalErrorCategory.EGRESS_POLICY_DENIAL.value

    if _docker_ok() and _image_exists("yemenscan1-web:latest"):
        ok_prod, prod_msg, _ = verify_lab_network_isolation("yemenscan_prod_default")
        if not ok_prod:
            # Non-internal default network must fail-closed if passed to isolated lab helper
            diag_bridge = {}
            res = discover_in_scope_openapi_spec_for_origin(
                origin="http://openapi-lab:8080",
                authorized_scopes=["openapi-lab"],
                target_domain="openapi-lab",
                exec_ctx={
                    "authorization_mode": "local_lab",
                    "network_mode": "bridge",
                    "authorized_hosts": ["openapi-lab"],
                    "authorized_ports": [8080],
                },
                diagnostics_out=diag_bridge,
            )
            assert res is None
            assert diag_bridge["outcome"] in ("authorization_blocked", "isolation_blocked")
            assert "egress_policy_denial" in diag_bridge.get("error_categories", [])


def test_net_f03_distinguish_not_found_unreachable_and_parse_failed(tmp_path):
    """NET-F03: Helper distinguishes not_found vs unreachable vs parse_failed vs spec_discovered accurately."""
    # 1. not_found (HTTP 404 everywhere)
    d_404 = {}
    r_404 = discover_in_scope_openapi_spec_for_origin(
        origin="https://app.example.com",
        authorized_scopes=["app.example.com"],
        allow_loopback_for_tests=True,
        http_get_fn=lambda u, t, v: (404, {"content-type": "text/html"}, "Not Found"),
        diagnostics_out=d_404,
    )
    assert r_404 is None
    assert d_404["outcome"] == "not_found"
    assert d_404["http_responses_received"] > 0
    assert d_404["network_errors_count"] == 0

    # 2. unreachable (network/DNS errors)
    d_unreach = {}
    def _raise_dns(u, t, v):
        raise socket.gaierror(-2, "Name or service not known")

    r_unreach = discover_in_scope_openapi_spec_for_origin(
        origin="https://app.example.com",
        authorized_scopes=["app.example.com"],
        allow_loopback_for_tests=True,
        http_get_fn=_raise_dns,
        diagnostics_out=d_unreach,
    )
    assert r_unreach is None
    assert d_unreach["outcome"] == "unreachable"
    assert d_unreach["http_responses_received"] == 0
    assert d_unreach["network_errors_count"] > 0
    assert "dns_failure" in d_unreach["error_categories"]

    # 3. parse_failed (HTTP 200 on openapi.json with invalid JSON/schema)
    d_parse = {}
    def _bad_json(u, t, v):
        if u.endswith("/openapi.json"):
            return (200, {"content-type": "application/json"}, "{not valid json!!!")
        return (404, {}, "")

    r_parse = discover_in_scope_openapi_spec_for_origin(
        origin="https://app.example.com",
        authorized_scopes=["app.example.com"],
        allow_loopback_for_tests=True,
        http_get_fn=_bad_json,
        diagnostics_out=d_parse,
    )
    assert r_parse is None
    assert d_parse["outcome"] == "parse_failed"
    assert d_parse["parse_failures_count"] >= 1


# ---------------------------------------------------------------------------
# FIX-02: DNS Observability (NET-F04 .. NET-F05)
# ---------------------------------------------------------------------------


def _start_udp_dns_stub(mode: str):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop = threading.Event()

    def _serve():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if mode == "ok":
                resp = bytearray(data[:2]) + b"\x81\x80" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:]
                sock.sendto(bytes(resp), addr)
            elif mode == "servfail":
                resp = bytearray(data)
                resp[2] = 0x81
                resp[3] = 0x82
                sock.sendto(bytes(resp), addr)
            elif mode == "bad_txid":
                resp = b"\x00\x00\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"
                sock.sendto(resp, addr)
            elif mode == "nxdomain":
                resp = bytearray(data)
                resp[2] = 0x81
                resp[3] = 0x83
                sock.sendto(bytes(resp), addr)
            elif mode == "drop":
                continue

    th = threading.Thread(target=_serve, daemon=True)
    th.start()
    return sock, port, stop, th


def test_net_f04_dns_observability_all_seven_outcomes_and_structured_logs(caplog):
    """NET-F04: ExternalEgressControllerRuntime distinguishes DNS outcomes (incl. NXDOMAIN & deterministic comm error) & logs structured events safely."""
    s_ok, p_ok, stop_ok, th_ok = _start_udp_dns_stub("ok")
    s_sf, p_sf, stop_sf, th_sf = _start_udp_dns_stub("servfail")
    s_nx, p_nx, stop_nx, th_nx = _start_udp_dns_stub("nxdomain")
    s_drop, p_drop, stop_drop, th_drop = _start_udp_dns_stub("drop")
    s_bad, p_bad, stop_bad, th_bad = _start_udp_dns_stub("bad_txid")

    class _RefusedUdpSocket:
        def settimeout(self, _t):
            pass

        def connect(self, _addr):
            raise ConnectionRefusedError(errno.ECONNREFUSED, "Deterministic UDP upstream refused")

        def send(self, _pkt):
            return 0

        def recv(self, _buf):
            return b""

        def close(self):
            pass

    try:
        with caplog.at_level(logging.INFO, logger="yemenscan.external_egress_controller"):
            rt_ok = ExternalEgressControllerRuntime(
                "ctrl-ok", "yemenscan_ext_egress", ["ok.example"], upstream_dns=f"127.0.0.1:{p_ok}", dns_timeout_seconds=0.3
            )
            assert _rcode(rt_ok.handle_dns_packet_sync(_dns_query_packet("ok.example"))) == 0
            assert _rcode(rt_ok.handle_dns_packet_sync(_dns_query_packet("blocked.invalid"))) == 5

            rt_sf = ExternalEgressControllerRuntime(
                "ctrl-sf", "yemenscan_ext_egress", ["ok.example"], upstream_dns=f"127.0.0.1:{p_sf}", dns_timeout_seconds=0.3
            )
            assert _rcode(rt_sf.handle_dns_packet_sync(_dns_query_packet("ok.example"))) == 2

            rt_nx = ExternalEgressControllerRuntime(
                "ctrl-nx", "yemenscan_ext_egress", ["ok.example"], upstream_dns=f"127.0.0.1:{p_nx}", dns_timeout_seconds=0.3
            )
            assert _rcode(rt_nx.handle_dns_packet_sync(_dns_query_packet("ok.example"))) == 3

            rt_to = ExternalEgressControllerRuntime(
                "ctrl-to", "yemenscan_ext_egress", ["ok.example"], upstream_dns=f"127.0.0.1:{p_drop}", dns_timeout_seconds=0.25
            )
            assert _rcode(rt_to.handle_dns_packet_sync(_dns_query_packet("ok.example"))) == 2

            rt_dead = ExternalEgressControllerRuntime(
                "ctrl-dead", "yemenscan_ext_egress", ["ok.example"], upstream_dns="127.0.0.1:5353", dns_timeout_seconds=0.3
            )
            with patch("core.external_egress_controller.socket.socket", return_value=_RefusedUdpSocket()):
                assert _rcode(rt_dead.handle_dns_packet_sync(_dns_query_packet("ok.example"))) == 2

            rt_bad = ExternalEgressControllerRuntime(
                "ctrl-bad", "yemenscan_ext_egress", ["ok.example"], upstream_dns=f"127.0.0.1:{p_bad}", dns_timeout_seconds=0.3
            )
            assert _rcode(rt_bad.handle_dns_packet_sync(_dns_query_packet("ok.example"))) == 2

            # Unexpected internal error remains fail-closed -> RCODE 2
            rt_err = ExternalEgressControllerRuntime(
                "ctrl-err", "yemenscan_ext_egress", ["ok.example"], upstream_dns="127.0.0.1:53"
            )
            rt_err.upstream_dns_port = "broken"  # type: ignore[assignment]
            assert _rcode(rt_err.handle_dns_packet_sync(_dns_query_packet("ok.example"))) == 2

        assert rt_ok.dns_outcomes["dns_success"] == 1
        assert rt_ok.dns_outcomes["policy_refusal"] == 1
        assert rt_ok.dns_queries_allowed == 1
        assert rt_ok.dns_queries_blocked == 1
        assert rt_sf.dns_outcomes["upstream_servfail"] == 1
        assert rt_nx.dns_outcomes["upstream_nxdomain"] == 1
        assert rt_nx.dns_outcomes["dns_success"] == 0
        assert rt_nx.dns_upstream_rcodes["3"] == 1
        assert rt_to.dns_outcomes["upstream_timeout"] == 1
        assert rt_dead.dns_outcomes["upstream_communication_failure"] == 1
        assert rt_bad.dns_outcomes["invalid_dns_response"] == 1
        assert rt_err.dns_outcomes["unexpected_internal_error"] == 1

        dns_events = [r.message for r in caplog.records if "DNS_EVENT" in r.message]
        assert len(dns_events) >= 6
        joined = "\n".join(dns_events)
        for expected in (
            "policy_refusal",
            "upstream_servfail",
            "upstream_nxdomain",
            "upstream_timeout",
            "upstream_communication_failure",
            "invalid_dns_response",
            "unexpected_internal_error",
        ):
            assert expected in joined
    finally:
        for ev, sk, th in (
            (stop_ok, s_ok, th_ok),
            (stop_sf, s_sf, th_sf),
            (stop_nx, s_nx, th_nx),
            (stop_drop, s_drop, th_drop),
            (stop_bad, s_bad, th_bad),
        ):
            ev.set()
            sk.close()
            th.join(timeout=2.0)


def test_net_f05_dns_wire_rcodes_and_scope_policy_unchanged():
    """NET-F05: DNS scope refusal RCODE=5, internal infra host block, and build_health_payload compatibility remain unchanged."""
    rt = ExternalEgressControllerRuntime(
        controller_id="ctrl-net-f05",
        network_name="yemenscan_ext_egress",
        authorized_scopes=["example.com", "db"],
        test_upstream_map={"example.com": "93.184.216.34"},
    )
    assert _rcode(rt.handle_dns_packet_sync(_dns_query_packet("example.com"))) == 0
    assert _rcode(rt.handle_dns_packet_sync(_dns_query_packet("db"))) == 5
    assert _rcode(rt.handle_dns_packet_sync(_dns_query_packet("evil.org"))) == 5
    payload = rt.build_health_payload()
    assert payload["dns_queries_allowed"] == 1
    assert payload["dns_queries_blocked"] == 2
    assert payload["dns_diagnostics"]["outcomes"]["dns_success"] == 1
    assert payload["dns_diagnostics"]["outcomes"]["policy_refusal"] == 2


# ---------------------------------------------------------------------------
# FIX-03 & FIX-04 & FIX-05 & FIX-06 (RUN-F01 .. RUN-F09, SEC-F01)
# ---------------------------------------------------------------------------


def test_run_f01_healthy_container_termination_record_persisted(tmp_path):
    """RUN-F01: Healthy container records complete termination metadata before removal."""
    if not _docker_ok() or not _image_exists("alpine:3.19"):
        pytest.skip("Docker daemon or alpine:3.19 unavailable")

    os.environ["YEMENSCAN_DISABLE_REDIS"] = "1"
    meta = {}
    runner.set_active_execution_context("scan_run_f01", attempt_id="att_f01_1")
    try:
        ok, out = runner.run_docker_tool(
            "alpine:3.19",
            ["sh", "-c", "echo RUN_F01_OK"],
            str(tmp_path),
            timeout=20,
            scan_id="scan_run_f01",
            exec_meta=meta,
            enforce_timeout=True,
        )
    finally:
        runner.clear_active_execution_context()

    assert ok is True
    assert "RUN_F01_OK" in out
    term = meta["container_termination"]
    for req_key in (
        "container_id", "tool_name", "scan_id", "execution_attempt_id", "exit_code",
        "oom_killed", "timed_out", "cancelled", "ownership_lost", "termination_reason",
        "start_time", "finish_time", "execution_duration_seconds", "cleanup_status",
    ):
        assert req_key in term
    assert term["container_id"]
    assert term["scan_id"] == "scan_run_f01"
    assert term["execution_attempt_id"] == "att_f01_1"
    assert term["exit_code"] == 0
    assert term["oom_killed"] is False
    assert term["termination_reason"] == "completed_normally"
    assert term["cleanup_status"] == "removed"
    assert meta["operational_error"] is None

    # Confirm no leftover container
    chk = subprocess.run(
        [runner.get_docker_cmd(), "ps", "-a", "--filter", f"name={term['container_name']}", "-q"],
        capture_output=True, text=True, timeout=5.0,
    )
    assert chk.stdout.strip() == ""


def test_run_f02_distinguish_oom_killed_vs_sigkill_vs_unknown_137(tmp_path):
    """RUN-F02: Real bounded OOM vs external SIGKILL vs missing-evidence 137 are never conflated."""
    # Pure invariant check: exit 137 without Docker inspect OOMKilled MUST NEVER be OOM_KILL
    unk_err = classify_operational_error(exit_code=137, oom_killed=None)
    assert unk_err.category == OperationalErrorCategory.UNEXPECTED_TERMINATION
    assert unk_err.evidence_based is False

    if not _docker_ok() or not _image_exists("alpine:3.19"):
        pytest.skip("Docker daemon or alpine:3.19 unavailable")

    dcmd = runner.get_docker_cmd()
    os.environ["YEMENSCAN_DISABLE_REDIS"] = "1"

    # 1. Real bounded OOM (24m limit, host cap simulated with plenty headroom via min_memory override)
    rmgr = RuntimeResourceManager(capacity_provider=lambda: (6 * 1024 * 1024 * 1024, 4.0))
    oom_meta = {}
    ok_oom, _ = runner.run_docker_tool(
        "alpine:3.19",
        ["sh", "-c", "x=$(head -c 100000000 /dev/zero | tr '\\0' a)"],
        str(tmp_path),
        timeout=30,
        scan_id="scan_run_f02_oom",
        exec_meta=oom_meta,
        enforce_timeout=True,
        resource_overrides={"memory_limit": "24m", "min_memory_limit": "24m"},
        resource_manager=rmgr,
    )
    assert ok_oom is False
    term_oom = oom_meta["container_termination"]
    assert term_oom["exit_code"] == 137
    assert term_oom["oom_killed"] is True
    assert term_oom["termination_reason"] == "oom_killed"
    assert term_oom["cleanup_status"] == "removed"
    assert oom_meta["operational_error"]["category"] == "oom_kill"

    # 2. Real external SIGKILL (exit 137 with OOMKilled=false)
    suffix = uuid.uuid4().hex[:6]
    kill_cname = f"ys_diag_sigkill_{suffix}"
    try:
        subprocess.run(
            [
                dcmd, "run", "-d", "--name", kill_cname,
                "--label", "ys.diag=1",
                "--label", "yemenscan.managed=true",
                "--label", "yemenscan.ephemeral=true",
                "--label", "yemenscan.role=diag_test",
                "--memory", "32m", "--cpus", "0.25", "--pids-limit", "64",
                "alpine:3.19", "sleep", "60",
            ],
            check=True, capture_output=True, timeout=15.0,
        )
        time.sleep(0.6)
        subprocess.run([dcmd, "kill", "-s", "KILL", kill_cname], check=True, capture_output=True, timeout=10.0)
        subprocess.run([dcmd, "wait", kill_cname], check=True, capture_output=True, timeout=10.0)

        term_kill, err_kill = finalize_container_termination(
            container_name=kill_cname,
            tool_name="diag_test",
            expected_role="diag_test",
            proc_returncode=137,
            docker_cmd=dcmd,
            kill_first=False,
        )
        assert term_kill.exit_code == 137
        assert term_kill.oom_killed is False
        assert term_kill.termination_reason == "sigkill_non_oom"
        assert term_kill.cleanup_status == "removed"
        assert err_kill is not None
        assert err_kill.category == OperationalErrorCategory.UNEXPECTED_TERMINATION
    finally:
        subprocess.run([dcmd, "rm", "-f", kill_cname], capture_output=True, timeout=5.0)


def test_run_f03_distinguish_timeout_vs_cancellation(tmp_path):
    """RUN-F03: Process timeout vs user cancellation recorded distinctly and containers cleaned up."""
    if not _docker_ok() or not _image_exists("alpine:3.19"):
        pytest.skip("Docker daemon or alpine:3.19 unavailable")

    os.environ["YEMENSCAN_DISABLE_REDIS"] = "1"
    to_meta = {}
    ok_to, _ = runner.run_docker_tool(
        "alpine:3.19",
        ["sleep", "60"],
        str(tmp_path),
        timeout=3,
        scan_id="scan_run_f03_to",
        exec_meta=to_meta,
        enforce_timeout=True,
    )
    assert ok_to is False
    assert to_meta["timed_out"] is True
    assert to_meta["container_termination"]["termination_reason"] == "process_timeout"
    assert to_meta["container_termination"]["cleanup_status"] == "removed"
    assert to_meta["operational_error"]["category"] == "process_timeout"

    can_meta = {}
    sid = "scan_run_f03_can"
    runner.clear_scan_cancelled(sid)
    t = threading.Timer(1.5, lambda: runner.mark_scan_cancelled(sid, reason="test_cancel"))
    t.start()
    try:
        with pytest.raises(runner.ScanCancelledException):
            runner.run_docker_tool(
                "alpine:3.19",
                ["sleep", "60"],
                str(tmp_path),
                timeout=30,
                scan_id=sid,
                exec_meta=can_meta,
                enforce_timeout=True,
            )
    finally:
        t.cancel()
        runner.clear_scan_cancelled(sid)

    assert can_meta["cancelled"] is True
    assert can_meta["container_termination"]["termination_reason"] == "user_cancellation"
    assert can_meta["container_termination"]["cleanup_status"] in ("removed", "already_gone")
    assert can_meta["operational_error"]["category"] == "user_cancellation"


def test_run_f04_safe_cleanup_after_inspect_and_failure_resilience():
    """RUN-F04: Failure during inspect never skips cleanup; failure during cleanup is recorded safely without crashing."""
    cleanup_called = []

    def _boom_inspect(cname, dcmd):
        raise RuntimeError("inspect daemon hiccup")

    def _ok_remove(cname, dcmd, **kwargs):
        cleanup_called.append(cname)
        return "removed", None

    term1, err1 = finalize_container_termination(
        container_name="ys_test_inspect_fail",
        tool_name="wapiti",
        proc_returncode=137,
        inspect_fn=_boom_inspect,
        remove_fn=_ok_remove,
    )
    assert cleanup_called == ["ys_test_inspect_fail"]
    assert term1.inspect_status == "failed"
    assert term1.cleanup_status == "removed"
    assert term1.oom_killed is None
    assert term1.termination_reason == "sigkill_cause_unknown"
    assert err1 is not None and err1.category == OperationalErrorCategory.UNEXPECTED_TERMINATION

    def _fail_remove(cname, dcmd, **kwargs):
        return "cleanup_failed", "permission denied"

    term2, _ = finalize_container_termination(
        container_name="ys_test_rm_fail",
        tool_name="wapiti",
        proc_returncode=0,
        inspect_fn=lambda c, d: {"status": "ok", "container_id": "abc", "exit_code": 0, "oom_killed": False},
        remove_fn=_fail_remove,
    )
    assert term2.cleanup_status == "cleanup_failed"
    assert term2.cleanup_error == "permission denied"


def test_run_f05_attempt_scoped_cleanup_never_touches_other_attempt_or_infra():
    """RUN-F05: Cleaning attempt 1 never removes attempt 2 under the same scan_id or permanent containers."""
    # Refuses permanent container unconditionally
    st_perm, _ = remove_container_safely("yemenscan_prod-db-1", expected_scan_id="any")
    assert st_perm == "refused_protected_container"

    if not _docker_ok() or not _image_exists("alpine:3.19"):
        pytest.skip("Docker daemon or alpine:3.19 unavailable")

    dcmd = runner.get_docker_cmd()
    suffix = uuid.uuid4().hex[:6]
    sid = f"scan_f05_{suffix}"
    c1 = f"ys_{sid}_att1_{suffix}"
    c2 = f"ys_{sid}_att2_{suffix}"
    try:
        for cname, att in ((c1, "att_1"), (c2, "att_2")):
            subprocess.run(
                [
                    dcmd, "run", "-d", "--name", cname,
                    "--label", "ys.diag=1",
                    "--label", "yemenscan.managed=true",
                    "--label", "yemenscan.ephemeral=true",
                    "--label", f"yemenscan.scan_id={sid}",
                    "--label", f"yemenscan.attempt_id={att}",
                    "--memory", "24m", "--cpus", "0.25", "--pids-limit", "32",
                    "alpine:3.19", "sleep", "60",
                ],
                check=True, capture_output=True, timeout=15.0,
            )

        # Cross-attempt refusal
        st_mismatch, _ = remove_container_safely(c2, dcmd, expected_scan_id=sid, expected_attempt_id="att_1")
        assert st_mismatch == "skipped_attempt_mismatch"

        # Scoped cleanup removes ONLY att_1
        removed = runner.cleanup_scan_containers(sid, attempt_id="att_1")
        assert removed == [c1]

        st_c2 = subprocess.run(
            [dcmd, "inspect", c2, "--format", "{{.State.Running}}"],
            capture_output=True, text=True, timeout=5.0,
        )
        assert st_c2.returncode == 0 and st_c2.stdout.strip() == "true"
    finally:
        subprocess.run([dcmd, "rm", "-f", c1, c2], capture_output=True, timeout=10.0)


def test_run_f06_configurable_resource_policy_applied_live(tmp_path, monkeypatch):
    """RUN-F06: Configurable per-tool limits (Memory, CPUs, PIDs, /dev/shm) are enforced on real containers."""
    if not _docker_ok() or not _image_exists("alpine:3.19"):
        pytest.skip("Docker daemon or alpine:3.19 unavailable")

    monkeypatch.setenv("YEMENSCAN_DISABLE_REDIS", "1")
    monkeypatch.setenv("YEMENSCAN_TOOL_WAPITI_MEMORY", "192m")
    monkeypatch.setenv("YEMENSCAN_TOOL_WAPITI_CPUS", "0.50")
    monkeypatch.setenv("YEMENSCAN_TOOL_WAPITI_PIDS", "77")
    monkeypatch.setenv("YEMENSCAN_TOOL_WAPITI_SHM", "96m")

    rmgr = RuntimeResourceManager(capacity_provider=lambda: (8 * 1024 * 1024 * 1024, 4.0))
    dcmd = runner.get_docker_cmd()
    suffix = uuid.uuid4().hex[:6]
    cname = f"ys_diag_res_{suffix}"
    adm = rmgr.admit_and_reserve(
        allocation_id=cname,
        image="yemscan/wapiti:3.3.2",
        volume_dir=str(tmp_path),
        docker_cmd=dcmd,
    )
    assert adm.admitted is True and adm.limits is not None
    assert adm.limits.memory_limit == "192m"
    assert adm.limits.cpu_limit == 0.50
    assert adm.limits.pids_limit == 77
    assert adm.limits.shm_size == "96m"

    try:
        subprocess.run(
            [
                dcmd, "run", "-d", "--name", cname,
                "--label", "ys.diag=1",
                "--label", "yemenscan.managed=true",
                "--label", "yemenscan.ephemeral=true",
                *adm.limits.to_docker_flags(),
                "alpine:3.19", "sleep", "5",
            ],
            check=True, capture_output=True, timeout=15.0,
        )
        insp = inspect_container_state(cname, dcmd)
        assert insp["status"] == "ok"
        assert insp["memory_bytes"] == 192 * 1024 * 1024
        assert insp["nano_cpus"] == 500_000_000
        assert insp["pids_limit"] == 77
        assert insp["shm_size"] == 96 * 1024 * 1024
    finally:
        rmgr.release(cname)
        subprocess.run([dcmd, "rm", "-f", cname], capture_output=True, timeout=5.0)


def test_run_f07_insufficient_resources_handled_fail_closed(tmp_path):
    """RUN-F07: Host memory/CPU/concurrent exhaustion and low /tmp space fail closed cleanly with RESOURCE_EXHAUSTION."""
    os.environ["YEMENSCAN_DISABLE_REDIS"] = "1"
    # 1. Host RAM too small after reservation (2048 MB host -> 1228 MB reserved -> 820 MB free < 1024 MB nuclei_headless floor)
    rmgr_low = RuntimeResourceManager(capacity_provider=lambda: (2048 * 1024 * 1024, 2.0))
    dec_low = rmgr_low.admit_and_reserve(
        allocation_id="alloc_low",
        image="projectdiscovery/nuclei:v3.11.1",
        volume_dir=str(tmp_path),
        tool_profile="nuclei_headless",
    )
    assert dec_low.admitted is False
    assert dec_low.operational_error is not None
    assert dec_low.operational_error.category == OperationalErrorCategory.RESOURCE_EXHAUSTION
    assert dec_low.operational_error.proves_no_vulnerabilities is False

    # 2. Low tmp disk space
    rmgr_disk = RuntimeResourceManager(
        capacity_provider=lambda: (8 * 1024 * 1024 * 1024, 4.0),
        disk_free_provider=lambda _: 10 * 1024 * 1024,  # 10 MB free < 512 MB wapiti requirement
    )
    dec_disk = rmgr_disk.admit_and_reserve(
        allocation_id="alloc_disk",
        image="yemscan/wapiti:3.3.2",
        volume_dir=str(tmp_path),
    )
    assert dec_disk.admitted is False
    assert "insufficient_tmp_storage" in (dec_disk.reason or "")

    # 3. run_docker_tool rejects execution before spawning container when resources insufficient
    meta_rej = {}
    ok, msg = runner.run_docker_tool(
        "yemscan/wapiti:3.3.2",
        ["--version"],
        str(tmp_path),
        scan_id="scan_run_f07",
        exec_meta=meta_rej,
        resource_manager=rmgr_disk,
    )
    assert ok is False
    assert "Insufficient runtime resources" in msg
    assert meta_rej["operational_error"]["category"] == "resource_exhaustion"


def test_run_f08_headless_readiness_failure_logs_redacted_and_categorized(tmp_path):
    """RUN-F08: Headless readiness captures failed stage, category, missing deps, and redacted browser logs on failure."""
    raw_stdout = "\n".join([
        "PROBE_STAGE=cdp_handshake",
        "PROBE_BIN=/usr/bin/chromium",
        "PROBE_CHR_VER=Chromium 150.0.7871.181 Alpine Linux",
        "PROBE_MISSING_DEPS=",
        "PROBE_LHA=OK",
        "PROBE_UID=65534:65534",
        "PROBE_STATUS_CapEff: 0000000000000000",
        "PROBE_STATUS_CapBnd: 0000000000000000",
        "PROBE_STATUS_NoNewPrivs: 1",
        "PROBE_STATUS_Seccomp: 2",
        "PROBE_ROOTFS=overlay on / type overlay (ro,relatime)",
        "PROBE_NO_SOCK=OK",
        "PROBE_SHM_KB=1048576",
        "PROBE_SYSCALL_BLOCK=OK",
        "PROBE_EGRESS_BLOCK=OK",
        "PROBE_WS_READY=FAIL",
        "PROBE_SANDBOX_NS_PROCS=0",
        "PROBE_NO_SANDBOX_ABSENT=OK",
        "PROBE_NUC_RC=70",
        "PROBE_JS_MATCH=FAIL",
        "PROBE_CHROME_LOG_BEGIN",
        "Authorization: Bearer top_secret_bearer_token_999",
        "token=my_secret_token_abc",
        "[FATAL:zygote_host_impl_linux.cc] No usable sandbox!",
        "PROBE_CHROME_LOG_END",
        "PROBE_CLEANUP=OK",
    ])
    outcome = _parse_probe_output(
        returncode=1,
        stdout=raw_stdout,
        stderr="Authorization: Basic dXNlcjpwYXNz",
        probe_labels={"yemenscan.managed": "true", "yemenscan.role": "headless_readiness_probe"},
    )
    assert outcome.failed_stage == "browser_launch"
    assert "top_secret_bearer_token_999" not in (outcome.redacted_browser_log or "")
    assert "my_secret_token_abc" not in (outcome.redacted_browser_log or "")
    assert "***REDACTED***" in (outcome.redacted_browser_log or "")

    class _FailExec:
        def run_probe(self, config):
            return outcome

    diag_dir = str(tmp_path / "hl_diag")
    cfg = HeadlessEnvironmentConfig(diagnostics_dir=diag_dir)
    svc = HeadlessReadinessService(config=cfg, executor=_FailExec(), cache_ttl_seconds=0.0)
    report = svc.check_readiness(force_refresh=True)
    assert report.ready is False
    assert report.diagnostics["failed_stage"] == "browser_launch"
    diag_file = report.diagnostics["diagnostic_log_path"]
    assert diag_file and os.path.isfile(diag_file)
    saved = open(diag_file, encoding="utf-8").read()
    assert "top_secret_bearer_token_999" not in saved
    assert "dXNlcjpwYXNz" not in saved

    # Missing chromium dependency scenario
    miss_out = HeadlessProbeOutcome(
        docker_available=True, browser_available=False, browser_binary_path=None, browser_version=None,
        engine_compatible=False, nuclei_headless_actions_ok=False, browser_launch_ok=False, js_execution_ok=False,
        nuclei_cdpe_scan_ok=False, non_root_ok=True, capabilities_dropped_ok=True, no_new_privs_ok=True,
        seccomp_active_ok=True, readonly_rootfs_ok=True, no_docker_sock_ok=True, dangerous_syscalls_blocked_ok=True,
        egress_blocked_ok=True, browser_sandbox_active_ok=True, no_sandbox_flag_absent_ok=True,
        shm_size_bytes=1024 * 1024 * 1024, resources_ok=True, cleanup_ok=True,
        blocking_reasons=["Chromium binary missing"], missing_dependencies=["chromium"],
    )
    class _MissExec:
        def run_probe(self, config):
            return miss_out
    rep_miss = HeadlessReadinessService(config=cfg, executor=_MissExec(), cache_ttl_seconds=0.0).check_readiness(force_refresh=True)
    assert rep_miss.diagnostics["failed_stage"] == "dependency_check"
    assert rep_miss.diagnostics["failure_category"] == "runtime_dependency_missing"
    assert "chromium" in rep_miss.diagnostics["missing_dependencies"]


def test_run_f09_headless_probe_labels_and_safe_cleanup():
    """RUN-F09: Headless probe containers use probe-role labels without fake scan ownership and clean up safely."""
    if not _docker_ok() or not _image_exists("projectdiscovery/nuclei:v3.11.1"):
        pytest.skip("Docker daemon or nuclei:v3.11.1 unavailable")

    dcmd = runner.get_docker_cmd()
    suffix = uuid.uuid4().hex[:6]
    # Verify cleanup_headless_probe_containers removes ONLY probe-role containers and never scan containers
    fake_probe = f"ys_headless_probe_{suffix}"
    foreign_scan = f"ys_foreign_scan_{suffix}"
    try:
        subprocess.run(
            [
                dcmd, "run", "-d", "--name", fake_probe,
                "--label", "yemenscan.managed=true",
                "--label", "yemenscan.ephemeral=true",
                "--label", "yemenscan.role=headless_readiness_probe",
                "--label", f"yemenscan.probe_id={suffix}",
                "--memory", "24m", "--cpus", "0.25", "--pids-limit", "32",
                "alpine:3.19", "sleep", "30",
            ],
            check=True, capture_output=True, timeout=15.0,
        )
        subprocess.run(
            [
                dcmd, "run", "-d", "--name", foreign_scan,
                "--label", "yemenscan.managed=true",
                "--label", "yemenscan.ephemeral=true",
                "--label", "yemenscan.scan_id=scan_other",
                "--memory", "24m", "--cpus", "0.25", "--pids-limit", "32",
                "alpine:3.19", "sleep", "30",
            ],
            check=True, capture_output=True, timeout=15.0,
        )
        removed = cleanup_headless_probe_containers(probe_id=suffix)
        assert removed == [fake_probe]
        chk_foreign = subprocess.run(
            [dcmd, "inspect", foreign_scan, "--format", "{{.State.Running}}"],
            capture_output=True, text=True, timeout=5.0,
        )
        assert chk_foreign.returncode == 0 and chk_foreign.stdout.strip() == "true"
    finally:
        subprocess.run([dcmd, "rm", "-f", fake_probe, foreign_scan], capture_output=True, timeout=10.0)

    # Live real HeadlessReadinessService check
    svc = HeadlessReadinessService(cache_ttl_seconds=0.0)
    report = svc.check_readiness(force_refresh=True)
    assert report.ready is True
    assert report.diagnostics["elapsed_seconds"] > 0
    assert report.diagnostics["probe_labels"].get("yemenscan.role") == "headless_readiness_probe"
    assert "yemenscan.scan_id" not in report.diagnostics["probe_labels"]
    assert "yemenscan.attempt_id" not in report.diagnostics["probe_labels"]
    assert report.diagnostics["container_termination"]["cleanup_status"] == "removed"
    leftover = subprocess.run(
        [dcmd, "ps", "-a", "--filter", "label=yemenscan.role=headless_readiness_probe", "-q"],
        capture_output=True, text=True, timeout=5.0,
    )
    assert leftover.stdout.strip() == ""


def test_sec_f01_scope_guard_network_isolation_and_error_invariants():
    """SEC-F01: Operational errors NEVER imply absence of vulnerabilities and isolation invariants remain fail-closed."""
    for kw in (
        {"exit_code": 1},
        {"exit_code": 137, "oom_killed": True},
        {"exit_code": 137, "oom_killed": False},
        {"timed_out": True},
        {"cancelled": True},
        {"ownership_lost": True},
        {"resource_exhausted": True},
        {"dependency_missing": True},
        {"egress_denied": True},
        {"exception": ssl.SSLError("certificate verify failed"), "is_http_helper": True},
        {"exception": socket.gaierror(-2, "Name or service not known"), "is_http_helper": True},
    ):
        rec = classify_operational_error(**kw)
        assert rec.proves_no_vulnerabilities is False
        assert rec.to_dict()["proves_no_vulnerabilities"] is False

    # Worker MUST remain isolated from yemenscan_lab_net if running
    if _docker_ok():
        dcmd = runner.get_docker_cmd()
        w_nets = subprocess.run(
            [dcmd, "inspect", "yemenscan_prod-worker-1", "--format", "{{json .NetworkSettings.Networks}}"],
            capture_output=True, text=True, timeout=5.0,
        )
        if w_nets.returncode == 0 and w_nets.stdout.strip():
            nets = json.loads(w_nets.stdout.strip())
            assert "yemenscan_lab_net" not in nets
            assert "yemenscan_lab_egress" not in nets
            assert "yemenscan_ext_egress" not in nets


# ---------------------------------------------------------------------------
# Phase 4 Focused Corrective & Sequential Engine Integration Tests (test_p4_01 .. test_p4_06)
# ---------------------------------------------------------------------------


def test_p4_01_headless_and_nuclei_resource_admission_and_default_cpus(tmp_path, monkeypatch):
    """P4-01 (F-01 Part B): Headless emits default --cpus, Headless/Nuclei enforce GLOBAL_RESOURCE_MANAGER fail-closed and release."""
    from core.headless_readiness import build_hardened_docker_run_args
    from core.nuclei_execution_engine import ContainerRunRequest, HardenedDockerBackend, SharedCancellationCoordinator
    from core.runtime_diagnostics import GLOBAL_RESOURCE_MANAGER

    monkeypatch.delenv("YEMENSCAN_TOOL_NUCLEI_HEADLESS_CPUS", raising=False)
    monkeypatch.delenv("YEMENSCAN_TOOL_NUCLEI_CPUS", raising=False)
    hl_args = build_hardened_docker_run_args(HeadlessEnvironmentConfig(), network_mode="none")
    assert "--cpus" in hl_args
    assert hl_args[hl_args.index("--cpus") + 1] == "2.00"

    # Fail-closed when host headroom is insufficient for Nuclei batch -> denied cleanly + zero reservation leak
    orig_cap = GLOBAL_RESOURCE_MANAGER._capacity_provider
    GLOBAL_RESOURCE_MANAGER._capacity_provider = lambda: (1024 * 1024 * 1024, 1.0)
    try:
        backend = HardenedDockerBackend()
        coord = SharedCancellationCoordinator(enable_redis=False)
        req = ContainerRunRequest(
            batch_id="p4-low-res-batch",
            scan_job_id="p4_low_res",
            docker_image="projectdiscovery/nuclei:v3.11.1",
            docker_command=["docker", "run", "projectdiscovery/nuclei:v3.11.1"],
            volume_mounts=[],
            input_dir=str(tmp_path),
            output_dir=str(tmp_path),
            timeout_seconds=10,
            idle_timeout_seconds=10,
            container_name="ys_p4_low_res_batch",
            requires_headless=True,
            network_mode="none",
        )
        with patch("core.nuclei_execution_engine.is_docker_available", return_value=True):
            res = backend.execute_batch(req, coord)
        assert res.returncode == 125
        assert res.termination_reason == "resource_exhaustion"
        assert res.cleanup_status == "not_created"
        assert res.operational_error is not None
        assert res.operational_error["category"] == "resource_exhaustion"
        assert res.operational_error["proves_no_vulnerabilities"] is False
        assert GLOBAL_RESOURCE_MANAGER.active_snapshot() == {}

        # Also DockerHeadlessProbeExecutor fails closed on resource exhaustion without leaking
        with patch.object(subprocess, "run", return_value=type("P", (), {"returncode": 0, "stderr": "", "stdout": ""})()):
            out_hl = DockerHeadlessProbeExecutor().run_probe(HeadlessEnvironmentConfig())
        assert out_hl.resources_ok is False
        assert out_hl.failed_stage == "resource_check"
        assert out_hl.failure_category == "resource_exhaustion"
        assert GLOBAL_RESOURCE_MANAGER.active_snapshot() == {}
    finally:
        GLOBAL_RESOURCE_MANAGER._capacity_provider = orig_cap


def test_p4_02_operational_error_classification_precedence_and_context():
    """P4-02 (F-02): Confirmed timeout/SIGKILL is NEVER masked by ambient DNS/network stderr; exit 124 requires timeout context."""
    rec_to = classify_operational_error(
        timed_out=True,
        exit_code=124,
        stderr="WRN could not resolve, max retries exceeded",
    )
    assert rec_to.category == OperationalErrorCategory.PROCESS_TIMEOUT
    assert rec_to.evidence_based is True
    assert rec_to.proves_no_vulnerabilities is False
    assert "dns_failure" in rec_to.details.get("secondary_indicators", [])

    rec_137 = classify_operational_error(
        exit_code=137,
        oom_killed=False,
        stderr="transient connection refused before SIGKILL",
    )
    assert rec_137.category == OperationalErrorCategory.UNEXPECTED_TERMINATION
    assert rec_137.evidence_based is True
    assert "connection_refused" in rec_137.details.get("secondary_indicators", [])

    # exit_code=124 without timeout context must NOT blindly assert PROCESS_TIMEOUT
    rec_124_no_ctx = classify_operational_error(exit_code=124, timed_out=False, error_message="helper returned 124")
    assert rec_124_no_ctx.category == OperationalErrorCategory.UNKNOWN_CAUSE
    assert rec_124_no_ctx.evidence_based is False
    assert rec_124_no_ctx.details.get("timeout_context_unverified") is True

    # exit_code=124 with timeout text IS PROCESS_TIMEOUT
    rec_124_ctx = classify_operational_error(exit_code=124, timed_out=False, error_message="process timed out at 60s")
    assert rec_124_ctx.category == OperationalErrorCategory.PROCESS_TIMEOUT
    assert rec_124_ctx.evidence_based is True


def test_p4_03_container_ownership_fail_closed_on_inspect_failure_and_kill_first():
    """P4-03 (F-03): Fail-closed container cleanup when inspect fails or attempt_id missing; no unverified kill_first."""
    st_to, _ = remove_container_safely(
        "ys_unverified_timeout",
        docker_cmd="nonexistent_docker_bin_should_not_run",
        expected_scan_id="scan_a",
        expected_attempt_id="att_1",
        pre_inspected={"status": "timeout", "error": "docker inspect timed out"},
    )
    assert st_to == "refused_unverified_inspect"

    st_missing_att, _ = remove_container_safely(
        "ys_missing_attempt_label",
        expected_scan_id="scan_a",
        expected_attempt_id="att_1",
        pre_inspected={
            "status": "ok",
            "labels": {"yemenscan.managed": "true", "yemenscan.ephemeral": "true", "yemenscan.scan_id": "scan_a"},
        },
    )
    assert st_missing_att == "skipped_attempt_mismatch"

    # kill_first=True with mocked subprocess MUST still honor explicit inspect_fn/remove_fn and refuse unverified kill
    calls = {"killed": False, "removed": []}

    def _fake_insp(_c, _d):
        return {
            "status": "ok",
            "labels": {"yemenscan.managed": "true", "yemenscan.ephemeral": "true", "yemenscan.scan_id": "other_scan", "yemenscan.attempt_id": "att_2"},
            "exit_code": 0,
            "oom_killed": False,
        }

    def _fake_rm(c, d, **kw):
        calls["removed"].append((c, kw))
        return remove_container_safely(c, d, **kw)

    with patch("core.runtime_diagnostics.subprocess.run") as mock_sub:
        term, _ = finalize_container_termination(
            container_name="ys_foreign_ctr",
            tool_name="wapiti",
            scan_id="scan_a",
            attempt_id="att_1",
            kill_first=True,
            inspect_fn=_fake_insp,
            remove_fn=_fake_rm,
        )
        assert mock_sub.called is False
    assert term.cleanup_status == "skipped_scan_mismatch"


def test_p4_04_resource_validation_decimals_reject_zero_negative_and_no_leak(tmp_path, monkeypatch):
    """P4-04 (F-04): Decimal sizes work; zero/negative CPUs/PIDs fail closed instead of silent clamping; runner releases on setup exception."""
    from core.runtime_diagnostics import parse_memory_bytes

    assert parse_memory_bytes("1.5g") == int(1.5 * 1024 ** 3)
    rmgr = RuntimeResourceManager(capacity_provider=lambda: (8 * 1024 * 1024 * 1024, 4.0))

    monkeypatch.setenv("YEMENSCAN_TOOL_WAPITI_CPUS", "0")
    dec0 = rmgr.admit_and_reserve(allocation_id="a0", image="yemscan/wapiti:3.3.2", volume_dir=str(tmp_path))
    assert dec0.admitted is False and dec0.operational_error.category == OperationalErrorCategory.RESOURCE_EXHAUSTION

    monkeypatch.setenv("YEMENSCAN_TOOL_WAPITI_CPUS", "-2")
    dec_neg = rmgr.admit_and_reserve(allocation_id="a1", image="yemscan/wapiti:3.3.2", volume_dir=str(tmp_path))
    assert dec_neg.admitted is False and dec_neg.operational_error.category == OperationalErrorCategory.RESOURCE_EXHAUSTION

    monkeypatch.delenv("YEMENSCAN_TOOL_WAPITI_CPUS", raising=False)
    monkeypatch.setenv("YEMENSCAN_TOOL_WAPITI_PIDS", "0")
    dec_p0 = rmgr.admit_and_reserve(allocation_id="a2", image="yemscan/wapiti:3.3.2", volume_dir=str(tmp_path))
    assert dec_p0.admitted is False and dec_p0.operational_error.category == OperationalErrorCategory.RESOURCE_EXHAUSTION

    monkeypatch.delenv("YEMENSCAN_TOOL_WAPITI_PIDS", raising=False)
    dec_ovr = rmgr.admit_and_reserve(
        allocation_id="a3", image="yemscan/wapiti:3.3.2", volume_dir=str(tmp_path), overrides={"cpu_limit": -5}
    )
    assert dec_ovr.admitted is False

    # Setup exception between admit_and_reserve and Popen must still release reservation
    rmgr_leak = RuntimeResourceManager(capacity_provider=lambda: (8 * 1024 * 1024 * 1024, 4.0))
    os.environ["YEMENSCAN_DISABLE_REDIS"] = "1"
    with patch("core.runner.is_docker_available", return_value=True), \
         patch("core.runner._sanitize_nuclei_args", side_effect=RuntimeError("arg sanitize crash")):
        ok_boom, msg_boom = runner.run_docker_tool(
            "projectdiscovery/nuclei:v3.11.1",
            ["-version"],
            str(tmp_path),
            scan_id="scan_p4_leak",
            retries=0,
            resource_manager=rmgr_leak,
        )
    assert ok_boom is False and "arg sanitize crash" in msg_boom
    assert rmgr_leak.active_snapshot() == {}


def test_p4_05_headless_timeout_chrome_log_config_category_and_exited_cleanup(tmp_path):
    """P4-05 (F-05): Config errors persist egress_policy_denial; timeout harvests diag/chrome.log safely; cleanup skips running probes."""
    diag_dir = str(tmp_path / "hl_diag")
    rep_cfg = HeadlessReadinessService(
        config=HeadlessEnvironmentConfig(container_user="0:0", diagnostics_dir=diag_dir)
    ).check_readiness(force_refresh=True)
    assert rep_cfg.diagnostics["failure_category"] == "egress_policy_denial"
    persisted = json.loads(open(rep_cfg.diagnostics["diagnostic_log_path"], encoding="utf-8").read())
    assert persisted["failure_category"] == "egress_policy_denial"

    # Simulated TimeoutExpired where Chromium already wrote a secret-bearing chrome.log to /diag/chrome.log
    def _fake_run(cmd, **kw):
        # Extract host diag mount path (-v <host>:/diag:rw) and write chrome.log
        for i, tok in enumerate(cmd):
            if tok == "-v" and i + 1 < len(cmd) and ":/diag:" in cmd[i + 1]:
                hpath = cmd[i + 1].rsplit(":/diag:", 1)[0]
                if os.path.isdir(hpath):
                    with open(os.path.join(hpath, "chrome.log"), "w", encoding="utf-8") as cf:
                        cf.write("Authorization: Bearer secret_timeout_jwt_xyz\nDevTools stalled\n")
        if cmd[:2] == ["docker", "run"] or (len(cmd) > 1 and cmd[1] == "run"):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=90, output="PROBE_STAGE=cdp_handshake\n", stderr="")
        return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with patch("core.headless_readiness.subprocess.run", side_effect=_fake_run), \
         patch("core.headless_readiness.GLOBAL_RESOURCE_MANAGER.admit_and_reserve", return_value=type("D", (), {"admitted": True, "limits": None, "reason": None})()), \
         patch("core.headless_readiness.GLOBAL_RESOURCE_MANAGER.release"):
        out_to = DockerHeadlessProbeExecutor().run_probe(HeadlessEnvironmentConfig())
    assert out_to.failed_stage in ("browser_launch", "cdp_handshake", "probe_timeout")
    assert out_to.failure_category == "process_timeout"
    assert "DevTools stalled" in (out_to.redacted_browser_log or "")
    assert "secret_timeout_jwt_xyz" not in (out_to.redacted_browser_log or "")

    # Unscoped cleanup_headless_probe_containers skips running probes and removes exited ones
    ps_stdout = "\n".join([
        "cid_run\tys_headless_probe_run1\tyemenscan.managed=true,yemenscan.ephemeral=true,yemenscan.role=headless_readiness_probe\trunning",
        "cid_exit\tys_headless_probe_old1\tyemenscan.managed=true,yemenscan.ephemeral=true,yemenscan.role=headless_readiness_probe\texited",
    ])
    rm_calls = []

    def _fake_ps_rm(cmd, **kw):
        if "ps" in cmd:
            return type("P", (), {"returncode": 0, "stdout": ps_stdout, "stderr": ""})()
        if "rm" in cmd:
            rm_calls.append(cmd[-1])
            return type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        return type("P", (), {"returncode": 1, "stdout": "", "stderr": ""})()

    with patch("core.headless_readiness.subprocess.run", side_effect=_fake_ps_rm):
        removed = cleanup_headless_probe_containers()
    assert removed == ["ys_headless_probe_old1"]
    assert rm_calls == ["cid_exit"]


def test_p4_06_sequential_pipeline_order_cumulative_handoff_and_resource_release(tmp_path):
    """P4-06 (Sec 15 & 17): Full sequential order Subfinder->Naabu->httpx->Kiterunner->Wapiti->Nuclei with cumulative handoff & clean release."""
    from core.dast_readiness import DastInputCollector
    from core.pipeline import run_full_pipeline
    from core.runtime_diagnostics import GLOBAL_RESOURCE_MANAGER
    from core.sequential_execution_planner import SequentialAssetCollector

    sid = "scan_p4_seq_order"
    sdir = str(tmp_path / sid)
    os.makedirs(sdir, exist_ok=True)
    with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
        json.dump({
            "scan_id": sid,
            "target_domain": "seq.example.com",
            "status": "pending",
            "execution_context": {"authorization_mode": "public", "authorized_hosts": ["seq.example.com"]},
        }, sf)

    call_order = []

    def _fake_sub(dom, sess, sc_id):
        call_order.append("subfinder")
        with open(os.path.join(sess, "subdomains.txt"), "w", encoding="utf-8") as f:
            f.write("api.seq.example.com\n")
        return True, ["api.seq.example.com"]

    def _fake_naabu(targets, sess, sc_id, **kw):
        call_order.append("naabu")
        with open(os.path.join(sess, "ports.txt"), "w", encoding="utf-8") as f:
            f.write("seq.example.com:443\napi.seq.example.com:443\n")
        return True, ["seq.example.com:443", "api.seq.example.com:443"]

    def _fake_httpx(sess, sc_id):
        call_order.append("httpx")
        urls = ["https://seq.example.com", "https://api.seq.example.com"]
        with open(os.path.join(sess, "active_urls.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(urls) + "\n")
        with open(os.path.join(sess, "active_urls.json"), "w", encoding="utf-8") as f:
            for u in urls:
                f.write(json.dumps({"url": u, "status_code": 200, "tech": ["nginx"]}) + "\n")
        return True, urls, urls

    def _fake_kr(urls, sess, sc_id):
        call_order.append("kiterunner")
        ep = {"method": "GET", "url": "https://api.seq.example.com/v1/items", "classification": "Confirmed", "origin": "https://api.seq.example.com"}
        with open(os.path.join(sess, "api_endpoints.json"), "w", encoding="utf-8") as f:
            json.dump([ep], f)
        with open(os.path.join(sess, "api_endpoints.txt"), "w", encoding="utf-8") as f:
            f.write("https://api.seq.example.com/v1/items\n")
        return True, [ep]

    def _fake_wap(sess, sc_id, urls, profile="comprehensive"):
        call_order.append("wapiti")
        # Partial Wapiti outcome that still hands off discovered inputs to Nuclei
        with open(os.path.join(sess, "wapiti_discovered_inputs.json"), "w", encoding="utf-8") as f:
            json.dump({
                "schema_version": "1.0",
                "inputs": [
                    {
                        "url": "https://seq.example.com/search?q=test",
                        "origin": "https://seq.example.com",
                        "method": "GET",
                        "query_param_names": ["q"],
                        "discovery_source": "wapiti_sqlite_crawler",
                    }
                ],
            }, f)
        with open(os.path.join(sess, "wapiti_metadata.json"), "w", encoding="utf-8") as f:
            json.dump({"tool": "wapiti", "status": "partial"}, f)
        return True, []

    def _fake_nuc(sess, sc_id, scan_profile="comprehensive", use_comprehensive_planner=True):
        call_order.append("nuclei")
        # Verify Wapiti already wrote its outputs before Nuclei starts, AND cumulative collectors see httpx + kiterunner + wapiti
        dast = DastInputCollector.from_sequential_session(
            session_dir=sess,
            authorized_scopes=["seq.example.com", "*.seq.example.com"],
            target_domain="seq.example.com",
        )
        seq_assets = SequentialAssetCollector.collect(
            session_dir=sess,
            primary_target="seq.example.com",
            authorized_scopes=["seq.example.com", "*.seq.example.com"],
        )
        assert dast.has_query_params is True
        assert any("search?q=" in r.url for r in dast.records)
        assert any("api.seq.example.com/v1/items" in r.url for r in dast.records)
        assert len(seq_assets.active_urls) >= 2
        with open(os.path.join(sess, "nuclei_metadata.json"), "w", encoding="utf-8") as f:
            json.dump({"tool": "nuclei", "status": "completed", "execution_evidence_complete": True}, f)
        return True, []

    with patch("core.pipeline.get_session_dir", return_value=sdir), \
         patch("core.pipeline.update_status"), \
         patch("core.target_validator.validate_target_decision", return_value=type("D", (), {
             "effective_host": "seq.example.com",
             "effective_port": None,
             "parsed": type("P", (), {"target_kind": "domain"})(),
             "authorization": type("A", (), {"authorization_mode": "public"})(),
         })()), \
         patch("core.session.get_session_execution_context", return_value={"authorization_mode": "public", "authorized_hosts": ["seq.example.com"]}), \
         patch("core.origin_recon.run_origin_recon", return_value={"domain": "seq.example.com", "waf_detected": False}), \
         patch("core.pipeline.run_subfinder", side_effect=_fake_sub), \
         patch("core.pipeline.run_naabu", side_effect=_fake_naabu), \
         patch("core.pipeline.run_httpx", side_effect=_fake_httpx), \
         patch("core.pipeline.run_kiterunner_or_api_probing", side_effect=_fake_kr), \
         patch("core.pipeline.run_wapiti_dast", side_effect=_fake_wap), \
         patch("core.pipeline.run_nuclei", side_effect=_fake_nuc), \
         patch("core.pipeline.unify_and_save_vulnerabilities", return_value=[]):
        out = run_full_pipeline("seq.example.com", sid, scan_profile="comprehensive")

    assert out.get("status") in ("partial", "completed")

    assert call_order == ["subfinder", "naabu", "httpx", "kiterunner", "wapiti", "nuclei"]
    assert GLOBAL_RESOURCE_MANAGER.active_snapshot() == {}
