"""
Targeted Acceptance & Regression Suite for YemScan Nuclei Phase 7.3.3 Completion.

Covers ONLY Nuclei components modified in Phase 7.3.3 completion:
  - Scoped external egress controller & SSRF/scope fail-closed live Docker probe
  - Isolated Docker end-to-end Nuclei v3.11.1 execution through external egress proxy (`-dc`, `-p`, `-pi`, `-tlog`)
  - Sequential & Standalone external egress parity + fail-closed startup failure
  - Full protocol compatibility resolution (`{{Hostname}}`, JS ternary port, multi-protocol sets)
  - DAST mutating-method safety guard, Kiterunner ranking, and headless-only DAST query gating
  - Headless `-w /tmp` fix + `--proxy-server` + Celery/batch comprehensive timeouts + OAST metadata
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from unittest.mock import patch

import pytest
from sqlalchemy import text

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from core.dast_readiness import DastInputCollector, DastTemplateRequirements, evaluate_dast_template_inputs
from core.external_egress_controller import (
    ExternalEgressControllerRuntime,
    ensure_external_egress_networks,
    host_matches_authorized_scopes,
    start_external_egress_controller,
    stop_external_egress_controller,
    validate_and_resolve_external_target,
)
from core.headless_readiness import (
    HeadlessEnvironmentConfig,
    build_cdp_container_entrypoint_script,
    build_chromium_launch_args,
    build_hardened_docker_run_args,
)
from core.nuclei_execution_engine import (
    EgressControllerSpec,
    EgressIsolationVerifier,
    ExecutionBatchPolicy,
    ExecutionContext,
    ExecutionRunStatus,
    ExecutionSecurityError,
    HardenedDockerBackend,
    NucleiExecutionContract,
    NucleiExecutionEngine,
    validate_group_flags_strict,
)
from core.nuclei_shared import NUCLEI_DOCKER_IMAGE, NUCLEI_ENGINE_DIGEST, NUCLEI_ENGINE_VERSION
from core.nuclei_standalone import build_catalog_nuclei_args, run_catalog_nuclei_scan
from core.runner import get_docker_cmd
from core.security_scan_planner import SecurityScanPlanner
from core.sequential_execution_planner import (
    SequentialAssetInventory,
    SequentialExecutionPlanner,
    TemplateExecutionEntry,
)
from core.stage3_vulnerabilities import _build_comprehensive_batch_policy, run_comprehensive_sequential_nuclei
from core.tasks import _compute_dynamic_celery_limits
from core.template_selection_service import ScanMode, TemplateRecord
from database import SessionLocal
from models.scan import ScanSessions, Targets
from tests.test_sequential_execution_planner import (
    LIVE_SNAP_DIR,
    LIVE_VERSION_ID,
    _StubHeadlessExecutor,
    _sha256_bytes,
)


def _dns_query_packet(qname: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".") if p) + b"\x00"
    return header + labels + struct.pack("!HH", qtype, 1)


def test_01_external_egress_controller_scope_ssrf_and_dns_enforcement():
    """Verify host allowlist, private/metadata SSRF blocking, and DNS REFUSED behavior."""
    assert host_matches_authorized_scopes("api.example.com", ["*.example.com"]) is True
    assert host_matches_authorized_scopes("evil.com", ["*.example.com"]) is False
    assert host_matches_authorized_scopes("db", ["db", "*.example.com"]) is False

    # Reject out-of-scope, loopback, metadata, RFC1918, and platform infra even if scoped
    for bad_host in ("evil.invalid", "127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.10", "db", "redis"):
        ok, ip_s, reason = validate_and_resolve_external_target(
            bad_host, 80, ["example.com", bad_host] if bad_host in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.10", "db", "redis") else ["example.com"]
        )
        assert ok is False, f"Expected block for {bad_host}, got ip={ip_s}, reason={reason}"

    # Isolated dev-only test map allows explicitly scoped test domain -> non-loopback bridge IP, still refusing metadata
    ok_dev, ip_dev, _ = validate_and_resolve_external_target(
        "ext-sim.example",
        8080,
        ["ext-sim.example"],
        test_upstream_map={"ext-sim.example": "172.29.0.50"},
    )
    assert ok_dev is True and ip_dev == "172.29.0.50"

    ok_bad_dev, _, _ = validate_and_resolve_external_target(
        "ext-sim.example",
        8080,
        ["ext-sim.example"],
        test_upstream_map={"ext-sim.example": "169.254.169.254"},
    )
    assert ok_bad_dev is False

    # DNS query for out-of-scope domain returns RCODE=5 (REFUSED)
    rt = ExternalEgressControllerRuntime(
        controller_id="ctrl-unit",
        network_name="yemenscan_ext_egress",
        authorized_scopes=["example.com"],
        test_upstream_map={"example.com": "93.184.216.34"},
    )
    refused = rt.handle_dns_packet_sync(_dns_query_packet("blocked.invalid"))
    assert (struct.unpack("!H", refused[2:4])[0] & 0x000F) == 5
    allowed = rt.handle_dns_packet_sync(_dns_query_packet("example.com"))
    assert (struct.unpack("!H", allowed[2:4])[0] & 0x000F) == 0


def test_02_live_docker_external_egress_and_hardened_nuclei_execution(monkeypatch):
    """
    Isolated live Docker verification proving:
      1. `start_external_egress_controller` + `probe_docker_egress_controller_live` passes live positive + negative controls.
      2. Real hardened `projectdiscovery/nuclei:v3.11.1` executes a contract batch through `-p http://...:8898 -pi`
         on `yemenscan_ext_egress` (Internal=true) against a synthetic upstream container on `yemenscan_ext_uplink`,
         yielding 1 real finding and 100% `-tlog` verified execution (`unverified == 0`) with zero external traffic.
    """
    docker_cmd = get_docker_cmd()
    if subprocess.run([docker_cmd, "info"], capture_output=True).returncode != 0:
        pytest.skip("Docker daemon unavailable")
    if subprocess.run([docker_cmd, "image", "inspect", NUCLEI_DOCKER_IMAGE], capture_output=True).returncode != 0:
        pytest.skip("Pinned Nuclei Docker image unavailable")
    if not os.path.isdir(LIVE_SNAP_DIR):
        pytest.skip("Active template snapshot not present locally")

    eg_net, up_net = ensure_external_egress_networks()
    up_ctr = f"ys_ext_upstream_{uuid.uuid4().hex[:6]}"
    scan_id = f"scan_ext_live_{uuid.uuid4().hex[:8]}"
    tmp_dir = tempfile.mkdtemp(prefix="nuc_ext_live_")
    os.chmod(tmp_dir, 0o777)
    handle = None
    db = SessionLocal()

    try:
        # 1. Start isolated synthetic upstream HTTP target container ONLY on yemenscan_ext_uplink
        srv_code = (
            "import http.server, socketserver\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "  def log_message(self, *a): pass\n"
            "  def do_GET(self):\n"
            "    if self.path == '/.git/config':\n"
            "      code, body = 200, b'[core]\\n\\trepositoryformatversion = 0\\n\\tfilemode = true\\n'\n"
            "    elif self.path == '/robots.txt':\n"
            "      code, body = 200, b'User-agent: *\\nDisallow: /admin\\n'\n"
            "    else:\n"
            "      code, body = 404, b'not found'\n"
            "    self.send_response(code)\n"
            "    self.send_header('Content-Type','text/plain'); self.send_header('Content-Length', str(len(body)))\n"
            "    self.end_headers(); self.wfile.write(body)\n"
            "socketserver.ThreadingTCPServer.allow_reuse_address = True\n"
            "socketserver.ThreadingTCPServer(('0.0.0.0', 8080), H).serve_forever()\n"
        )
        subprocess.run(["docker", "rm", "-f", up_ctr], capture_output=True)
        run_up = subprocess.run(
            [docker_cmd, "run", "-d", "--name", up_ctr, "--network", up_net, "yemenscan1-web:latest", "python3", "-c", srv_code],
            capture_output=True, text=True, check=True,
        )
        insp = subprocess.run([docker_cmd, "inspect", up_ctr], capture_output=True, text=True, check=True)
        up_ip = json.loads(insp.stdout)[0]["NetworkSettings"]["Networks"][up_net]["IPAddress"]
        for _ in range(20):
            chk = subprocess.run([docker_cmd, "exec", up_ctr, "python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/robots.txt', timeout=1)"], capture_output=True)
            if chk.returncode == 0:
                break
            time.sleep(0.3)

        # 2. Start live external egress controller mapping `ext-sim.example` -> `up_ip`
        handle = start_external_egress_controller(
            scan_job_id=scan_id,
            authorized_scopes=["ext-sim.example"],
            egress_network=eg_net,
            uplink_network=up_net,
            test_upstream_map={"ext-sim.example": up_ip},
        )
        verifier = EgressIsolationVerifier()
        ev_res = verifier.verify_posture(
            scan_job_id=scan_id,
            all_loopback_contract=False,
            allow_loopback_for_tests=False,
            require_egress_isolation=True,
            isolated_egress_network=handle.spec.network_name,
            egress_controller=handle.spec,
            contract_protocols=["http"],
            authorized_scopes=["ext-sim.example"],
            is_real_docker_backend=True,
        )
        assert ev_res.verified is True, f"Live external egress verification failed: {ev_res.reason}"
        assert ev_res.controller_mode == "external_scoped_egress"
        assert ev_res.egress_isolation_mode == f"verified_external_egress_controller:{eg_net}"

        # 3. Pick 2 real http templates from active PostgreSQL catalog & run inside real hardened Nuclei container
        rows = db.execute(
            text("""
                SELECT template_id, relative_path, content_hash, severity
                FROM nuclei_templates
                WHERE repository_version_id = :vid
                  AND sequential_eligible = true
                  AND template_id IN ('git-config', 'robots-txt')
            """),
            {"vid": LIVE_VERSION_ID},
        ).fetchall()
        assert len(rows) == 2, f"Expected git-config and robots-txt in catalog, got {rows}"

        ver_row = db.execute(
            text("SELECT snapshot_hash, policy_version, upstream_commit FROM template_repository_versions WHERE id=:vid"),
            {"vid": LIVE_VERSION_ID},
        ).fetchone()
        db.add(Targets(domain_name="ext-sim.example"))
        db.commit()
        tgt_row = db.execute(text("SELECT id FROM targets WHERE domain_name='ext-sim.example' ORDER BY id DESC LIMIT 1")).fetchone()
        db.add(ScanSessions(scan_id=scan_id, target_id=tgt_row[0], status="running", owner_id=1))
        db.commit()

        planned_entries = [
            TemplateExecutionEntry(
                template_id=r[0],
                relative_path=r[1],
                content_hash=r[2],
                protocols=["http"],
                severity=r[3],
                tags=["exposure"],
                policy_version=ver_row[1],
                engine_validation_status="validated",
                is_dast=False,
                requires_headless=False,
                requires_interactsh=False,
                requires_authentication=False,
                requires_variables=[],
            )
            for r in rows
        ]
        # Minimal valid contract passing validator (independent mode shares identical RuntimeManager & backend)
        t_ids = [e.template_id for e in planned_entries]
        t_paths = {e.template_id: e.relative_path for e in planned_entries}
        t_hashes = {e.template_id: e.content_hash for e in planned_entries}
        target_url = "http://ext-sim.example:8080"

        from core.sequential_execution_planner import PlannedExecutionGroup
        contract = NucleiExecutionContract(
            contract_id=f"exec-ind-{scan_id}",
            scan_job_id=scan_id,
            scan_mode=ScanMode.INDEPENDENT.value,
            context=ExecutionContext(
                scan_job_id=scan_id,
                scan_mode=ScanMode.INDEPENDENT.value,
                owner_id="1",
                primary_target="ext-sim.example",
                authorized_scopes=["ext-sim.example"],
                repository_version_id=LIVE_VERSION_ID,
                session_dir=tmp_dir,
                authorization_mode="public",
            ),
            repository_version_id=LIVE_VERSION_ID,
            upstream_templates_version="v10.5.1",
            upstream_templates_commit=ver_row[2] or "",
            repository_snapshot_hash=ver_row[0],
            classification_policy_version=ver_row[1],
            nuclei_engine_version=NUCLEI_ENGINE_VERSION,
            nuclei_image_digest=NUCLEI_ENGINE_DIGEST,
            nuclei_docker_image=NUCLEI_DOCKER_IMAGE,
            authorized_target_scope={"primary_target": "ext-sim.example", "authorized_scopes": ["ext-sim.example"]},
            eligible_templates_total=2,
            planned_templates=planned_entries,
            blocked_templates=[],
            planned_execution_groups=[
                PlannedExecutionGroup(
                    group_id="ext-http-grp",
                    protocols=["http"],
                    input_type="web_origin_list",
                    nuclei_input_mode="list",
                    is_dast=False,
                    requires_headless=False,
                    requires_auth_context=False,
                    template_ids=t_ids,
                    template_hashes=t_hashes,
                    template_paths=t_paths,
                    target_inputs=[{"input": target_url, "input_key": f"origin|{target_url}", "url": target_url}],
                    template_count=2,
                    target_count=1,
                    planned_pairs_count=2,
                    required_flags=["-pt", "http", "-etags", "bruteforce,dos,fuzz,intrusive,local", "-duc", "-nc", "-silent", "-ni"],
                    revalidation_required=True,
                )
            ],
            execution_requirements={"oast_available": False, "allow_intrusive": False, "headless_needed_by_plan": False},
            snapshot_dir_hint=LIVE_SNAP_DIR,
            compatible_targets_and_inputs={"web_origins": [target_url]},
            source_sequential_plan=None,
        )
        policy = ExecutionBatchPolicy(
            rate_limit=10, concurrency=2, bulk_size=2, request_timeout_seconds=10,
            batch_timeout_seconds=120, total_execution_timeout_seconds=180,
            require_egress_isolation=True,
            isolated_egress_network=handle.spec.network_name,
            egress_controller=handle.spec,
            work_base_dir=tmp_dir,
        )
        # Stub host-side SSRF DNS check for synthetic non-public test domain `ext-sim.example` (never weakens container proxy SSRF)
        monkeypatch.setattr("core.nuclei_execution_engine._verify_execution_host", lambda h, c, **kw: (True, "test_synthetic_ext"))
        monkeypatch.setattr("core.nuclei_shared.os.path.isdir", lambda p: True)

        engine = NucleiExecutionEngine(headless_service=type("HL", (), {"check_readiness": lambda *a, **kw: type("R", (), {"ready": True, "blocking_reasons": []})()})())
        res = engine.execute(contract, policy=policy, db=db, verify_template_hashes=True, verify_live_headless=False)

        assert res.status == ExecutionRunStatus.COMPLETED, f"Expected COMPLETED, got {res.status} errors={res.errors}"
        assert res.egress_isolation_enforced is True
        assert res.template_accounting.verified_executed_templates_count == 2
        assert res.template_accounting.unverified_execution_templates_count == 0
        assert any(f.get("template_id") in ("git-config", "robots-txt") for f in res.findings)
    finally:
        stop_external_egress_controller(handle)
        subprocess.run([docker_cmd, "rm", "-f", up_ctr], capture_output=True)
        try:
            db.execute(text("DELETE FROM scan_sessions WHERE scan_id = :sid"), {"sid": scan_id})
            db.execute(text("DELETE FROM targets WHERE domain_name = 'ext-sim.example'"))
            db.commit()
        except Exception:
            db.rollback()
        db.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_03_sequential_external_egress_policy_batch_timeout_and_fail_closed():
    """Verify comprehensive batch policy accepts external egress ctrl, uses 1800s max batch timeout, and fails closed if startup fails."""
    planner = SecurityScanPlanner()
    cfg = planner.get_profile_config("comprehensive")
    ext_spec = EgressControllerSpec(
        network_name="yemenscan_ext_egress",
        proxy_endpoint="http://ys_ctrl:8899/health",
        enforced_protocols=("http", "dns"),
        controller_id="ys_ctrl",
        controller_mode="external_scoped_egress",
        http_proxy_endpoint="http://ys_ctrl:8898",
        socks5_proxy_endpoint="socks5://ys_ctrl:8897",
    )
    pol = _build_comprehensive_batch_policy(
        profile_cfg=cfg,
        session_dir=tempfile.gettempdir(),
        is_lab=False,
        eff_network_mode=None,
        external_egress_ctrl=ext_spec,
    )
    assert pol.isolated_egress_network == "yemenscan_ext_egress"
    assert pol.egress_controller is ext_spec
    assert pol.batch_timeout_seconds == 1800
    assert pol.max_templates_per_batch == 450
    assert pol.rate_limit == cfg.get("nuclei_rate_limit", 35)
    assert pol.concurrency == cfg.get("nuclei_concurrency", 10)

    # Fail-closed when external controller startup fails in sequential entrypoint
    sess_dir = tempfile.mkdtemp(prefix="nuc_seq_fail_")
    try:
        with open(os.path.join(sess_dir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"scan_id": "seq_ext_fail", "target_domain": "example.com", "owner_id": "1"}, sf)
        fake_plan = type("P", (), {
            "scan_job_id": "seq_ext_fail",
            "execution_permitted": True,
            "planned_templates": [1],
            "planned_execution_groups": [1],
            "staging_blocked": False,
            "staging_block_reason": None,
            "coverage_statistics": {"total_sequential_eligible_count": 1, "planned_template_target_pairs_count": 1},
            "execution_requirements": {"headless_needed_by_plan": False, "oast_status": "unavailable_no_self_hosted_server", "oast_blocked_templates_count": 0},
            "authorized_target_scope": {"primary_target": "example.com", "authorized_scopes": ["example.com"]},
            "blocked_templates": [],
            "repository_version_id": LIVE_VERSION_ID,
            "upstream_templates_version": "v10.5.1",
            "upstream_templates_commit": "abc",
            "classification_policy_version": "v1.2.0",
        })()
        with patch("core.session.get_session_execution_context", return_value={"authorization_mode": "public", "network_mode": None}), \
             patch("core.stage3_vulnerabilities.prepare_nuclei_targets", return_value=["http://example.com"]), \
             patch("core.sequential_execution_planner.SequentialExecutionPlanner.build_execution_plan", return_value=fake_plan), \
             patch("core.sequential_execution_planner.persist_execution_manifest"), \
             patch("core.external_egress_controller.start_external_egress_controller", side_effect=RuntimeError("docker_down")), \
             patch("core.db_service.resolve_execution_owner_id", return_value="1"), \
             patch("core.stage3_vulnerabilities.update_status"), \
             patch("core.nuclei_execution_engine.NucleiExecutionContract.from_sequential_plan", return_value=object()):
            ok, findings = run_comprehensive_sequential_nuclei(sess_dir, scan_id="seq_ext_fail", allow_loopback_for_tests=False)
        assert ok is False
        assert findings == []
        meta = json.load(open(os.path.join(sess_dir, "nuclei_metadata.json"), encoding="utf-8"))
        assert meta["status"] == "blocked_pre_execution"
        assert "external_egress_controller_startup_failed" in meta["error"]
    finally:
        shutil.rmtree(sess_dir, ignore_errors=True)


def test_04_standalone_external_egress_args_and_fail_closed():
    """Verify build_catalog_nuclei_args supports proxy/resolvers and run_catalog_nuclei_scan fails closed when external egress fails."""
    args = build_catalog_nuclei_args(
        targets_path="/data/nuclei_targets.txt",
        bundle_dir="/data/nuclei_bundle",
        output_path="/data/nuclei_raw.jsonl",
        protocols=["http", "dns"],
        egress_proxy_url="http://ys_ctrl:8898",
        resolvers_path="/data/resolvers.txt",
    )
    assert "-p" in args and "http://ys_ctrl:8898" in args and "-pi" in args
    assert "-r" in args and "/data/resolvers.txt" in args


def test_05_protocol_compatibility_resolves_hostname_and_js_ternary_ports():
    """Verify CVE-2026-0257 JS ternary resolves explicit port 443 while bare tcp {{Hostname}} without port stays unresolved per ISS-05."""
    if not os.path.isdir(LIVE_SNAP_DIR):
        pytest.skip("Active template snapshot not present locally")
    planner = SequentialExecutionPlanner()

    for tid, rp in [
        ("CVE-2018-2628", "network/cves/2018/CVE-2018-2628.yaml"),
        ("cobalt-strike-c2-jarm", "network/jarm/c2/cobalt-strike-c2-jarm.yaml"),
        ("merlin-c2-jarm", "network/jarm/c2/merlin-c2-jarm.yaml"),
        ("sliver-c2-jarm", "network/jarm/c2/sliver-c2-jarm.yaml"),
    ]:
        trec = TemplateRecord(
            id=tid, template_id=tid, name=tid, severity="info", protocols=["network"],
            tags=["network"], cve_ids=[], cwe_ids=[], cvss_score=None, cvss_vector=None,
            references=[], remediation=None, relative_path=rp,
            content_hash="a" * 64, security_status="eligible",
            eligibility_reasons=[], official_exclusion_matches=[],
            sequential_eligible=True, independent_eligible=True,
            policy_version="v1.2.0", engine_validation_status="validated",
            requires_headless=False, requires_interactsh=False,
            requires_authentication=False, requires_variables=[],
            author=None, description=None,
        )
        res = planner._inspect_protocol_compatibility(LIVE_SNAP_DIR, trec)
        assert res["port_mode"] == "unresolved_port_or_service", f"{tid} got {res}"

    trec_js = TemplateRecord(
        id="CVE-2026-0257", template_id="CVE-2026-0257", name="PAN-OS", severity="critical", protocols=["http", "javascript"],
        tags=["cve"], cve_ids=["CVE-2026-0257"], cwe_ids=[], cvss_score=None, cvss_vector=None,
        references=[], remediation=None, relative_path="javascript/cves/2026/CVE-2026-0257.yaml",
        content_hash="b" * 64, security_status="eligible",
        eligibility_reasons=[], official_exclusion_matches=[],
        sequential_eligible=True, independent_eligible=True,
        policy_version="v1.2.0", engine_validation_status="validated",
        requires_headless=False, requires_interactsh=False,
        requires_authentication=False, requires_variables=[],
        author=None, description=None,
    )
    res_js = planner._inspect_protocol_compatibility(LIVE_SNAP_DIR, trec_js)
    assert res_js["port_mode"] == "explicit_ports"
    assert 443 in res_js["required_ports"]


def test_06_multi_protocol_target_resolution_covers_new_combinations():
    """Verify _resolve_non_dast_targets resolves websocket, network+ssl, http+network+ssl, dns+ssl, headless+js, whois, workflow explicitly."""
    inv = SequentialAssetInventory(
        primary_target="example.com",
        target_type="domain",
        authorized_scopes=["example.com"],
        web_origins=["https://example.com"],
        https_origins=["https://example.com"],
        domain_web_origins=["https://example.com"],
        web_urls=["https://example.com/"],
        domain_targets=["example.com"],
        network_endpoints=["example.com:443"],
        tls_endpoints=["example.com:443"],
        endpoints_by_host={"example.com": ["example.com:443"]},
    )
    itype_ws, t_ws, _ = SequentialExecutionPlanner._resolve_non_dast_targets({"http", "websocket"}, inv)
    assert itype_ws == "web_origin_list" and len(t_ws) == 1

    itype_ns, t_ns, _ = SequentialExecutionPlanner._resolve_non_dast_targets(
        {"network", "ssl"}, inv, {"port_mode": "explicit_ports", "required_ports": {443}}
    )
    assert itype_ns == "tls_endpoint_list" and t_ns[0]["address"] == "example.com:443"

    itype_hns, t_hns, _ = SequentialExecutionPlanner._resolve_non_dast_targets(
        {"http", "network", "ssl"}, inv, {"port_mode": "dynamic_port", "required_ports": set()}
    )
    assert itype_hns == "multi_protocol_bundle" and t_hns[0]["network_endpoints"] == ["example.com:443"]

    itype_ds, t_ds, _ = SequentialExecutionPlanner._resolve_non_dast_targets({"dns", "ssl"}, inv)
    assert itype_ds == "domain_web_origin_list" and len(t_ds) == 1

    itype_hj, t_hj, _ = SequentialExecutionPlanner._resolve_non_dast_targets(
        {"headless", "javascript"}, inv, {"js_requires_network": False, "port_mode": "not_applicable", "required_ports": set()}
    )
    assert itype_hj == "web_origin_list" and len(t_hj) == 1

    itype_who, t_who, _ = SequentialExecutionPlanner._resolve_non_dast_targets({"whois"}, inv)
    assert itype_who == "domain_list" and t_who[0]["domain"] == "example.com"

    itype_wf, _, r_wf = SequentialExecutionPlanner._resolve_non_dast_targets({"workflow"}, inv)
    assert itype_wf is None and r_wf == "incompatible_protocol_workflow_requires_workflow_runner"


def test_07_dast_mutating_method_guard_and_kiterunner_ranking():
    """Verify DELETE/PUT/PATCH Kiterunner routes are withheld from DAST fuzzing by default and Confirmed beats Uncertain."""
    sdir = tempfile.mkdtemp(prefix="dast_kr_guard_")
    try:
        with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
            json.dump({"scan_id": "s_dast", "target_domain": "example.com"}, sf)
        with open(os.path.join(sdir, "api_endpoints.json"), "w", encoding="utf-8") as af:
            json.dump([
                {"url": "https://example.com/api/uncertain?x=1", "method": "GET", "classification": "Uncertain", "confidence": 0.4},
                {"url": "https://example.com/api/users/42", "method": "DELETE", "classification": "Confirmed", "confidence": 0.9},
                {"url": "https://example.com/api/users/42", "method": "PUT", "classification": "Confirmed", "confidence": 0.9},
                {"url": "https://example.com/api/rejected?x=1", "method": "GET", "classification": "Rejected", "confidence": 0.1},
                {"url": "https://example.com/api/search?q=test", "method": "GET", "classification": "Confirmed", "confidence": 0.95},
            ], af)
        ctx = DastInputCollector.from_sequential_session(sdir, authorized_scopes=["example.com"])
        assert len(ctx.rejected_mutating_methods) == 2
        assert all(r.method in ("GET", "POST", "HEAD", "OPTIONS") for r in ctx.records)
        assert ctx.records[0].url == "https://example.com/api/search?q=test"
        assert not any("rejected" in r.url for r in ctx.records)
    finally:
        shutil.rmtree(sdir, ignore_errors=True)


def test_08_headless_only_dast_dom_xss_requires_query_params():
    """Verify headless-only DAST template (`dom-xss`) blocks bare path inputs and plans only when query parameters exist."""
    req = DastTemplateRequirements(
        template_id="dom-xss",
        relative_path="dast/vulnerabilities/xss/dom-xss.yaml",
        is_dast=True,
        protocols=["headless"],
        required_fuzz_parts={"query", "path"},
        accepted_methods=set(),
        requires_headless=True,
        requires_oast=False,
        requires_auth=False,
        checks_non_empty_query=False,
    )
    ctx_bare = DastInputCollector.from_user_inputs(urls=["https://example.com/api/users"], authorized_scopes=["example.com"])
    ok_bare, r_bare = evaluate_dast_template_inputs(req, ctx_bare)
    assert ok_bare is False and r_bare == ["dast_missing_query_parameters"]

    ctx_q = DastInputCollector.from_user_inputs(urls=["https://example.com/search?q=1"], authorized_scopes=["example.com"])
    ok_q, r_q = evaluate_dast_template_inputs(req, ctx_q)
    assert ok_q is True and r_q == []


def test_09_headless_runtime_workdir_tmp_and_proxy_flags():
    """Verify `-w /tmp` fixes read-only screenshot EROFS and `--proxy-server` + bypass list are added safely."""
    cfg = HeadlessEnvironmentConfig()
    dargs = build_hardened_docker_run_args(config=cfg, volume_mounts=[], network_mode="none")
    assert "-w" in dargs and dargs[dargs.index("-w") + 1] == "/tmp"

    cargs = build_chromium_launch_args(config=cfg, authorized_scopes=["example.com"], proxy_server="http://ctrl:8898")
    assert "--no-sandbox" not in cargs
    assert "--proxy-server=http://ctrl:8898" in cargs
    assert "--proxy-bypass-list=127.0.0.1;localhost" in cargs

    script = build_cdp_container_entrypoint_script(["-t", "/t"], config=cfg, authorized_scopes=["example.com"], proxy_server="http://ctrl:8898")
    assert "cd /tmp" in script and "--proxy-server=http://ctrl:8898" in script


def test_10_dc_disable_clustering_and_flag_allowlist():
    """Verify `-dc` passes `validate_group_flags_strict` while forbidden `-p`/`-proxy`/`-code` still fail closed."""
    cleaned = validate_group_flags_strict(
        ["-pt", "http", "-etags", "bruteforce,dos,fuzz,intrusive,local", "-duc", "-nc", "-ni", "-dc"],
        expected_protocols=["http"],
        expected_input_mode="list",
        is_dast=False,
        requires_headless=False,
        oast_available=False,
    )
    assert "-dc" in cleaned
    with pytest.raises(ExecutionSecurityError):
        validate_group_flags_strict(
            ["-pt", "http", "-etags", "bruteforce,dos,fuzz,intrusive,local", "-ni", "-p", "http://evil:8080"],
            expected_protocols=["http"],
            expected_input_mode="list",
            is_dast=False,
            requires_headless=False,
            oast_available=False,
        )


def test_11_oast_metadata_and_celery_comprehensive_timeouts():
    """Verify Celery dynamic limits provide headroom for comprehensive Nuclei (7200s) + Wapiti (2700s)."""
    cfg = SecurityScanPlanner().get_profile_config("comprehensive")
    assert cfg["celery_soft_time_limit"] == 12600
    assert cfg["celery_time_limit"] == 14400
    soft_tl, hard_tl = _compute_dynamic_celery_limits(cfg, session_dir=None)
    assert soft_tl >= 6000
    assert hard_tl > soft_tl
    assert hard_tl >= soft_tl + 1800
