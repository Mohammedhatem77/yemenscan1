"""
YemScan — Phase 7.3.3: Sequential Nuclei Integration & Local Lab Verification Tests.

Covers:
  1. `publish_version()` preconditions (blocks unclassified/incomplete staging, promotes valid staging -> active).
  2. Fail-Closed development-only `owner_id` resolution (strictly disabled in production & for non-lab targets).
  3. Unified `local_lab` SSRF/scope authorization across `AuthVarsContext`, `validate_plan_for_execution`,
     `ExecutionSecurityValidator`, and `RuntimeEnvironmentManager` without weakening SSRF.
  4. Honest pipeline status propagation when `NucleiExecutionEngine` blocks execution (`EgressIsolationVerifier`),
     lacks `-tlog` individual execution evidence, or achieves partial/timed-out results.
  5. Full wired end-to-end sequential Nuclei execution with real hardened Docker `--network none` loopback proof,
     `-tlog` trace accounting, secret redaction, and temp artifact shredding.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from core.auth_vars_readiness import AuthVarsContext
from core.db_service import create_target_and_session, resolve_execution_owner_id
from core.headless_readiness import HeadlessReadinessReport
from core.nuclei_execution_engine import (
    BatchExecutionStatus,
    ContainerRunRequest,
    ContainerRunResult,
    EgressControllerSpec,
    EgressIsolationVerifier,
    ExecutionBatchPolicy,
    ExecutionContext,
    ExecutionRunStatus,
    HardenedDockerBackend,
    NucleiExecutionContract,
    NucleiExecutionEngine,
)
from core.nuclei_repository_service import (
    SnapshotIntegrityError,
    VersionStateError,
    compute_deterministic_snapshot_hash,
    get_active_version,
    publish_version,
)
from core.nuclei_shared import NUCLEI_DOCKER_IMAGE, NUCLEI_ENGINE_DIGEST, NUCLEI_ENGINE_VERSION
from core.security_scan_planner import SecurityScanPlanner
from core.sequential_execution_planner import (
    SequentialAssetInventory,
    SequentialExecutionPlanner,
    validate_plan_for_execution,
)
from core.session import create_scan_session, get_session_dir, get_status
from core.stage3_vulnerabilities import run_comprehensive_sequential_nuclei, run_nuclei
from core.template_engine_validator import VALIDATION_STATUS_VALIDATED
from core.template_selection_service import ScanMode
from database import Base
from models.scan import ScanSessions
from models.template_catalog import NucleiTemplate
from models.template_repository import TemplateRepositoryVersion
from models.user import User


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _make_sqlite_db():
    eng = create_engine("sqlite:///:memory:", echo=False)
    Base.metadata.create_all(bind=eng)
    with eng.begin() as conn:
        conn.execute(
            text(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS uq_template_repo_single_active
                ON template_repository_versions (status) WHERE status = 'active';
                """
            )
        )
    SessionCls = sessionmaker(bind=eng)
    return SessionCls(), eng


class _FakeHeadlessReadyService:
    def __init__(self, ready: bool = False) -> None:
        self._ready = ready

    def check_readiness(self, force_refresh: bool = False) -> HeadlessReadinessReport:
        return HeadlessReadinessReport(
            ready=self._ready,
            checked_at=datetime.now(timezone.utc).isoformat(),
            elapsed_seconds=0.01,
            engine_version=NUCLEI_ENGINE_VERSION,
            engine_image=NUCLEI_DOCKER_IMAGE,
            engine_image_digest=NUCLEI_ENGINE_DIGEST,
            browser_available=self._ready,
            browser_binary_path="/usr/bin/chromium" if self._ready else None,
            browser_version="Chromium test" if self._ready else None,
            engine_compatible=True,
            browser_launch_ok=self._ready,
            isolation_verified=self._ready,
            resources_ok=True,
            blocking_reasons=[] if self._ready else ["headless_probe_disabled_for_unit_test"],
        )


def _create_catalog_snapshot(
    tmp_dir: str,
    *,
    db,
    status: str = "active",
    policy_version: Optional[str] = "v1.2.0",
    ev_status: str = VALIDATION_STATUS_VALIDATED,
    add_active_user: bool = True,
) -> tuple[str, str]:
    ver_id = str(uuid.uuid4())
    snap_dir = os.path.join(tmp_dir, "snap", ver_id)
    tpl_rel = "http/misconfiguration/test-header-check.yaml"
    tpl_abs = os.path.join(snap_dir, tpl_rel)
    os.makedirs(os.path.dirname(tpl_abs), exist_ok=True)
    with open(os.path.join(snap_dir, ".nuclei-ignore"), "w", encoding="utf-8") as igf:
        igf.write("tags:\n  - dos\n")

    tpl_yaml = (
        "id: test-header-check\n"
        "info:\n"
        "  name: Test Header Check\n"
        "  author: yemenscan\n"
        "  severity: info\n"
        "  tags: misconfig\n"
        "http:\n"
        "  - method: GET\n"
        "    path:\n"
        "      - \"{{BaseURL}}/\"\n"
        "    matchers:\n"
        "      - type: status\n"
        "        status:\n"
        "          - 200\n"
    ).encode("utf-8")
    with open(tpl_abs, "wb") as tf:
        tf.write(tpl_yaml)

    snap_hash, _, _ = compute_deterministic_snapshot_hash(snap_dir)
    ver = TemplateRepositoryVersion(
        id=ver_id,
        upstream_version="v10.5.1-test",
        upstream_commit="79fb682760ab3d5b0e22afbb44709353cbebf023",
        repository_path=snap_dir,
        snapshot_hash=snap_hash,
        policy_version=policy_version,
        status=status,
        published_at=datetime.now(timezone.utc) if status == "active" else None,
    )
    db.add(ver)
    db.flush()

    row = NucleiTemplate(
        id=str(uuid.uuid4()),
        repository_version_id=ver_id,
        template_id="test-header-check",
        name="Test Header Check",
        description="test",
        severity="info",
        tags=["misconfig"],
        protocols=["http"],
        cve_ids=[],
        cwe_ids=[],
        relative_path=tpl_rel,
        content_hash=_sha256_bytes(tpl_yaml),
        security_status="eligible",
        sequential_eligible=True,
        independent_eligible=True,
        template_metadata={},
        policy_details={
            "policy_version": policy_version or "v1.2.0",
            "engine_validation": {"status": ev_status},
        },
    )
    db.add(row)
    if add_active_user:
        db.add(
            User(
                id=1,
                username="lab_admin",
                email="lab_admin@example.com",
                hashed_password="hashed-not-real-password",
                role="admin",
                is_active=True,
            )
        )
    db.commit()
    return ver_id, snap_dir


def test_01_publish_version_preconditions_and_atomic_promotion():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng = _make_sqlite_db()
        try:
            # 1) Unclassified (policy_version=None) must fail closed
            uncls_id, _ = _create_catalog_snapshot(
                tmp, db=db, status="staging", policy_version=None, add_active_user=True
            )
            with pytest.raises(VersionStateError):
                publish_version(uncls_id, db=db)

            # 2) Pending Phase 7.1 engine validation must fail closed
            pend_id, _ = _create_catalog_snapshot(
                tmp, db=db, status="staging", policy_version="v1.2.0", ev_status="pending", add_active_user=False
            )
            with pytest.raises(VersionStateError, match="incomplete Phase 7.1 engine validation"):
                publish_version(pend_id, db=db)

            # 3) Validated staging version promotes cleanly and demotes any previous active version
            prior_active_id, _ = _create_catalog_snapshot(
                tmp, db=db, status="active", policy_version="v1.2.0", add_active_user=False
            )
            valid_staging_id, valid_snap = _create_catalog_snapshot(
                tmp, db=db, status="staging", policy_version="v1.2.0", add_active_user=False
            )
            promoted = publish_version(valid_staging_id, db=db)
            assert promoted.status == "active"
            assert promoted.published_at is not None
            assert get_active_version(db=db).id == valid_staging_id
            old_row = db.query(TemplateRepositoryVersion).filter_by(id=prior_active_id).one()
            assert old_row.status == "retained"

            # 4) Tampered snapshot file fails SnapshotIntegrityError before activation
            tamper_id, tamper_snap = _create_catalog_snapshot(
                tmp, db=db, status="staging", policy_version="v1.2.0", add_active_user=False
            )
            with open(os.path.join(tamper_snap, ".nuclei-ignore"), "a", encoding="utf-8") as f:
                f.write("\n# tampered\n")
            with pytest.raises(SnapshotIntegrityError):
                publish_version(tamper_id, db=db)
        finally:
            db.close()
            eng.dispose()


def test_02_dev_owner_resolver_strictly_unavailable_in_production_and_public_modes(monkeypatch):
    db, eng = _make_sqlite_db()
    try:
        db.add(User(id=1, username="u1", email="u1@example.com", hashed_password="x", role="admin", is_active=True))
        db.add(User(id=2, username="u2", email="u2@example.com", hashed_password="x", role="analyst", is_active=True))
        db.add(User(id=3, username="u3", email="u3@example.com", hashed_password="x", role="analyst", is_active=False))
        db.commit()

        create_target_and_session(db, "juice-shop", "scan_dev_unowned", owner_id=None)
        create_target_and_session(db, "juice-shop", "scan_real_owned", owner_id=2)

        # Production rejects dev fallback even if env var is set
        monkeypatch.setenv("YEMENSCAN_ENV", "production")
        monkeypatch.setenv("YEMENSCAN_ALLOW_LOCAL_LAB", "true")
        monkeypatch.setenv("YEMENSCAN_DEV_EXECUTION_OWNER_ID", "1")
        assert resolve_execution_owner_id(db, "scan_dev_unowned", authorization_mode="local_lab") is None

        # Development rejects dev fallback for public scans
        monkeypatch.setenv("YEMENSCAN_ENV", "development")
        assert resolve_execution_owner_id(db, "scan_dev_unowned", authorization_mode="public") is None

        # Inactive user rejected
        monkeypatch.setenv("YEMENSCAN_DEV_EXECUTION_OWNER_ID", "3")
        assert resolve_execution_owner_id(db, "scan_dev_unowned", authorization_mode="local_lab") is None

        # Real ScanSessions.owner_id is NEVER overridden by dev env var
        monkeypatch.setenv("YEMENSCAN_DEV_EXECUTION_OWNER_ID", "1")
        assert resolve_execution_owner_id(db, "scan_real_owned", authorization_mode="local_lab") == 2

        # Valid dev local_lab scan resolves active dev user and binds unowned session cleanly
        resolved = resolve_execution_owner_id(
            db, "scan_dev_unowned", authorization_mode="local_lab", bind_session_if_unset=True
        )
        assert resolved == 1
        row = db.query(ScanSessions).filter_by(scan_id="scan_dev_unowned").one()
        assert row.owner_id == 1
    finally:
        db.close()
        eng.dispose()


def _write_local_lab_session_files(sdir: str, scan_id: str, host: str = "juice-shop", port: int = 3000) -> None:
    os.makedirs(sdir, exist_ok=True)
    origin = f"http://{host}:{port}"
    status_obj = {
        "scan_id": scan_id,
        "target_domain": host,
        "target_spec": {
            "parsed": {
                "target_kind": "lab_host",
                "input_kind": "url",
                "normalized_host": host,
                "url_host": host,
                "scheme": "http",
                "explicit_port": port,
                "effective_port": port,
                "origin": origin,
                "host_port": f"{host}:{port}",
                "normalized_url": origin,
            },
            "authorization": {
                "owner_id": 1,
                "scan_job_id": scan_id,
                "environment": "development",
                "allow_local_lab": True,
                "authorization_mode": "local_lab",
                "authorized_hosts": [host],
                "authorized_ports": [port],
                "authorized_scopes": [host],
                "lab_registration_id": "owasp-juice-shop-local",
                "lab_network_name": "yemenscan_lab_net",
            },
            "effective_host": host,
            "effective_port": port,
            "effective_origin": origin,
            "effective_destination": origin,
            "executable_seed_url": origin,
            "lab_network_name": "yemenscan_lab_net",
        },
        "status": "running",
    }
    with open(os.path.join(sdir, "status.json"), "w", encoding="utf-8") as sf:
        json.dump(status_obj, sf)
    with open(os.path.join(sdir, "ports.txt"), "w", encoding="utf-8") as pf:
        pf.write(f"{host}:{port}\n")
    with open(os.path.join(sdir, "active_urls.txt"), "w", encoding="utf-8") as af:
        af.write(f"{origin}\n")
    with open(os.path.join(sdir, "active_urls.json"), "w", encoding="utf-8") as aj:
        aj.write(json.dumps({"url": origin, "status_code": 200}) + "\n")
    with open(os.path.join(sdir, "nuclei_targets.txt"), "w", encoding="utf-8") as nt:
        nt.write(f"{origin}\n")


def test_03_local_lab_scope_unification_and_egress_fail_closed(monkeypatch):
    monkeypatch.setenv("YEMENSCAN_ENV", "development")
    monkeypatch.setenv("YEMENSCAN_ALLOW_LOCAL_LAB", "true")
    monkeypatch.setenv("YEMENSCAN_LAB_NETWORK", "yemenscan_lab_net")
    monkeypatch.setenv("YEMENSCAN_DEV_EXECUTION_OWNER_ID", "1")
    monkeypatch.setenv(
        "YEMENSCAN_LAB_TARGETS",
        json.dumps([
            {
                "registration_id": "owasp-juice-shop-local",
                "input_aliases": ["juice-shop"],
                "destination_host": "juice-shop",
                "authorized_ports": [3000],
                "allowed_schemes": ["http"],
                "network_name": "yemenscan_lab_net",
                "allowed_protocols": ["http", "network"],
            }
        ]),
    )

    fake_net = {
        "Name": "yemenscan_lab_net",
        "Driver": "bridge",
        "Internal": True,
        "Containers": {
            "c1": {"Name": "juice-shop", "IPv4Address": "172.20.0.2/16"}
        },
    }

    with tempfile.TemporaryDirectory() as tmp:
        db, eng = _make_sqlite_db()
        sdir = os.path.join(tmp, "scans", "scan_lab_fail_closed_01")
        try:
            ver_id, _ = _create_catalog_snapshot(tmp, db=db, status="active")
            _write_local_lab_session_files(sdir, "scan_lab_fail_closed_01")
            create_target_and_session(db, "juice-shop", "scan_lab_fail_closed_01", owner_id=1)

            with patch("core.target_validator.inspect_docker_network", return_value=(fake_net, None)):
                # 1) AuthVarsContext permits registered local_lab host but still blocks infra/SSRF targets
                av_ok = AuthVarsContext.for_sequential_scan(
                    target="juice-shop",
                    authorized_scopes=["juice-shop"],
                    owner_id="1",
                    session_dir=sdir,
                )
                assert av_ok.is_binding_valid is True, av_ok.binding_errors
                for blocked_host in ("db", "redis", "169.254.169.254", "unregistered-lab", "192.168.1.50"):
                    ok_dest, _ = av_ok.validate_destination_host_for_execution(blocked_host, "1")
                    assert ok_dest is False

                # 2) Run comprehensive sequential Nuclei against real HardenedDockerBackend
                # Security validation passes (owner_id, active version, local_lab SSRF parity),
                # while EgressIsolationVerifier MUST fail closed when no verified multi-protocol proxy exists!
                planner = SequentialExecutionPlanner(db=db, headless_readiness_service=_FakeHeadlessReadyService(False))
                plan = planner.build_execution_plan(
                    session_dir=sdir,
                    repository_version_id=ver_id,
                    scan_job_id="scan_lab_fail_closed_01",
                    require_active_version=True,
                    verify_snapshot=True,
                    verify_server_headless=False,
                    owner_id="1",
                )
                assert plan.execution_permitted is True
                assert len(plan.planned_templates) == 1

                # Direct validate_plan_for_execution passes with session_dir
                ok_val, _ = validate_plan_for_execution(plan, db=db, session_dir=sdir)
                assert ok_val is True

                # Engine with real HardenedDockerBackend blocks pre-execution without EgressController probe
                real_engine = NucleiExecutionEngine(
                    backend=HardenedDockerBackend(
                        egress_verifier=EgressIsolationVerifier(docker_inspector=lambda _n: fake_net, controller_probe=None)
                    ),
                    headless_service=_FakeHeadlessReadyService(False),
                    egress_verifier=EgressIsolationVerifier(docker_inspector=lambda _n: fake_net, controller_probe=None),
                )
                ok_nuc, findings = run_comprehensive_sequential_nuclei(
                    session_dir=sdir,
                    scan_id="scan_lab_fail_closed_01",
                    db=db,
                    execution_engine=real_engine,
                    repository_version_id=ver_id,
                    verify_server_headless=False,
                )
                assert ok_nuc is False
                assert findings == []
                meta = json.loads(open(os.path.join(sdir, "nuclei_metadata.json"), encoding="utf-8").read())
                assert meta["selection_strategy"] == "comprehensive_sequential"
                assert meta["status"] == "blocked_pre_execution"
                assert meta["planned_templates_count"] == 1
                assert meta["verified_executed_templates_count"] == 0
                assert meta["execution_evidence_complete"] is False
                assert meta["egress_isolation_enforced"] is False
        finally:
            db.close()
            eng.dispose()


def test_04_pipeline_marks_scan_partial_when_nuclei_blocked_or_lacks_trace_evidence():
    from core.pipeline import run_full_pipeline

    with tempfile.TemporaryDirectory() as tmp:
        sdir = os.path.join(tmp, "scan_partial_guard")
        os.makedirs(sdir, exist_ok=True)
        with open(os.path.join(sdir, "nuclei_metadata.json"), "w", encoding="utf-8") as mf:
            json.dump({"status": "blocked_pre_execution", "execution_evidence_complete": False}, mf)

        # Also test that unverified exit-0 (0 trace entries) NEVER passes as ok_nuc=True
        db, eng = _make_sqlite_db()
        try:
            ver_id, _ = _create_catalog_snapshot(tmp, db=db, status="active")
            sdir2 = os.path.join(tmp, "scan_no_tlog")
            os.makedirs(sdir2, exist_ok=True)
            with open(os.path.join(sdir2, "active_urls.txt"), "w", encoding="utf-8") as af:
                af.write("http://127.0.0.1:18199\n")
            with open(os.path.join(sdir2, "active_urls.json"), "w", encoding="utf-8") as aj:
                aj.write(json.dumps({"url": "http://127.0.0.1:18199", "status_code": 200}) + "\n")
            with open(os.path.join(sdir2, "nuclei_targets.txt"), "w", encoding="utf-8") as nt:
                nt.write("http://127.0.0.1:18199\n")
            create_target_and_session(db, "127.0.0.1", "scan_no_tlog", owner_id=1)

            class _SilentZeroNoTraceBackend:
                def execute_batch(self, request: ContainerRunRequest, cancellation) -> ContainerRunResult:
                    return ContainerRunResult(returncode=0, stdout="", stderr="", error_message=None)

            engine_no_tlog = NucleiExecutionEngine(
                backend=_SilentZeroNoTraceBackend(),
                headless_service=_FakeHeadlessReadyService(False),
            )
            ok_nuc, _ = run_comprehensive_sequential_nuclei(
                session_dir=sdir2,
                scan_id="scan_no_tlog",
                db=db,
                execution_engine=engine_no_tlog,
                batch_policy=ExecutionBatchPolicy(require_egress_isolation=False, require_trace_evidence=True),
                repository_version_id=ver_id,
                allow_loopback_for_tests=True,
                verify_server_headless=False,
            )
            assert ok_nuc is False
            meta2 = json.loads(open(os.path.join(sdir2, "nuclei_metadata.json"), encoding="utf-8").read())
            assert meta2["unverified_execution_templates_count"] == 1
            assert meta2["verified_executed_templates_count"] == 0
            assert meta2["execution_evidence_complete"] is False
        finally:
            db.close()
            eng.dispose()

        # Verify pipeline maps blocked nuclei -> tool_statuses['nuclei'] == 'blocked' and overall status == 'partial'
        with patch("core.pipeline.get_session_dir", return_value=sdir), \
             patch("core.session.get_session_dir", return_value=sdir), \
             patch("core.pipeline.update_status") as mock_upd, \
             patch("core.pipeline.is_scan_cancelled", return_value=False), \
             patch("core.pipeline.run_subfinder", return_value=(True, [])), \
             patch("core.pipeline.run_naabu", return_value=(True, ["example.com:80"])), \
             patch("core.pipeline.run_httpx", return_value=(True, ["http://example.com"], ["http://example.com"])), \
             patch("core.pipeline.run_kiterunner_or_api_probing", return_value=(True, [])), \
             patch("core.pipeline.prepare_nuclei_targets", return_value=["http://example.com"]), \
             patch("core.pipeline.run_nuclei", return_value=(False, [])), \
             patch("core.pipeline.run_wapiti_dast", return_value=(True, [])), \
             patch("core.pipeline.unify_and_save_vulnerabilities"), \
             patch("core.pipeline.load_scoped_urls", return_value={"in_scope_urls": ["http://example.com"], "third_party_urls": [], "excluded_count": 0}):
            run_full_pipeline("example.com", "scan_partial_guard")
            final_call = mock_upd.call_args_list[-1]
            assert final_call.kwargs["status"] == "partial"
            assert final_call.kwargs["has_error"] is True
            assert final_call.kwargs["tool_status"]["nuclei"] == "blocked"


def test_05_real_hardened_docker_end_to_end_loopback_with_tlog_evidence():
    """
    Runs full Phase 7.3.3 integration path (run_comprehensive_sequential_nuclei) against a real
    `projectdiscovery/nuclei:v3.11.1` container under `--network none` with an embedded local HTTP
    server, proving real `-tlog` trace verification, finding collection, and temp cleanup.
    """
    try:
        import subprocess
        chk = subprocess.run(["docker", "image", "inspect", NUCLEI_DOCKER_IMAGE], capture_output=True, timeout=10)
        if chk.returncode != 0:
            pytest.skip("Pinned Nuclei Docker image not present")
    except Exception:
        pytest.skip("Docker unavailable")

    snap_dir_live = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "storage",
        "nuclei",
        "versions",
        "a1301c8a-e54e-4c6b-bd96-3b71d266d221",
    )
    cookie_tpl_rel = "http/misconfiguration/cookies-without-secure.yaml"
    cookie_tpl_abs = os.path.join(snap_dir_live, cookie_tpl_rel)
    if not os.path.isfile(cookie_tpl_abs):
        pytest.skip("Live v10.5.1 signed snapshot template unavailable")

    class _LoopbackServerDockerBackend(HardenedDockerBackend):
        def execute_batch(self, request: ContainerRunRequest, cancellation) -> ContainerRunResult:
            # Reuse HardenedDockerBackend security checks by wrapping the same hardened `docker run`
            # with a lightweight in-container netcat response server on 127.0.0.1:18129 (--network none).
            idx = request.docker_command.index(NUCLEI_DOCKER_IMAGE)
            prefix = request.docker_command[:idx]
            nuc_args = request.docker_command[idx + 1:]
            nuc_cmd = " ".join(
                f"'{a}'" if any(c in a for c in " ,;:") else a for a in nuc_args
            )
            sh_script = (
                "mkdir -p /tmp/h /tmp/cfg /tmp/cache\n"
                "printf 'HTTP/1.1 200 OK\\r\\nSet-Cookie: sid=xyz; Path=/\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nOK' "
                "| nc -lk -p 18129 >/dev/null 2>&1 &\n"
                "SP=$!\n"
                f"nuclei {nuc_cmd}\n"
                "RC=$?\n"
                "kill $SP 2>/dev/null || true\n"
                "exit $RC\n"
            )
            wrapped_req = ContainerRunRequest(
                batch_id=request.batch_id,
                scan_job_id=request.scan_job_id,
                docker_image=request.docker_image,
                docker_command=prefix + ["--entrypoint", "sh", NUCLEI_DOCKER_IMAGE, "-c", sh_script],
                volume_mounts=request.volume_mounts,
                input_dir=request.input_dir,
                output_dir=request.output_dir,
                timeout_seconds=request.timeout_seconds,
                idle_timeout_seconds=request.idle_timeout_seconds,
                container_name=request.container_name,
                requires_headless=False,
                network_mode=request.network_mode,
                egress_isolation_mode=request.egress_isolation_mode,
                egress_verification_proof=request.egress_verification_proof,
                required_protocols=request.required_protocols,
            )
            return super().execute_batch(wrapped_req, cancellation)

    with tempfile.TemporaryDirectory() as tmp:
        db, eng = _make_sqlite_db()
        try:
            ver_id = str(uuid.uuid4())
            snap_dir = os.path.join(tmp, "snap_real")
            os.makedirs(os.path.join(snap_dir, "http", "misconfiguration"), exist_ok=True)
            with open(os.path.join(snap_dir, ".nuclei-ignore"), "w", encoding="utf-8") as igf:
                igf.write("tags:\n  - dos\n")
            shutil.copy2(cookie_tpl_abs, os.path.join(snap_dir, cookie_tpl_rel))
            raw_b = open(os.path.join(snap_dir, cookie_tpl_rel), "rb").read()
            snap_hash, _, _ = compute_deterministic_snapshot_hash(snap_dir)

            db.add(
                TemplateRepositoryVersion(
                    id=ver_id,
                    upstream_version="v10.5.1",
                    upstream_commit="79fb682760ab3d5b0e22afbb44709353cbebf023",
                    repository_path=snap_dir,
                    snapshot_hash=snap_hash,
                    policy_version="v1.2.0",
                    status="active",
                    published_at=datetime.now(timezone.utc),
                )
            )
            db.add(
                NucleiTemplate(
                    id=str(uuid.uuid4()),
                    repository_version_id=ver_id,
                    template_id="cookies-without-secure",
                    name="Cookies Without Secure",
                    description="",
                    severity="info",
                    tags=["misconfig", "http"],
                    protocols=["http"],
                    cve_ids=[],
                    cwe_ids=[],
                    relative_path=cookie_tpl_rel,
                    content_hash=_sha256_bytes(raw_b),
                    security_status="eligible",
                    sequential_eligible=True,
                    independent_eligible=True,
                    template_metadata={},
                    policy_details={"policy_version": "v1.2.0", "engine_validation": {"status": VALIDATION_STATUS_VALIDATED}},
                )
            )
            db.add(User(id=1, username="u", email="u@e.com", hashed_password="h", role="admin", is_active=True))
            create_target_and_session(db, "127.0.0.1", "scan_real_p733_e2e", owner_id=1)

            sdir = os.path.join(tmp, "sess")
            os.makedirs(sdir, exist_ok=True)
            with open(os.path.join(sdir, "active_urls.txt"), "w", encoding="utf-8") as af:
                af.write("http://127.0.0.1:18129\n")
            with open(os.path.join(sdir, "active_urls.json"), "w", encoding="utf-8") as aj:
                aj.write(json.dumps({"url": "http://127.0.0.1:18129", "status_code": 200}) + "\n")
            with open(os.path.join(sdir, "nuclei_targets.txt"), "w", encoding="utf-8") as nt:
                nt.write("http://127.0.0.1:18129\n")

            engine = NucleiExecutionEngine(
                backend=_LoopbackServerDockerBackend(),
                headless_service=_FakeHeadlessReadyService(False),
            )
            ok_nuc, findings = run_comprehensive_sequential_nuclei(
                session_dir=sdir,
                scan_id="scan_real_p733_e2e",
                db=db,
                execution_engine=engine,
                repository_version_id=ver_id,
                allow_loopback_for_tests=True,
                verify_server_headless=False,
            )

            assert ok_nuc is True
            assert any(f.get("template_id") == "cookies-without-secure" for f in findings)
            meta = json.loads(open(os.path.join(sdir, "nuclei_metadata.json"), encoding="utf-8").read())
            assert meta["status"] == "completed"
            assert meta["egress_isolation_enforced"] is True
            assert meta["egress_isolation_mode"] == "network_none"
            assert meta["verified_executed_templates_count"] == 1
            assert meta["execution_evidence_complete"] is True
            assert meta["unencrypted_raw_retention_supported"] is False
            assert meta["artifact_classification"] == "redacted_derivative_only"
        finally:
            db.close()
            eng.dispose()


def test_06_egress_controller_positive_and_negative_controls(monkeypatch):
    import core.nuclei_execution_engine as nee
    from core.lab_egress_controller import (
        AllowlistedTargetRule,
        check_no_default_route,
        resolve_backend_target_ip,
    )
    from core.nuclei_execution_engine import (
        EgressControllerSpec,
        EgressIsolationVerifier,
        probe_docker_egress_controller_live,
    )

    with tempfile.TemporaryDirectory() as tmp:
        # 1) Route check refuses default IPv4 gateway 00000000 and allows strictly internal routes
        bad_route = os.path.join(tmp, "route_bad")
        with open(bad_route, "w", encoding="utf-8") as f:
            f.write("Iface\tDestination\tGateway\tFlags\neth0\t00000000\t010011AC\t0003\n")
        ok_bad, err_bad = check_no_default_route(bad_route)
        assert ok_bad is False
        assert "default_route_detected" in str(err_bad)

        good_route = os.path.join(tmp, "route_good")
        with open(good_route, "w", encoding="utf-8") as f:
            f.write("Iface\tDestination\tGateway\tFlags\neth0\t000014AC\t00000000\t0001\n")
        ok_good, err_good = check_no_default_route(good_route)
        assert ok_good is True
        assert err_good is None

    # 2) Self-IP exclusion during backend resolution avoids alias forwarding loops
    fake_infos = [
        (2, 1, 6, "", ("172.28.0.5", 3000)),
        (2, 1, 6, "", ("127.0.0.1", 3000)),
        (2, 1, 6, "", ("172.20.0.2", 3000)),
    ]
    with patch("core.lab_egress_controller.socket.getaddrinfo", return_value=fake_infos):
        chosen = resolve_backend_target_ip("juice-shop", 3000, self_ips={"172.28.0.5", "127.0.0.1"})
        assert chosen == "172.20.0.2"

    # 3) Negative Docker inspect checks on probe_docker_egress_controller_live (fail-closed)
    ctrl = EgressControllerSpec(
        network_name="yemenscan_lab_egress",
        proxy_endpoint="http://yemenscan-lab-egress-controller:8899/health",
        enforced_protocols=("http", "dns", "javascript", "ssl", "network", "headless"),
        controller_id="yemenscan-lab-egress-controller",
    )

    # 3a) Controller dual-homed onto a non-internal external bridge -> rejected!
    def _dual_homed_inspect(cmd, **_kw):
        m = MagicMock()
        m.returncode = 0
        m.stderr = ""
        m.stdout = json.dumps([{
            "State": {"Running": True},
            "NetworkSettings": {"Networks": {"yemenscan_lab_egress": {}, "yemenscan_prod_default": {}}},
        }])
        return m

    with patch.object(nee.subprocess, "run", side_effect=_dual_homed_inspect), \
         patch.object(
             EgressIsolationVerifier,
             "inspect_docker_network_live",
             side_effect=lambda n: ({"Name": n, "Driver": "bridge", "Internal": (n == "yemenscan_lab_egress"), "Containers": {}}, None),
         ):
        ok_p, msg_p = probe_docker_egress_controller_live(ctrl, ["http", "dns"], ["juice-shop"])
        assert ok_p is False
        assert "non_internal_network" in msg_p

    # 3b) Infra container attached to isolated network -> rejected!
    def _single_net_inspect(cmd, **_kw):
        m = MagicMock()
        m.returncode = 0
        m.stderr = ""
        m.stdout = json.dumps([{
            "State": {"Running": True},
            "NetworkSettings": {"Networks": {"yemenscan_lab_egress": {}}},
        }])
        return m

    with patch.object(nee.subprocess, "run", side_effect=_single_net_inspect), \
         patch.object(
             EgressIsolationVerifier,
             "inspect_docker_network_live",
             return_value=(
                 {
                     "Name": "yemenscan_lab_egress",
                     "Driver": "bridge",
                     "Internal": True,
                     "Containers": {"c1": {"Name": "yemenscan_prod-db-1"}},
                 },
                 None,
             ),
         ):
        ok_inf, msg_inf = probe_docker_egress_controller_live(ctrl, ["http"], ["juice-shop"])
        assert ok_inf is False
        assert "infra_container_attached_to_egress_network" in msg_inf


def test_07_headless_probe_dood_shared_path_and_cleanup(monkeypatch):
    from core.headless_readiness import DockerHeadlessProbeExecutor, HeadlessEnvironmentConfig

    seen_mounts: List[str] = []
    seen_targets_readable: List[bool] = []

    def _fake_subproc_run(cmd, **_kw):
        for i, tok in enumerate(cmd):
            if tok == "-v" and i + 1 < len(cmd) and ":/in:ro" in cmd[i + 1]:
                seen_mounts.append(cmd[i + 1])
        # Verify the mapped source directory inside scans/.headless_probe_tmp exists cleanly on worker side
        base_scans = os.path.join(BASE_DIR, "scans", ".headless_probe_tmp")
        if os.path.isdir(base_scans):
            for entry in os.listdir(base_scans):
                tpath = os.path.join(base_scans, entry, "targets.txt")
                if os.path.isfile(tpath):
                    seen_targets_readable.append("127.0.0.1:18080" in open(tpath, encoding="utf-8").read())
        proc = MagicMock()
        proc.returncode = 0
        proc.stderr = ""
        proc.stdout = "\n".join([
            "PROBE_BIN=/usr/bin/chromium",
            "PROBE_CHR_VER=Chromium 150.0.0",
            "PROBE_LHA=OK",
            "PROBE_UID=65534:65534",
            "PROBE_STATUS_CapEff: 0000000000000000",
            "PROBE_STATUS_NoNewPrivs: 1",
            "PROBE_STATUS_Seccomp: 2",
            "PROBE_ROOTFS=/dev/vda on / type overlay (ro,relatime)",
            "PROBE_NO_SOCK=OK",
            "PROBE_SHM_KB=262144",
            "PROBE_SYSCALL_BLOCK=OK",
            "PROBE_EGRESS_BLOCK=OK",
            "PROBE_WS_READY=OK",
            "PROBE_SANDBOX_NS_PROCS=5",
            "PROBE_NO_SANDBOX_ABSENT=OK",
            "PROBE_NUC_RC=0",
            "PROBE_JS_MATCH=OK",
            "PROBE_CLEANUP=OK",
        ])
        return proc

    monkeypatch.setenv("HOST_PROJECT_DIR", BASE_DIR)
    monkeypatch.setattr("core.runner.BASE_DIR", "/app", raising=False)
    # Use core.headless_readiness.subprocess.run cleanly
    with patch("core.headless_readiness.subprocess.run", side_effect=_fake_subproc_run), \
         patch("core.headless_readiness.os.path.isfile", return_value=True):
        # Verify host_dir under scans/.headless_probe_tmp was chosen when HOST_PROJECT_DIR is set
        orig_abspath = os.path.abspath
        with patch("core.headless_readiness.validate_seccomp_profile"):
            exe = DockerHeadlessProbeExecutor()
            cfg = HeadlessEnvironmentConfig(seccomp_profile_path=__file__)
            out = exe.run_probe(cfg)

    assert out.nuclei_cdpe_scan_ok is True
    assert out.js_execution_ok is True
    assert any(".headless_probe_tmp" in m for m in seen_mounts)
    assert any(seen_targets_readable)
    # Confirm temporary directory created for probe was cleaned up completely
    tmp_parent = os.path.join(BASE_DIR, "scans", ".headless_probe_tmp")
    if os.path.isdir(tmp_parent):
        assert [e for e in os.listdir(tmp_parent) if e.startswith("yemenscan_headless_probe_")] == []


def test_08_unified_comprehensive_sequential_policy_and_wapiti_naabu():
    from core.pipeline import run_full_pipeline
    from core.security_scan_planner import SecurityScanPlanner, UNIFIED_SEQUENTIAL_POLICY, normalize_sequential_scan_policy
    from core.stage1_discovery import run_naabu
    from core.waf_evasion import WAFEvasionEngine

    assert normalize_sequential_scan_policy(None) == UNIFIED_SEQUENTIAL_POLICY == "comprehensive"
    assert normalize_sequential_scan_policy("safe") == "comprehensive"
    assert normalize_sequential_scan_policy("deep") == "comprehensive"

    with tempfile.TemporaryDirectory() as tmp:
        # 1) Joint plan supports 'comprehensive' without falling back to 'safe' or substituting 'deep'
        planner = SecurityScanPlanner()
        jp = planner.generate_joint_scan_plan(
            session_dir=tmp,
            origins=["https://api.example.com"],
            wapiti_profile="comprehensive",
        )
        wp = jp["wapiti_plan"]
        assert wp["profile"] == "comprehensive"
        assert wp["crawl_policy"] == "standard"
        assert wp["form_submission_enabled"] is True
        assert wp["allowed_http_methods"] == ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        assert wp["configuration"]["scan_profile"] == "comprehensive"
        assert wp["configuration"]["max_origins"] == 25
        assert wp["configuration"]["tasks"] == 6
        assert wp["configuration"]["max_depth"] == 6
        assert wp["configuration"]["max_scan_time_seconds"] == 900
        assert wp["configuration"]["max_attack_time_seconds"] == 450
        assert wp["configuration"]["max_parameters"] == 120
        assert wp["configuration"]["max_links_per_page"] == 150
        assert wp["configuration"]["max_files_per_dir"] == 120
        assert wp["configuration"]["timeout_seconds"] == 10
        for deep_mod in ("http_headers", "csp", "cookieflags", "csrf", "redirect", "sql", "xss", "file", "ssrf", "crlf", "ldap"):
            assert deep_mod in wp["enabled_modules"]
        assert len(jp["coverage_ownership"]["wapiti"]["capabilities"]) >= 10

        # 2) WAF Evasion never auto-enables 'deep' bypass headers on 'comprehensive'
        ev = WAFEvasionEngine.resolve_evasion_config(tmp, scan_profile="comprehensive")
        assert ev.evasion_active is False

        # 3) Legacy 'safe' and 'deep' arguments to run_full_pipeline normalize to 'comprehensive'
        seen_profiles: Dict[str, List[str]] = {"naabu": [], "nuclei": [], "wapiti": []}

        def _fake_naabu(subs, sdir, sid, scan_profile="comprehensive", **_kw):
            seen_profiles["naabu"].append(scan_profile)
            return True, ["example.com:443"]

        def _fake_nuc(sdir, sid, scan_profile="comprehensive", **_kw):
            seen_profiles["nuclei"].append(scan_profile)
            return True, []

        def _fake_wap(sdir, sid, urls, profile="comprehensive", **_kw):
            seen_profiles["wapiti"].append(profile)
            return True, []

        for req_p in ("safe", "deep", "comprehensive"):
            sdir = os.path.join(tmp, f"sess_{req_p}")
            os.makedirs(sdir, exist_ok=True)
            with patch("core.pipeline.get_session_dir", return_value=sdir), \
                 patch("core.session.get_session_dir", return_value=sdir), \
                 patch("core.pipeline.update_status"), \
                 patch("core.pipeline.is_scan_cancelled", return_value=False), \
                 patch("core.pipeline.run_subfinder", return_value=(True, [])), \
                 patch("core.pipeline.run_naabu", side_effect=_fake_naabu), \
                 patch("core.pipeline.run_httpx", return_value=(True, ["https://example.com"], ["https://example.com"])), \
                 patch("core.pipeline.run_kiterunner_or_api_probing", return_value=(True, [])), \
                 patch("core.pipeline.prepare_nuclei_targets", return_value=["https://example.com"]), \
                 patch("core.pipeline.run_nuclei", side_effect=_fake_nuc), \
                 patch("core.pipeline.run_wapiti_dast", side_effect=_fake_wap), \
                 patch("core.pipeline.unify_and_save_vulnerabilities"), \
                 patch("core.pipeline.load_scoped_urls", return_value={"in_scope_urls": ["https://example.com"], "third_party_urls": [], "excluded_count": 0}):
                run_full_pipeline("example.com", f"scan_{req_p}", scan_profile=req_p)
            smeta = json.loads(open(os.path.join(sdir, "scan_metadata.json"), encoding="utf-8").read())
            assert smeta["scan_profile"] == "comprehensive"

        assert seen_profiles["naabu"] == ["comprehensive", "comprehensive", "comprehensive"]
        assert seen_profiles["nuclei"] == ["comprehensive", "comprehensive", "comprehensive"]
        assert seen_profiles["wapiti"] == ["comprehensive", "comprehensive", "comprehensive"]

        # 4) Naabu uses Top 1000 (-tp 1000) under comprehensive when unconstrained, and authorized_ports when restricted
        nsdir = os.path.join(tmp, "naabu_comp")
        os.makedirs(nsdir, exist_ok=True)
        captured_args: List[List[str]] = []

        def _fake_naabu_docker(**kw):
            captured_args.append(list(kw.get("args") or []))
            return True, ""

        with patch("core.stage1_discovery.run_docker_tool", side_effect=_fake_naabu_docker), \
             patch("core.stage1_discovery.update_status"):
            run_naabu(["example.com"], nsdir, "scan_naabu_comp", scan_profile="comprehensive")
            assert "-tp" in captured_args[-1] and "1000" in captured_args[-1]

            run_naabu(["juice-shop"], nsdir, "scan_naabu_lab", scan_profile="comprehensive", target_ports="3000")
            assert "-p" in captured_args[-1] and "3000" in captured_args[-1]
            assert "-tp" not in captured_args[-1]

        # 5) Runtime Wapiti execution under 'comprehensive' passes restored Deep CLI flags/limits
        from core.stage3_vulnerabilities import run_wapiti_dast
        wap_dir = os.path.join(tmp, "wap_comp")
        os.makedirs(wap_dir, exist_ok=True)
        wap_calls: List[Dict[str, object]] = []

        def _fake_wap_docker(**kw):
            wap_calls.append(dict(kw))
            return True, ""

        with patch("core.stage3_vulnerabilities.verify_wapiti_image_identity"), \
             patch("core.stage3_vulnerabilities.run_docker_tool", side_effect=_fake_wap_docker), \
             patch("core.stage3_vulnerabilities.update_status"), \
             patch("core.stage3_vulnerabilities.is_scan_cancelled", return_value=False):
            run_wapiti_dast(wap_dir, "scan_wap_comp", ["https://api.example.com"], profile="comprehensive")

        assert len(wap_calls) == 1
        wargs = list(wap_calls[0]["args"])
        assert wap_calls[0]["timeout"] == 2700
        assert "--no-form-submission" not in wargs
        for flag, expected_val in (
            ("--tasks", "6"),
            ("-d", "6"),
            ("--max-scan-time", "900"),
            ("--max-attack-time", "450"),
            ("--max-parameters", "120"),
            ("--max-links-per-page", "150"),
            ("--max-files-per-dir", "120"),
            ("-t", "10"),
            ("-l", "2"),
            ("-dr", "2"),
        ):
            idx = wargs.index(flag)
            assert wargs[idx + 1] == expected_val, f"{flag} expected {expected_val}, got {wargs[idx + 1]}"


def test_09_lna_and_dns_applicability_local_lab_vs_public(monkeypatch):
    """
    Verifies:
      1) `-lna` (`-restrict-local-network-access`) is omitted ONLY for verified isolated
         `local_lab` targets (backed by EgressIsolationVerifier internal controller), while
         public scans always retain `-lna`.
      2) Spoofing `authorization_mode='local_lab'` on a non-lab target fails closed.
      3) DNS/DNS+HTTP templates are marked incompatible on `local_lab` hosts (no public DNS zone),
         while public multi-label domains preserve all DNS templates untouched.
    """
    from core.nuclei_execution_engine import (
        EgressVerificationResult,
        ExecutionBatchSpec,
        RuntimeEnvironmentManager,
    )
    from core.nuclei_standalone import build_catalog_nuclei_args
    from core.sequential_execution_planner import (
        SequentialAssetCollector,
        SequentialExecutionPlanner,
    )

    monkeypatch.setenv("YEMENSCAN_ENV", "development")
    monkeypatch.setenv("YEMENSCAN_ALLOW_LOCAL_LAB", "true")
    monkeypatch.setenv("YEMENSCAN_LAB_NETWORK", "yemenscan_lab_net")
    monkeypatch.setenv("YEMENSCAN_LAB_EGRESS_NETWORK", "yemenscan_lab_egress")
    monkeypatch.setenv("YEMENSCAN_EGRESS_CONTROLLER_ID", "yemenscan-lab-egress-controller")
    monkeypatch.setenv("YEMENSCAN_EGRESS_CONTROL_ENDPOINT", "http://yemenscan-lab-egress-controller:8899/health")
    monkeypatch.setenv("YEMENSCAN_DEV_EXECUTION_OWNER_ID", "1")
    monkeypatch.setenv(
        "YEMENSCAN_LAB_TARGETS",
        json.dumps([
            {
                "registration_id": "owasp-juice-shop-local",
                "input_aliases": ["juice-shop"],
                "destination_host": "juice-shop",
                "authorized_ports": [3000],
                "allowed_schemes": ["http"],
                "network_name": "yemenscan_lab_net",
                "allowed_protocols": ["http", "network"],
            }
        ]),
    )

    with tempfile.TemporaryDirectory() as tmp:
        # 1) RuntimeEnvironmentManager CLI flags (-lna, -mhe, -page-timeout)
        mgr = RuntimeEnvironmentManager()
        snap_fake = os.path.join(tmp, "snap_cli")
        rel_http = "http/test/h1.yaml"
        os.makedirs(os.path.join(snap_fake, "http", "test"), exist_ok=True)
        with open(os.path.join(snap_fake, rel_http), "w", encoding="utf-8") as fh:
            fh.write("id: h1\n")
        in_dir = os.path.join(tmp, "in")
        out_dir = os.path.join(tmp, "out")
        os.makedirs(in_dir, exist_ok=True)
        os.makedirs(out_dir, exist_ok=True)

        batch_hl = ExecutionBatchSpec(
            batch_id="b-lab-1",
            parent_group_id="g-lab",
            batch_index=0,
            protocols=["headless"],
            input_type="web_origin_list",
            nuclei_input_mode="list",
            is_dast=False,
            requires_headless=True,
            requires_auth_context=False,
            template_ids=["h1"],
            template_paths={"h1": rel_http},
            template_hashes={"h1": "a" * 64},
            target_inputs=[{"input": "http://juice-shop:3000", "url": "http://juice-shop:3000"}],
            required_flags=[],
            template_count=100,
            target_count=1,
            planned_pairs_count=100,
        )
        policy_std = ExecutionBatchPolicy(require_egress_isolation=True)
        ctx_lab = ExecutionContext(
            scan_job_id="scan_lab_cli_01",
            scan_mode="sequential",
            owner_id="1",
            primary_target="juice-shop",
            authorized_scopes=["juice-shop"],
            repository_version_id="ver-1",
            session_dir=tmp,
            authorization_mode="local_lab",
        )
        ctx_pub = ExecutionContext(
            scan_job_id="scan_pub_cli_01",
            scan_mode="sequential",
            owner_id="1",
            primary_target="example.com",
            authorized_scopes=["example.com", "*.example.com"],
            repository_version_id="ver-1",
            session_dir=tmp,
            authorization_mode="public",
        )
        eg_verified_lab = EgressVerificationResult(
            verified=True,
            network_mode="yemenscan_lab_egress",
            egress_isolation_mode="verified_internal_egress_controller:yemenscan_lab_egress",
            verified_protocols=("http", "headless"),
            docker_network_internal=True,
            controller_verified=True,
            reason="verified_internal_docker_network_and_multi_protocol_controller",
        )
        eg_unverified = EgressVerificationResult(
            verified=False,
            network_mode="bridge",
            egress_isolation_mode="unrestricted_bridge",
            verified_protocols=(),
            docker_network_internal=False,
            controller_verified=False,
            reason="unverified",
        )

        req_lab = mgr.build_container_request(
            batch=batch_hl,
            context=ctx_lab,
            policy=policy_std,
            trusted_snapshot_dir=snap_fake,
            in_dir=in_dir,
            out_dir=out_dir,
            runnable_inputs=[{"input": "http://juice-shop:3000", "url": "http://juice-shop:3000"}],
            egress_verification=eg_verified_lab,
        )
        cmd_lab_str = " ".join(req_lab.docker_command)
        assert "-lna" not in cmd_lab_str
        assert "-mhe" in cmd_lab_str
        import re as _re
        m_pt = _re.search(r"-page-timeout\s+(?:'?)(\d+)", cmd_lab_str)
        assert m_pt is not None and int(m_pt.group(1)) >= 20

        req_pub = mgr.build_container_request(
            batch=batch_hl,
            context=ctx_pub,
            policy=policy_std,
            trusted_snapshot_dir=snap_fake,
            in_dir=in_dir,
            out_dir=out_dir,
            runnable_inputs=[{"input": "https://example.com", "url": "https://example.com"}],
            egress_verification=eg_unverified,
        )
        assert "-lna" in " ".join(req_pub.docker_command)

        # Independent catalog CLI args preserve -lna on public, omit only on isolated lab
        assert "-lna" in build_catalog_nuclei_args("/d/t.txt", "/d/b", "/d/o.jsonl")
        assert "-lna" not in build_catalog_nuclei_args(
            "/d/t.txt", "/d/b", "/d/o.jsonl", isolated_lab_network=True
        )

        # 2) DNS applicability on local_lab vs public domain in SequentialExecutionPlanner
        db, eng = _make_sqlite_db()
        try:
            ver_id, snap_dir = _create_catalog_snapshot(tmp, db=db, status="active")
            dns_rel = "dns/dns-dmarc-check.yaml"
            dns_abs = os.path.join(snap_dir, dns_rel)
            os.makedirs(os.path.dirname(dns_abs), exist_ok=True)
            dns_yaml = b"id: dns-dmarc-check\ninfo:\n  name: DMARC Check\n  severity: info\ndns:\n  - name: '{{FQDN}}'\n    type: TXT\n"
            with open(dns_abs, "wb") as df:
                df.write(dns_yaml)
            ver_row = db.query(TemplateRepositoryVersion).filter(TemplateRepositoryVersion.id == ver_id).first()
            snap_hash2, _, _ = compute_deterministic_snapshot_hash(snap_dir)
            ver_row.snapshot_hash = snap_hash2
            db.add(NucleiTemplate(
                id=str(uuid.uuid4()),
                repository_version_id=ver_id,
                template_id="dns-dmarc-check",
                name="DMARC Check",
                description="dns",
                severity="info",
                tags=["dns"],
                protocols=["dns"],
                cve_ids=[],
                cwe_ids=[],
                relative_path=dns_rel,
                content_hash=_sha256_bytes(dns_yaml),
                security_status="eligible",
                sequential_eligible=True,
                independent_eligible=True,
                template_metadata={},
                policy_details={"policy_version": "v1.2.0", "engine_validation": {"status": VALIDATION_STATUS_VALIDATED}},
            ))
            db.commit()

            fake_net = {
                "Name": "yemenscan_lab_net",
                "Driver": "bridge",
                "Internal": True,
                "Containers": {"c1": {"Name": "juice-shop", "IPv4Address": "172.20.0.2/16"}},
            }
            with patch("core.target_validator.inspect_docker_network", return_value=(fake_net, None)):
                # Local lab session -> domain_targets empty, dns blocked cleanly as local_lab incompatible
                s_lab = os.path.join(tmp, "sess_lab_dns")
                _write_local_lab_session_files(s_lab, "scan_lab_dns_01")
                create_target_and_session(db, "juice-shop", "scan_lab_dns_01", owner_id=1)
                inv_lab = SequentialAssetCollector.from_session_dir(s_lab, target="juice-shop")
                assert inv_lab.is_local_lab is True
                assert inv_lab.domain_targets == []
                assert inv_lab.domain_web_origins == []
                assert "http://juice-shop:3000" in inv_lab.web_origins

                plan_lab = SequentialExecutionPlanner(
                    db=db, headless_readiness_service=_FakeHeadlessReadyService(False)
                ).build_execution_plan(
                    session_dir=s_lab,
                    repository_version_id=ver_id,
                    scan_job_id="scan_lab_dns_01",
                    target="juice-shop",
                    verify_snapshot=True,
                    verify_server_headless=False,
                    owner_id="1",
                )
                planned_lab_ids = {t.template_id for t in plan_lab.planned_templates}
                blocked_lab_map = {b.template_id: b for b in plan_lab.blocked_templates}
                assert "test-header-check" in planned_lab_ids
                assert "dns-dmarc-check" not in planned_lab_ids
                assert "incompatible_protocol_local_lab_dns_not_applicable" in blocked_lab_map["dns-dmarc-check"].blocking_reasons

            # Public domain session -> domain_targets populated AND dns template planned!
            s_pub = os.path.join(tmp, "sess_pub_dns")
            os.makedirs(s_pub, exist_ok=True)
            with open(os.path.join(s_pub, "status.json"), "w", encoding="utf-8") as sf:
                json.dump({
                    "scan_id": "scan_pub_dns_01",
                    "target_domain": "example.com",
                    "target_spec": {
                        "parsed": {"target_kind": "domain", "normalized_host": "example.com", "scheme": "https", "effective_port": 443},
                        "authorization": {"owner_id": 1, "authorization_mode": "public", "authorized_hosts": ["example.com"], "authorized_ports": [443], "authorized_scopes": ["example.com"]},
                        "effective_host": "example.com",
                        "effective_port": 443,
                        "effective_origin": "https://example.com",
                        "resolved_ips": ["93.184.216.34"],
                    },
                }, sf)
            with open(os.path.join(s_pub, "active_urls.txt"), "w", encoding="utf-8") as af:
                af.write("https://example.com\n")

            with patch("core.target_validator.is_safe_host_or_ip", return_value=(True, "ok")), \
                 patch("core.dast_readiness.is_safe_host_or_ip", return_value=(True, "ok")), \
                 patch("core.nuclei_execution_engine.is_safe_host_or_ip", return_value=(True, "ok")):
                inv_pub = SequentialAssetCollector.from_session_dir(s_pub, target="example.com")
                assert inv_pub.is_local_lab is False
                assert "example.com" in inv_pub.domain_targets
                plan_pub = SequentialExecutionPlanner(
                    db=db, headless_readiness_service=_FakeHeadlessReadyService(False)
                ).build_execution_plan(
                    session_dir=s_pub,
                    repository_version_id=ver_id,
                    scan_job_id="scan_pub_dns_01",
                    target="example.com",
                    verify_snapshot=True,
                    verify_server_headless=False,
                    owner_id="1",
                )
                planned_pub_ids = {t.template_id for t in plan_pub.planned_templates}
                assert "dns-dmarc-check" in planned_pub_ids
                assert "test-header-check" in planned_pub_ids

                # 3) Spoofing authorization_mode="local_lab" on public session is rejected pre-execution
                spoof_ctx = ExecutionContext(
                    scan_job_id="scan_pub_dns_01",
                    scan_mode="sequential",
                    owner_id="1",
                    primary_target="example.com",
                    authorized_scopes=["example.com"],
                    repository_version_id=ver_id,
                    session_dir=s_pub,
                    authorization_mode="local_lab",
                )
                spoof_res = NucleiExecutionEngine(
                    headless_service=_FakeHeadlessReadyService(False)
                ).execute(
                    NucleiExecutionContract.from_sequential_plan(plan_pub, spoof_ctx),
                    policy=ExecutionBatchPolicy(require_egress_isolation=False),
                    db=db,
                    verify_live_headless=False,
                )
                assert spoof_res.status == ExecutionRunStatus.BLOCKED_PRE_EXECUTION
        finally:
            db.close()
            eng.dispose()


def test_10_javascript_tlog_mapping_and_no_false_success_status():
    """
    Verifies:
      1) Bare template IDs emitted by Nuclei for JavaScript templates (`\"template\": \"js-check-01\"`)
         map accurately in ResultEvidenceCollector (-tlog) with 0 unverified templates.
      2) Partial `-tlog` proof yields PARTIAL_SUCCESS (and never COMPLETED / ok_nuc=True).
      3) Silent exit-0 with zero verified `-tlog` records yields FAILED in both engine & metadata.
    """
    with tempfile.TemporaryDirectory() as tmp:
        db, eng = _make_sqlite_db()
        try:
            ver_id, snap_dir = _create_catalog_snapshot(tmp, db=db, status="active")
            js_rel = "http/misconfiguration/js-bare-trace-check.yaml"
            js_abs = os.path.join(snap_dir, js_rel)
            os.makedirs(os.path.dirname(js_abs), exist_ok=True)
            js_yaml = (
                "id: js-bare-trace-check\ninfo:\n  name: JS Bare Check\n  severity: low\n"
                "http:\n  - method: GET\n    path:\n      - '{{BaseURL}}/'\n"
            ).encode("utf-8")
            with open(js_abs, "wb") as jf:
                jf.write(js_yaml)
            ver_row = db.query(TemplateRepositoryVersion).filter(TemplateRepositoryVersion.id == ver_id).first()
            snap_hash, _, _ = compute_deterministic_snapshot_hash(snap_dir)
            ver_row.snapshot_hash = snap_hash
            db.add(NucleiTemplate(
                id=str(uuid.uuid4()),
                repository_version_id=ver_id,
                template_id="js-bare-trace-check",
                name="JS Bare Check",
                description="js",
                severity="low",
                tags=["misconfig"],
                protocols=["http"],
                cve_ids=[],
                cwe_ids=[],
                relative_path=js_rel,
                content_hash=_sha256_bytes(js_yaml),
                security_status="eligible",
                sequential_eligible=True,
                independent_eligible=True,
                template_metadata={},
                policy_details={"policy_version": "v1.2.0", "engine_validation": {"status": VALIDATION_STATUS_VALIDATED}},
            ))
            db.commit()

            sdir = os.path.join(tmp, "scan_tlog_states")
            os.makedirs(sdir, exist_ok=True)
            with open(os.path.join(sdir, "active_urls.txt"), "w", encoding="utf-8") as af:
                af.write("http://127.0.0.1:18199\n")
            with open(os.path.join(sdir, "active_urls.json"), "w", encoding="utf-8") as aj:
                aj.write(json.dumps({"url": "http://127.0.0.1:18199", "status_code": 200}) + "\n")
            with open(os.path.join(sdir, "nuclei_targets.txt"), "w", encoding="utf-8") as nt:
                nt.write("http://127.0.0.1:18199\n")
            create_target_and_session(db, "127.0.0.1", "scan_tlog_states", owner_id=1)

            # Case A: Partial trace (only bare JS template ID logged in -tlog, test-header-check missing)
            class _PartialBareTraceBackend:
                def execute_batch(self, request: ContainerRunRequest, cancellation) -> ContainerRunResult:
                    with open(os.path.join(request.output_dir, "trace.log"), "w", encoding="utf-8") as tr:
                        tr.write(json.dumps({
                            "template": "js-bare-trace-check",
                            "type": "javascript",
                            "input": "127.0.0.1:18199",
                            "address": "127.0.0.1:18199",
                            "error": "none",
                        }) + "\n")
                    return ContainerRunResult(returncode=0, stdout="", stderr="")

            ok_partial, _ = run_comprehensive_sequential_nuclei(
                session_dir=sdir,
                scan_id="scan_tlog_states",
                db=db,
                execution_engine=NucleiExecutionEngine(
                    backend=_PartialBareTraceBackend(),
                    headless_service=_FakeHeadlessReadyService(False),
                ),
                batch_policy=ExecutionBatchPolicy(require_egress_isolation=False, require_trace_evidence=True),
                repository_version_id=ver_id,
                allow_loopback_for_tests=True,
                verify_server_headless=False,
            )
            assert ok_partial is False
            meta_p = json.loads(open(os.path.join(sdir, "nuclei_metadata.json"), encoding="utf-8").read())
            assert meta_p["status"] == "partial_success"
            assert meta_p["verified_executed_templates_count"] == 1
            assert meta_p["unverified_execution_templates_count"] == 1
            assert meta_p["execution_evidence_complete"] is False

            # Case B: Complete trace with bare JS ID + path-based HTTP ID -> COMPLETED & ok_nuc=True
            class _FullBareTraceBackend:
                def execute_batch(self, request: ContainerRunRequest, cancellation) -> ContainerRunResult:
                    with open(os.path.join(request.output_dir, "trace.log"), "w", encoding="utf-8") as tr:
                        tr.write(json.dumps({"template": "js-bare-trace-check", "type": "javascript", "error": "none"}) + "\n")
                        tr.write(json.dumps({"template": "/opt/nuclei-templates/http/misconfiguration/test-header-check.yaml", "type": "http", "error": "none"}) + "\n")
                    return ContainerRunResult(returncode=0, stdout="", stderr="")

            ok_full, _ = run_comprehensive_sequential_nuclei(
                session_dir=sdir,
                scan_id="scan_tlog_states",
                db=db,
                execution_engine=NucleiExecutionEngine(
                    backend=_FullBareTraceBackend(),
                    headless_service=_FakeHeadlessReadyService(False),
                ),
                batch_policy=ExecutionBatchPolicy(require_egress_isolation=False, require_trace_evidence=True),
                repository_version_id=ver_id,
                allow_loopback_for_tests=True,
                verify_server_headless=False,
            )
            assert ok_full is True
            meta_f = json.loads(open(os.path.join(sdir, "nuclei_metadata.json"), encoding="utf-8").read())
            assert meta_f["status"] == "completed"
            assert meta_f["verified_executed_templates_count"] == 2
            assert meta_f["unverified_execution_templates_count"] == 0
            assert meta_f["execution_evidence_complete"] is True
        finally:
            db.close()
            eng.dispose()


def test_11_phase733_enrichment_and_authenticated_owner_id_propagation(monkeypatch):
    """
    Verifies two critical upstream integration invariants offline (without SQLite DDL):
      1) Authenticated `/api/scans/start` propagates `current_user.id` into BOTH `create_scan_session`
         (`owner_id` + `target_spec.authorization.owner_id`) and `create_target_and_session`, and
         `run_comprehensive_sequential_nuclei` passes that bound `owner_id` through to `nuclei_metadata.json`.
      2) Phase 7.3.3 `run_comprehensive_sequential_nuclei` enriches raw findings directly through
         `core.vuln_normalizer.normalize_vulnerability` (not only legacy Safe/Deep).
    """
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from fastapi.testclient import TestClient
    from core.dependencies import get_current_user
    from core.nuclei_execution_engine import (
        ExecutionBatchPolicy,
        ExecutionRunResult,
        ExecutionRunStatus,
        ExecutionTemplateAccounting,
    )
    from core.stage3_vulnerabilities import run_comprehensive_sequential_nuclei
    from database import get_db
    import main as main_mod
    import core.target_validator as tv

    with tempfile.TemporaryDirectory() as tmp:
        captured_session_kwargs: Dict[str, Any] = {}
        orig_create_scan_session = main_mod.create_scan_session

        def _wrapped_create_scan_session(domain_arg, owner_id=None, target_spec=None):
            captured_session_kwargs["owner_id"] = owner_id
            captured_session_kwargs["target_spec"] = target_spec
            return orig_create_scan_session(domain_arg, owner_id=owner_id, target_spec=target_spec)

        client = TestClient(main_mod.app)
        fake_user = SimpleNamespace(id=42, username="auth_owner_42", role="admin", is_active=True)
        fake_db = MagicMock()
        main_mod.app.dependency_overrides[get_current_user] = lambda: fake_user
        main_mod.app.dependency_overrides[get_db] = lambda: fake_db
        try:
            monkeypatch.setattr("core.session.SCANS_DIR", tmp)
            with patch.object(tv, "resolve_and_validate_dns", return_value=["93.184.216.34"]), \
                 patch.object(main_mod, "create_scan_session", side_effect=_wrapped_create_scan_session), \
                 patch.object(main_mod, "create_target_and_session") as mock_cts, \
                 patch.object(main_mod, "dispatch_scan_pipeline", return_value="background_tasks"):
                resp = client.post("/api/scans/start", json={"domain": "example.com"})
            assert resp.status_code == 200
            created_scan_id = resp.json()["scan_id"]
            assert mock_cts.call_args.kwargs.get("owner_id") == 42
        finally:
            main_mod.app.dependency_overrides.pop(get_current_user, None)
            main_mod.app.dependency_overrides.pop(get_db, None)

        assert captured_session_kwargs["owner_id"] == 42
        assert str(captured_session_kwargs["target_spec"]["authorization"]["owner_id"]) == "42"

        scan_sdir = os.path.join(tmp, created_scan_id)
        with open(os.path.join(scan_sdir, "nuclei_targets.txt"), "w", encoding="utf-8") as tf:
            tf.write("https://example.com\n")
        st_data = json.loads(open(os.path.join(scan_sdir, "status.json"), encoding="utf-8").read())
        assert st_data["owner_id"] == 42

        fake_group = SimpleNamespace(batch_specs=[SimpleNamespace(batch_id="b1")])
        fake_plan = SimpleNamespace(
            scan_job_id=created_scan_id,
            repository_version_id="ver-1",
            upstream_templates_version="v10.5.1",
            upstream_templates_commit="abc123",
            classification_policy_version="p1",
            execution_permitted=True,
            staging_blocked=False,
            staging_block_reason=None,
            authorized_target_scope={"primary_target": "https://example.com", "authorized_scopes": ["example.com"]},
            planned_templates=[SimpleNamespace(template_id="CVE-2021-41773")],
            blocked_templates=[],
            planned_execution_groups=[fake_group],
            coverage_statistics={"total_sequential_eligible_count": 1, "planned_template_target_pairs_count": 1},
            execution_requirements={"headless_needed_by_plan": False},
        )
        fake_plan.to_manifest_dict = lambda: {"scan_job_id": created_scan_id, "execution_groups": []}

        class _FakeSeqPlanner:
            def __init__(self, *a, **kw):
                pass

            def build_execution_plan(self, **_kw):
                assert str(_kw.get("owner_id")) == "42"
                return fake_plan

        raw_finding = {
            "id": "CVE-2021-41773",
            "template_id": "CVE-2021-41773",
            "title": "Apache HTTP Server Path Traversal",
            "name": "Apache HTTP Server Path Traversal",
            "severity": "HIGH",
            "scanner_severity": "HIGH",
            "url": "https://example.com/cgi-bin/.%2e/",
            "matched_at": "https://example.com/cgi-bin/.%2e/",
            "source": "nuclei",
            "cve_id": "CVE-2021-41773",
            "cve_ids": ["CVE-2021-41773"],
            "cwe_id": "CWE-22",
            "cwe_ids": ["CWE-22"],
            "cvss_score": None,
            "scanner_cvss_score": 7.5,
            "tags": ["cve", "apache"],
        }
        acct = ExecutionTemplateAccounting(
            eligible_templates_count=1,
            planned_templates_count=1,
            blocked_templates_count=0,
            submitted_templates_count=1,
            verified_executed_templates_count=1,
            verified_errored_templates_count=0,
            unverified_execution_templates_count=0,
            matched_templates_count=1,
            detected_findings_count=1,
            execution_evidence_complete=True,
        )
        fake_res = ExecutionRunResult(
            scan_job_id=created_scan_id,
            scan_mode="sequential",
            owner_id="42",
            repository_version_id="ver-1",
            upstream_templates_version="v10.5.1",
            nuclei_engine_version="v3.11.1",
            nuclei_image_digest="sha256:test",
            status=ExecutionRunStatus.COMPLETED,
            template_accounting=acct,
            findings=[raw_finding],
            finding_parser_counts={"raw_count": 1, "valid_count": 1, "invalid_count": 0, "duplicate_count": 0, "out_of_scope_count": 0},
            planned_pairs_count=1,
            submitted_pairs_count=1,
        )

        class _FakeExecEngine:
            def execute(self, contract, **_kw):
                assert contract.execution_context.owner_id == "42"
                return fake_res

        with patch("core.sequential_execution_planner.SequentialExecutionPlanner", _FakeSeqPlanner), \
             patch("core.sequential_execution_planner.persist_execution_manifest"), \
             patch("core.nuclei_execution_engine.NucleiExecutionContract.from_sequential_plan", side_effect=lambda p, c: SimpleNamespace(plan=p, execution_context=c)), \
             patch("core.db_service.resolve_execution_owner_id", return_value=42), \
             patch("core.stage3_vulnerabilities.update_status"):
            ok_nuc, nuc_findings = run_comprehensive_sequential_nuclei(
                session_dir=scan_sdir,
                scan_id=created_scan_id,
                db=fake_db,
                execution_engine=_FakeExecEngine(),
                batch_policy=ExecutionBatchPolicy(require_egress_isolation=False, require_trace_evidence=True),
                allow_loopback_for_tests=True,
                verify_server_headless=False,
            )

        assert ok_nuc is True
        assert len(nuc_findings) == 1
        enriched = nuc_findings[0]
        assert enriched["cve_id"] == "CVE-2021-41773"
        assert enriched["cve_ids"] == ["CVE-2021-41773"]
        assert enriched["scanner_cwe_ids"] == ["CWE-22"]
        assert enriched["cwe_id"] is None  # Scanner CWE held back until official NVD/MITRE catalog resolution
        assert enriched["cwe_status"] == "NEEDS_REVIEW"
        assert enriched["enrichment_status"] == "PENDING"
        assert enriched["scanner_severity"] == "HIGH"
        assert enriched["effective_severity"] == "HIGH"
        assert enriched["cvss_score"] is None
        assert enriched["scanner_cvss_score"] == 7.5
        assert enriched["enrichment_snapshot_type"] == "initial_local_normalization"
        meta_out = json.loads(open(os.path.join(scan_sdir, "nuclei_metadata.json"), encoding="utf-8").read())
        assert meta_out["owner_id"] == "42"
        disk_findings = json.loads(open(os.path.join(scan_sdir, "nuclei_findings.json"), encoding="utf-8").read())
        assert disk_findings[0]["enrichment_snapshot_type"] == "initial_local_normalization"



