"""
YemScan — Sequential Runtime Lifecycle Integration Tests (15 Scenarios).

Deterministic behavioral tests proving end-to-end integration of:
  - LeaseHeartbeatManager + execution context propagation across planning,
    validation, container startup, headless readiness, batch loops, and helpers
  - Distinction between liveness, meaningful work progress, silent grace,
    bounded resource wait, repeated error noise, flat -sj stats, genuine stall,
    and ownership loss
  - Bounded graceful-shutdown renewal on local aborts vs immediate Fail-Closed
    stopping on genuine ownership loss
  - Zero new batch/retry launches after abort or ownership loss
  - Attempt-scoped subprocess + Docker container cleanup
  - Fenced terminal stranded-scan reconciliation (`reconcile_stranded_scan_status`)
    and partial findings preservation without ever promoting unverified completion
  - Parity between `local_lab` and authorized external (`public`) scans
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.authorized_http_helper import AuthorizedHttpFetcher
from core.external_egress_controller import start_external_egress_controller
from core.headless_readiness import DockerHeadlessProbeExecutor, HeadlessEnvironmentConfig
from core.nuclei_execution_engine import (
    ContainerRunRequest,
    ContainerRunResult,
    ExecutionBatchPolicy,
    ExecutionRunStatus,
    HardenedDockerBackend,
    NucleiExecutionContract,
    NucleiExecutionEngine,
    SharedCancellationCoordinator,
)
from core.nuclei_shared import NUCLEI_DOCKER_IMAGE
from core.runner import (
    ScanCancelledException,
    check_active_lifecycle,
    cleanup_scan_containers,
    clear_active_execution_context,
    clear_scan_cancelled,
    execution_context_scope,
    get_active_execution_context,
    mark_scan_cancelled,
    register_attempt_subprocess,
    report_lifecycle_liveness,
    report_lifecycle_progress,
    run_docker_tool,
    submit_with_execution_context,
    unregister_attempt_subprocess,
)
from core.scan_lifecycle import (
    AttemptResultPublisher,
    ExecutionIdentity,
    ExecutionManifestStore,
    LeaseHeartbeatManager,
    OwnershipLostError,
    ScanExecutionLease,
    ScanStalledError,
    reconcile_stranded_scan_status,
)
from core.sequential_execution_planner import (
    SequentialExecutionPlanner,
    validate_plan_for_execution,
)
from core.session import create_scan_session, get_session_dir, get_status, update_status
from tests.test_nuclei_execution_engine import _MockContainerBackend, _build_active_sequential_setup
from tests.test_sequential_execution_planner import (
    _StubHeadlessExecutor,
    _build_isolated_lab_catalog,
    _create_lab_session_dir,
)


class _FakeLease:
    """Deterministic in-memory lease simulating Redis lease renewal & expiry."""

    def __init__(self, scan_id: str = "fake-scan", attempt_id: str = "att-1", fencing_token: int = 1) -> None:
        self.scan_id = scan_id
        self.identity = ExecutionIdentity(
            scan_id=scan_id,
            task_id=f"task-{attempt_id}",
            attempt_id=attempt_id,
            fencing_token=fencing_token,
            owner="test-worker:1",
        )
        self.ttl_seconds = 30.0
        self.ownership_lost = False
        self._released = False
        self.loss_reason: Optional[str] = None
        self.renew_results: List[bool] = []
        self.renew_count = 0
        self._pending_fail_reason = "redis_lease_expired_or_deleted"
        self._lock = threading.Lock()

    def set_next_renew_results(self, *vals: bool, fail_reason: str = "redis_lease_expired_or_deleted") -> None:
        with self._lock:
            self.renew_results.extend(vals)
            self._pending_fail_reason = fail_reason

    def force_lose(self, reason: str = "redis_lease_expired_or_deleted") -> None:
        with self._lock:
            self.ownership_lost = True
            self.loss_reason = reason

    def renew(self) -> bool:
        with self._lock:
            if self.ownership_lost:
                return False
            self.renew_count += 1
            if self.renew_results:
                nxt = self.renew_results.pop(0)
                if not nxt:
                    self.ownership_lost = True
                    self.loss_reason = self._pending_fail_reason
                    return False
            return True

    def release(self) -> bool:
        with self._lock:
            self._released = True
            return True

    def has_ownership(self, strict: bool = False) -> bool:
        with self._lock:
            return (not self.ownership_lost) and (not self._released)


def _cleanup_scan_dir(scan_id: str) -> None:
    clear_scan_cancelled(scan_id)
    clear_active_execution_context(scan_id)
    sdir = get_session_dir(scan_id)
    if os.path.isdir(sdir):
        shutil.rmtree(sdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Scenario 1: Long healthy scan with real progress > stall timeout stays alive
# ---------------------------------------------------------------------------

def test_01_long_scan_with_real_progress_exceeds_stall_timeout_without_abort():
    lease = _FakeLease("scan-s01", "att-s01", 1)
    hb = LeaseHeartbeatManager(
        lease=lease,
        renew_interval=0.05,
        stall_timeout_seconds=0.70,
        no_progress_timeout_seconds=0.70,
        silent_process_grace_seconds=0.95,
        check_cancelled_fn=lambda _: False,
    )
    with hb:
        with execution_context_scope("scan-s01", "att-s01", lease_manager=hb):
            for step in range(1, 9):
                time.sleep(0.15)  # total ~1.20s > stall_timeout (0.70s) and > silent_grace (0.95s)
                report_lifecycle_progress(
                    "scan-s01",
                    stage="phase3_vulnerabilities",
                    tool="nuclei",
                    work_done=step * 10,
                    work_total=100,
                )
                hb.assert_healthy()
                assert not hb.is_aborted()
    assert lease.renew_count >= 5
    snap = hb.get_snapshot()
    assert snap["aborted"] is False
    assert snap["primary_abort_kind"] is None


# ---------------------------------------------------------------------------
# Scenario 2: Silent running process within silent grace does not abort while healthy
# ---------------------------------------------------------------------------

def test_02_silent_process_within_grace_does_not_abort_while_alive():
    lease = _FakeLease("scan-s02", "att-s02", 1)
    hb = LeaseHeartbeatManager(
        lease=lease,
        renew_interval=0.05,
        stall_timeout_seconds=0.50,
        no_progress_timeout_seconds=0.50,
        silent_process_grace_seconds=1.60,
        check_cancelled_fn=lambda _: False,
    )
    with hb:
        with execution_context_scope("scan-s02", "att-s02", lease_manager=hb):
            # Exceed stall_timeout_seconds (0.50s) using ONLY liveness (process alive, silent stdout)
            for _ in range(7):
                time.sleep(0.11)  # ~0.77s > 0.50s stall_timeout, safely < 1.60s silent grace
                report_lifecycle_liveness("scan-s02", state="running_silent")
                hb.assert_healthy()
                assert not hb.is_aborted()
                assert hb.has_ownership()
    assert hb.get_abort_state() == (None, None)


# ---------------------------------------------------------------------------
# Scenario 3: Repeated error noise, flat -sj stats, and bounded resource wait fail
# ---------------------------------------------------------------------------

def test_03_error_noise_flat_stats_and_bounded_resource_wait_do_not_prevent_stall(tmp_path):
    # A. Resource waiting cannot bypass silent grace indefinitely
    lease_wait = _FakeLease("scan-s03a", "att-s03a", 1)
    hb_wait = LeaseHeartbeatManager(
        lease=lease_wait,
        renew_interval=0.05,
        stall_timeout_seconds=0.50,
        no_progress_timeout_seconds=0.50,
        silent_process_grace_seconds=0.55,
        graceful_shutdown_seconds=0.50,
    )
    with hb_wait:
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and not hb_wait.is_aborted():
            hb_wait.mark_waiting_resource("container_slot")
            hb_wait.record_liveness(state="waiting_resource")
            time.sleep(0.05)
        assert hb_wait.is_aborted()
        with pytest.raises(ScanStalledError):
            hb_wait.assert_healthy()
    assert hb_wait.get_snapshot()["primary_abort_kind"] == "stalled"

    # B. Repeated identical error noise fails once no_progress elapses
    lease_err = _FakeLease("scan-s03b", "att-s03b", 1)
    hb_err = LeaseHeartbeatManager(
        lease=lease_err,
        renew_interval=0.05,
        stall_timeout_seconds=0.50,
        no_progress_timeout_seconds=0.50,
        silent_process_grace_seconds=0.55,
        graceful_shutdown_seconds=0.50,
    )
    with hb_err:
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and not hb_err.is_aborted():
            hb_err.record_error_noise()
            time.sleep(0.05)
        assert hb_err.is_aborted()
        with pytest.raises(ScanStalledError):
            hb_err.assert_healthy()
    assert hb_err.get_snapshot()["primary_abort_kind"] == "stalled"

    # C. HardenedDockerBackend flat Nuclei -sj stats must NOT count as genuine work progress
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()
    req = ContainerRunRequest(
        batch_id="batch_flat_sj",
        scan_job_id="scan-s03c",
        docker_image=NUCLEI_DOCKER_IMAGE,
        docker_command=["docker", "run", "--rm", NUCLEI_DOCKER_IMAGE],
        volume_mounts=[],
        input_dir=str(in_dir),
        output_dir=str(out_dir),
        timeout_seconds=10,
        idle_timeout_seconds=10,
        container_name="ys_test_flat_sj",
        requires_headless=False,
        network_mode="none",
        egress_isolation_mode="network_none",
    )

    class _FlatStatsProc:
        def __init__(self) -> None:
            self.pid = 424242
            self.alive = True
            self.returncode: Optional[int] = None
            self._r_out, self._w_out = os.pipe()
            self._r_err, self._w_err = os.pipe()
            self.stdout = os.fdopen(self._r_out, "r", encoding="utf-8", errors="replace")
            self.stderr = os.fdopen(self._r_err, "r", encoding="utf-8", errors="replace")
            self._t = threading.Thread(target=self._emit, daemon=True)
            self._t.start()

        def _emit(self) -> None:
            try:
                while self.alive:
                    line = b'{"requests": 100, "matched": 0, "percent": "5", "errors": 40}\n'
                    os.write(self._w_err, line)
                    time.sleep(0.06)
            except OSError:
                pass

        def poll(self) -> Optional[int]:
            return self.returncode

        def terminate(self) -> None:
            self.kill()

        def kill(self) -> None:
            self.alive = False
            self.returncode = -9
            for fd in (self._w_out, self._w_err):
                try:
                    os.close(fd)
                except OSError:
                    pass

        def wait(self, timeout: Optional[float] = None) -> int:
            if self.returncode is None:
                self.returncode = 0
            return self.returncode

    lease_sj = _FakeLease("scan-s03c", "att-s03c", 1)
    hb_sj = LeaseHeartbeatManager(
        lease=lease_sj,
        renew_interval=0.05,
        stall_timeout_seconds=0.50,
        no_progress_timeout_seconds=0.50,
        silent_process_grace_seconds=0.60,
        graceful_shutdown_seconds=0.50,
    )
    backend = HardenedDockerBackend()
    coord = SharedCancellationCoordinator()
    with hb_sj:
        with execution_context_scope("scan-s03c", "att-s03c", lease_manager=hb_sj):
            with patch("core.nuclei_execution_engine.is_docker_available", return_value=True):
                with patch("core.nuclei_execution_engine.subprocess.Popen", side_effect=lambda *a, **k: _FlatStatsProc()):
                    with patch("core.nuclei_execution_engine.remove_container_safely", return_value=True):
                        with pytest.raises(ScanStalledError):
                            backend.execute_batch(req, coord)


# ---------------------------------------------------------------------------
# Scenario 4: Genuine stall gets bounded graceful renewal then stops renewing
# ---------------------------------------------------------------------------

def test_04_genuine_stall_allows_bounded_graceful_renewal_then_stops():
    lease = _FakeLease("scan-s04", "att-s04", 1)
    abort_events: List[str] = []
    hb = LeaseHeartbeatManager(
        lease=lease,
        renew_interval=0.05,
        stall_timeout_seconds=0.50,
        no_progress_timeout_seconds=0.50,
        silent_process_grace_seconds=0.50,
        graceful_shutdown_seconds=0.55,
        on_abort=lambda r: abort_events.append(r),
    )
    with hb:
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and not hb.is_aborted():
            time.sleep(0.04)
        assert hb.is_aborted()
        assert len(abort_events) == 1
        # During bounded graceful shutdown window, lease still holds ownership & renews
        renews_at_abort = lease.renew_count
        assert hb.has_ownership() is True
        time.sleep(0.20)
        assert lease.renew_count > renews_at_abort
        assert hb.has_ownership() is True
        with pytest.raises(ScanStalledError):
            hb.assert_healthy()
        # Wait past graceful_shutdown_seconds -> renewal loop stops naturally
        time.sleep(0.55)
        renews_frozen = lease.renew_count
        time.sleep(0.20)
        assert lease.renew_count == renews_frozen


# ---------------------------------------------------------------------------
# Scenario 5: Lease loss stops renewal immediately (Fail-Closed) + tracks primary cause
# ---------------------------------------------------------------------------

def test_05_lease_loss_stops_renewal_immediately_and_preserves_primary_cause():
    lease = _FakeLease("scan-s05", "att-s05", 1)
    hb = LeaseHeartbeatManager(
        lease=lease,
        renew_interval=0.05,
        stall_timeout_seconds=0.50,
        no_progress_timeout_seconds=0.50,
        silent_process_grace_seconds=0.50,
        graceful_shutdown_seconds=2.50,
    )
    with hb:
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and not hb.is_aborted():
            time.sleep(0.04)
        assert hb.is_aborted()
        assert hb.get_snapshot()["primary_abort_kind"] == "stalled"
        assert hb.has_ownership() is True

        # Redis lease expires during graceful cleanup -> Fail-Closed IMMEDIATELY
        lease.force_lose("redis_lease_expired_or_deleted")
        time.sleep(0.20)
        assert hb.has_ownership() is False
        renews_frozen = lease.renew_count
        time.sleep(0.20)
        assert lease.renew_count == renews_frozen

        with pytest.raises(OwnershipLostError) as exc_info:
            hb.assert_healthy()
        assert exc_info.value.primary_cause == "stalled"
        assert "redis_lease_expired" in (exc_info.value.secondary_ownership_loss_reason or "")


# ---------------------------------------------------------------------------
# Scenario 6: Zero new batches or retries after abort or ownership loss
# ---------------------------------------------------------------------------

def test_06_no_new_batches_or_retries_launched_after_abort_or_ownership_loss():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)
            lease = _FakeLease(plan.scan_job_id, "att-s06", 1)
            hb = LeaseHeartbeatManager(
                lease=lease,
                renew_interval=0.05,
                stall_timeout_seconds=30.0,
                no_progress_timeout_seconds=30.0,
                silent_process_grace_seconds=30.0,
                graceful_shutdown_seconds=1.0,
            )

            def _handler(req: ContainerRunRequest, _attempt: int) -> ContainerRunResult:
                lease.force_lose("redis_lease_expired_or_deleted")
                return ContainerRunResult(
                    returncode=1,
                    stdout="",
                    stderr="",
                    ownership_lost=True,
                    error_message="redis_lease_expired_or_deleted",
                )

            backend = _MockContainerBackend(handler=_handler)
            policy = ExecutionBatchPolicy(
                max_templates_per_batch=1,
                max_batch_retries=2,
                require_egress_isolation=False,
            )
            engine = NucleiExecutionEngine(backend=backend, headless_service=hl_svc)

            with hb:
                with execution_context_scope(plan.scan_job_id, "att-s06", lease_manager=hb):
                    with pytest.raises(OwnershipLostError):
                        engine.execute(contract, policy=policy, db=db, verify_template_hashes=False, verify_live_headless=False)
            assert len(backend.calls) == 1

            # Also verify run_docker_tool refuses retry cleanly once hb aborts locally
            calls: List[int] = []
            lease2 = _FakeLease(plan.scan_job_id, "att-s06b", 2)
            hb2 = LeaseHeartbeatManager(lease=lease2, renew_interval=0.05, stall_timeout_seconds=30.0)

            def _failing_popen(*args, **kwargs):
                calls.append(1)
                with hb2._state_lock:
                    hb2._stall_detected = True
                    hb2._stall_reason = "stalled"
                    hb2._primary_abort_kind = "stalled"
                    hb2._primary_abort_reason = "simulated_abort_during_docker"
                hb2._trigger_abort("simulated_abort_during_docker")
                raise RuntimeError("boom")

            with hb2:
                with execution_context_scope(plan.scan_job_id, "att-s06b", lease_manager=hb2):
                    with patch("core.runner.is_docker_available", return_value=True):
                        with patch("core.runner.subprocess.Popen", side_effect=_failing_popen):
                            with pytest.raises(ScanStalledError):
                                run_docker_tool(
                                    image="alpine:latest",
                                    args=["echo", "hi"],
                                    volume_dir=sdir,
                                    scan_id=plan.scan_job_id,
                                    retries=2,
                                )
            assert len(calls) == 1
        finally:
            db.close()
            eng.dispose()
            clear_scan_cancelled(plan.scan_job_id)
            clear_active_execution_context(plan.scan_job_id)


# ---------------------------------------------------------------------------
# Scenario 7: Cancel stops planning, validation, egress wait, headless, & batches
# ---------------------------------------------------------------------------

def test_07_cancellation_stops_planning_validation_egress_headless_and_batch():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap, sdir, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        scan_id = plan.scan_job_id
        try:
            mark_scan_cancelled(scan_id)

            # A. Planning stage abort
            planner = SequentialExecutionPlanner(db=db)
            with pytest.raises(ScanCancelledException):
                planner.build_execution_plan(
                    session_dir=sdir,
                    repository_version_id=ver_id,
                    scan_job_id=scan_id,
                    authorized_scopes=["app.example.com"],
                    verify_server_headless=False,
                )

            # B. Plan validation stage abort
            with pytest.raises(ScanCancelledException):
                validate_plan_for_execution(plan, snapshot_dir=snap, db=db, verify_template_hashes=False)

            # C. External egress controller health wait loop
            with execution_context_scope(scan_id, "att-s07"):
                with pytest.raises(ScanCancelledException):
                    start_external_egress_controller(scan_id, ["app.example.com"])

            # D. Headless readiness probe
            probe_exec = DockerHeadlessProbeExecutor()
            cfg = HeadlessEnvironmentConfig(docker_image=NUCLEI_DOCKER_IMAGE)
            with execution_context_scope(scan_id, "att-s07"):
                with pytest.raises(ScanCancelledException):
                    probe_exec.run_probe(cfg)

            # E. Nuclei batch execution (mid-run cancellation stops remaining batches cleanly)
            clear_scan_cancelled(scan_id)
            contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)

            def _cancel_on_batch1(req: ContainerRunRequest, _attempt: int) -> ContainerRunResult:
                _MockContainerBackend._emit_traces(req)
                mark_scan_cancelled(scan_id)
                return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)

            backend_e = _MockContainerBackend(handler=_cancel_on_batch1)
            engine = NucleiExecutionEngine(backend=backend_e, headless_service=hl_svc)
            policy = ExecutionBatchPolicy(max_templates_per_batch=1, require_egress_isolation=False)
            res = engine.execute(contract, policy=policy, db=db, verify_template_hashes=False, verify_live_headless=False)
            assert res.status == ExecutionRunStatus.CANCELLED
            assert len(backend_e.calls) == 1
        finally:
            db.close()
            eng.dispose()
            clear_scan_cancelled(scan_id)
            clear_active_execution_context(scan_id)


# ---------------------------------------------------------------------------
# Scenario 8: Execution context propagates into ThreadPoolExecutor workers
# ---------------------------------------------------------------------------

def test_08_execution_context_propagates_to_worker_threads():
    lease = _FakeLease("scan-s08", "att-s08", 7)
    hb = LeaseHeartbeatManager(lease=lease, renew_interval=0.05, stall_timeout_seconds=10.0)
    seen: Dict[str, Any] = {}

    def _worker_fn() -> str:
        ctx = get_active_execution_context()
        seen.update(ctx)
        report_lifecycle_progress(
            "scan-s08", stage="phase3_vulnerabilities", tool="thread_worker", work_done=3, work_total=10
        )
        check_active_lifecycle("scan-s08")
        return str(ctx.get("attempt_id"))

    with hb:
        with execution_context_scope("scan-s08", "att-s08", lease_manager=hb):
            with ThreadPoolExecutor(max_workers=2) as pool:
                fut = submit_with_execution_context(pool, _worker_fn)
                assert fut.result(timeout=5.0) == "att-s08"
        assert get_active_execution_context().get("scan_id") is None

    assert seen.get("scan_id") == "scan-s08"
    assert seen.get("attempt_id") == "att-s08"
    assert seen.get("lease_manager") is hb


# ---------------------------------------------------------------------------
# Scenario 9: Helper exceptions & aborts not swallowed; release containers/slots
# ---------------------------------------------------------------------------

def test_09_helper_and_subprocess_aborts_propagate_and_release_resources(tmp_path):
    scan_id = f"scan_s09_{int(time.time())}"
    lease = _FakeLease(scan_id, "att-s09", 1)
    hb = LeaseHeartbeatManager(lease=lease, renew_interval=0.05, stall_timeout_seconds=10.0)
    try:
        with hb:
            with execution_context_scope(scan_id, "att-s09", lease_manager=hb):
                # A. AuthorizedHttpFetcher must NOT swallow ScanStalledError or OwnershipLostError
                def _aborting_http(url: str, timeout: float, verify: bool):
                    raise OwnershipLostError("lost_in_http_helper")

                fetcher = AuthorizedHttpFetcher(
                    origin="https://example.org",
                    authorized_scopes=["example.org"],
                    session_dir=str(tmp_path),
                    scan_id=scan_id,
                    custom_http_get_fn=_aborting_http,
                )
                with pytest.raises(OwnershipLostError):
                    fetcher.fetch("https://example.org/swagger.json")

                # B. External egress controller readiness loop removes container cleanly on abort
                removed_cmds: List[List[str]] = []

                def _fake_egress_subproc(cmd, **kwargs):
                    c = list(cmd)
                    if len(c) >= 2 and c[1] == "run":
                        return subprocess.CompletedProcess(c, 0, stdout="cid\n", stderr="")
                    if len(c) >= 3 and c[1] == "network" and c[2] == "connect":
                        return subprocess.CompletedProcess(c, 0, stdout="", stderr="")
                    if len(c) >= 2 and c[1] == "network" and c[2] == "inspect":
                        return subprocess.CompletedProcess(
                            c,
                            0,
                            stdout=json.dumps([{"Internal": True, "Driver": "bridge", "Containers": {}}]),
                            stderr="",
                        )
                    if len(c) >= 2 and c[1] == "inspect":
                        return subprocess.CompletedProcess(
                            c,
                            0,
                            stdout=json.dumps([{"NetworkSettings": {"Networks": {"yemenscan_ext_egress": {"IPAddress": "172.30.0.2"}}}}]),
                            stderr="",
                        )
                    if len(c) >= 2 and c[1] == "exec":
                        mark_scan_cancelled(scan_id)
                        return subprocess.CompletedProcess(c, 1, stdout="", stderr="")
                    if len(c) >= 2 and c[1] == "rm":
                        removed_cmds.append(c)
                        return subprocess.CompletedProcess(c, 0, stdout="", stderr="")
                    return subprocess.CompletedProcess(c, 0, stdout="", stderr="")

                with patch("core.external_egress_controller.subprocess.run", side_effect=_fake_egress_subproc):
                    with pytest.raises(ScanCancelledException):
                        start_external_egress_controller(scan_id, ["example.org"])
                assert any("rm" in cmd and "-f" in cmd for cmd in removed_cmds)
    finally:
        clear_scan_cancelled(scan_id)
        clear_active_execution_context(scan_id)


# ---------------------------------------------------------------------------
# Scenario 10: Lost attempt cannot overwrite status, findings, or manifest
# ---------------------------------------------------------------------------

def test_10_lost_attempt_cannot_overwrite_status_or_findings():
    scan_id = create_scan_session("example.org")
    try:
        session_dir = get_session_dir(scan_id)

        att1 = ExecutionManifestStore.allocate_attempt(session_dir, scan_id, task_id="task-1", owner="w1")
        ExecutionManifestStore.mark_attempt_status(session_dir, att1.attempt_id, "ownership_lost", reason="lost")
        att2 = ExecutionManifestStore.allocate_attempt(session_dir, scan_id, task_id="task-2", owner="w2")

        update_status(
            scan_id,
            status="completed",
            stage="completed",
            progress=100,
            is_completed=True,
            attempt_id=att2.attempt_id,
            fencing_token=att2.fencing_token,
            log_message="attempt 2 canonical",
        )
        canon_vpath = os.path.join(session_dir, "unified_vulnerabilities.json")
        with open(canon_vpath, "w", encoding="utf-8") as vf:
            json.dump([{"title": "att2_canonical_finding", "severity": "high"}], vf)

        stale_lease = _FakeLease(scan_id, att1.attempt_id, att1.fencing_token)
        stale_lease.force_lose("lost_before_publish")
        publisher = AttemptResultPublisher(session_dir, scan_id, att1)
        with pytest.raises(OwnershipLostError):
            publisher.publish_atomic(
                domain="example.org",
                final_status="timed_out",
                tool_statuses={"nuclei": "timed_out"},
                scan_profile="comprehensive",
                unified_findings=[{"title": "stale_att1_overwrite", "severity": "low"}],
                metadata_dict={"final_status": "timed_out"},
                lease_or_mgr=stale_lease,
            )

        st = get_status(scan_id)
        assert st["status"] == "completed"
        assert st["active_attempt_id"] == att2.attempt_id
        assert int(st["active_fencing_token"]) == att2.fencing_token
        with open(canon_vpath, "r", encoding="utf-8") as vf:
            cur_vulns = json.load(vf)
        assert cur_vulns == [{"title": "att2_canonical_finding", "severity": "high"}]
    finally:
        _cleanup_scan_dir(scan_id)


# ---------------------------------------------------------------------------
# Scenario 11: Stranded reconciliation refuses when newer attempt / active lease exists
# ---------------------------------------------------------------------------

def test_11_reconcile_refuses_when_active_lease_or_newer_attempt_or_continuation_exists():
    scan_id = create_scan_session("example.org")
    try:
        session_dir = get_session_dir(scan_id)
        att1 = ExecutionManifestStore.allocate_attempt(session_dir, scan_id, task_id="t1", owner="w1")
        ExecutionManifestStore.mark_attempt_status(session_dir, att1.attempt_id, "ownership_lost", reason="lost")
        update_status(
            scan_id,
            status="running",
            stage="phase3_vulnerabilities",
            progress=85,
            attempt_id=att1.attempt_id,
            fencing_token=att1.fencing_token,
        )

        # A. Active lease held -> refused
        with patch.object(ScanExecutionLease, "is_actively_locked", return_value=True):
            res_locked = reconcile_stranded_scan_status(
                session_dir,
                scan_id,
                expected_attempt_id=att1.attempt_id,
                expected_fencing_token=att1.fencing_token,
                primary_cause="stalled",
            )
        assert res_locked["reconciled"] is False
        assert res_locked["reason"] == "active_lease_held"

        # B. Pending continuation active -> refused
        ExecutionManifestStore.record_dispatch(
            session_dir,
            scan_id,
            "example.org",
            task_id="next-task-1",
            scan_profile="comprehensive",
            resume=True,
            budget_plan={},
            continuations_used=1,
            from_attempt_id=att1.attempt_id,
            is_continuation=True,
        )
        ExecutionManifestStore.update_pending_continuation_state(session_dir, "next-task-1", "enqueued")
        with patch.object(ScanExecutionLease, "is_actively_locked", return_value=False):
            res_cont = reconcile_stranded_scan_status(
                session_dir,
                scan_id,
                expected_attempt_id=att1.attempt_id,
                expected_fencing_token=att1.fencing_token,
                primary_cause="stalled",
            )
        assert res_cont["reconciled"] is False
        assert res_cont["reason"] == "pending_continuation_active"
        ExecutionManifestStore.clear_pending_continuation(session_dir)

        # C. Newer attempt running / higher fencing token -> refused
        ExecutionManifestStore.allocate_attempt(session_dir, scan_id, task_id="t2", owner="w2")
        with patch.object(ScanExecutionLease, "is_actively_locked", return_value=False):
            res_newer = reconcile_stranded_scan_status(
                session_dir,
                scan_id,
                expected_attempt_id=att1.attempt_id,
                expected_fencing_token=att1.fencing_token,
                primary_cause="stalled",
            )
        assert res_newer["reconciled"] is False
        assert res_newer["reason"] in ("other_attempt_active", "superseded_by_newer_attempt")
        assert get_status(scan_id)["status"] == "running"
    finally:
        _cleanup_scan_dir(scan_id)


# ---------------------------------------------------------------------------
# Scenario 12: Reconcile safely resolves stranded running status (never "completed")
# ---------------------------------------------------------------------------

def test_12_reconcile_stranded_scan_transitions_safely_preserving_causes():
    scan_id = create_scan_session("juice-shop")
    scan_id_2 = create_scan_session("example.org")
    try:
        session_dir = get_session_dir(scan_id)
        att1 = ExecutionManifestStore.allocate_attempt(session_dir, scan_id, task_id="t1", owner="w1")
        ExecutionManifestStore.mark_attempt_status(
            session_dir,
            att1.attempt_id,
            "ownership_lost",
            reason="redis_lease_expired_or_deleted",
            extra={
                "original_abort_cause": "stalled",
                "original_abort_reason": "stalled:no_progress_600s",
                "secondary_ownership_loss_reason": "redis_lease_expired_or_deleted",
            },
        )
        update_status(
            scan_id,
            status="running",
            stage="phase3_vulnerabilities",
            progress=85,
            attempt_id=att1.attempt_id,
            fencing_token=att1.fencing_token,
        )

        # Read-side / automatic recovery call (without expected_attempt_id) also works!
        with patch.object(ScanExecutionLease, "is_actively_locked", return_value=False):
            rec_stalled = reconcile_stranded_scan_status(session_dir, scan_id)
        assert rec_stalled["reconciled"] is True
        assert rec_stalled["status"] == "timed_out"
        st = get_status(scan_id)
        assert st["status"] == "timed_out"
        assert st["original_abort_cause"] == "stalled"
        assert st["secondary_ownership_loss_reason"] == "redis_lease_expired_or_deleted"

        # Pure ownership loss (without prior local stall/cancel) maps to interrupted
        sdir2 = get_session_dir(scan_id_2)
        att2 = ExecutionManifestStore.allocate_attempt(sdir2, scan_id_2, task_id="t1", owner="w1")
        ExecutionManifestStore.mark_attempt_status(
            sdir2, att2.attempt_id, "ownership_lost", reason="redis_lease_expired_or_deleted"
        )
        update_status(
            scan_id_2,
            status="running",
            stage="phase3_vulnerabilities",
            progress=70,
            attempt_id=att2.attempt_id,
            fencing_token=att2.fencing_token,
        )
        with patch.object(ScanExecutionLease, "is_actively_locked", return_value=False):
            rec_int = reconcile_stranded_scan_status(sdir2, scan_id_2)
        assert rec_int["reconciled"] is True
        assert rec_int["status"] == "interrupted"
        st2 = get_status(scan_id_2)
        assert st2["status"] == "interrupted"
        assert st2["is_completed"] is False
        assert st2["manual_recovery_required"] is True
    finally:
        _cleanup_scan_dir(scan_id)
        _cleanup_scan_dir(scan_id_2)


# ---------------------------------------------------------------------------
# Scenario 13: Partial findings & checkpoints preserved across interrupted shutdown
# ---------------------------------------------------------------------------

def test_13_partial_findings_and_checkpoints_preserved_on_owned_timeout():
    scan_id = create_scan_session("example.org")
    try:
        session_dir = get_session_dir(scan_id)
        identity = ExecutionManifestStore.allocate_attempt(session_dir, scan_id, task_id="t-13", owner="w-13")
        wap_file = os.path.join(session_dir, "wapiti_findings.json")
        with open(wap_file, "w", encoding="utf-8") as wf:
            json.dump([{"title": "Partial Wapiti Issue", "severity": "medium", "url": "https://example.org/login"}], wf)
        ExecutionManifestStore.record_stage_checkpoint(
            session_dir,
            "stage2_probing",
            identity.attempt_id,
            identity.fencing_token,
            "completed",
            ["wapiti_findings.json"],
        )

        # Simulate owned timeout inside graceful shutdown window: AttemptResultPublisher saves partial findings
        lease = _FakeLease(scan_id, identity.attempt_id, identity.fencing_token)
        hb = LeaseHeartbeatManager(lease=lease, graceful_shutdown_seconds=1.0)
        with hb._state_lock:
            hb._stall_detected = True
            hb._stall_reason = "stalled"
            hb._primary_abort_kind = "stalled"
            hb._primary_abort_reason = "stalled:batch_timeout"
        hb._trigger_abort("stalled:batch_timeout")
        assert hb.has_ownership() is True

        publisher = AttemptResultPublisher(session_dir, scan_id, identity)
        bundle = publisher.publish_atomic(
            domain="example.org",
            final_status="timed_out",
            tool_statuses={"wapiti": "success", "nuclei": "timed_out"},
            scan_profile="comprehensive",
            unified_findings=[
                {"title": "Partial Wapiti Issue", "severity": "medium", "url": "https://example.org/login"},
                {"title": "Partial Nuclei Issue", "severity": "low", "url": "https://example.org/"},
            ],
            metadata_dict={"final_status": "timed_out", "timeout_reason": "stall_detected"},
            lease_or_mgr=hb,
        )
        assert bundle["final_status"] == "timed_out"
        with open(os.path.join(session_dir, "unified_vulnerabilities.json"), "r", encoding="utf-8") as uf:
            saved = json.load(uf)
        assert len(saved) == 2
        ok_cp, _ = ExecutionManifestStore.validate_stage_checkpoint(session_dir, "stage2_probing", ["wapiti_findings.json"])
        assert ok_cp is True
    finally:
        _cleanup_scan_dir(scan_id)


# ---------------------------------------------------------------------------
# Scenario 14: Cleanup terminates processes & containers scoped strictly to attempt
# ---------------------------------------------------------------------------

def test_14_cleanup_scoped_to_scan_id_and_attempt_id():
    class _DummyProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self.terminated = False
            self.killed = False
            self.alive = True

        def poll(self) -> Optional[int]:
            return None if self.alive else 0

        def terminate(self) -> None:
            self.terminated = True
            self.alive = False

        def kill(self) -> None:
            self.killed = True
            self.alive = False

        def wait(self, timeout: Optional[float] = None) -> int:
            self.alive = False
            return 0

    scan_id = "scan-s14"
    p_att1 = _DummyProc(1001)
    p_att2 = _DummyProc(1002)
    register_attempt_subprocess(scan_id, "att-1", p_att1)  # type: ignore[arg-type]
    register_attempt_subprocess(scan_id, "att-2", p_att2)  # type: ignore[arg-type]

    docker_calls: List[List[str]] = []

    def _fake_docker_ps(cmd, **kwargs):
        docker_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    try:
        with patch("core.runner.subprocess.run", side_effect=_fake_docker_ps):
            cleanup_scan_containers(scan_id, attempt_id="att-1")

        assert p_att1.terminated or p_att1.killed
        assert p_att2.alive is True and not p_att2.terminated and not p_att2.killed
        assert any(
            "--filter" in c and f"label=yemenscan.scan_id={scan_id}" in c and "label=yemenscan.attempt_id=att-1" in c
            for c in docker_calls
        )
    finally:
        unregister_attempt_subprocess(scan_id, "att-1", p_att1)  # type: ignore[arg-type]
        unregister_attempt_subprocess(scan_id, "att-2", p_att2)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Scenario 15: Identical lifecycle contracts for local_lab & external authorized scans
# ---------------------------------------------------------------------------

def test_15_lifecycle_behavior_consistent_for_local_lab_and_external_scans(monkeypatch):
    monkeypatch.setenv("YEMENSCAN_ENV", "development")
    monkeypatch.setenv("YEMENSCAN_ALLOW_LOCAL_LAB", "true")
    monkeypatch.setenv("YEMENSCAN_LAB_ALLOWED_HOSTS", "juice-shop")
    monkeypatch.setenv("YEMENSCAN_LAB_NETWORK", "yemenscan_lab_net")
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, ver_id, snap = _build_isolated_lab_catalog(tmp, status="active", allow_invalid_engine=True)
        try:
            for mode, domain, origin in (
                ("local_lab", "juice-shop", "http://juice-shop:3000"),
                ("public", "example.org", "https://example.org"),
            ):
                sdir = _create_lab_session_dir(
                    os.path.join(tmp, mode),
                    target_domain=domain,
                    ports=[f"{domain}:3000" if mode == "local_lab" else f"{domain}:443"],
                    httpx_records=[{
                        "url": origin,
                        "scheme": "http" if mode == "local_lab" else "https",
                        "host": domain,
                        "port": 3000 if mode == "local_lab" else 443,
                        "scope_tag": "in_scope_full",
                    }],
                    api_records=[{"url": f"{origin}/api/health", "method": "GET", "status_code": 200}],
                )
                if mode == "local_lab":
                    st_path = os.path.join(sdir, "status.json")
                    with open(st_path, "r", encoding="utf-8") as sf:
                        st_obj = json.load(sf)
                    st_obj["target_spec"] = {
                        "target": origin,
                        "origin": origin,
                        "effective_host": domain,
                        "effective_port": 3000,
                        "lab_network_name": "yemenscan_lab_net",
                        "parsed": {
                            "target_kind": "url",
                            "normalized_host": domain,
                            "explicit_port": 3000,
                            "scheme": "http",
                        },
                        "authorization": {
                            "authorization_mode": "local_lab",
                            "lab_network_name": "yemenscan_lab_net",
                            "network_mode": "yemenscan_lab_net",
                            "authorized_hosts": [domain],
                            "authorized_ports": [3000],
                        },
                    }
                    with open(st_path, "w", encoding="utf-8") as sf:
                        json.dump(st_obj, sf)
                scan_id = f"scan_s15_{mode}_{int(time.time())}"
                try:
                    planner = SequentialExecutionPlanner(
                        db=db,
                        headless_readiness_service=_StubHeadlessExecutor(True) if False else None,
                    )
                    plan = planner.build_execution_plan(
                        session_dir=sdir,
                        repository_version_id=ver_id,
                        scan_job_id=scan_id,
                        target=origin,
                        authorized_scopes=[domain, f"*.{domain}"],
                        verify_server_headless=False,
                    )
                    lease = _FakeLease(scan_id, f"att-{mode}", 1)
                    hb = LeaseHeartbeatManager(lease=lease, renew_interval=0.05, stall_timeout_seconds=5.0)
                    with hb:
                        with execution_context_scope(scan_id, f"att-{mode}", lease_manager=hb):
                            report_lifecycle_progress(
                                scan_id,
                                stage="phase3_vulnerabilities",
                                tool="planning",
                                work_done=len(plan.planned_templates),
                                work_total=len(plan.planned_templates),
                            )
                            check_active_lifecycle(scan_id)
                            ok_val, _ = validate_plan_for_execution(
                                plan,
                                snapshot_dir=snap,
                                db=db,
                                session_dir=sdir,
                                verify_template_hashes=False,
                            )
                            assert ok_val is True
                    assert hb.get_snapshot()["aborted"] is False
                finally:
                    clear_scan_cancelled(scan_id)
                    clear_active_execution_context(scan_id)
        finally:
            db.close()
            eng.dispose()
