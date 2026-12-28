"""
YemScan — Task 02 Final Corrective Tests (F08-F11).

Strictly isolated: synthetic data only, ephemeral scan directories, Redis DB 15,
and PostgreSQL `yemenscan_test_db` (per-test ephemeral schemas). Never runs real
security scanners or contacts external targets.
"""

from __future__ import annotations

import os
import tempfile
from unittest.mock import patch

import pytest
from celery.exceptions import SoftTimeLimitExceeded

from core import runner as runner_mod
from core.nuclei_execution_engine import (
    ContainerRunRequest,
    ContainerRunResult,
    ExecutionBatchPolicy,
    HardenedDockerBackend,
    NucleiExecutionContract,
    NucleiExecutionEngine,
    SharedCancellationCoordinator,
)
from tests.test_nuclei_execution_engine import (
    _MockContainerBackend,
    _build_active_sequential_setup,
)


# ---------------------------------------------------------------------------
# F08 — Soft Timeout Propagation & Adaptive Continuation
# ---------------------------------------------------------------------------

def test_f08_01_is_lifecycle_abort_exception_includes_soft_timeout():
    assert runner_mod.is_lifecycle_abort_exception(SoftTimeLimitExceeded("slice soft limit")) is True


def test_f08_02_hardened_backend_propagates_soft_timeout_without_result():
    req = ContainerRunRequest(
        batch_id="grp-001-http-list--b001",
        scan_job_id="job-f08-02",
        docker_image="projectdiscovery/nuclei:v3.11.1",
        docker_command=["docker", "run", "--network", "none", "projectdiscovery/nuclei:v3.11.1"],
        volume_mounts=[],
        input_dir=tempfile.gettempdir(),
        output_dir=tempfile.gettempdir(),
        timeout_seconds=30,
        idle_timeout_seconds=10,
        container_name="ys_exec_test_f08_02",
        requires_headless=False,
        network_mode="none",
        egress_isolation_mode="network_none",
    )
    backend = HardenedDockerBackend()
    with patch.object(backend, "_egress_verifier"), \
         patch("core.nuclei_execution_engine.is_docker_available", return_value=True), \
         patch("core.nuclei_execution_engine.GLOBAL_RESOURCE_MANAGER") as mock_rmgr, \
         patch("core.nuclei_execution_engine.subprocess.Popen") as mock_popen, \
         patch("core.nuclei_execution_engine.finalize_container_termination") as mock_fin:
        mock_rmgr.admit_and_reserve.return_value = type(
            "Adm", (), {"admitted": True, "limits": None, "reason": "", "to_dict": lambda self: {}}
        )()
        mock_proc = mock_popen.return_value
        mock_proc.stdout = None
        mock_proc.stderr = None
        mock_proc.poll.return_value = None
        mock_proc.returncode = None
        mock_fin.return_value = (
            type("Term", (), {"container_id": "cid", "oom_killed": False, "termination_reason": "timed_out", "cleanup_status": "removed", "to_dict": lambda self: {}})(),
            None,
        )

        coord = SharedCancellationCoordinator(enable_redis=False)
        with patch.object(coord, "is_cancelled", side_effect=[(False, None), SoftTimeLimitExceeded("7860s")]):
            with pytest.raises(SoftTimeLimitExceeded):
                backend.execute_batch(req, coord)

        assert mock_fin.called
        assert mock_fin.call_args.kwargs.get("kill_first") is True


def test_f08_03_nuclei_engine_does_not_retry_or_return_result_on_soft_timeout():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, _, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)

            def _raise_soft(req: ContainerRunRequest, attempt: int):
                raise SoftTimeLimitExceeded("soft slice limit")

            mock_backend = _MockContainerBackend(handler=_raise_soft)
            engine = NucleiExecutionEngine(
                backend=mock_backend,
                headless_service=hl_svc,
                cancellation=SharedCancellationCoordinator(enable_redis=False),
            )
            policy = ExecutionBatchPolicy(max_batch_retries=1, require_egress_isolation=False)
            with pytest.raises(SoftTimeLimitExceeded):
                engine.execute(contract, policy=policy, db=db, verify_template_hashes=False, verify_live_headless=False)
            assert len(mock_backend.calls) == 1, "SoftTimeLimitExceeded must NEVER trigger a batch retry container"
        finally:
            db.close()
            eng.dispose()


def test_f08_04_run_docker_tool_propagates_soft_timeout():
    with tempfile.TemporaryDirectory() as tmp, \
         patch.object(runner_mod, "is_docker_available", return_value=True), \
         patch.object(runner_mod, "GLOBAL_RESOURCE_MANAGER") as mock_rmgr, \
         patch.object(runner_mod.subprocess, "Popen") as mock_popen, \
         patch.object(runner_mod, "finalize_container_termination") as mock_fin, \
         patch.object(runner_mod, "_communicate_with_idle_watchdog", side_effect=SoftTimeLimitExceeded("slice end")):
        mock_rmgr.admit_and_reserve.return_value = type(
            "Adm", (), {"admitted": True, "limits": None, "reason": "", "to_dict": lambda self: {}}
        )()
        mock_proc = mock_popen.return_value
        mock_proc.stdout = None
        mock_proc.stderr = None
        mock_proc.poll.return_value = None
        mock_fin.return_value = (
            type("Term", (), {"exit_code": None, "to_dict": lambda self: {}})(),
            None,
        )
        with pytest.raises(SoftTimeLimitExceeded):
            runner_mod.run_docker_tool(
                image="projectdiscovery/httpx:v1.12.0",
                args=["-u", "https://app.example.com"],
                volume_dir=tmp,
                scan_id="job-f08-04",
            )


def test_f08_05_nuclei_engine_attaches_completed_batch_findings_on_soft_timeout():
    with tempfile.TemporaryDirectory() as tmp:
        db, eng, _, _, _, hl_svc, plan, ctx = _build_active_sequential_setup(tmp)
        try:
            contract = NucleiExecutionContract.from_sequential_plan(plan, ctx)
            policy = ExecutionBatchPolicy(
                max_templates_per_batch=1,
                max_batch_retries=1,
                require_egress_isolation=False,
            )
            from core.nuclei_execution_engine import BatchPlanner
            batches = BatchPlanner.plan_batches(contract.planned_execution_groups, policy)
            if len(batches) < 2:
                pytest.skip("Catalog fixture produced fewer than 2 batches")

            def _handler(req: ContainerRunRequest, call_no: int):
                if call_no == 1:
                    tid = req.batch_id and req.input_dir and _first_template_id(req)
                    _MockContainerBackend._emit_traces(req, match_tids={tid}, url=f"https://{ctx.primary_target}")
                    return ContainerRunResult(returncode=0, stdout="", stderr="", duration_seconds=0.01)
                raise SoftTimeLimitExceeded("slice ended during batch 2")

            def _first_template_id(req: ContainerRunRequest) -> str:
                tpl_file = os.path.join(req.input_dir, "tpls.txt")
                with open(tpl_file, "r", encoding="utf-8") as fh:
                    first = fh.readline().strip()
                return os.path.basename(first).rsplit(".", 1)[0]

            mock_backend = _MockContainerBackend(handler=_handler)
            engine = NucleiExecutionEngine(
                backend=mock_backend,
                headless_service=hl_svc,
                cancellation=SharedCancellationCoordinator(enable_redis=False),
            )
            with pytest.raises(SoftTimeLimitExceeded) as exc_info:
                engine.execute(contract, policy=policy, db=db, verify_template_hashes=False, verify_live_headless=False)
            partials = getattr(exc_info.value, "partial_findings", None)
            assert isinstance(partials, list) and len(partials) == 1
            assert getattr(exc_info.value, "verified_executed_count", 0) >= 1
            assert len(mock_backend.calls) == 2
        finally:
            db.close()
            eng.dispose()


def test_f08_06_prior_partial_nuclei_findings_survive_slice_cleanup():
    from core.stage3_vulnerabilities import (
        _merge_prior_partial_nuclei_findings,
        _preserve_prior_partial_nuclei_findings,
        clean_nuclei_session_artifacts,
    )
    from core.fs_utils import atomic_write_json

    with tempfile.TemporaryDirectory() as sdir:
        atomic_write_json(os.path.join(sdir, "nuclei_metadata.json"), {
            "status": "timed_out",
            "attempt_id": "att_1_abc",
            "execution_evidence_complete": False,
        })
        prior_item = {"template_id": "tpl-a", "matched_at": "https://app.example.com/a", "matcher_name": "m1"}
        atomic_write_json(os.path.join(sdir, "nuclei_findings.json"), [prior_item])

        _preserve_prior_partial_nuclei_findings(sdir)
        clean_nuclei_session_artifacts(sdir)
        assert not os.path.exists(os.path.join(sdir, "nuclei_findings.json"))

        new_item = {"template_id": "tpl-b", "matched_at": "https://app.example.com/b", "matcher_name": "m2"}
        merged = _merge_prior_partial_nuclei_findings(sdir, [new_item, dict(prior_item)])
        assert len(merged) == 2
        assert {m["template_id"] for m in merged} == {"tpl-a", "tpl-b"}


# ---------------------------------------------------------------------------
# F09 — Stop/Resume Lifecycle Consistency
# ---------------------------------------------------------------------------

import threading
from types import SimpleNamespace

import redis
from fastapi import BackgroundTasks, HTTPException
from sqlalchemy.orm import sessionmaker

import main as main_mod
from core import session as sess_mod
from core import tasks as tasks_mod
from core.scan_lifecycle import (
    ExecutionManifestStore,
    ScanExecutionLease,
    acquire_owned_attempt,
    evaluate_task_admission,
)
from tests.pg_test_utils import create_isolated_pg_engine


def _f09_setup_session(tmp_path, monkeypatch, domain="f09.example.com"):
    scans_root = tmp_path / "scans"
    scans_root.mkdir(exist_ok=True)
    monkeypatch.setattr(sess_mod, "SCANS_DIR", str(scans_root))
    rc = redis.Redis.from_url("redis://127.0.0.1:6379/15", decode_responses=True)
    sid = f"f09_{os.urandom(4).hex()}_{domain}"
    sdir = sess_mod.get_session_dir(sid)
    os.makedirs(sdir, exist_ok=True)
    atomic = {
        "scan_id": sid,
        "owner_id": 1,
        "target_domain": domain,
        "created_at": "2026-12-15T00:00:00",
        "updated_at": "2026-12-15T00:00:00",
        "status": "running",
        "current_stage": "phase3_vulnerabilities",
        "current_tool": "nuclei",
        "progress_percentage": 75,
        "tool_statuses": {},
        "stats": {},
        "logs": [],
        "is_completed": False,
        "has_error": False,
        "error_message": None,
        "active_attempt_id": None,
        "active_fencing_token": 0,
        "execution_finished": False,
        "scan_completed_fully": False,
    }
    from core.fs_utils import atomic_write_json
    atomic_write_json(os.path.join(sdir, "status.json"), atomic)
    eng, schema, cleanup = create_isolated_pg_engine("f09")
    try:
        from database import Base
        from sqlalchemy.orm import sessionmaker as _sm
        from models import User
        Base.metadata.create_all(bind=eng)
        with _sm(bind=eng)() as _db:
            _db.add(User(id=1, username="f09user", email="f09@example.com", hashed_password="synthetic", role="analyst"))
            _db.commit()
    except BaseException:
        cleanup()
        raise

    def _cleanup_all():
        try:
            from core.runner import clear_scan_cancelled
            clear_scan_cancelled(sid)
            rc.delete(
                f"yemenscan:scan:fencing:{sid}",
                f"yemenscan:scan:lease:{sid}",
                f"yemenscan:scan:cancel:{sid}",
            )
        finally:
            cleanup()

    return sid, sdir, rc, eng, _cleanup_all


def test_f09_01_stop_idempotent_and_finalizing_state(tmp_path, monkeypatch):
    sid, sdir, rc, _, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    try:
        ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-orig")
        lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=30.0, redis_client=rc)
        assert lease.acquire()[0] is True
        try:
            sess_mod.update_status(sid, attempt_id=ident.attempt_id, fencing_token=ident.fencing_token)
            sess_mod.stop_scan_session(sid, reason="user_requested")
            m1 = ExecutionManifestStore.load(sdir, scan_id=sid)
            st1 = sess_mod.get_status(sid)
            assert st1["status"] == "stopped"
            assert st1.get("execution_finished") is False
            assert st1.get("finalization_in_progress") is True
            assert st1.get("resume_eligible") is False

            # Repeated stop must not bump cancellation_epoch
            sess_mod.stop_scan_session(sid, reason="user_requested")
            m2 = ExecutionManifestStore.load(sdir, scan_id=sid)
            assert m1["cancellation_epoch"] == 1
            assert m2["cancellation_epoch"] == 1
            assert m2["expected_task_id"] is None
        finally:
            lease.release()
            from core.runner import clear_scan_cancelled
            clear_scan_cancelled(sid)
    finally:
        cleanup()


def test_f09_02_resume_rejected_without_side_effects_while_finalizing(tmp_path, monkeypatch):
    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    from sqlalchemy.orm import sessionmaker
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session
        create_target_and_session(db, "f09.example.com", sid, owner_id=1)

    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-orig")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=30.0, redis_client=rc)
    assert lease.acquire()[0] is True
    sess_mod.stop_scan_session(sid, reason="user_requested")
    m_before = ExecutionManifestStore.load(sdir, scan_id=sid)
    marker_path = os.path.join(sdir, ".cancel_requested")
    assert os.path.isfile(marker_path)

    dispatched = []
    monkeypatch.setattr(tasks_mod.celery_run_full_pipeline, "apply_async", lambda *a, **kw: dispatched.append((a, kw)))
    try:
        with SL() as db:
            with pytest.raises(HTTPException) as exc_info:
                main_mod.resume_scan_endpoint(
                    background_tasks=BackgroundTasks(),
                    scan_id=sid,
                    db=db,
                    current_user=SimpleNamespace(id=1, role="analyst"),
                )
        assert exc_info.value.status_code == 409
        assert len(dispatched) == 0
        m_after = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert m_after["current_dispatch_epoch"] == m_before["current_dispatch_epoch"]
        assert m_after["expected_task_id"] == m_before["expected_task_id"]
        assert m_after["cancellation_epoch"] == m_before["cancellation_epoch"]
        assert m_after["resume_epoch"] == m_before["resume_epoch"]
        assert os.path.isfile(marker_path), "Rejected resume must NOT clear cancellation marker"
    finally:
        lease.release()
        from core.runner import clear_scan_cancelled
        clear_scan_cancelled(sid)
        cleanup()


def test_f09_03_resume_rejected_while_publication_in_progress(tmp_path, monkeypatch):
    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    from sqlalchemy.orm import sessionmaker
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session
        create_target_and_session(db, "f09.example.com", sid, owner_id=1)

    sess_mod.stop_scan_session(sid, reason="user_requested")
    st = sess_mod.get_status(sid)
    st["execution_finished"] = True
    st["finalization_in_progress"] = False
    from core.fs_utils import atomic_write_json
    atomic_write_json(os.path.join(sdir, "status.json"), st)
    ExecutionManifestStore.set_publication_state(sdir, "att_1_x", 1, "publishing_files")
    m_before = ExecutionManifestStore.load(sdir, scan_id=sid)
    dispatched = []
    monkeypatch.setattr(tasks_mod.celery_run_full_pipeline, "apply_async", lambda *a, **kw: dispatched.append(1))
    try:
        with SL() as db:
            with pytest.raises(HTTPException) as exc_info:
                main_mod.resume_scan_endpoint(
                    background_tasks=BackgroundTasks(),
                    scan_id=sid,
                    db=db,
                    current_user=SimpleNamespace(id=1, role="analyst"),
                )
        assert exc_info.value.status_code == 409
        assert len(dispatched) == 0
        m_after = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert m_after["current_dispatch_epoch"] == m_before["current_dispatch_epoch"]
        assert m_after["resume_epoch"] == m_before["resume_epoch"]
    finally:
        from core.runner import clear_scan_cancelled
        clear_scan_cancelled(sid)
        cleanup()


def test_f09_04_concurrent_resume_dispatches_exactly_once(tmp_path, monkeypatch):
    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    from sqlalchemy.orm import sessionmaker
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session
        create_target_and_session(db, "f09.example.com", sid, owner_id=1)

    sess_mod.stop_scan_session(sid, reason="user_requested")
    st = sess_mod.get_status(sid)
    st["execution_finished"] = True
    st["finalization_in_progress"] = False
    st["is_completed"] = True
    from core.fs_utils import atomic_write_json
    atomic_write_json(os.path.join(sdir, "status.json"), st)
    from core.runner import clear_scan_cancelled
    clear_scan_cancelled(sid)

    dispatched = []
    disp_lock = threading.Lock()

    def _fake_async(*a, **kw):
        with disp_lock:
            dispatched.append(kw.get("task_id"))
        return SimpleNamespace(id=kw.get("task_id"))

    monkeypatch.setattr(tasks_mod.celery_run_full_pipeline, "apply_async", _fake_async)
    results = []

    def _call_resume():
        with SL() as db:
            try:
                r = main_mod.resume_scan_endpoint(
                    background_tasks=BackgroundTasks(),
                    scan_id=sid,
                    db=db,
                    current_user=SimpleNamespace(id=1, role="analyst"),
                )
                results.append(("ok", r.get("task_id")))
            except HTTPException as he:
                results.append(("err", he.status_code))

    try:
        threads = [threading.Thread(target=_call_resume) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert len(dispatched) == 1, f"Expected exactly 1 Celery dispatch, got {dispatched}"
        assert sum(1 for k, _ in results if k == "ok") == 1
        assert sum(1 for k, v in results if k == "err" and v == 409) == 4
        m = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert m["current_dispatch_epoch"] == 1
        assert m["resume_epoch"] == 1
        assert m["expected_task_id"] == dispatched[0]
    finally:
        clear_scan_cancelled(sid)
        cleanup()


def test_f09_05_status_poll_does_not_reconcile_pending_resume_pickup(tmp_path, monkeypatch):
    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    from sqlalchemy.orm import sessionmaker
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session
        create_target_and_session(db, "f09.example.com", sid, owner_id=1)

    # Simulate prior cancelled attempt (like Juice Shop 160723)
    ExecutionManifestStore.allocate_attempt(sdir, sid, "task-1")
    ExecutionManifestStore.mark_attempt_status(sdir, "att_1_" + "x", "cancelled") if False else None
    m = ExecutionManifestStore.load(sdir, scan_id=sid)
    first_att = list(m["attempts"].keys())[0]
    ExecutionManifestStore.mark_attempt_status(sdir, first_att, "cancelled", reason="pipeline_cancelled")
    ExecutionManifestStore.record_cancellation(sdir, "user_requested")

    sess_mod.update_status(sid, status="stopped", stage="stopped", is_completed=True, extra_fields={"execution_finished": True})
    from core.runner import clear_scan_cancelled
    clear_scan_cancelled(sid)
    monkeypatch.setattr(tasks_mod.celery_run_full_pipeline, "apply_async", lambda *a, **kw: SimpleNamespace(id=kw.get("task_id")))

    try:
        with SL() as db:
            res = main_mod.resume_scan_endpoint(
                background_tasks=BackgroundTasks(),
                scan_id=sid,
                db=db,
                current_user=SimpleNamespace(id=1, role="analyst"),
            )
        assert res["status"] == "success"
        # Poll status BEFORE worker allocates new attempt
        with SL() as db:
            polled = main_mod.get_scan_status(scan_id=sid, db=db, current_user=SimpleNamespace(id=1, role="analyst"))
        assert polled["data"]["status"] == "running"
        m_after = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert m_after["manual_recovery_required"] is False
        assert m_after["last_resume"]["resume_epoch"] == 1
    finally:
        clear_scan_cancelled(sid)
        cleanup()


def test_f09_06_failed_resume_dispatch_restores_stopped_state(tmp_path, monkeypatch):
    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    from sqlalchemy.orm import sessionmaker
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session
        create_target_and_session(db, "f09.example.com", sid, owner_id=1)

    sess_mod.stop_scan_session(sid, reason="user_requested")
    st = sess_mod.get_status(sid)
    st["execution_finished"] = True
    st["finalization_in_progress"] = False
    st["is_completed"] = True
    from core.fs_utils import atomic_write_json
    atomic_write_json(os.path.join(sdir, "status.json"), st)
    from core.runner import clear_scan_cancelled
    clear_scan_cancelled(sid)

    monkeypatch.setattr(tasks_mod, "is_celery_broker_reachable", lambda: False)
    monkeypatch.setattr(tasks_mod, "BrokerConnectionError", RuntimeError)
    try:
        with SL() as db:
            with pytest.raises(HTTPException) as exc_info:
                main_mod.resume_scan_endpoint(
                    background_tasks=BackgroundTasks(),
                    scan_id=sid,
                    db=db,
                    current_user=SimpleNamespace(id=1, role="analyst"),
                )
        assert exc_info.value.status_code == 503
        st_after = sess_mod.get_status(sid)
        assert st_after["status"] == "stopped"
        assert st_after["execution_finished"] is True
        m_after = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert m_after["expected_task_id"] is None
        assert m_after["manual_recovery_required"] is True
    finally:
        clear_scan_cancelled(sid)
        cleanup()


# ---------------------------------------------------------------------------
# F10 — Terminal Publication Consistency & Latency
# ---------------------------------------------------------------------------

def _f10_wapiti_injection_finding():
    return {
        "id": "WAP-LDAP_INJ-TEST",
        "title": "LDAP Injection",
        "category": "A03:2021-Injection",
        "coverage_family": "ldap_injection",
        "severity": "CRITICAL",
        "wapiti_level": 4,
        "url": "https://f09.example.com/api/items",
        "source": "Wapiti DAST",
        "sources": ["wapiti"],
        "source_rule": "LDAP Injection",
        "source_evidence": {
            "method": "GET",
            "path": "/api/items",
            "parameter": "id",
            "module": "ldap",
            "http_request": "GET /api/items?id=%2A%29%29 HTTP/1.1\nHost: f09.example.com\nCookie: session=SYNTHETIC_FAKE_COOKIE_123",
        },
        "response_evidence": {"status_code": 200, "body_excerpt": "<html><body>Items</body></html>"},
        "evidence": [{"method": "GET", "path": "/api/items", "parameter": "id", "module": "ldap"}],
        "description": "Synthetic candidate for offline finalization verification.",
    }


def test_f10_01_no_network_probes_after_cancellation_preserves_candidate(tmp_path, monkeypatch):
    from core import pipeline as pipeline_mod
    from core import injection_verifier as inj_mod

    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session, ingest_scan_from_directory
        create_target_and_session(db, "f09.example.com", sid, owner_id=1)

    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-f10-01")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=30.0, redis_client=rc)
    assert lease.acquire()[0] is True
    from core.scan_lifecycle import LeaseHeartbeatManager
    from core.fs_utils import atomic_write_json

    wap = [_f10_wapiti_injection_finding()]
    atomic_write_json(os.path.join(sdir, "wapiti_metadata.json"), {"status": "completed", "attempt_id": ident.attempt_id})
    atomic_write_json(os.path.join(sdir, "wapiti_findings.json"), wap)
    ExecutionManifestStore.record_stage_checkpoint(
        sdir, "wapiti", ident.attempt_id, ident.fencing_token, "success",
        ["wapiti_metadata.json", "wapiti_findings.json"], {"count": 1},
    )
    sess_mod.stop_scan_session(sid, reason="user_requested")

    def _forbidden_http(*a, **kw):
        raise AssertionError("Network probe attempted during cancellation finalization!")

    try:
        with LeaseHeartbeatManager(lease, renew_interval=10.0) as hb:
            with patch.object(inj_mod.requests.Session, "get", side_effect=_forbidden_http):
                out = pipeline_mod.run_full_pipeline(
                    "f09.example.com",
                    sid,
                    attempt_context=ident,
                    lease_manager=hb,
                    db_ingest_fn=(SL, ingest_scan_from_directory),
                )
        assert out["status"] == "stopped"
        with open(os.path.join(sdir, "unified_vulnerabilities.json"), encoding="utf-8") as uf:
            unified = __import__("json").load(uf)
        assert len(unified) == 1, "Candidate must be preserved (not deleted) when offline probes are skipped"
        assert unified[0].get("verification_status") != "confirmed_error_proof"
    finally:
        lease.release()
        from core.runner import clear_scan_cancelled
        clear_scan_cancelled(sid)
        cleanup()


def test_f10_02_terminal_timings_recorded_without_secrets(tmp_path, monkeypatch):
    from core import pipeline as pipeline_mod
    from core.db_service import ingest_scan_from_directory
    from core.scan_lifecycle import LeaseHeartbeatManager

    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session
        create_target_and_session(db, "f09.example.com", sid, owner_id=1)

    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-f10-02")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=30.0, redis_client=rc)
    assert lease.acquire()[0] is True
    sess_mod.stop_scan_session(sid, reason="user_requested")
    try:
        with LeaseHeartbeatManager(lease, renew_interval=10.0) as hb:
            pipeline_mod.run_full_pipeline(
                "f09.example.com", sid, attempt_context=ident, lease_manager=hb,
                db_ingest_fn=(SL, ingest_scan_from_directory),
            )
        import json
        with open(os.path.join(sdir, "scan_metadata.json"), encoding="utf-8") as mf:
            meta = json.load(mf)
        with open(os.path.join(sdir, "attempts", ident.attempt_id, "publication_bundle.json"), encoding="utf-8") as bf:
            bundle = json.load(bf)
        timings = meta.get("finalization_timings_ms") or {}
        assert "unification_ms" in timings and "total_ms" in timings
        assert "db_ingest_ms" in (bundle.get("timings_ms") or {})
        assert "SYNTHETIC_FAKE_COOKIE" not in json.dumps(timings)
    finally:
        lease.release()
        from core.runner import clear_scan_cancelled
        clear_scan_cancelled(sid)
        cleanup()


def test_f10_03_db_ingest_failure_recoverable_via_reconcile(tmp_path, monkeypatch):
    from core.scan_lifecycle import AttemptResultPublisher, reconcile_interrupted_publication
    from core.db_service import ingest_scan_from_directory
    from core.fs_utils import atomic_write_json
    import json

    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session
        create_target_and_session(db, "f09.example.com", sid, owner_id=1)

    ok, ident, lease, _ = acquire_owned_attempt(sid, sdir, "task-f10-03", domain="f09.example.com", redis_client=rc, db_session_factory=SL)
    assert ok
    try:
        pub = AttemptResultPublisher(sdir, sid, ident)
        findings = [{"id": "SYN-1", "title": "Synthetic", "severity": "LOW", "url": "https://f09.example.com/a"}]
        with pytest.raises(RuntimeError):
            pub.publish_atomic(
                domain="f09.example.com",
                final_status="stopped",
                tool_statuses={"wapiti": "success"},
                scan_profile="comprehensive",
                unified_findings=findings,
                metadata_dict={"synthetic": True},
                lease_or_mgr=lease,
                db_session_factory=SL,
                ingest_fn=lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("simulated_db_outage")),
            )
        m = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert m["publication_state"] == "db_ingest_failed"
        assert m.get("published_attempt_id") != ident.attempt_id

        rec = reconcile_interrupted_publication(
            sdir, sid, db_session_factory=SL, ingest_fn=ingest_scan_from_directory, lease_or_mgr=lease
        )
        assert rec["reconciled"] is True and rec["publication_state"] == "committed"
        with SL() as db:
            from models import ScanSessions, VulnerabilityFindings
            sess = db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
            assert sess.status == "stopped"
            assert sess.stats_summary.get("published_fencing_token") == ident.fencing_token
            assert db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).count() == 1
    finally:
        lease.release()
        cleanup()


def test_f10_04_stale_attempt_cannot_overwrite_canonical_files(tmp_path, monkeypatch):
    from core.scan_lifecycle import AttemptResultPublisher, OwnershipLostError
    from core.fs_utils import atomic_write_json
    import json

    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    try:
        SL = sessionmaker(bind=eng)
        ok1, id1, l1, _ = acquire_owned_attempt(sid, sdir, "t-old", domain="f09.example.com", redis_client=rc, db_session_factory=SL)
        assert ok1
        atomic_write_json(os.path.join(sdir, "unified_vulnerabilities.json"), [{"id": "CANONICAL", "title": "Keep", "severity": "LOW", "url": "https://f09.example.com/"}])

        # Newer attempt advances fencing token while old attempt is staging
        ExecutionManifestStore.allocate_attempt(sdir, sid, "t-new")
        l1.release()

        pub = AttemptResultPublisher(sdir, sid, id1)
        with pytest.raises(OwnershipLostError):
            pub.publish_atomic(
                domain="f09.example.com",
                final_status="stopped",
                tool_statuses={},
                scan_profile="comprehensive",
                unified_findings=[{"id": "STALE", "title": "Stale", "severity": "LOW", "url": "https://f09.example.com/"}],
                metadata_dict={},
                lease_or_mgr=l1,
            )
        with open(os.path.join(sdir, "unified_vulnerabilities.json"), encoding="utf-8") as cf:
            assert json.load(cf)[0]["id"] == "CANONICAL"
    finally:
        cleanup()


# ---------------------------------------------------------------------------
# F11 — Adaptive Budget Consistency
# ---------------------------------------------------------------------------

def test_f11_01_applied_vs_next_budget_separation(tmp_path):
    from core.scan_lifecycle import compute_adaptive_lifecycle_budget
    from core.security_scan_planner import SecurityScanPlanner
    from core.fs_utils import atomic_write_json
    import json

    sdir = str(tmp_path / "scan_f11_01")
    os.makedirs(sdir, exist_ok=True)
    cfg = SecurityScanPlanner().get_profile_config("comprehensive")

    initial = compute_adaptive_lifecycle_budget(cfg, session_dir=sdir)
    assert initial["pre_discovery_estimate"] is True
    ExecutionManifestStore.record_dispatch(sdir, "scan_f11_01", "example.com", "task-1", budget_plan=initial)

    with open(os.path.join(sdir, "ports.txt"), "w", encoding="utf-8") as pf:
        pf.write("example.com:443\nexample.com:8080\n")
    with open(os.path.join(sdir, "active_urls.txt"), "w", encoding="utf-8") as af:
        for i in range(3):
            af.write(f"https://app{i}.example.com\n")
    atomic_write_json(os.path.join(sdir, "api_endpoints.json"), [{"url": f"https://app0.example.com/api/{i}"} for i in range(6)])

    refreshed = compute_adaptive_lifecycle_budget(cfg, session_dir=sdir, completed_stages=["subfinder", "naabu", "httpx", "kiterunner"])
    assert refreshed["pre_discovery_estimate"] is False
    assert refreshed["slice_soft_limit"] > initial["slice_soft_limit"]

    ExecutionManifestStore.record_next_slice_estimate(sdir, "scan_f11_01", refreshed)
    m = ExecutionManifestStore.load(sdir, scan_id="scan_f11_01")
    assert m["applied_slice_budget"]["soft_time_limit"] == initial["slice_soft_limit"]
    assert m["applied_slice_budget"]["task_id"] == "task-1"
    assert m["next_slice_estimate"]["slice_soft_limit"] == refreshed["slice_soft_limit"]
    assert m["budget_plan"]["slice_soft_limit"] == initial["slice_soft_limit"]


def test_f11_02_global_ceiling_accumulates_and_blocks_continuation():
    from core.scan_lifecycle import compute_adaptive_lifecycle_budget
    from core.security_scan_planner import SecurityScanPlanner

    cfg = SecurityScanPlanner().get_profile_config("comprehensive")
    base = compute_adaptive_lifecycle_budget(cfg)
    ceiling = base["total_adaptive_ceiling"]

    near_end = compute_adaptive_lifecycle_budget(cfg, consumed_seconds=ceiling - 120)
    assert near_end["remaining_global_budget"] == 120
    assert near_end["can_continue"] is False

    exhausted = compute_adaptive_lifecycle_budget(cfg, consumed_seconds=ceiling + 500)
    assert exhausted["remaining_global_budget"] == 0
    assert exhausted["can_continue"] is False
    assert exhausted["slice_hard_limit"] <= 300

    fresh = compute_adaptive_lifecycle_budget(cfg, session_dir=None, continuations_used=4)
    assert fresh["can_continue"] is False


def test_f11_03_rejected_resume_preserves_applied_and_next_budget(tmp_path, monkeypatch):
    from core.scan_lifecycle import compute_adaptive_lifecycle_budget
    from core.security_scan_planner import SecurityScanPlanner
    import copy

    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch)
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session
        create_target_and_session(db, "f09.example.com", sid, owner_id=1)

    cfg = SecurityScanPlanner().get_profile_config("comprehensive")
    initial = compute_adaptive_lifecycle_budget(cfg, session_dir=sdir)
    ExecutionManifestStore.record_dispatch(sdir, sid, "f09.example.com", "task-applied", budget_plan=initial)
    ExecutionManifestStore.record_next_slice_estimate(sdir, sid, {**initial, "slice_soft_limit": 12600})
    m_before = ExecutionManifestStore.load(sdir, scan_id=sid)

    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-applied")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=30.0, redis_client=rc)
    assert lease.acquire()[0] is True
    sess_mod.stop_scan_session(sid, reason="user_requested")
    monkeypatch.setattr(tasks_mod.celery_run_full_pipeline, "apply_async", lambda *a, **kw: None)
    try:
        with SL() as db:
            with pytest.raises(HTTPException):
                main_mod.resume_scan_endpoint(
                    background_tasks=BackgroundTasks(),
                    scan_id=sid,
                    db=db,
                    current_user=SimpleNamespace(id=1, role="analyst"),
                )
        m_after = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert m_after["applied_slice_budget"] == m_before["applied_slice_budget"]
        assert m_after["budget_plan"] == m_before["budget_plan"]
        assert m_after["next_slice_estimate"] == m_before["next_slice_estimate"]
    finally:
        lease.release()
        from core.runner import clear_scan_cancelled
        clear_scan_cancelled(sid)
        cleanup()


def test_f11_04_accumulated_consumed_seconds_across_attempts(tmp_path):
    from core.scan_lifecycle import _get_accumulated_consumed_seconds
    from datetime import datetime, timedelta, timezone

    sdir = str(tmp_path / "scan_f11_04")
    os.makedirs(sdir, exist_ok=True)
    t0 = datetime.now(timezone.utc) - timedelta(seconds=300)
    t1 = t0 + timedelta(seconds=120)
    m = {
        "attempts": {
            "att_1": {"started_at": t0.isoformat(), "ended_at": t1.isoformat(), "status": "continued"},
            "att_2": {"started_at": t1.isoformat(), "ended_at": None, "status": "running"},
        }
    }
    consumed = _get_accumulated_consumed_seconds(sdir, m)
    assert 290 <= consumed <= 315


# ---------------------------------------------------------------------------
# Real Celery Prefork Soft-Time-Limit Integration (Section 12.2)
# ---------------------------------------------------------------------------

def test_f08_07_real_celery_prefork_soft_timeout_integration(tmp_path, monkeypatch):
    import subprocess
    import sys
    import time
    import uuid

    from core.fs_utils import atomic_write_json

    sid, sdir, rc, eng, cleanup = _f09_setup_session(tmp_path, monkeypatch, domain="f08-pg.example.com")
    SL = sessionmaker(bind=eng)
    with SL() as db:
        from core.db_service import create_target_and_session
        create_target_and_session(db, "f08-pg.example.com", sid, owner_id=1)

    queue_name = f"f08_iso_q_{uuid.uuid4().hex[:8]}"
    task_id = f"f08-celery-{uuid.uuid4().hex[:8]}"
    ExecutionManifestStore.record_dispatch(sdir, sid, "f08-pg.example.com", task_id)

    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    worker_env = os.environ.copy()
    worker_env.update({
        "TEST_CELERY_BROKER_URL": "redis://127.0.0.1:6379/15",
        "CELERY_BROKER_URL": "redis://127.0.0.1:6379/15",
        "REDIS_URL": "redis://127.0.0.1:6379/15",
        "DATABASE_URL": os.environ["TEST_DATABASE_URL"],
        "YEMENSCAN_TEST_SCANS_DIR": str(tmp_path / "scans"),
        "YEMENSCAN_DISABLE_REDIS": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
    })

    celery_args = [
        "-m", "celery",
        "-A", "tests._celery_f08_worker:f08_celery",
        "worker", "--pool=prefork", "--concurrency=1",
        "-Q", queue_name,
        "-n", f"f08_{uuid.uuid4().hex[:6]}@%h",
        "--loglevel=INFO", "--without-gossip", "--without-mingle", "--without-heartbeat",
    ]
    container_name = f"ys_f08_celery_test_{uuid.uuid4().hex[:8]}"
    if os.name == "nt":
        # Windows billiard lacks SIGUSR1 for soft timeouts; run real Linux prefork worker in an
        # ephemeral hardened container attached only to the internal compose network (Redis DB 15 + test DB).
        host_root = root_dir.replace("\\", "/")
        host_scans = str(tmp_path / "scans").replace("\\", "/")
        db_url_docker = (
            os.environ["TEST_DATABASE_URL"]
            .replace("postgresql+psycopg://", "postgresql+psycopg2://")
            .replace("localhost:5432", "db:5432")
            .replace("127.0.0.1:5432", "db:5432")
        )
        cmd = [
            "docker", "run", "--rm", "--name", container_name,
            "--network", "yemenscan_prod_default",
            "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--read-only", "--tmpfs", "/tmp:rw,exec,mode=1777",
            "-e", "TEST_CELERY_BROKER_URL=redis://redis:6379/15",
            "-e", "CELERY_BROKER_URL=redis://redis:6379/15",
            "-e", "CELERY_RESULT_BACKEND=redis://redis:6379/15",
            "-e", "REDIS_URL=redis://redis:6379/15",
            "-e", f"TEST_DATABASE_URL={db_url_docker}",
            "-e", f"DATABASE_URL={db_url_docker}",
            "-e", "YEMENSCAN_TEST_SCANS_DIR=/test_scans",
            "-e", "YEMENSCAN_DISABLE_REDIS=0",
            "-e", "PYTHONDONTWRITEBYTECODE=1",
            "-v", f"{host_root}:/app:ro",
            "-v", f"{host_scans}:/test_scans:rw",
            "-w", "/app", "--entrypoint", "python",
            "yemenscan1-web:latest", *celery_args,
        ]
        proc = subprocess.Popen(
            cmd, cwd=root_dir, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        )
    else:
        proc = subprocess.Popen(
            [sys.executable, *celery_args], cwd=root_dir, env=worker_env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        )
    lines = []
    ready_ev = threading.Event()

    def _reader():
        assert proc.stdout is not None
        for ln in iter(proc.stdout.readline, ""):
            lines.append(ln)
            if "ready." in ln.lower():
                ready_ev.set()

    threading.Thread(target=_reader, daemon=True).start()
    try:
        assert ready_ev.wait(timeout=25.0), "Real Celery prefork worker failed to become ready: " + "".join(lines[-20:])
        from tests._celery_f08_worker import synthetic_soft_timeout_scan
        async_res = synthetic_soft_timeout_scan.apply_async(
            args=[sid, "f08-pg.example.com", False],
            task_id=task_id,
            queue=queue_name,
            soft_time_limit=2,
            time_limit=12,
        )
        try:
            res = async_res.get(timeout=20)
        except Exception as exc:
            raise AssertionError("Prefork task failed: " + repr(exc) + "\nWORKER LOGS:\n" + "".join(lines[-45:])) from exc
        assert res["status"] == "timed_out"
        assert res["soft_timeout_propagated"] is True
        assert res["retry_containers_launched"] == 0

        m = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert m["publication_state"] == "committed"
        assert len(m["attempts"]) == 1
        only_att = next(iter(m["attempts"].values()))
        assert only_att["status"] == "timed_out"
        assert ScanExecutionLease.is_actively_locked(sid, sdir, redis_client=rc) is False
        st = sess_mod.get_status(sid)
        assert st["status"] == "timed_out"
        assert st["progress_percentage"] == 85
    finally:
        if os.name == "nt":
            try:
                subprocess.run(["docker", "rm", "-f", container_name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            except Exception:
                pass
        try:
            proc.terminate()
            proc.wait(timeout=6)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        for k in (
            f"celery-task-meta-{task_id}",
            queue_name,
            f"_kombu.binding.{queue_name}",
            f"_kombu.binding_permanent.{queue_name}",
            f"yemenscan:scan:cancel:{sid}",
            f"yemenscan:scan:lease:{sid}",
            f"yemenscan:scan:fencing:{sid}",
        ):
            try:
                rc.delete(k)
            except Exception:
                pass
        try:
            for dtag, raw_val in (rc.hgetall("unacked") or {}).items():
                if task_id in raw_val and queue_name in raw_val:
                    rc.hdel("unacked", dtag)
                    rc.zrem("unacked_index", dtag)
        except Exception:
            pass
        from core.runner import clear_scan_cancelled
        clear_scan_cancelled(sid)
        cleanup()


# ---------------------------------------------------------------------------
# AC-23 Targeted Resource Cleanup Verification
# ---------------------------------------------------------------------------

def _list_f09_schemas(eng) -> set:
    from sqlalchemy import text
    with eng.connect() as conn:
        return {r[0] for r in conn.execute(text("SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE 'f09_%'"))}


def _schema_of_engine(eng) -> str:
    from sqlalchemy import text
    with eng.connect() as conn:
        return str(conn.execute(text("SELECT current_schema()")).scalar_one())


def test_ac23_pg_schema_cleanup_on_success_exception_and_setup_failure(tmp_path, monkeypatch):
    admin_eng, _, admin_cleanup = create_isolated_pg_engine("f09_admin")
    cleanup1 = cleanup2 = None
    try:
        before = _list_f09_schemas(admin_eng)

        # 1. Success path
        sid, _, _, eng, cleanup1 = _f09_setup_session(tmp_path, monkeypatch)
        sch1 = _schema_of_engine(eng)
        assert sch1.startswith("f09_") and sch1 in _list_f09_schemas(admin_eng)
        cleanup1()
        cleanup1()  # idempotent
        assert sch1 not in _list_f09_schemas(admin_eng)

        # 2. Exception during test body
        sid2, _, _, eng2, cleanup2 = _f09_setup_session(tmp_path, monkeypatch)
        sch2 = _schema_of_engine(eng2)
        assert sch2.startswith("f09_") and sch2 in _list_f09_schemas(admin_eng)
        with pytest.raises(RuntimeError, match="synthetic_ac23_failure"):
            try:
                raise RuntimeError("synthetic_ac23_failure")
            finally:
                cleanup2()
        assert sch2 not in _list_f09_schemas(admin_eng)

        # 3. Exception during setup after schema creation
        with patch("database.Base.metadata.create_all", side_effect=RuntimeError("synthetic_setup_failure")):
            with pytest.raises(RuntimeError, match="synthetic_setup_failure"):
                _f09_setup_session(tmp_path, monkeypatch)

        assert _list_f09_schemas(admin_eng) == before
    finally:
        if cleanup1 is not None:
            cleanup1()
        if cleanup2 is not None:
            cleanup2()
        admin_cleanup()


def test_ac23_redis_binding_pair_cleanup_only_own_queue():
    rc = redis.Redis.from_url("redis://127.0.0.1:6379/15", decode_responses=True)
    q = f"ac23_q_{os.urandom(4).hex()}"
    sentinel = f"_kombu.binding_permanent.ac23_sentinel_{os.urandom(3).hex()}"
    task_id = f"ac23-task-{os.urandom(3).hex()}"
    rc.set(sentinel, "keep", ex=60)
    rc.sadd(q, "m1")
    rc.sadd(f"_kombu.binding.{q}", "m1")
    rc.sadd(f"_kombu.binding_permanent.{q}", "m1")
    rc.set(f"celery-task-meta-{task_id}", "{}", ex=60)
    try:
        for k in (
            f"celery-task-meta-{task_id}",
            q,
            f"_kombu.binding.{q}",
            f"_kombu.binding_permanent.{q}",
        ):
            rc.delete(k)
        assert rc.exists(f"_kombu.binding.{q}") == 0
        assert rc.exists(f"_kombu.binding_permanent.{q}") == 0
        assert rc.exists(sentinel) == 1
    finally:
        rc.delete(q, f"_kombu.binding.{q}", f"_kombu.binding_permanent.{q}", sentinel, f"celery-task-meta-{task_id}")
