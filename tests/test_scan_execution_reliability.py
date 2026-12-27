"""
Comprehensive Reliability & Adaptive Lifecycle Test Suite (REL-01 .. REL-26).

Covers distributed lease atomicity, fencing tokens, Celery/Redis visibility timeout
invariants, idempotent task admission, adaptive slice continuation, progress/stall
monitoring, attempt-isolated staging, atomic DB/file reconciliation, targeted
cancellation & container cleanup, stale pre-upgrade redelivery protection, and
non-regression of sequential and standalone scanning paths.

Runs strictly in isolated temp directories, isolated SQLite test DBs, and Redis DB 15
(cleaning ONLY its own test keys — never touching DB 0 or production scans/DB).
"""

import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import redis
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from core import db_service, pipeline, runner, session as sess_mod, tasks as tasks_mod
from core.celery_app import CELERY_VISIBILITY_TIMEOUT, celery_app
from core.fs_utils import atomic_write_json
from core.scan_lifecycle import (
    AttemptResultPublisher,
    ExecutionIdentity,
    ExecutionManifestStore,
    LeaseHeartbeatManager,
    OwnershipLostError,
    ScanExecutionLease,
    ScanSliceBudgetExceeded,
    ScanStalledError,
    VISIBILITY_SAFETY_MARGIN,
    _LUA_RELEASE_LEASE,
    _LUA_RENEW_LEASE,
    compute_adaptive_lifecycle_budget,
    evaluate_task_admission,
    inspect_pending_and_unacked_tasks,
    reconcile_interrupted_publication,
    reconcile_stranded_scan_status,
)
from database import Base
from models import (
    AIReports,
    Assets,
    CISAKEVEntry,
    CWEDefinition,
    EnrichmentSyncMetadata,
    FindingCVELink,
    ScanSessions,
    SystemSettings,
    Targets,
    User,
    VulnerabilityCatalog,
    VulnerabilityFindings,
)

_SQLITE_SAFE_TABLES = [
    User.__table__,
    Targets.__table__,
    ScanSessions.__table__,
    Assets.__table__,
    VulnerabilityCatalog.__table__,
    FindingCVELink.__table__,
    VulnerabilityFindings.__table__,
    CWEDefinition.__table__,
    CISAKEVEntry.__table__,
    EnrichmentSyncMetadata.__table__,
    AIReports.__table__,
    SystemSettings.__table__,
]


TEST_REDIS_URL = "redis://127.0.0.1:6379/15"


def _get_test_redis() -> redis.Redis:
    client = redis.Redis.from_url(
        TEST_REDIS_URL,
        socket_connect_timeout=1.0,
        socket_timeout=1.5,
        decode_responses=True,
    )
    client.ping()
    return client


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Provides isolated SCANS_DIR, SQLite test DB SessionLocal, and Redis DB 15."""
    scans_dir = str(tmp_path / "scans")
    os.makedirs(scans_dir, exist_ok=True)
    standalone_dir = os.path.join(scans_dir, "_standalone")
    os.makedirs(standalone_dir, exist_ok=True)

    monkeypatch.setattr(sess_mod, "SCANS_DIR", scans_dir)
    monkeypatch.setattr(tasks_mod, "SCANS_DIR", scans_dir, raising=False)

    db_file = tmp_path / "rel_test.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine, tables=_SQLITE_SAFE_TABLES)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(tasks_mod, "SessionLocal", TestSessionLocal)

    rc = _get_test_redis()
    created_redis_keys = []

    def _track_key(scan_id: str) -> None:
        created_redis_keys.extend([
            f"yemenscan:scan:lease:{scan_id}",
            f"yemenscan:scan:cancel:{scan_id}",
        ])

    monkeypatch.setattr(
        "core.scan_lifecycle.get_lifecycle_redis_client",
        lambda redis_url=None: _get_test_redis(),
    )
    monkeypatch.setattr(runner, "_get_cancel_redis_client", lambda: _get_test_redis())
    monkeypatch.setattr(
        "core.origin_recon.run_origin_recon",
        lambda domain: {
            "status": "success",
            "domain": domain,
            "is_behind_waf": False,
            "waf_bypassed": False,
            "origin_discovered": False,
            "verified_origins": [],
        },
    )

    yield {
        "tmp_path": tmp_path,
        "scans_dir": scans_dir,
        "SessionLocal": TestSessionLocal,
        "redis": rc,
        "track_scan": _track_key,
    }

    for key in set(created_redis_keys):
        try:
            rc.delete(key)
        except Exception:
            pass
    engine.dispose()


def _mk_session(env, domain="rel.example.com"):
    sid = sess_mod.create_scan_session(domain)
    env["track_scan"](sid)
    sdir = sess_mod.get_session_dir(sid)
    return sid, sdir


# ---------------------------------------------------------------------------
# REL-01 .. REL-09: Lease, Concurrency, Redelivery, Stale Recovery & Redis Loss
# ---------------------------------------------------------------------------

def test_rel_01_prevent_concurrent_same_scan_id(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    id1 = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-1", owner="worker-A")
    id2 = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-1", owner="worker-B")

    lease1 = ScanExecutionLease(sid, sdir, id1, ttl_seconds=10.0, redis_client=rc)
    ok1, holder1 = lease1.acquire()
    assert ok1 is True
    assert holder1 is None

    lease2 = ScanExecutionLease(sid, sdir, id2, ttl_seconds=10.0, redis_client=rc)
    ok2, holder2 = lease2.acquire()
    assert ok2 is False
    assert isinstance(holder2, dict)
    assert holder2.get("attempt_id") == id1.attempt_id

    adm = evaluate_task_admission(sid, sdir, "task-1", resume=False, redis_client=rc)
    assert adm.allowed is False
    assert adm.reason == "already_running_active_lease"

    lease1.release()


def test_rel_02_redelivery_while_running_rejected(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel.example.com", "task-rel02")
    id1 = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-rel02", owner="worker-A")
    lease1 = ScanExecutionLease(sid, sdir, id1, ttl_seconds=15.0, redis_client=rc)
    assert lease1.acquire()[0] is True

    fake_req = MagicMock()
    fake_req.id = "task-rel02"
    fake_req.delivery_info = {"redelivered": True}

    with patch.object(tasks_mod, "run_full_pipeline") as mock_pipe:
        with patch.object(tasks_mod.celery_run_full_pipeline, "push_request"):
            # Execute bound function body with patched request context
            res = evaluate_task_admission(sid, sdir, "task-rel02", resume=False, redelivered=True, redis_client=rc)
            assert res.allowed is False
            assert res.reason == "already_running_active_lease"
        mock_pipe.assert_not_called()

    lease1.release()


def test_rel_03_redelivery_completed_task_no_rerun(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    sess_mod.update_status(sid, status="completed", stage="completed", progress=100, is_completed=True)

    adm = evaluate_task_admission(sid, sdir, "task-done-1", resume=False, redelivered=True, redis_client=rc)
    assert adm.allowed is False
    assert adm.reason == "already_completed"

    # Attempted status revert to running from duplicate delivery must also be blocked
    sess_mod.update_status(sid, status="running", stage="phase1_discovery", progress=5)
    assert sess_mod.get_status(sid)["status"] == "completed"


def test_rel_04_two_workers_concurrent_race(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    barrier = threading.Barrier(2)
    outcomes = []
    lock = threading.Lock()

    def _worker(tag: str):
        rc = _get_test_redis()
        ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-race", owner=tag)
        lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=10.0, redis_client=rc)
        barrier.wait()
        ok, _ = lease.acquire()
        with lock:
            outcomes.append((tag, ok, lease))

    t1 = threading.Thread(target=_worker, args=("worker-1",))
    t2 = threading.Thread(target=_worker, args=("worker-2",))
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    winners = [x for x in outcomes if x[1] is True]
    losers = [x for x in outcomes if x[1] is False]
    assert len(winners) == 1
    assert len(losers) == 1
    winners[0][2].release()


def test_rel_05_safe_lease_renewal_and_foreign_release_protection(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    id_a = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-a", owner="worker-A")
    # Foreign executor B tries to release or renew A's lock without allocating a superseding token
    id_b = ExecutionIdentity(
        scan_id=sid,
        task_id="task-b",
        attempt_id="att_foreign_b",
        fencing_token=0,
        owner="worker-B",
    )

    lease_a = ScanExecutionLease(sid, sdir, id_a, ttl_seconds=0.8, redis_client=rc)
    assert lease_a.acquire()[0] is True

    # Foreign executor B tries to release or renew A's lock -> must have zero effect!
    lease_b = ScanExecutionLease(sid, sdir, id_b, ttl_seconds=0.8, redis_client=rc)
    assert lease_b.release() is False
    assert lease_b.renew() is False
    assert rc.get(f"yemenscan:scan:lease:{sid}") is not None

    with LeaseHeartbeatManager(lease_a, renew_interval=0.2, stall_timeout_seconds=5.0) as hb:
        for _ in range(7):
            time.sleep(0.2)
            hb.record_activity()
        assert hb.has_ownership() is True
    assert rc.get(f"yemenscan:scan:lease:{sid}") is None


def test_rel_06_detect_stale_lease_after_worker_crash(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel.example.com", "task-crash")
    id_dead = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-crash", owner="dead-worker")

    # Simulate dead worker FS lease whose heartbeat is older than TTL and Redis key already expired
    stale_payload = {
        "scan_id": sid,
        "attempt_id": id_dead.attempt_id,
        "task_id": "task-crash",
        "fencing_token": id_dead.fencing_token,
        "owner": "dead-worker",
        "ttl_seconds": 1.0,
        "heartbeat_at": time.time() - 5.0,
    }
    atomic_write_json(os.path.join(sdir, ScanExecutionLease.LEASE_FILENAME), stale_payload)

    adm = evaluate_task_admission(sid, sdir, "task-crash", resume=False, redelivered=True, redis_client=rc)
    assert adm.allowed is True
    assert adm.action == "recover_and_run"
    assert adm.effective_resume is True
    assert adm.recovered_stale_attempt == id_dead.attempt_id

    id_new = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-crash", owner="live-worker")
    assert id_new.fencing_token > id_dead.fencing_token
    lease_new = ScanExecutionLease(sid, sdir, id_new, ttl_seconds=5.0, redis_client=rc)
    assert lease_new.acquire()[0] is True
    lease_new.release()


def test_rel_07_stale_executor_cannot_publish_after_ownership_loss(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    SessionLocal = isolated_env["SessionLocal"]

    id_old = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-old", owner="worker-old")
    lease_old = ScanExecutionLease(sid, sdir, id_old, ttl_seconds=1.0, redis_client=rc)
    assert lease_old.acquire()[0] is True

    # Simulate superseding attempt B taking ownership
    id_new = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-new", owner="worker-new")
    assert id_new.fencing_token > id_old.fencing_token
    rc.delete(f"yemenscan:scan:lease:{sid}")
    try:
        os.unlink(os.path.join(sdir, ScanExecutionLease.LEASE_FILENAME))
    except FileNotFoundError:
        pass
    lease_new = ScanExecutionLease(sid, sdir, id_new, ttl_seconds=10.0, redis_client=rc)
    assert lease_new.acquire()[0] is True

    # Worker B publishes canonical data first
    pub_new = AttemptResultPublisher(sdir, sid, id_new)
    pub_new.publish_atomic(
        domain="rel.example.com",
        final_status="completed",
        tool_statuses={"nuclei": "success"},
        scan_profile="comprehensive",
        unified_findings=[{"id": "FRESH-1", "title": "Fresh Finding", "severity": "HIGH", "url": "https://rel.example.com"}],
        metadata_dict={"scan_id": sid, "marker": "fresh"},
        lease_or_mgr=lease_new,
        db_session_factory=SessionLocal,
        ingest_fn=db_service.ingest_scan_from_directory,
    )
    sess_mod.update_status(sid, status="completed", stage="completed", progress=100, is_completed=True, attempt_id=id_new.attempt_id, fencing_token=id_new.fencing_token)

    # Now stale Worker A attempts to publish stale results and revert status -> MUST BE BLOCKED!
    assert lease_old.renew() is False
    assert lease_old.ownership_lost is True
    pub_old = AttemptResultPublisher(sdir, sid, id_old)
    with pytest.raises(OwnershipLostError):
        pub_old.publish_atomic(
            domain="rel.example.com",
            final_status="failed",
            tool_statuses={"nuclei": "failed"},
            scan_profile="comprehensive",
            unified_findings=[{"id": "STALE-1", "title": "Stale Finding", "severity": "LOW", "url": "https://rel.example.com"}],
            metadata_dict={"scan_id": sid, "marker": "stale"},
            lease_or_mgr=lease_old,
            db_session_factory=SessionLocal,
            ingest_fn=db_service.ingest_scan_from_directory,
        )

    # Stale update_status & stale direct DB ingestion also rejected!
    sess_mod.update_status(sid, status="failed", stage="failed", attempt_id=id_old.attempt_id, fencing_token=id_old.fencing_token)
    with pytest.raises(OwnershipLostError):
        with SessionLocal() as db:
            db_service.ingest_scan_from_directory(db, sid, domain="rel.example.com", session_dir=sdir, attempt_id=id_old.attempt_id, fencing_token=id_old.fencing_token)

    # Verify Worker B data remained untouched
    with open(os.path.join(sdir, "unified_vulnerabilities.json"), "r", encoding="utf-8") as fh:
        stored = json.load(fh)
    assert len(stored) == 1 and stored[0]["id"] == "FRESH-1"
    assert sess_mod.get_status(sid)["status"] == "completed"
    lease_new.release()


def test_rel_08_recovery_after_worker_crash_preserves_checkpoints(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    with open(os.path.join(sdir, "subdomains.txt"), "w", encoding="utf-8") as f:
        f.write("api.rel.example.com\n")
    atomic_write_json(os.path.join(sdir, "subfinder_metadata.json"), {"tool": "subfinder", "status": "completed"})
    with open(os.path.join(sdir, "ports.txt"), "w", encoding="utf-8") as f:
        f.write("api.rel.example.com:443\n")
    atomic_write_json(os.path.join(sdir, "naabu_metadata.json"), {"tool": "naabu", "status": "completed"})

    id1 = ExecutionManifestStore.allocate_attempt(sdir, sid, "t1")
    ExecutionManifestStore.record_stage_checkpoint(sdir, "subfinder", id1.attempt_id, id1.fencing_token, "success", ["subfinder_metadata.json", "subdomains.txt"])
    ExecutionManifestStore.record_stage_checkpoint(sdir, "naabu", id1.attempt_id, id1.fencing_token, "success", ["naabu_metadata.json", "ports.txt"])

    # Mock tools: Subfinder & Naabu MUST NOT re-run; HTTPX, Kiterunner, Wapiti, Nuclei run from Phase 2 onward
    with patch.object(pipeline, "run_subfinder") as m_sub, \
         patch.object(pipeline, "run_naabu") as m_naa, \
         patch.object(pipeline, "run_httpx", return_value=(True, ["https://api.rel.example.com"], ["https://api.rel.example.com"])) as m_httpx, \
         patch.object(pipeline, "run_kiterunner_or_api_probing", return_value=(True, [])), \
         patch.object(pipeline, "run_wapiti_dast", return_value=(True, [])), \
         patch.object(pipeline, "run_nuclei", return_value=(True, [])):
        # Materialize active_urls files inside httpx mock side effect
        def _httpx_se(session_dir, scan_id):
            with open(os.path.join(session_dir, "active_urls.txt"), "w", encoding="utf-8") as f:
                f.write("https://api.rel.example.com\n")
            atomic_write_json(os.path.join(session_dir, "active_urls.json"), [{"url": "https://api.rel.example.com"}])
            atomic_write_json(os.path.join(session_dir, "httpx_metadata.json"), {"tool": "httpx", "status": "completed"})
            return True, ["https://api.rel.example.com"], ["https://api.rel.example.com"]
        m_httpx.side_effect = _httpx_se

        id2 = ExecutionManifestStore.allocate_attempt(sdir, sid, "t2")
        pipeline.run_full_pipeline("rel.example.com", sid, resume=True, attempt_context=id2)

        m_sub.assert_not_called()
        m_naa.assert_not_called()
        m_httpx.assert_called_once()
    assert sess_mod.get_status(sid)["status"] == "completed"


def test_rel_09_redis_outage_handling_and_fail_closed(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    # 1. Dispatch fallback when Redis unreachable
    with patch.object(tasks_mod, "is_celery_broker_reachable", return_value=False):
        bg = MagicMock()
        mode = tasks_mod.dispatch_scan_pipeline("rel.example.com", sid, background_tasks=bg)
        assert mode == "background_tasks"
        bg.add_task.assert_called_once()

    # 2. Fail-closed lease behavior on sustained Redis outage
    broken_rc = MagicMock()
    broken_rc.set.return_value = True
    broken_rc.eval.side_effect = redis.ConnectionError("Redis connection lost")

    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "t-outage")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=1.2, redis_client=broken_rc)
    assert lease.acquire()[0] is True

    # Force last_redis_ok_mono back past grace period (min(1.2*0.7, 1.0) = 0.84s)
    lease._last_redis_ok_mono = time.monotonic() - 2.0
    aborted = []
    with LeaseHeartbeatManager(lease, renew_interval=0.1, stall_timeout_seconds=10.0, on_abort=aborted.append) as hb:
        time.sleep(0.35)
        assert lease.ownership_lost is True
        assert "redis_outage_exceeded_grace" in (lease.loss_reason or "")
        assert len(aborted) == 1
        with pytest.raises(OwnershipLostError):
            hb.assert_healthy()
    lease.release()


# ---------------------------------------------------------------------------
# REL-10 .. REL-13: Progress, Stall, Timeouts & Partial Results
# ---------------------------------------------------------------------------

def test_rel_10_long_running_active_progress_and_adaptive_continuation(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "t-long")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=2.0, redis_client=rc)
    assert lease.acquire()[0] is True

    # Stall timeout is short (0.6s), but active progress keeps heartbeat alive for 1.2s
    aborted = []
    with LeaseHeartbeatManager(lease, renew_interval=0.15, stall_timeout_seconds=0.6, on_abort=aborted.append) as hb:
        for step in range(6):
            time.sleep(0.2)
            hb.record_progress(stage="phase3_vulnerabilities", tool="nuclei", work_done=step + 1, work_total=6)
            hb.assert_healthy()
        assert aborted == []
        snap = hb.get_snapshot()
        assert snap["progress_state"] == "progressing"
        assert snap["work_done"] == 6

    # Also verify ScanSliceBudgetExceeded triggers cleanly for continuation when soft budget reached
    plan = {"slice_soft_limit": 0.4, "slice_hard_limit": 10.0, "can_continue": True}
    with pytest.raises(ScanSliceBudgetExceeded):
        pipeline._guard_stage_boundary(sid, None, plan, time.monotonic() - 1.0, "phase3", "nuclei", made_progress=True)


def test_rel_11_stalled_silent_task_detected_and_aborted(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "t-stall")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=5.0, redis_client=rc)
    assert lease.acquire()[0] is True

    aborted = []
    with LeaseHeartbeatManager(lease, renew_interval=0.1, stall_timeout_seconds=0.5, on_abort=aborted.append) as hb:
        time.sleep(0.8)
        assert aborted == ["stalled"]
        assert hb.get_snapshot()["progress_state"] == "stalled"
        with pytest.raises(ScanStalledError):
            hb.assert_healthy()


def test_rel_12_timeout_handling_marks_timed_out_not_completed(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    from celery.exceptions import SoftTimeLimitExceeded

    with patch.object(pipeline, "run_subfinder", return_value=(True, ["rel.example.com"])), \
         patch.object(pipeline, "run_naabu", side_effect=SoftTimeLimitExceeded("slice timeout")):
        with pytest.raises(SoftTimeLimitExceeded):
            pipeline.run_full_pipeline("rel.example.com", sid)

    st = sess_mod.get_status(sid)
    assert st["status"] == "timed_out"
    assert st["is_completed"] is True
    assert st["timeout_reason"] == "soft_time_limit_exceeded"
    assert os.path.isfile(os.path.join(sdir, "scan_metadata.json"))


def test_rel_13_partial_results_preserved_on_failure_and_resume(isolated_env):
    sid, sdir = _mk_session(isolated_env)

    def _sub_ok(domain, session_dir, scan_id):
        with open(os.path.join(session_dir, "subdomains.txt"), "w", encoding="utf-8") as f:
            f.write("sub.rel.example.com\n")
        atomic_write_json(os.path.join(session_dir, "subfinder_metadata.json"), {"tool": "subfinder", "status": "completed"})
        return True, ["sub.rel.example.com"]

    with patch.object(pipeline, "run_subfinder", side_effect=_sub_ok), \
         patch.object(pipeline, "run_naabu", side_effect=RuntimeError("boom in naabu")):
        pipeline.run_full_pipeline("rel.example.com", sid)

    st = sess_mod.get_status(sid)
    assert st["status"] == "partial"
    assert st["has_error"] is True
    assert os.path.isfile(os.path.join(sdir, "subdomains.txt"))


# ---------------------------------------------------------------------------
# REL-14 .. REL-15: Staging Isolation, File/DB Consistency & AI Cache Invalidation
# ---------------------------------------------------------------------------

def test_rel_14_prevent_attempt_output_mixing_and_stale_ai_report(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    SessionLocal = isolated_env["SessionLocal"]

    id1 = ExecutionManifestStore.allocate_attempt(sdir, sid, "t-1")
    lease1 = ScanExecutionLease(sid, sdir, id1, ttl_seconds=5.0, redis_client=rc)
    assert lease1.acquire()[0] is True
    pub1 = AttemptResultPublisher(sdir, sid, id1)
    pub1.publish_atomic(
        domain="rel.example.com", final_status="partial", tool_statuses={"wapiti": "partial"},
        scan_profile="comprehensive", unified_findings=[{"id": "V1", "title": "Old Finding", "severity": "LOW", "url": "https://rel.example.com"}],
        metadata_dict={"attempt_tag": "att1"}, lease_or_mgr=lease1, db_session_factory=SessionLocal, ingest_fn=db_service.ingest_scan_from_directory,
    )
    lease1.release()

    # Seed a synthetic historical (legacy) AI report row tied to id1 directly via the ORM
    # (the legacy save_ai_report writer was removed; historical rows must stay untouched).
    with SessionLocal() as db:
        db.add(AIReports(
            scan_id=sid,
            executive_report="# Old AI Report",
            model_used="gemini-test",
            report_metadata={"published_attempt_id": id1.attempt_id},
        ))
        db.commit()
    atomic_write_json(os.path.join(sdir, "ai_report_executive.json"), {"published_attempt_id": id1.attempt_id, "model_used": "gemini-test"})
    with open(os.path.join(sdir, "ai_report_executive.md"), "w", encoding="utf-8") as af:
        af.write("# Old AI Report")

    # Attempt 2 completes cleanly
    id2 = ExecutionManifestStore.allocate_attempt(sdir, sid, "t-2")
    lease2 = ScanExecutionLease(sid, sdir, id2, ttl_seconds=5.0, redis_client=rc)
    assert lease2.acquire()[0] is True
    pub2 = AttemptResultPublisher(sdir, sid, id2)
    pub2.publish_atomic(
        domain="rel.example.com", final_status="completed", tool_statuses={"nuclei": "success"},
        scan_profile="comprehensive", unified_findings=[{"id": "V2", "title": "New Finding", "severity": "HIGH", "url": "https://rel.example.com"}],
        metadata_dict={"attempt_tag": "att2"}, lease_or_mgr=lease2, db_session_factory=SessionLocal, ingest_fn=db_service.ingest_scan_from_directory,
    )
    sess_mod.update_status(sid, status="completed", stage="completed", progress=100, is_completed=True, attempt_id=id2.attempt_id, fencing_token=id2.fencing_token, extra_fields={"published_attempt_id": id2.attempt_id})
    lease2.release()

    # Verify both attempt staging dirs remain isolated and canonical matches id2
    assert os.path.isfile(os.path.join(sdir, "attempts", id1.attempt_id, "publication_bundle.json"))
    assert os.path.isfile(os.path.join(sdir, "attempts", id2.attempt_id, "publication_bundle.json"))
    manifest = ExecutionManifestStore.load(sdir)
    assert manifest["published_attempt_id"] == id2.attempt_id

    # Legacy AI report ingestion is removed: attempt 2 publication must neither re-attribute nor
    # mutate/delete the historical id1 row, and must not create any new legacy AI report row.
    with SessionLocal() as db:
        rows = db.query(AIReports).filter(AIReports.scan_id == sid).all()
        assert len(rows) == 1
        assert rows[0].executive_report == "# Old AI Report"
        assert rows[0].report_metadata == {"published_attempt_id": id1.attempt_id}
        assert rows[0].report_metadata["published_attempt_id"] != id2.attempt_id
        # Findings are isolated to the latest published attempt (no id1 mixing).
        # VulnerabilityFindings has no `title` column; the original finding dict is kept in `raw_output`.
        findings = db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).all()
        raw_ids = [(f.raw_output or {}).get("id") for f in findings]
        raw_titles = [(f.raw_output or {}).get("title") for f in findings]
        assert raw_ids == ["V2"], raw_ids  # positive: exactly the attempt-2 finding is present
        assert raw_titles == ["New Finding"], raw_titles
        assert "V1" not in raw_ids and "Old Finding" not in raw_titles  # attempt-1 finding absent

    # Only proves the legacy generator code path was removed from main; it does not verify
    # ISAE report behaviour (not covered by this test).
    import main
    assert not hasattr(main, "generate_ai_report")


def test_rel_15_files_and_db_consistency_no_duplicate_findings_or_started_at_clobber(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    SessionLocal = isolated_env["SessionLocal"]

    with SessionLocal() as db:
        _, srow = db_service.create_target_and_session(db, "rel.example.com", sid)
        orig_started = srow.started_at

    # Pass 1: 3 findings written
    atomic_write_json(os.path.join(sdir, "unified_vulnerabilities.json"), [
        {"id": f"F{i}", "title": f"Vuln {i}", "severity": "MEDIUM", "url": f"https://rel.example.com/{i}"} for i in range(3)
    ])
    sess_mod.update_status(sid, status="partial", stage="partial", progress=100, is_completed=True, has_error=True)
    with SessionLocal() as db:
        db_service.ingest_scan_from_directory(db, sid, domain="rel.example.com", session_dir=sdir, attempt_id="att_1", fencing_token=1)
        assert db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).count() == 3

    # Pass 2: 2 canonical findings written -> DB MUST replace stale rows cleanly to 2, not 5!
    atomic_write_json(os.path.join(sdir, "unified_vulnerabilities.json"), [
        {"id": f"G{i}", "title": f"Canonical {i}", "severity": "HIGH", "url": f"https://rel.example.com/c{i}"} for i in range(2)
    ])
    sess_mod.update_status(sid, status="completed", stage="completed", progress=100, is_completed=True, has_error=False, force_transition=True)
    with SessionLocal() as db:
        db_service.ingest_scan_from_directory(db, sid, domain="rel.example.com", session_dir=sdir, attempt_id="att_2", fencing_token=2)
        rows = db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).all()
        srow_after = db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
        assert len(rows) == 2
        assert srow_after.status == "completed"
        assert srow_after.started_at == orig_started
        assert srow_after.stats_summary.get("published_attempt_id") == "att_2"
        assert srow_after.stats_summary.get("published_fencing_token") == 2


# ---------------------------------------------------------------------------
# REL-16 .. REL-21: Cancellation, Scoped Cleanup, Isolation, Status & Stale Guard
# ---------------------------------------------------------------------------

def test_rel_16_cancel_pending_queued_task(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel.example.com", "queued-t1")

    sess_mod.stop_scan_session(sid, reason="cancelled_while_queued")
    assert runner.is_scan_cancelled(sid) is True
    assert sess_mod.get_status(sid)["status"] == "stopped"

    adm = evaluate_task_admission(sid, sdir, "queued-t1", resume=False, redis_client=rc)
    assert adm.allowed is False
    assert adm.reason == "scan_cancelled"
    runner.clear_scan_cancelled(sid)


def test_rel_17_cancel_active_running_scan(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "active-t1")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=10.0, redis_client=rc)
    assert lease.acquire()[0] is True

    def _stop_soon():
        time.sleep(0.15)
        sess_mod.stop_scan_session(sid, reason="user_requested")

    stopper = threading.Thread(target=_stop_soon)
    stopper.start()

    with LeaseHeartbeatManager(lease, renew_interval=0.1, stall_timeout_seconds=5.0) as hb:
        with patch.object(pipeline, "run_subfinder", side_effect=lambda d, sd, s: (time.sleep(0.35), (True, []))[1]):
            pipeline.run_full_pipeline("rel.example.com", sid, attempt_context=ident, lease_manager=hb)

    stopper.join(timeout=2.0)
    st = sess_mod.get_status(sid)
    assert st["status"] == "stopped"
    # Late completion update must NEVER overwrite stopped
    sess_mod.update_status(sid, status="completed", stage="completed", progress=100, is_completed=True)
    assert sess_mod.get_status(sid)["status"] == "stopped"
    runner.clear_scan_cancelled(sid)


def test_rel_18_cleanup_orphan_containers_scoped_only(isolated_env):
    sid_a, _ = _mk_session(isolated_env)
    removed_cmds = []

    def _fake_subproc_run(cmd, **kwargs):
        res = MagicMock()
        if len(cmd) >= 2 and cmd[1] == "ps":
            # Simulate ps returning one ephemeral container for sid_a plus a permanent DB container edge check
            res.returncode = 0
            res.stdout = f"cid_ephemeral\tys_{sid_a}_abc123\ncid_perm\tyemenscan_prod-db-1\n"
            res.stderr = ""
        elif len(cmd) >= 2 and cmd[1] == "rm":
            removed_cmds.append(cmd)
            res.returncode = 0
            res.stdout = ""
            res.stderr = ""
        return res

    with patch.object(runner.subprocess, "run", side_effect=_fake_subproc_run):
        removed = runner.cleanup_scan_containers(sid_a, attempt_id="att_1_xyz")
    assert removed == [f"ys_{sid_a}_abc123"]
    assert len(removed_cmds) == 1
    assert "cid_ephemeral" in removed_cmds[0]
    assert all("cid_perm" not in c for c in removed_cmds)


def test_rel_19_no_impact_on_other_concurrent_scan(isolated_env):
    sid_a, sdir_a = _mk_session(isolated_env, domain="a.example.com")
    sid_b, sdir_b = _mk_session(isolated_env, domain="b.example.com")
    rc = isolated_env["redis"]

    id_a = ExecutionManifestStore.allocate_attempt(sdir_a, sid_a, "ta")
    id_b = ExecutionManifestStore.allocate_attempt(sdir_b, sid_b, "tb")
    la = ScanExecutionLease(sid_a, sdir_a, id_a, ttl_seconds=10.0, redis_client=rc)
    lb = ScanExecutionLease(sid_b, sdir_b, id_b, ttl_seconds=10.0, redis_client=rc)
    assert la.acquire()[0] is True
    assert lb.acquire()[0] is True

    sess_mod.stop_scan_session(sid_a, reason="cancel_a")
    assert runner.is_scan_cancelled(sid_a) is True
    assert runner.is_scan_cancelled(sid_b) is False
    assert lb.has_ownership() is True
    assert sess_mod.get_status(sid_b)["status"] != "stopped"

    la.release()
    lb.release()
    runner.clear_scan_cancelled(sid_a)


def test_rel_20_status_transitions_and_resume_after_stale_running(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    SessionLocal = isolated_env["SessionLocal"]

    # Simulate crashed scan left with status="running" in status.json & NO live lease
    sess_mod.update_status(sid, status="running", stage="phase1_discovery", progress=25)
    from main import resume_scan_endpoint
    from models.user import User
    from fastapi import BackgroundTasks

    owner = User(id=1, username="u1", role="analyst", is_active=True)
    bg = BackgroundTasks()
    with SessionLocal() as db:
        with patch("main.authorize_scan_access"), \
             patch("main.validate_target_decision"), \
             patch("main.dispatch_scan_pipeline", return_value="celery"):
            resp = resume_scan_endpoint(background_tasks=bg, scan_id=sid, db=db, current_user=owner)
            assert resp["status"] == "success"

    # Now while an active lease IS held, resume_scan_endpoint must report already_running
    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "t-live")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=10.0, redis_client=rc)
    assert lease.acquire()[0] is True
    with SessionLocal() as db:
        with patch("main.authorize_scan_access"):
            resp2 = resume_scan_endpoint(background_tasks=bg, scan_id=sid, db=db, current_user=owner)
            assert resp2["status"] == "already_running"
    lease.release()


def test_rel_21_block_stale_preupgrade_redelivered_tasks(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    # Simulate legacy running scan WITHOUT execution_manifest.json (pre-Task 01)
    sess_mod.update_status(sid, status="running", stage="phase1_discovery", progress=25)

    adm = evaluate_task_admission(
        sid, sdir, "legacy-unacked-task-id", resume=False, redelivered=True, redis_client=rc
    )
    assert adm.allowed is False
    assert adm.action == "park_interrupted"
    assert adm.reason == "stale_untracked_redelivery"
    assert sess_mod.get_status(sid)["status"] == "interrupted"

    # Also verify read-only Redis diagnostic inspector without mutating queue
    fake_rc = MagicMock()
    import base64
    body_b64 = base64.b64encode(json.dumps([["rel.example.com", sid, "comprehensive", False], {}, {}]).encode()).decode()
    msg_json = json.dumps({
        "body": body_b64,
        "headers": {"task": "yemenscan.tasks.full_scan_pipeline", "id": "legacy-unacked-task-id"},
        "properties": {"delivery_tag": "tag-1", "delivery_info": {"redelivered": False}},
    })
    fake_rc.lrange.return_value = []
    fake_rc.hgetall.return_value = {"tag-1": msg_json}
    fake_rc.zrange.return_value = [("tag-1", 1796927000.0)]

    diag = inspect_pending_and_unacked_tasks(fake_rc, scans_dir=isolated_env["scans_dir"])
    assert diag["unacked_count"] == 1
    assert diag["unacked"][0]["scan_id"] == sid
    assert diag["unacked"][0]["disk_status"] == "interrupted"
    fake_rc.delete.assert_not_called()


# ---------------------------------------------------------------------------
# REL-22 .. REL-26: Adaptive Budget, Regressions, Security & Crash Publication
# ---------------------------------------------------------------------------

def test_rel_22_adaptive_time_budget_bounds_and_scaling(isolated_env):
    from core.security_scan_planner import SecurityScanPlanner
    cfg = SecurityScanPlanner().get_profile_config("comprehensive")

    # Small fresh target
    _, sdir_small = _mk_session(isolated_env, domain="small.example.com")
    with open(os.path.join(sdir_small, "active_urls.txt"), "w", encoding="utf-8") as f:
        f.write("https://small.example.com\n")
    plan_small = compute_adaptive_lifecycle_budget(cfg, session_dir=sdir_small)

    # Large target (30 origins + 500 endpoints) -> total_adaptive_ceiling MUST scale above 4h (14400s)!
    _, sdir_large = _mk_session(isolated_env, domain="large.example.com")
    with open(os.path.join(sdir_large, "active_urls.txt"), "w", encoding="utf-8") as f:
        for i in range(30):
            f.write(f"https://app{i}.large.example.com\n")
    atomic_write_json(os.path.join(sdir_large, "api_endpoints.json"), [{"url": f"https://app0.large.example.com/api/{i}"} for i in range(500)])
    plan_large = compute_adaptive_lifecycle_budget(cfg, session_dir=sdir_large)

    assert plan_large["total_adaptive_ceiling"] > 14400
    assert plan_large["total_adaptive_ceiling"] >= plan_small["total_adaptive_ceiling"]
    assert plan_large["can_continue"] is True

    # Visibility timeout headroom invariant MUST hold for both
    assert CELERY_VISIBILITY_TIMEOUT >= 28800
    assert celery_app.conf.broker_transport_options["visibility_timeout"] == CELERY_VISIBILITY_TIMEOUT
    assert celery_app.conf.task_acks_late is True
    assert celery_app.conf.worker_prefetch_multiplier == 1
    assert plan_small["slice_hard_limit"] <= plan_small["visibility_timeout"] - VISIBILITY_SAFETY_MARGIN
    assert plan_large["slice_hard_limit"] <= plan_large["visibility_timeout"] - VISIBILITY_SAFETY_MARGIN
    assert plan_large["slice_soft_limit"] < plan_large["slice_hard_limit"]


def test_rel_23_sequential_pipeline_no_regression(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    SessionLocal = isolated_env["SessionLocal"]
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel.example.com", "seq-task-1")
    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "seq-task-1")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=10.0, redis_client=rc)
    assert lease.acquire()[0] is True

    def _sub(d, sd, s):
        with open(os.path.join(sd, "subdomains.txt"), "w", encoding="utf-8") as f:
            f.write("rel.example.com\n")
        atomic_write_json(os.path.join(sd, "subfinder_metadata.json"), {"status": "completed"})
        return True, ["rel.example.com"]

    def _naa(t, sd, s, **kw):
        with open(os.path.join(sd, "ports.txt"), "w", encoding="utf-8") as f:
            f.write("rel.example.com:443\n")
        atomic_write_json(os.path.join(sd, "naabu_metadata.json"), {"status": "completed"})
        return True, ["rel.example.com:443"]

    def _httpx(sd, s):
        with open(os.path.join(sd, "active_urls.txt"), "w", encoding="utf-8") as f:
            f.write("https://rel.example.com\n")
        atomic_write_json(os.path.join(sd, "active_urls.json"), [{"url": "https://rel.example.com"}])
        atomic_write_json(os.path.join(sd, "httpx_metadata.json"), {"status": "completed"})
        return True, ["https://rel.example.com"], ["https://rel.example.com"]

    def _kr(urls, sd, s):
        atomic_write_json(os.path.join(sd, "api_endpoints.json"), [])
        atomic_write_json(os.path.join(sd, "kiterunner_metadata.json"), {"execution_status": "completed"})
        return True, []

    def _wap(sd, s, urls, profile="comprehensive"):
        atomic_write_json(os.path.join(sd, "wapiti_findings.json"), [])
        atomic_write_json(os.path.join(sd, "wapiti_metadata.json"), {"status": "completed"})
        return True, []

    def _nuc(sd, s, **kw):
        atomic_write_json(os.path.join(sd, "nuclei_findings.json"), [])
        atomic_write_json(os.path.join(sd, "nuclei_metadata.json"), {"status": "completed", "execution_evidence_complete": True})
        return True, []

    with LeaseHeartbeatManager(lease, renew_interval=0.5, stall_timeout_seconds=10.0) as hb:
        with patch.object(pipeline, "run_subfinder", side_effect=_sub), \
             patch.object(pipeline, "run_naabu", side_effect=_naa), \
             patch.object(pipeline, "run_httpx", side_effect=_httpx), \
             patch.object(pipeline, "run_kiterunner_or_api_probing", side_effect=_kr), \
             patch.object(pipeline, "run_wapiti_dast", side_effect=_wap), \
             patch.object(pipeline, "run_nuclei", side_effect=_nuc):
            pipeline.run_full_pipeline(
                "rel.example.com", sid, attempt_context=ident, lease_manager=hb,
                db_ingest_fn=(SessionLocal, db_service.ingest_scan_from_directory),
            )

    manifest = ExecutionManifestStore.load(sdir)
    assert manifest["publication_state"] == "committed"
    assert manifest["published_attempt_id"] == ident.attempt_id
    assert set(["subfinder", "naabu", "httpx", "kiterunner", "wapiti", "nuclei"]).issubset(manifest["checkpoints"].keys())
    st = sess_mod.get_status(sid)
    assert st["status"] == "completed"
    assert st["published_attempt_id"] == ident.attempt_id


def test_rel_24_standalone_execution_no_regression(isolated_env):
    with patch.object(tasks_mod, "is_celery_broker_reachable", return_value=True), \
         patch.object(tasks_mod.celery_run_standalone_tool, "apply_async") as m_apply:
        m_task = MagicMock()
        m_task.id = "standalone_subfinder_test"
        m_apply.return_value = m_task
        disp = tasks_mod.dispatch_standalone_tool("subfinder", "rel.example.com")
        sid = disp["scan_id"]
        isolated_env["track_scan"](sid)

    with patch("core.standalone_tools.subfinder_standalone.run_standalone_subfinder", return_value={"status": "success", "subdomains_count": 1, "subdomains": ["api.rel.example.com"]}):
        res = tasks_mod.celery_run_standalone_tool(sid, "subfinder", "rel.example.com")
    assert res["status"] == "success"
    assert sess_mod.get_status(sid)["status"] == "completed"


def test_rel_25_isolation_and_target_validation_preserved(isolated_env):
    sid, sdir = _mk_session(isolated_env, domain="rel.example.com")
    from core.target_validator import TargetValidationError
    with pytest.raises(TargetValidationError):
        tasks_mod._verify_worker_session_target(sid, "evil-other-domain.com")


def test_rel_26_recovery_from_mid_publication_crash(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    SessionLocal = isolated_env["SessionLocal"]

    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "t-pubcrash")
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=5.0, redis_client=rc)
    assert lease.acquire()[0] is True
    pub = AttemptResultPublisher(sdir, sid, ident)

    class _CrashMidPub(RuntimeError):
        pass

    def _crash_hook():
        raise _CrashMidPub("worker killed between file promotion and DB commit")

    with pytest.raises(_CrashMidPub):
        pub.publish_atomic(
            domain="rel.example.com", final_status="completed", tool_statuses={"nuclei": "success"},
            scan_profile="comprehensive",
            unified_findings=[{"id": "REC-1", "title": "Recovered Finding", "severity": "HIGH", "url": "https://rel.example.com"}],
            metadata_dict={"scan_id": sid}, lease_or_mgr=lease, db_session_factory=SessionLocal,
            ingest_fn=db_service.ingest_scan_from_directory, on_after_files_before_db=_crash_hook,
        )
    lease.release()

    manifest_mid = ExecutionManifestStore.load(sdir)
    assert manifest_mid["publication_state"] == "publishing_files"

    # Reconciliation finishes DB ingestion atomically from verified staged bundle
    rec = reconcile_interrupted_publication(sdir, sid, SessionLocal, db_service.ingest_scan_from_directory)
    assert rec["reconciled"] is True
    assert rec["publication_state"] == "committed"
    with SessionLocal() as db:
        assert db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).count() == 1


# ---------------------------------------------------------------------------
# Regression tests: Redis read-timeout payload desync & lease_token CAS
# ---------------------------------------------------------------------------

class _ProxyRedis:
    """Thin proxy around a real redis.Redis client allowing controlled eval() faults."""

    def __init__(self, real_rc, eval_hook):
        self._real = real_rc
        self._eval_hook = eval_hook

    def eval(self, script, numkeys, *keys_and_args):
        return self._eval_hook(self._real, script, numkeys, *keys_and_args)

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_rel_redis_timeout_after_server_apply_does_not_cause_false_ownership_loss(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-timeout-desync", owner="worker-1")

    state = {"renew_calls": 0}

    def _eval_hook(real_rc, script, numkeys, *keys_and_args):
        if script == _LUA_RENEW_LEASE:
            state["renew_calls"] += 1
            res = real_rc.eval(script, numkeys, *keys_and_args)
            if state["renew_calls"] == 1:
                raise redis.exceptions.TimeoutError("Timeout reading from redis:6379")
            return res
        return real_rc.eval(script, numkeys, *keys_and_args)

    proxy_rc = _ProxyRedis(rc, _eval_hook)
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=10.0, redis_client=proxy_rc)
    assert lease.acquire()[0] is True
    p_old = lease._current_redis_payload
    assert p_old is not None

    # 1st renew applies on Redis (updating key to P_new) then raises TimeoutError
    assert lease.renew() is True
    assert lease.ownership_lost is False
    assert lease._current_redis_payload == p_old
    p_in_redis = rc.get(lease.redis_key)
    assert p_in_redis is not None and p_in_redis != p_old

    # 2nd renew recovers seamlessly via immutable lease_token match
    assert lease.renew() is True
    assert lease.ownership_lost is False
    assert lease._current_redis_payload is not None and lease._current_redis_payload != p_old

    assert lease.release() is True
    assert rc.get(lease.redis_key) is None


def test_rel_release_after_payload_desync_enables_stranded_reconciliation(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-desync-reconcile", owner="worker-1")

    state = {"renew_calls": 0}

    def _eval_hook(real_rc, script, numkeys, *keys_and_args):
        if script == _LUA_RENEW_LEASE:
            state["renew_calls"] += 1
            res = real_rc.eval(script, numkeys, *keys_and_args)
            if state["renew_calls"] == 1:
                raise redis.exceptions.TimeoutError("Timeout reading from redis:6379")
            return res
        return real_rc.eval(script, numkeys, *keys_and_args)

    proxy_rc = _ProxyRedis(rc, _eval_hook)
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=30.0, redis_client=proxy_rc)
    assert lease.acquire()[0] is True
    sess_mod.update_status(
        sid,
        status="running",
        stage="phase3_vulnerabilities",
        tool="nuclei",
        progress=80,
        attempt_id=ident.attempt_id,
        fencing_token=ident.fencing_token,
    )

    # Simulate timeout after server apply -> payload desync
    assert lease.renew() is True
    ExecutionManifestStore.mark_attempt_status(sdir, ident.attempt_id, "ownership_lost", reason="simulated_abort")

    assert lease.release() is True
    assert rc.get(lease.redis_key) is None

    rec = reconcile_stranded_scan_status(
        sdir,
        sid,
        expected_attempt_id=ident.attempt_id,
        expected_fencing_token=ident.fencing_token,
        primary_cause="ownership_lost",
        redis_client=rc,
    )
    assert rec["reconciled"] is True
    assert rec["status"] == "interrupted"
    assert sess_mod.get_status(sid)["status"] == "interrupted"


def test_rel_foreign_lease_cannot_renew_or_release_with_different_lease_token(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-same-att", owner="worker-A")

    lease_a = ScanExecutionLease(sid, sdir, ident, ttl_seconds=15.0, redis_client=rc)
    assert lease_a.acquire()[0] is True
    raw_a = rc.get(lease_a.redis_key)
    assert raw_a is not None

    # Same scan_id and attempt_id, but distinct _lease_token
    lease_b = ScanExecutionLease(sid, sdir, ident, ttl_seconds=15.0, redis_client=rc)
    assert lease_b._lease_token != lease_a._lease_token
    lease_b._acquired = True
    lease_b._acquired_with_redis = True

    assert lease_b.renew() is False
    assert lease_b.ownership_lost is True
    assert lease_b.loss_reason == "redis_lease_lost_or_superseded"
    assert lease_b.release() is False
    assert rc.get(lease_a.redis_key) == raw_a

    assert lease_a.release() is True
    assert rc.get(lease_a.redis_key) is None


def test_rel_release_retries_once_after_transient_redis_error(isolated_env):
    sid, sdir = _mk_session(isolated_env)
    rc = isolated_env["redis"]
    ident = ExecutionManifestStore.allocate_attempt(sdir, sid, "task-release-retry", owner="worker-1")

    state = {"release_calls": 0}

    def _eval_hook(real_rc, script, numkeys, *keys_and_args):
        if script == _LUA_RELEASE_LEASE:
            state["release_calls"] += 1
            if state["release_calls"] == 1:
                raise redis.exceptions.TimeoutError("Timeout reading from redis:6379")
        return real_rc.eval(script, numkeys, *keys_and_args)

    proxy_rc = _ProxyRedis(rc, _eval_hook)
    lease = ScanExecutionLease(sid, sdir, ident, ttl_seconds=15.0, redis_client=proxy_rc)
    assert lease.acquire()[0] is True

    assert lease.release() is True
    assert state["release_calls"] == 2
    assert rc.get(lease.redis_key) is None
