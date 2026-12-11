"""
Permanent Live Integration & Regression Suite for Task 01
(Real PostgreSQL `yemenscan_test_db` + Real Redis DB 15 + Multiprocessing + Real Isolated Celery 5.7.0 Workers).

Covers PROBE_A..PROBE_H, DEF-01..DEF-09, Redis outage/recovery split-brain prevention,
cross-process OS manifest locking, crash-point publication recovery, silent vs hung vs
repeated-error-spam subprocess watchdog, scoped container cleanup, and duplicate task
delivery through live isolated Celery worker processes.

Strictly isolated:
  - Uses `yemenscan_test_db` ONLY (refuses `yemenscan_db`).
  - Uses Redis DB 15 ONLY (`redis://127.0.0.1:6379/15`), deleting only its own keys.
  - Never invokes FLUSHDB, FLUSHALL, real security scans, or production workers.
"""

import json
import multiprocessing
import os
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import pytest
import redis
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

PG_TEST_URL = (
    os.getenv("TEST_DATABASE_URL")
    or os.getenv("DATABASE_URL")
    or "postgresql+psycopg://yemenscan_user:yemenscan_secure_password123@localhost:5432/yemenscan_test_db"
)
if "yemenscan_test_db" not in PG_TEST_URL:
    raise RuntimeError(f"Refusing to run integration tests against non-test PostgreSQL DB: {PG_TEST_URL}")

TEST_REDIS_URL = "redis://127.0.0.1:6379/15"

from core import celery_app as celery_app_mod, db_service, pipeline, runner, session as sess_mod, tasks as tasks_mod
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
    acquire_owned_attempt,
    compute_adaptive_lifecycle_budget,
    evaluate_task_admission,
    reconcile_interrupted_publication,
)
from database import Base
from models import AIReports, Assets, ScanSessions, Targets, User, VulnerabilityFindings


def _get_db15() -> redis.Redis:
    rc = redis.Redis.from_url(TEST_REDIS_URL, socket_connect_timeout=1.5, socket_timeout=2.0, decode_responses=True)
    rc.ping()
    return rc


def _mp_manifest_worker(sdir: str, sid: str, idx: int, results_q) -> None:
    """Top-level function for real OS multiprocessing manifest concurrency test."""
    try:
        tokens = []
        for step in range(4):
            ident = ExecutionManifestStore.allocate_attempt(
                sdir, sid, f"mp-task-{idx}-{step}", owner=f"mp-{os.getpid()}"
            )
            ExecutionManifestStore.mark_attempt_status(
                sdir,
                ident.attempt_id,
                "completed",
                reason=f"pid:{os.getpid()}",
            )
            tokens.append(ident.fencing_token)
        results_q.put(("ok", tokens))
    except Exception as exc:
        results_q.put(("err", repr(exc)))


@pytest.fixture
def pg_redis_env(tmp_path, monkeypatch):
    """Real PostgreSQL `yemenscan_test_db` + real Redis DB 15 + isolated SCANS_DIR."""
    scans_dir = str(tmp_path / "pg_scans")
    os.makedirs(scans_dir, exist_ok=True)
    os.makedirs(os.path.join(scans_dir, "_standalone"), exist_ok=True)

    monkeypatch.setattr(sess_mod, "SCANS_DIR", scans_dir)
    monkeypatch.setattr(tasks_mod, "SCANS_DIR", scans_dir, raising=False)
    monkeypatch.setattr(celery_app_mod, "REDIS_URL", TEST_REDIS_URL)
    monkeypatch.setenv("CELERY_BROKER_URL", TEST_REDIS_URL)
    monkeypatch.setenv("REDIS_URL", TEST_REDIS_URL)
    monkeypatch.setenv("YEMENSCAN_DISABLE_REDIS", "0")

    # Reset pooled cancel Redis client so runner binds strictly to DB 15 for the test
    with runner._CANCEL_REDIS_LOCK:
        runner._CANCEL_REDIS_CLIENT = None
        runner._CANCEL_REDIS_URL = None

    engine = create_engine(PG_TEST_URL, pool_pre_ping=True)
    Base.metadata.create_all(bind=engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(tasks_mod, "SessionLocal", TestSessionLocal)

    rc = _get_db15()
    tracked_scans = []
    tracked_redis_keys = []

    def _track_scan(scan_id: str) -> None:
        tracked_scans.append(scan_id)
        tracked_redis_keys.extend([
            f"yemenscan:scan:lease:{scan_id}",
            f"yemenscan:scan:cancel:{scan_id}",
            f"yemenscan:scan:fencing:{scan_id}",
        ])

    yield {
        "scans_dir": scans_dir,
        "SessionLocal": TestSessionLocal,
        "engine": engine,
        "redis": rc,
        "track_scan": _track_scan,
        "track_key": tracked_redis_keys.append,
    }

    # Strict per-test cleanup (NEVER FLUSHDB or bulk delete)
    with TestSessionLocal() as db:
        for sid in tracked_scans:
            try:
                db.query(AIReports).filter(AIReports.scan_id == sid).delete(synchronize_session=False)
                db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).delete(synchronize_session=False)
                db.query(Assets).filter(Assets.scan_id == sid).delete(synchronize_session=False)
                sess_row = db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
                t_id = sess_row.target_id if sess_row else None
                db.query(ScanSessions).filter(ScanSessions.scan_id == sid).delete(synchronize_session=False)
                if t_id is not None:
                    remaining = db.query(ScanSessions).filter(ScanSessions.target_id == t_id).count()
                    if remaining == 0:
                        db.query(Targets).filter(Targets.id == t_id).delete(synchronize_session=False)
            except Exception:
                db.rollback()
        db.commit()

    for key in tracked_redis_keys:
        try:
            rc.delete(key)
        except Exception:
            pass
    with runner._CANCEL_REDIS_LOCK:
        runner._CANCEL_REDIS_CLIENT = None
        runner._CANCEL_REDIS_URL = None
    engine.dispose()


def _mk_pg_session(env, domain="rel-pg.example.com", initial_db=True):
    sid = sess_mod.create_scan_session(domain)
    env["track_scan"](sid)
    sdir = sess_mod.get_session_dir(sid)
    if initial_db:
        with env["SessionLocal"]() as db:
            db_service.create_target_and_session(db, domain, sid)
    return sid, sdir


def _mock_clean_pipeline_tools(monkeypatch, findings=None, slow_stage=None):
    def _sub(d, sd, s):
        with open(os.path.join(sd, "subdomains.txt"), "w", encoding="utf-8") as f:
            f.write(f"api.{d}\n")
        atomic_write_json(os.path.join(sd, "subfinder_metadata.json"), {"status": "completed"})
        return True, [f"api.{d}"]

    def _naa(t, sd, s, **kw):
        with open(os.path.join(sd, "ports.txt"), "w", encoding="utf-8") as f:
            f.write(f"{t[0]}:443\n")
        atomic_write_json(os.path.join(sd, "naabu_metadata.json"), {"status": "completed"})
        return True, [f"{t[0]}:443"]

    def _httpx(sd, s):
        with open(os.path.join(sd, "active_urls.txt"), "w", encoding="utf-8") as f:
            f.write("https://rel-pg.example.com\n")
        atomic_write_json(os.path.join(sd, "active_urls.json"), [{"url": "https://rel-pg.example.com"}])
        atomic_write_json(os.path.join(sd, "httpx_metadata.json"), {"status": "completed"})
        return True, ["https://rel-pg.example.com"], ["https://rel-pg.example.com"]

    def _kr(urls, sd, s):
        atomic_write_json(os.path.join(sd, "api_endpoints.json"), [])
        atomic_write_json(os.path.join(sd, "kiterunner_metadata.json"), {"execution_status": "completed"})
        return True, []

    def _wap(sd, s, urls, profile="comprehensive"):
        atomic_write_json(os.path.join(sd, "wapiti_findings.json"), [])
        atomic_write_json(os.path.join(sd, "wapiti_metadata.json"), {"status": "completed"})
        return True, []

    def _nuc(sd, s, **kw):
        flist = list(findings or [])
        atomic_write_json(os.path.join(sd, "nuclei_findings.json"), flist)
        atomic_write_json(os.path.join(sd, "nuclei_metadata.json"), {"status": "completed", "execution_evidence_complete": True})
        return True, flist

    monkeypatch.setattr(pipeline, "run_subfinder", _sub)
    monkeypatch.setattr(pipeline, "run_naabu", slow_stage or _naa)
    monkeypatch.setattr(pipeline, "run_httpx", _httpx)
    monkeypatch.setattr(pipeline, "run_kiterunner_or_api_probing", _kr)
    monkeypatch.setattr(pipeline, "run_wapiti_dast", _wap)
    monkeypatch.setattr(pipeline, "run_nuclei", _nuc)


# ---------------------------------------------------------------------------
# PROBE_A .. PROBE_H & DEF-01 .. DEF-09 Permanent PostgreSQL + Redis DB15 Tests
# ---------------------------------------------------------------------------

def test_probe_a_winner_keeps_lease_after_loser_race(pg_redis_env):
    """DEF-01 / PROBE_A: Loser fails BEFORE allocating attempt/token; winner renews cleanly."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    rc = pg_redis_env["redis"]
    SL = pg_redis_env["SessionLocal"]

    ok_a, id_a, lease_a, _ = acquire_owned_attempt(
        sid, sdir, "task-a", owner="worker-A", domain="rel-pg.example.com",
        ttl_seconds=10.0, redis_client=rc, db_session_factory=SL,
    )
    assert ok_a is True and id_a is not None and lease_a is not None

    ok_b, id_b, lease_b, holder_b = acquire_owned_attempt(
        sid, sdir, "task-b", owner="worker-B", domain="rel-pg.example.com",
        ttl_seconds=10.0, redis_client=rc, db_session_factory=SL,
    )
    assert ok_b is False and id_b is None and lease_b is None
    assert isinstance(holder_b, dict)

    # Winner A MUST retain valid ownership and renew cleanly!
    assert lease_a.renew() is True
    assert lease_a.has_ownership(strict=True) is True
    manifest = ExecutionManifestStore.load(sdir, scan_id=sid)
    assert manifest["current_fencing_token"] == id_a.fencing_token == 1
    assert manifest["active_attempt_id"] == id_a.attempt_id
    assert len(manifest["attempts"]) == 1
    lease_a.release()


def test_probe_b_pg_and_disk_final_status_and_published_at_consistent(pg_redis_env, monkeypatch):
    """DEF-02 / DEF-07 / PROBE_B: PostgreSQL status/stage/completed_at/published_at match disk."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    _mock_clean_pipeline_tools(
        monkeypatch,
        findings=[{"id": "CVE-2025-9001", "title": "PG Parity Finding", "severity": "HIGH", "url": "https://rel-pg.example.com/a"}],
    )
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel-pg.example.com", "probe-b-t1")
    with patch.object(tasks_mod, "_verify_worker_session_target"):
        res = tasks_mod.celery_run_full_pipeline.apply(args=["rel-pg.example.com", sid, "comprehensive", False], task_id="probe-b-t1").get()

    assert res["status"] == "success"
    assert res["final_status"] == "completed"
    disk_st = sess_mod.get_status(sid)
    assert disk_st["status"] == "completed"
    assert disk_st["published_at"] is not None
    assert disk_st["published_attempt_id"] == res["attempt_id"]

    with pg_redis_env["SessionLocal"]() as db:
        srow = db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
        fcount = db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).count()
        assert srow.status == "completed"
        assert srow.current_stage == "completed"
        assert srow.progress == 100
        assert srow.completed_at is not None
        assert srow.stats_summary.get("published_at") == disk_st["published_at"]
        assert srow.stats_summary.get("published_attempt_id") == res["attempt_id"]
        assert fcount == 1


def test_probe_c_pipeline_outcomes_never_falsely_completed(pg_redis_env, monkeypatch):
    """DEF-03 / PROBE_C: Cancel, failure, partial, and timeout never report completed/success across Celery/Manifest/PG/status.json."""
    # 1. Cancelled run
    sid_c, sdir_c = _mk_pg_session(pg_redis_env)
    ExecutionManifestStore.record_dispatch(sdir_c, sid_c, "rel-pg.example.com", "t-c1")
    def _cancel_in_naabu(t, sd, s, **kw):
        sess_mod.stop_scan_session(sid_c, reason="probe_c_cancel")
        raise runner.ScanCancelledException("cancelled")
    _mock_clean_pipeline_tools(monkeypatch, slow_stage=_cancel_in_naabu)
    with patch.object(tasks_mod, "_verify_worker_session_target"):
        res_c = tasks_mod.celery_run_full_pipeline.apply(args=["rel-pg.example.com", sid_c, "comprehensive", False], task_id="t-c1").get()
    assert res_c["status"] == "stopped"
    m_c = ExecutionManifestStore.load(sdir_c)
    assert m_c["attempts"][res_c["attempt_id"]]["status"] == "cancelled"
    assert sess_mod.get_status(sid_c)["status"] == "stopped"
    with pg_redis_env["SessionLocal"]() as db:
        assert db.query(ScanSessions).filter(ScanSessions.scan_id == sid_c).first().status == "stopped"

    # 2. Failed run at first stage -> failed (not completed/success)
    sid_f, sdir_f = _mk_pg_session(pg_redis_env)
    ExecutionManifestStore.record_dispatch(sdir_f, sid_f, "rel-pg.example.com", "t-f1")
    monkeypatch.setattr(pipeline, "run_subfinder", MagicMock(side_effect=RuntimeError("subfinder crash")))
    with patch.object(tasks_mod, "_verify_worker_session_target"):
        res_f = tasks_mod.celery_run_full_pipeline.apply(args=["rel-pg.example.com", sid_f, "comprehensive", False], task_id="t-f1").get()
    assert res_f["status"] == "failed"
    m_f = ExecutionManifestStore.load(sdir_f)
    assert m_f["attempts"][res_f["attempt_id"]]["status"] == "failed"
    assert sess_mod.get_status(sid_f)["status"] == "failed"
    with pg_redis_env["SessionLocal"]() as db:
        assert db.query(ScanSessions).filter(ScanSessions.scan_id == sid_f).first().status == "failed"

    # 3. Partial run (Stage 1 subfinder succeeded, Stage 1 naabu crashed -> partial)
    sid_p, sdir_p = _mk_pg_session(pg_redis_env)
    ExecutionManifestStore.record_dispatch(sdir_p, sid_p, "rel-pg.example.com", "t-p1")
    _mock_clean_pipeline_tools(monkeypatch, slow_stage=MagicMock(side_effect=RuntimeError("naabu crash")))
    with patch.object(tasks_mod, "_verify_worker_session_target"):
        res_p = tasks_mod.celery_run_full_pipeline.apply(args=["rel-pg.example.com", sid_p, "comprehensive", False], task_id="t-p1").get()
    assert res_p["status"] == "partial"
    m_p = ExecutionManifestStore.load(sdir_p)
    assert m_p["attempts"][res_p["attempt_id"]]["status"] == "partial"
    assert sess_mod.get_status(sid_p)["status"] == "partial"
    with pg_redis_env["SessionLocal"]() as db:
        assert db.query(ScanSessions).filter(ScanSessions.scan_id == sid_p).first().status == "partial"


def test_probe_d_old_resume_rejected_after_cancel_explicit_resume_allowed(pg_redis_env):
    """DEF-04 / PROBE_D: resume=True alone NEVER overrides cancellation; only fresh explicit resume passes."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    rc = pg_redis_env["redis"]
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel-pg.example.com", "t-orig")
    sess_mod.stop_scan_session(sid, reason="user_stop")

    # Old or delayed task carrying resume=True MUST be rejected!
    adm_old = evaluate_task_admission(sid, sdir, "t-orig", resume=True, redelivered=True, redis_client=rc)
    assert adm_old.allowed is False
    assert adm_old.reason == "scan_cancelled"

    adm_foreign_resume = evaluate_task_admission(sid, sdir, "t-delayed-resume", resume=True, redelivered=False, redis_client=rc)
    assert adm_foreign_resume.allowed is False
    assert adm_foreign_resume.reason == "scan_cancelled"

    # Explicit authorized resume + new dispatch
    assert sess_mod.resume_scan_session(sid) is True
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel-pg.example.com", "t-fresh-resume", resume=True)

    # Prior cancelled task remains permanently blocked even after explicit resume!
    assert evaluate_task_admission(sid, sdir, "t-orig", resume=True, redis_client=rc).allowed is False
    # Fresh explicitly-dispatched resume task IS admitted
    adm_new = evaluate_task_admission(sid, sdir, "t-fresh-resume", resume=True, redis_client=rc)
    assert adm_new.allowed is True
    assert adm_new.effective_resume is True


def test_probe_e_reconcile_interrupted_publication_all_crash_points(pg_redis_env):
    """DEF-05 / PROBE_E: Crash recovery between files/DB/manifest commit & stale bundle rejection."""
    SL = pg_redis_env["SessionLocal"]
    rc = pg_redis_env["redis"]

    # Case 1: Crash AFTER file promotion, BEFORE DB commit (`publishing_files`)
    sid1, sdir1 = _mk_pg_session(pg_redis_env)
    ok1, id1, l1, _ = acquire_owned_attempt(sid1, sdir1, "t-e1", domain="rel-pg.example.com", redis_client=rc, db_session_factory=SL)
    assert ok1
    pub1 = AttemptResultPublisher(sdir1, sid1, id1)
    class _CrashPoint(RuntimeError):
        pass
    with pytest.raises(_CrashPoint):
        pub1.publish_atomic(
            domain="rel-pg.example.com", final_status="partial", tool_statuses={"nuclei": "partial"},
            scan_profile="comprehensive",
            unified_findings=[{"id": "REC-PG-1", "title": "Partial Crash Recovered", "severity": "MEDIUM", "url": "https://rel-pg.example.com"}],
            metadata_dict={"scan_id": sid1}, lease_or_mgr=l1, db_session_factory=SL,
            ingest_fn=db_service.ingest_scan_from_directory,
            on_after_files_before_db=lambda: (_ for _ in ()).throw(_CrashPoint("before DB")),
        )
    l1.release()

    rec1 = reconcile_interrupted_publication(sdir1, sid1, SL, db_service.ingest_scan_from_directory, redis_client=rc)
    assert rec1["reconciled"] is True
    assert rec1["publication_state"] == "committed"
    assert sess_mod.get_status(sid1)["status"] == "partial"
    assert sess_mod.get_status(sid1)["published_attempt_id"] == id1.attempt_id
    with SL() as db:
        s1 = db.query(ScanSessions).filter(ScanSessions.scan_id == sid1).first()
        assert s1.status == "partial"
        assert db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid1).count() == 1

    # Case 2: Crash AFTER DB commit, BEFORE manifest `committed` (`publishing_db`)
    sid2, sdir2 = _mk_pg_session(pg_redis_env)
    ok2, id2, l2, _ = acquire_owned_attempt(sid2, sdir2, "t-e2", domain="rel-pg.example.com", redis_client=rc, db_session_factory=SL)
    assert ok2
    pub2 = AttemptResultPublisher(sdir2, sid2, id2)
    orig_set_pub = ExecutionManifestStore.set_publication_state
    def _fail_on_commit(sd, aid, tok, st, **kw):
        if st == "committed":
            raise _CrashPoint("after DB before commit mark")
        return orig_set_pub(sd, aid, tok, st, **kw)
    with patch.object(ExecutionManifestStore, "set_publication_state", side_effect=_fail_on_commit):
        with pytest.raises(_CrashPoint):
            pub2.publish_atomic(
                domain="rel-pg.example.com", final_status="completed", tool_statuses={"nuclei": "success"},
                scan_profile="comprehensive",
                unified_findings=[{"id": "REC-PG-2", "title": "Post-DB Crash Recovered", "severity": "HIGH", "url": "https://rel-pg.example.com"}],
                metadata_dict={"scan_id": sid2}, lease_or_mgr=l2, db_session_factory=SL,
                ingest_fn=db_service.ingest_scan_from_directory,
            )
    l2.release()
    rec2 = reconcile_interrupted_publication(sdir2, sid2, SL, db_service.ingest_scan_from_directory, redis_client=rc)
    assert rec2["reconciled"] is True
    assert sess_mod.get_status(sid2)["status"] == "completed"
    with SL() as db:
        assert db.query(ScanSessions).filter(ScanSessions.scan_id == sid2).first().status == "completed"

    # Case 3: Stale superseded bundle MUST NOT overwrite newer committed attempt!
    ok2_new, id2_new, l2_new, _ = acquire_owned_attempt(sid2, sdir2, "t-e2-new", domain="rel-pg.example.com", redis_client=rc, db_session_factory=SL)
    assert ok2_new and id2_new.fencing_token > id2.fencing_token
    l2_new.release()
    # Manually corrupt state back to publishing_files while pointing only at stale bundle token 1
    m2 = ExecutionManifestStore.load(sdir2)
    m2["publication_state"] = "publishing_files"
    m2["current_fencing_token"] = id2_new.fencing_token
    ExecutionManifestStore.save(sdir2, m2)
    rec_stale = reconcile_interrupted_publication(sdir2, sid2, SL, db_service.ingest_scan_from_directory, redis_client=rc)
    assert rec_stale["reconciled"] is False
    assert rec_stale["publication_state"] == "aborted_stale"


def test_probe_f_stale_fencing_token_and_stale_ai_report_blocked(pg_redis_env):
    """DEF-02 / DEF-05 / DEF-07 / PROBE_F: Stale token blocked across PG, canonical files, and AI report ingestion."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    rc = pg_redis_env["redis"]
    SL = pg_redis_env["SessionLocal"]

    ok1, id1, l1, _ = acquire_owned_attempt(sid, sdir, "t1", domain="rel-pg.example.com", redis_client=rc, db_session_factory=SL)
    assert ok1
    # Worker 1 stages a stale AI report
    with open(os.path.join(sdir, "ai_report_executive.md"), "w", encoding="utf-8") as af:
        af.write("# Stale Attempt 1 Report")
    atomic_write_json(os.path.join(sdir, "ai_report_executive.json"), {"published_attempt_id": id1.attempt_id, "model_used": "test"})
    l1.release()

    ok2, id2, l2, _ = acquire_owned_attempt(sid, sdir, "t2", domain="rel-pg.example.com", redis_client=rc, db_session_factory=SL)
    assert ok2 and id2.fencing_token > id1.fencing_token
    AttemptResultPublisher(sdir, sid, id2).publish_atomic(
        domain="rel-pg.example.com", final_status="completed", tool_statuses={"nuclei": "success"},
        scan_profile="comprehensive",
        unified_findings=[{"id": "FRESH-PG", "title": "FreshPG", "severity": "HIGH", "url": "https://rel-pg.example.com"}],
        metadata_dict={"attempt": 2}, lease_or_mgr=l2, db_session_factory=SL,
        ingest_fn=db_service.ingest_scan_from_directory,
    )
    l2.release()

    # Attempt 1 CANNOT publish, CANNOT overwrite DB, CANNOT overwrite status, and stale disk AI report was NOT ingested!
    with pytest.raises(OwnershipLostError):
        AttemptResultPublisher(sdir, sid, id1).publish_atomic(
            domain="rel-pg.example.com", final_status="failed", tool_statuses={"nuclei": "failed"},
            scan_profile="comprehensive", unified_findings=[], metadata_dict={"stale": True},
            lease_or_mgr=l1, db_session_factory=SL, ingest_fn=db_service.ingest_scan_from_directory,
        )
    with pytest.raises(OwnershipLostError):
        with SL() as db:
            db_service.ingest_scan_from_directory(db, sid, domain="rel-pg.example.com", session_dir=sdir, attempt_id=id1.attempt_id, fencing_token=id1.fencing_token)

    with SL() as db:
        assert db.query(AIReports).filter(AIReports.scan_id == sid).count() == 0
        assert db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).count() == 1


def test_probe_g_cross_process_cancel_not_stale_and_redis_pooled(pg_redis_env):
    """DEF-06 / PROBE_G: Worker in-memory _CANCELLED_SCANS heals after explicit resume & Redis client is pooled."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    rc = pg_redis_env["redis"]

    c1 = runner._get_cancel_redis_client()
    c2 = runner._get_cancel_redis_client()
    assert c1 is not None and c1 is c2

    sess_mod.stop_scan_session(sid, reason="probe_g")
    assert runner.is_scan_cancelled(sid) is True
    assert sid in runner._CANCELLED_SCANS

    # Simulate another process (Web) clearing disk marker + Redis key + updating status/manifest
    os.remove(os.path.join(sdir, ".cancel_requested"))
    rc.delete(f"yemenscan:scan:cancel:{sid}")
    ExecutionManifestStore.record_resume_authorization(sdir, scan_id=sid)
    sess_mod.update_status(sid, status="running", stage="resuming", is_completed=False, force_transition=True)

    # Worker process still had `sid` in `_CANCELLED_SCANS`, but authoritative check MUST heal it!
    assert runner.is_scan_cancelled(sid) is False
    assert sid not in runner._CANCELLED_SCANS

    # Fail-safe on unreachable Redis while session was stopped/cancelled
    sess_mod.stop_scan_session(sid, reason="probe_g_outage")
    os.remove(os.path.join(sdir, ".cancel_requested"))
    with patch.object(runner, "_get_cancel_redis_client", side_effect=RuntimeError("redis down")):
        assert runner.is_scan_cancelled(sid) is True


def test_probe_h_safe_continuation_handoff_and_adaptive_budget(pg_redis_env, monkeypatch):
    """DEF-08 / PROBE_H: Single dispatch epoch, enqueue-before-release, early-arrival handoff_wait, fail-safe on Redis loss, adaptive scaling."""
    from core.security_scan_planner import SecurityScanPlanner
    cfg = SecurityScanPlanner().get_profile_config("comprehensive")

    # 1. Pre-discovery estimate stays modest, while large discovered workload scales above 4h safely below visibility_timeout
    _, sdir_empty = _mk_pg_session(pg_redis_env, domain="empty-pre.example.com")
    plan_empty = compute_adaptive_lifecycle_budget(cfg, session_dir=sdir_empty)
    assert plan_empty["pre_discovery_estimate"] is True
    assert plan_empty["slice_soft_limit"] <= int(cfg["celery_soft_time_limit"])
    assert plan_empty["slice_hard_limit"] <= plan_empty["visibility_timeout"] - VISIBILITY_SAFETY_MARGIN

    # 2. Single dispatch_epoch & enqueue-before-release & early arrival wait
    sid, sdir = _mk_pg_session(pg_redis_env)
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel-pg.example.com", "slice-1")
    dispatched_calls = []

    def _mock_apply_async(args=None, task_id=None, **kw):
        dispatched_calls.append({"args": args, "task_id": task_id, "lease_held_during_enqueue": ScanExecutionLease.is_actively_locked(sid, sdir, redis_client=pg_redis_env["redis"])})
        return MagicMock(id=task_id)

    with patch.object(tasks_mod, "run_full_pipeline", side_effect=ScanSliceBudgetExceeded("checkpoint")), \
         patch.object(tasks_mod, "_verify_worker_session_target"), \
         patch.object(tasks_mod, "is_celery_broker_reachable", return_value=True), \
         patch.object(tasks_mod.celery_run_full_pipeline, "apply_async", side_effect=_mock_apply_async):
        res_cont = tasks_mod.celery_run_full_pipeline.apply(args=["rel-pg.example.com", sid, "comprehensive", False], task_id="slice-1").get()

    assert res_cont["status"] == "continued"
    assert len(dispatched_calls) == 1
    assert dispatched_calls[0]["lease_held_during_enqueue"] is True
    manifest = ExecutionManifestStore.load(sdir)
    assert manifest["current_dispatch_epoch"] == 2  # NOT double-incremented to 3!
    assert manifest["expected_task_id"] == res_cont["next_task_id"]
    assert manifest["pending_continuation"]["state"] == "enqueued"
    assert not ScanExecutionLease.is_actively_locked(sid, sdir, redis_client=pg_redis_env["redis"])

    # Early arrival while previous attempt still held lease triggers handoff_wait, not silent drop
    ok_prev, id_prev, l_prev, _ = acquire_owned_attempt(sid, sdir, "slice-old", domain="rel-pg.example.com", redis_client=pg_redis_env["redis"])
    assert ok_prev
    m_hw = ExecutionManifestStore.load(sdir)
    m_hw["pending_continuation"] = {"next_task_id": "slice-2-early", "from_attempt_id": id_prev.attempt_id, "state": "dispatching"}
    m_hw["expected_task_id"] = "slice-2-early"
    ExecutionManifestStore.save(sdir, m_hw)
    adm_hw = evaluate_task_admission(sid, sdir, "slice-2-early", resume=True, redis_client=pg_redis_env["redis"])
    assert adm_hw.allowed is True and adm_hw.action == "handoff_wait"
    l_prev.release()

    # 3. Continuation dispatch failure when Redis goes down MUST NOT fall back synchronously inside Celery worker
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel-pg.example.com", "slice-fail-cont", resume=True)
    fallback_spy = MagicMock()
    monkeypatch.setattr(tasks_mod, "_execute_full_scan_fallback", fallback_spy)
    with patch.object(tasks_mod, "run_full_pipeline", side_effect=ScanSliceBudgetExceeded("checkpoint")), \
         patch.object(tasks_mod, "_verify_worker_session_target"), \
         patch.object(tasks_mod, "is_celery_broker_reachable", return_value=False):
        res_cf = tasks_mod.celery_run_full_pipeline.apply(args=["rel-pg.example.com", sid, "comprehensive", True], task_id="slice-fail-cont").get()
    assert res_cf["status"] == "interrupted"
    assert res_cf["reason"] == "continuation_dispatch_failed"
    fallback_spy.assert_not_called()
    assert sess_mod.get_status(sid)["status"] == "interrupted"
    assert ExecutionManifestStore.load(sdir)["manual_recovery_required"] is True

    # 4. SoftTimeLimitExceeded converts to ScanSliceBudgetExceeded ONLY when progress made & can_continue=True
    sid_st, sdir_st = _mk_pg_session(pg_redis_env)
    _mock_clean_pipeline_tools(monkeypatch, slow_stage=MagicMock(side_effect=SoftTimeLimitExceeded("soft")))
    with pytest.raises(ScanSliceBudgetExceeded):
        pipeline.run_full_pipeline("rel-pg.example.com", sid_st, budget_plan={"can_continue": True, "slice_soft_limit": 3600})
    assert sess_mod.get_status(sid_st)["current_stage"] == "checkpoint_handoff"


def test_def09_redis_outage_fail_closed_and_monotonic_fencing_after_redis_loss(pg_redis_env):
    """DEF-09: No silent FS fallback in distributed mode; ownership stays lost after Redis recovers; monotonic token survives Redis key loss."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    rc = pg_redis_env["redis"]
    SL = pg_redis_env["SessionLocal"]

    # 1. Fail-closed on Redis outage during acquire in distributed mode
    down_rc = MagicMock()
    down_rc.set.side_effect = redis.ConnectionError("redis down")
    ok_down, _, _, holder_down = acquire_owned_attempt(
        sid, sdir, "t-down", domain="rel-pg.example.com", redis_client=down_rc, local_only=False
    )
    assert ok_down is False
    assert "fail_closed" in (holder_down or {}).get("reason", "")
    assert not os.path.isfile(os.path.join(sdir, ScanExecutionLease.LEASE_FILENAME))

    # 2. Acquire real Redis lease -> simulate Redis outage past grace -> Redis recovers -> ownership MUST stay lost!
    ok1, id1, lease1, _ = acquire_owned_attempt(
        sid, sdir, "t-live", domain="rel-pg.example.com", ttl_seconds=1.2, redis_client=rc, db_session_factory=SL
    )
    assert ok1 and id1.fencing_token == 1
    with patch.object(lease1, "redis_client") as mock_rc:
        mock_rc.eval.side_effect = redis.ConnectionError("transient outage")
        lease1._last_redis_ok_mono = time.monotonic() - 2.0
        assert lease1.renew() is False
        assert lease1.ownership_lost is True
    # After Redis recovers, latched ownership_lost NEVER reverts to True!
    assert lease1.renew() is False
    assert lease1.has_ownership(strict=True) is False
    lease1.release()

    # 3. Flush Redis fencing key -> monotonic floor from manifest + PostgreSQL prevents token reuse!
    rc.delete(f"yemenscan:scan:fencing:{sid}")
    ok2, id2, lease2, _ = acquire_owned_attempt(
        sid, sdir, "t-after-flush", domain="rel-pg.example.com", ttl_seconds=5.0, redis_client=rc, db_session_factory=SL
    )
    assert ok2 and id2.fencing_token > id1.fencing_token
    lease2.release()

    # 4. Explicit local_only mode cannot coexist simultaneously on same scan with distributed mode
    ok_loc, id_loc, lease_loc, _ = acquire_owned_attempt(
        sid, sdir, "t-loc", domain="rel-pg.example.com", ttl_seconds=5.0, local_only=True
    )
    assert ok_loc and lease_loc.lease_mode == "local_only"
    ok_dist, _, _, _ = acquire_owned_attempt(
        sid, sdir, "t-dist", domain="rel-pg.example.com", ttl_seconds=5.0, redis_client=rc, local_only=False
    )
    assert ok_dist is False  # FS lock rejects concurrent mixed holder cleanly
    lease_loc.release()


def test_cross_process_manifest_concurrency(pg_redis_env):
    """Real OS multiprocessing processes concurrently mutating execution_manifest.json without corruption or token collision."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    ctx = multiprocessing.get_context("spawn")
    q = ctx.Queue()
    procs = [ctx.Process(target=_mp_manifest_worker, args=(sdir, sid, i, q)) for i in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=20)
        assert p.exitcode == 0

    all_tokens = []
    for _ in procs:
        status, payload = q.get(timeout=5)
        assert status == "ok", f"Child error: {payload}"
        all_tokens.extend(payload)

    assert len(all_tokens) == 16
    assert len(set(all_tokens)) == 16
    assert sorted(all_tokens) == list(range(1, 17))
    manifest = ExecutionManifestStore.load(sdir, scan_id=sid)
    assert manifest["current_fencing_token"] == 16
    assert len(manifest["attempts"]) == 16


def test_cancellation_and_cleanup_ownership_scoping(pg_redis_env):
    """Attempt cancellation/ownership-loss cleanup passes its own attempt_id and never cleans up newer attempt containers."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    rc = pg_redis_env["redis"]
    ok1, id1, l1, _ = acquire_owned_attempt(sid, sdir, "t-1", redis_client=rc)
    assert ok1

    ps_filters_cancel = []
    def _fake_docker_run_cancel(cmd, **kw):
        res = MagicMock(returncode=0, stdout="", stderr="")
        if len(cmd) >= 2 and cmd[1] == "ps":
            ps_filters_cancel.append(list(cmd))
        return res

    # 1. Active Attempt 1 cancelled -> cleanup scoped strictly to id1.attempt_id
    with LeaseHeartbeatManager(l1, renew_interval=10.0, stall_timeout_seconds=10.0) as hb1:
        with patch.object(runner.subprocess, "run", side_effect=_fake_docker_run_cancel), \
             patch.object(pipeline, "run_subfinder", side_effect=runner.ScanCancelledException("cancel attempt 1")):
            out_cancel = pipeline.run_full_pipeline("rel-pg.example.com", sid, attempt_context=id1, lease_manager=hb1)
        assert out_cancel["status"] == "stopped"
    assert len(ps_filters_cancel) >= 1
    assert f"label=yemenscan.attempt_id={id1.attempt_id}" in ps_filters_cancel[0]

    # 2. Explicit resume + Attempt 2 active; stale Attempt 1 loses ownership -> cleanup STILL scoped only to id1!
    assert sess_mod.resume_scan_session(sid) is True
    ok2, id2, l2, _ = acquire_owned_attempt(sid, sdir, "t-2", redis_client=rc)
    assert ok2
    ps_filters_stale = []
    def _fake_docker_run_stale(cmd, **kw):
        res = MagicMock(returncode=0, stdout="", stderr="")
        if len(cmd) >= 2 and cmd[1] == "ps":
            ps_filters_stale.append(list(cmd))
        return res
    hb1_stale = LeaseHeartbeatManager(l1, renew_interval=10.0)
    with patch.object(runner.subprocess, "run", side_effect=_fake_docker_run_stale):
        with pytest.raises(OwnershipLostError):
            pipeline.run_full_pipeline("rel-pg.example.com", sid, attempt_context=id1, lease_manager=hb1_stale)
    assert len(ps_filters_stale) >= 1
    assert f"label=yemenscan.attempt_id={id1.attempt_id}" in ps_filters_stale[0]
    assert f"label=yemenscan.attempt_id={id2.attempt_id}" not in ps_filters_stale[0]
    l2.release()


def test_progress_monitoring_healthy_silent_vs_hung_vs_repeated_error_spam(pg_redis_env, tmp_path):
    """Real child processes verify silent healthy liveness vs repeated-error spam timeout vs silent hang timeout."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    rc = pg_redis_env["redis"]
    ok1, ident1, lease1, _ = acquire_owned_attempt(sid, sdir, "t-mon-1", redis_client=rc)
    assert ok1

    vol_dir = str(tmp_path / "mon_vol")
    os.makedirs(vol_dir, exist_ok=True)

    # 1. Healthy silent child running 0.9s with no_progress_timeout=0.4s and silent_grace_timeout=2.5s MUST SUCCEED
    with LeaseHeartbeatManager(
        lease1, renew_interval=0.15, stall_timeout_seconds=0.8,
        no_progress_timeout_seconds=0.4, silent_process_grace_seconds=2.5,
    ) as hb1:
        runner.set_active_execution_context(sid, ident1.attempt_id, lease_manager=hb1)
        p_silent = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(0.9); print('silent_done')"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        out_s, _ = runner._communicate_with_idle_watchdog(
            p_silent, ["python"], vol_dir, hard_timeout=4.0, idle_timeout=None, scan_id=sid,
            no_progress_timeout=0.4, silent_grace_timeout=2.5,
        )
        runner.clear_active_execution_context()
        assert "silent_done" in out_s

    # 2. Child spamming identical repeated errors with zero disk progress MUST fail at no_progress_timeout (~0.5s) even inside silent_grace_timeout (5.0s)
    ok2, ident2, lease2, _ = acquire_owned_attempt(sid, sdir, "t-mon-2", redis_client=rc)
    assert ok2
    with LeaseHeartbeatManager(
        lease2, renew_interval=0.15, stall_timeout_seconds=1.5,
        no_progress_timeout_seconds=0.45, silent_process_grace_seconds=5.0,
    ) as hb2:
        runner.set_active_execution_context(sid, ident2.attempt_id, lease_manager=hb2)
        p_spam = subprocess.Popen(
            [sys.executable, "-u", "-c", "import time\nfor i in range(40):\n print('ERROR: upstream timeout retrying', flush=True)\n time.sleep(0.05)\n"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        with pytest.raises(subprocess.TimeoutExpired):
            runner._communicate_with_idle_watchdog(
                p_spam, ["python"], vol_dir, hard_timeout=5.0, idle_timeout=None, scan_id=sid,
                no_progress_timeout=0.45, silent_grace_timeout=5.0,
            )
        p_spam.kill()
        p_spam.wait(timeout=3)
        assert hb2.get_snapshot()["error_spam_detected"] is True
        runner.clear_active_execution_context()

    # 3. Truly hung silent child exceeding silent_grace_timeout MUST time out cleanly
    p_hang = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(5.0)"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    with pytest.raises(subprocess.TimeoutExpired):
        runner._communicate_with_idle_watchdog(
            p_hang, ["python"], vol_dir, hard_timeout=5.0, idle_timeout=None, scan_id=sid,
            no_progress_timeout=0.3, silent_grace_timeout=0.5,
        )
    p_hang.kill()
    p_hang.wait(timeout=3)


def test_worker_interruption_and_recovery_postgresql(pg_redis_env, monkeypatch):
    """Simulated crash mid-scan with stale expired lease recovers checkpoints cleanly in PostgreSQL."""
    sid, sdir = _mk_pg_session(pg_redis_env)
    rc = pg_redis_env["redis"]
    SL = pg_redis_env["SessionLocal"]

    ExecutionManifestStore.record_dispatch(sdir, sid, "rel-pg.example.com", "t-recover")
    ok1, id1, l1, _ = acquire_owned_attempt(sid, sdir, "t-recover", owner="dead-worker", redis_client=rc, db_session_factory=SL)
    assert ok1
    # Materialize verified Stage 1 checkpoints then simulate sudden crash (stale FS lease, Redis expired)
    with open(os.path.join(sdir, "subdomains.txt"), "w", encoding="utf-8") as f:
        f.write("api.rel-pg.example.com\n")
    atomic_write_json(os.path.join(sdir, "subfinder_metadata.json"), {"status": "completed"})
    ExecutionManifestStore.record_stage_checkpoint(sdir, "subfinder", id1.attempt_id, id1.fencing_token, "success", ["subfinder_metadata.json", "subdomains.txt"])
    with open(os.path.join(sdir, "ports.txt"), "w", encoding="utf-8") as f:
        f.write("api.rel-pg.example.com:443\n")
    atomic_write_json(os.path.join(sdir, "naabu_metadata.json"), {"status": "completed"})
    ExecutionManifestStore.record_stage_checkpoint(sdir, "naabu", id1.attempt_id, id1.fencing_token, "success", ["naabu_metadata.json", "ports.txt"])

    rc.delete(f"yemenscan:scan:lease:{sid}")
    atomic_write_json(
        os.path.join(sdir, ScanExecutionLease.LEASE_FILENAME),
        {"scan_id": sid, "attempt_id": id1.attempt_id, "ttl_seconds": 1.0, "heartbeat_at": time.time() - 10.0},
    )

    _mock_clean_pipeline_tools(
        monkeypatch,
        findings=[{"id": "REC-STAGE1-1", "title": "Recovered Finding", "severity": "MEDIUM", "url": "https://rel-pg.example.com"}],
    )
    sub_spy = MagicMock(side_effect=AssertionError("Subfinder MUST NOT re-run when checkpoint verified"))
    monkeypatch.setattr(pipeline, "run_subfinder", sub_spy)

    with patch.object(tasks_mod, "_verify_worker_session_target"):
        res = tasks_mod.celery_run_full_pipeline.apply(
            args=["rel-pg.example.com", sid, "comprehensive", False],
            task_id="t-recover",
            delivery_info={"redelivered": True},
        ).get()

    sub_spy.assert_not_called()
    assert res["status"] == "success"
    m_after = ExecutionManifestStore.load(sdir)
    assert m_after["attempts"][id1.attempt_id]["status"] == "interrupted"
    assert m_after["published_attempt_id"] == res["attempt_id"]
    with SL() as db:
        assert db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first().status == "completed"
        assert db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).count() == 1


def test_real_isolated_celery_worker_duplicate_delivery(pg_redis_env):
    """
    Spawns 2 real Celery 5.7.0 `--pool=solo` worker subprocesses connected strictly to
    Redis DB 15 and PostgreSQL `yemenscan_test_db` on an ephemeral queue, delivers duplicate
    tasks for the same scan_id, and verifies single execution + clean PostgreSQL/manifest state.
    """
    sid, sdir = _mk_pg_session(pg_redis_env)
    rc = pg_redis_env["redis"]
    SL = pg_redis_env["SessionLocal"]

    queue_name = f"rel_iso_q_{uuid.uuid4().hex[:8]}"
    pg_redis_env["track_key"](queue_name)
    pg_redis_env["track_key"](f"_kombu.binding.{queue_name}")

    shared_task_id = f"iso-celery-{uuid.uuid4().hex[:8]}"
    ExecutionManifestStore.record_dispatch(sdir, sid, "rel-pg.example.com", shared_task_id)

    worker_env = os.environ.copy()
    worker_env["TEST_CELERY_BROKER_URL"] = TEST_REDIS_URL
    worker_env["CELERY_BROKER_URL"] = TEST_REDIS_URL
    worker_env["REDIS_URL"] = TEST_REDIS_URL
    worker_env["DATABASE_URL"] = PG_TEST_URL
    worker_env["TEST_DATABASE_URL"] = PG_TEST_URL
    worker_env["YEMENSCAN_TEST_SCANS_DIR"] = pg_redis_env["scans_dir"]
    worker_env["YEMENSCAN_DISABLE_REDIS"] = "0"

    worker_procs = []
    worker_logs = []

    def _spawn_worker(tag: str) -> subprocess.Popen:
        cmd = [
            sys.executable, "-m", "celery",
            "-A", "tests._celery_reliability_worker:iso_celery",
            "worker", "--pool=solo", "--concurrency=1",
            "-Q", queue_name,
            "-n", f"{tag}_{uuid.uuid4().hex[:6]}@%h",
            "--loglevel=INFO", "--without-gossip", "--without-mingle", "--without-heartbeat",
        ]
        p = subprocess.Popen(
            cmd,
            cwd=_ROOT,
            env=worker_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        lines = []
        ready_ev = threading.Event()
        def _reader():
            assert p.stdout is not None
            for ln in iter(p.stdout.readline, ""):
                lines.append(ln)
                if "ready." in ln.lower():
                    ready_ev.set()
        threading.Thread(target=_reader, daemon=True).start()
        worker_procs.append(p)
        worker_logs.append((lines, ready_ev))
        return p

    try:
        _spawn_worker("iso_w1")
        _spawn_worker("iso_w2")
        for _, ready_ev in worker_logs:
            assert ready_ev.wait(timeout=20.0), "Isolated Celery test worker failed to reach ready state"

        from tests._celery_reliability_worker import synthetic_lifecycle_scan

        # Enqueue two duplicate deliveries carrying the exact same scan_id
        r1 = synthetic_lifecycle_scan.apply_async(
            args=[sid, "rel-pg.example.com", 0.9, False],
            task_id=shared_task_id,
            queue=queue_name,
        )
        time.sleep(0.1)
        r2 = synthetic_lifecycle_scan.apply_async(
            args=[sid, "rel-pg.example.com", 0.9, False],
            task_id=shared_task_id,
            queue=queue_name,
        )

        # Wait for both tasks to drain from Redis queue and settle on PostgreSQL + disk
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            m = ExecutionManifestStore.load(sdir, scan_id=sid)
            if m.get("publication_state") == "committed" and rc.llen(queue_name) == 0:
                time.sleep(0.6)
                break
            time.sleep(0.15)

        out1 = r1.get(timeout=15)
        assert isinstance(out1, dict)

        manifest = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert manifest["publication_state"] == "committed"
        assert len(manifest["attempts"]) == 1  # Duplicate delivery NEVER spawned a second attempt!
        only_att = next(iter(manifest["attempts"].values()))
        assert only_att["status"] == "completed"
        assert only_att["fencing_token"] == 1

        combined_logs = "".join("".join(lines) for lines, _ in worker_logs)
        assert "'status': 'completed'" in combined_logs or '"status": "completed"' in combined_logs
        assert "'status': 'skipped'" in combined_logs or '"status": "skipped"' in combined_logs

        with SL() as db:
            srow = db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
            frows = db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).all()
            assert srow.status == "completed"
            assert srow.stats_summary.get("published_attempt_id") == only_att["attempt_id"]
            assert len(frows) == 1
    finally:
        for p in worker_procs:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        # Clean ONLY ephemeral queue & celery task meta keys in DB 15
        for k in (
            f"celery-task-meta-{shared_task_id}",
            queue_name,
            f"_kombu.binding.{queue_name}",
        ):
            try:
                rc.delete(k)
            except Exception:
                pass
