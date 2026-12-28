import json
import os
import shutil
import socket
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from core.fs_utils import atomic_write_json
from core.scan_lifecycle import (
    ExecutionManifestStore,
    ScanExecutionLease,
    _get_accumulated_consumed_seconds,
    authorize_manual_resume,
    cleanup_orphan_ephemeral_containers,
    compute_adaptive_lifecycle_budget,
    evaluate_task_admission,
    reconcile_all_stranded_scans,
    reconcile_stranded_scan_status,
)
from core.session import get_session_dir, get_status
from database import Base
from models import ScanSessions, Targets, User


def _make_sqlite_factory(tmp_path):
    db_path = tmp_path / "test_recovery.db"
    eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(
        bind=eng,
        tables=[User.__table__, Targets.__table__, ScanSessions.__table__],
    )
    return sessionmaker(bind=eng), eng


def _setup_crashed_scan(scans_dir, scan_id, task_id="task-crashed-1", attempt_id="att_3_dead", fencing_token=3, heartbeat_age=900):
    sdir = os.path.join(scans_dir, scan_id)
    os.makedirs(sdir, exist_ok=True)
    now_dt = datetime.now(timezone.utc)
    hb_epoch = time.time() - heartbeat_age
    started_iso = (now_dt - timedelta(seconds=heartbeat_age + 1200)).isoformat()
    hb_iso = datetime.fromtimestamp(hb_epoch, tz=timezone.utc).isoformat()

    status_data = {
        "scan_id": scan_id,
        "owner_id": 1,
        "target_domain": "example.com",
        "status": "running",
        "current_stage": "phase3_vulnerabilities",
        "current_tool": "nuclei",
        "progress_percentage": 94,
        "tool_statuses": {
            "subfinder": "success",
            "naabu": "success",
            "nuclei": "running",
        },
        "active_attempt_id": attempt_id,
        "active_fencing_token": fencing_token,
        "execution_finished": False,
        "finalization_in_progress": False,
        "resume_eligible": False,
        "stats": {},
        "logs": [],
        "updated_at": hb_iso,
    }
    atomic_write_json(os.path.join(sdir, "status.json"), status_data)

    manifest = ExecutionManifestStore._default_manifest(scan_id=scan_id, domain="example.com")
    manifest.update({
        "current_dispatch_epoch": 2,
        "expected_task_id": task_id,
        "superseded_task_ids": ["old-task-0"],
        "current_fencing_token": fencing_token,
        "active_attempt_id": attempt_id,
        "attempts": {
            attempt_id: {
                "attempt_id": attempt_id,
                "task_id": task_id,
                "fencing_token": fencing_token,
                "owner": f"{socket.gethostname()}:99999:12345",
                "dispatch_epoch": 2,
                "status": "running",
                "started_at": started_iso,
                "ended_at": None,
                "reason": None,
            }
        },
        "applied_slice_budget": {
            "task_id": task_id,
            "soft_time_limit": 3000,
            "hard_time_limit": 3600,
        },
        "budget_plan": {
            "slice_soft_limit": 3000,
            "slice_hard_limit": 3600,
            "lease_ttl_seconds": 300.0,
        },
    })
    ExecutionManifestStore.save(sdir, manifest)

    lease_path = os.path.join(sdir, ".execution_lease.json")
    atomic_write_json(
        lease_path,
        {
            "scan_id": scan_id,
            "attempt_id": attempt_id,
            "task_id": task_id,
            "fencing_token": fencing_token,
            "owner": f"{socket.gethostname()}:99999:12345",
            "lease_mode": "distributed",
            "lease_token": "stale-tok-123",
            "ttl_seconds": 300.0,
            "heartbeat_at": hb_epoch,
            "expires_at": hb_epoch + 300.0,
        },
    )
    return sdir, hb_iso, lease_path


def test_reconcile_dead_active_attempt_with_expired_lease(tmp_path, monkeypatch):
    scans_dir = str(tmp_path / "scans")
    os.makedirs(scans_dir, exist_ok=True)
    monkeypatch.setattr("core.session.SCANS_DIR", scans_dir)
    monkeypatch.setattr("core.scan_lifecycle.get_lifecycle_redis_client", lambda *a, **kw: None)

    SL, eng = _make_sqlite_factory(tmp_path)
    scan_id = "scan_20261224_144833_dead01_example.com"
    sdir, hb_iso, lease_path = _setup_crashed_scan(scans_dir, scan_id)

    with SL() as db:
        u = User(id=1, username="admin", email="a@example.com", hashed_password="x", role="admin")
        db.add(u)
        db.flush()
        t = Targets(domain_name="example.com", owner_id=1)
        db.add(t)
        db.flush()
        db.add(ScanSessions(scan_id=scan_id, target_id=t.id, owner_id=1, status="running", current_stage="resuming", progress=94))
        db.commit()

    with patch("core.runner.cleanup_scan_containers", return_value=["ys_ext_egress_test"]) as mock_cleanup:
        rec = reconcile_stranded_scan_status(
            sdir,
            scan_id,
            db_session_factory=SL,
            cleanup_containers=True,
        )

    assert rec["reconciled"] is True
    assert rec["status"] == "interrupted"
    assert rec["dead_active_attempt_recovered"] is True
    assert rec["cleaned_containers"] == ["ys_ext_egress_test"]
    mock_cleanup.assert_called_once_with(scan_id, attempt_id="att_3_dead")

    # Lease file removed
    assert not os.path.exists(lease_path)

    # status.json updated cleanly
    st = get_status(scan_id)
    assert st["status"] == "interrupted"
    assert st["current_tool"] == "none"
    assert st["active_attempt_id"] is None
    assert st["tool_statuses"]["nuclei"] == "interrupted"
    assert st["tool_statuses"]["subfinder"] == "success"
    assert st["execution_finished"] is True
    assert st["finalization_in_progress"] is False
    assert st["resume_eligible"] is True
    assert st["manual_recovery_required"] is True

    # execution_manifest.json updated & task superseded
    manifest = ExecutionManifestStore.load(sdir, scan_id=scan_id)
    assert manifest["active_attempt_id"] is None
    assert manifest["expected_task_id"] is None
    assert "task-crashed-1" in manifest["superseded_task_ids"]
    att_rec = manifest["attempts"]["att_3_dead"]
    assert att_rec["status"] == "interrupted"
    assert att_rec["ended_at"] == hb_iso
    assert att_rec["last_heartbeat_at"] == hb_iso
    assert att_rec["elapsed_seconds"] is not None
    assert 1190 <= att_rec["elapsed_seconds"] <= 1210

    # DB row updated
    with SL() as db:
        row = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        assert row.status == "interrupted"
        assert row.current_stage == "interrupted"
        assert row.stats_summary["execution_finished"] is True
        assert row.stats_summary["resume_eligible"] is True
        assert row.stats_summary["active_attempt_id"] is None

    # Ghost redelivery with resume=True and old task_id MUST be rejected
    dec = evaluate_task_admission(
        scan_id=scan_id,
        session_dir=sdir,
        task_id="task-crashed-1",
        resume=True,
        redelivered=True,
    )
    assert dec.allowed is False
    assert dec.reason == "superseded_task"


def test_dead_pid_local_detection_posix(monkeypatch):
    hostname = socket.gethostname()
    same_host_dead = {"owner": f"{hostname}:42424:111"}
    same_host_live = {"owner": f"{hostname}:42425:111"}
    same_host_perm = {"owner": f"{hostname}:42426:111"}
    other_host = {"owner": "other-worker-host:42424:111"}

    def _fake_kill(pid, sig):
        assert sig == 0
        if pid == 42424:
            raise ProcessLookupError()
        if pid == 42426:
            raise PermissionError()
        return None

    with patch("core.scan_lifecycle.os.name", "posix"), patch("core.scan_lifecycle.os.kill", side_effect=_fake_kill):
        assert ScanExecutionLease._is_holder_owner_dead_local(same_host_dead) is True
        assert ScanExecutionLease._is_holder_owner_dead_local(same_host_live) is False
        assert ScanExecutionLease._is_holder_owner_dead_local(same_host_perm) is False
        assert ScanExecutionLease._is_holder_owner_dead_local(other_host) is False
        assert ScanExecutionLease._is_holder_owner_dead_local({"owner": f"{hostname}:{os.getpid()}:111"}) is False
        assert ScanExecutionLease._is_holder_owner_dead_local({"owner": f"{hostname}:1:111"}) is False


def test_authorize_manual_resume_auto_heals_dead_active_attempt(tmp_path, monkeypatch):
    scans_dir = str(tmp_path / "scans")
    os.makedirs(scans_dir, exist_ok=True)
    monkeypatch.setattr("core.session.SCANS_DIR", scans_dir)
    monkeypatch.setattr("core.scan_lifecycle.get_lifecycle_redis_client", lambda *a, **kw: None)

    scan_id = "scan_auto_heal_resume"
    sdir, _, lease_path = _setup_crashed_scan(scans_dir, scan_id, heartbeat_age=600)

    with patch("core.runner.cleanup_scan_containers", return_value=[]) as mock_cleanup:
        res = authorize_manual_resume(
            session_dir=sdir,
            scan_id=scan_id,
            domain="example.com",
            task_id="task-resume-2",
            scan_profile="comprehensive",
        )
    assert res["eligible"] is True
    assert not os.path.exists(lease_path)
    mock_cleanup.assert_called_once_with(scan_id, attempt_id="att_3_dead")

    m = ExecutionManifestStore.load(sdir, scan_id=scan_id)
    assert m["active_attempt_id"] is None
    assert m["attempts"]["att_3_dead"]["status"] == "interrupted"
    assert m["expected_task_id"] == "task-resume-2"


def test_authorize_manual_resume_still_rejects_live_lease(tmp_path, monkeypatch):
    scans_dir = str(tmp_path / "scans")
    os.makedirs(scans_dir, exist_ok=True)
    monkeypatch.setattr("core.session.SCANS_DIR", scans_dir)
    monkeypatch.setattr("core.scan_lifecycle.get_lifecycle_redis_client", lambda *a, **kw: None)

    scan_id = "scan_live_lease_reject"
    sdir, _, lease_path = _setup_crashed_scan(scans_dir, scan_id, heartbeat_age=5)  # fresh heartbeat

    res = authorize_manual_resume(
        session_dir=sdir,
        scan_id=scan_id,
        domain="example.com",
        task_id="task-resume-live",
    )
    assert res["eligible"] is False
    assert res["reason"] == "already_running"
    assert os.path.exists(lease_path)


def test_consumed_seconds_caps_overnight_expired_attempt_gap(tmp_path):
    sdir = str(tmp_path / "scan_budget")
    os.makedirs(sdir, exist_ok=True)
    with open(os.path.join(sdir, "subdomains.txt"), "w", encoding="utf-8") as f:
        f.write("a.example.com\nb.example.com\n")
    with open(os.path.join(sdir, "active_urls.txt"), "w", encoding="utf-8") as f:
        f.write("https://a.example.com\nhttps://b.example.com\n")
    t_start = datetime.now(timezone.utc) - timedelta(hours=20)
    t_end = datetime.now(timezone.utc) - timedelta(hours=1)
    manifest = {
        "attempts": {
            "att_1": {
                "status": "partial",
                "started_at": (t_start - timedelta(hours=1)).isoformat(),
                "ended_at": t_start.isoformat(),
            },
            "att_2": {
                "status": "interrupted",
                "reason": "worker_lease_expired",
                "started_at": t_start.isoformat(),
                "ended_at": t_end.isoformat(),  # 19h gap without last_heartbeat_at
            },
        },
        "applied_slice_budget": {
            "hard_time_limit": 9549,
        },
    }
    consumed = _get_accumulated_consumed_seconds(sdir, manifest)
    # 3600 (att_1) + capped 9549 (att_2) = 13149, far below 43200
    assert consumed == 3600 + 9549

    budget = compute_adaptive_lifecycle_budget(
        {"celery_soft_time_limit": 3600, "celery_time_limit": 4200, "uncapped_templates": True},
        session_dir=sdir,
        completed_stages=["subfinder", "naabu", "httpx"],
        consumed_seconds=consumed,
    )
    assert budget["slice_soft_limit"] > 0
    assert budget["remaining_global_budget"] > 0


def test_reconcile_all_and_orphan_container_cleanup_spares_live_scan(tmp_path, monkeypatch):
    scans_dir = str(tmp_path / "scans")
    os.makedirs(scans_dir, exist_ok=True)
    monkeypatch.setattr("core.session.SCANS_DIR", scans_dir)
    monkeypatch.setattr("core.scan_lifecycle.get_lifecycle_redis_client", lambda *a, **kw: None)

    dead_id = "scan_dead_01"
    live_id = "scan_live_02"
    _setup_crashed_scan(scans_dir, dead_id, attempt_id="att_dead", heartbeat_age=900)
    _setup_crashed_scan(scans_dir, live_id, attempt_id="att_live", heartbeat_age=5)

    containers = [
        ("cid1", "ys_exec_dead", dead_id, "att_dead"),
        ("cid2", "ys_exec_live", live_id, "att_live"),
        ("cid3", "ys_exec_live_old_att", live_id, "att_old"),
    ]
    removed_cids = []

    def _fake_run(cmd, *args, **kwargs):
        if "ps" in cmd:
            scan_filter = next((c.split("=", 2)[2] for c in cmd if c.startswith("label=yemenscan.scan_id=")), None)
            att_filter = next((c.split("=", 2)[2] for c in cmd if c.startswith("label=yemenscan.attempt_id=")), None)
            matched = [
                f"{cid}\t{name}\t{sid}\t{aid}"
                for cid, name, sid, aid in containers
                if (not scan_filter or sid == scan_filter) and (not att_filter or aid == att_filter)
            ]
            return SimpleNamespace(returncode=0, stdout="\n".join(matched), stderr="")
        if "rm" in cmd:
            removed_cids.append(cmd[-1])
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("subprocess.run", side_effect=_fake_run):
        summary = reconcile_all_stranded_scans(scans_dir, cleanup_orphan_containers=True)

    assert len(summary["reconciled"]) == 1
    assert summary["reconciled"][0]["scan_id"] == dead_id
    assert get_status(dead_id)["status"] == "interrupted"
    assert get_status(live_id)["status"] == "running"
    assert "cid1" in removed_cids
    assert "cid3" in removed_cids
    assert "cid2" not in removed_cids


def test_reconcile_all_heals_stale_manifest_and_lease_on_stopped_scan(tmp_path, monkeypatch):
    scans_dir = str(tmp_path / "scans")
    os.makedirs(scans_dir, exist_ok=True)
    monkeypatch.setattr("core.session.SCANS_DIR", scans_dir)
    monkeypatch.setattr("core.scan_lifecycle.get_lifecycle_redis_client", lambda *a, **kw: None)

    SL, _ = _make_sqlite_factory(tmp_path)
    scan_id = "scan_stopped_dirty_01"
    sdir, hb_iso, lease_path = _setup_crashed_scan(
        scans_dir,
        scan_id,
        task_id="task-stopped-dirty",
        attempt_id="att_3_dirty",
        heartbeat_age=900,
    )

    # Simulate legacy startup reconciler flipping status to "stopped" without healing manifest/lease/tools
    st_path = os.path.join(sdir, "status.json")
    with open(st_path, "r", encoding="utf-8") as fh:
        st_data = json.load(fh)
    st_data["status"] = "stopped"
    st_data["current_stage"] = "stopped"
    st_data["current_tool"] = "none"
    st_data["active_attempt_id"] = None
    st_data["is_completed"] = True
    st_data["execution_finished"] = True
    st_data["finalization_in_progress"] = False
    st_data["resume_eligible"] = False
    atomic_write_json(st_path, st_data)

    with SL() as db:
        u = User(id=1, username="admin", email="a@example.com", hashed_password="x", role="admin")
        db.add(u)
        db.flush()
        t = Targets(domain_name="example.com", owner_id=1)
        db.add(t)
        db.flush()
        db.add(
            ScanSessions(
                scan_id=scan_id,
                target_id=t.id,
                owner_id=1,
                status="stopped",
                current_stage="stopped",
                progress=94,
                stats_summary={"active_attempt_id": "att_3_dirty", "resume_eligible": False, "execution_finished": True},
            )
        )
        db.commit()

    summary = reconcile_all_stranded_scans(
        scans_dir,
        db_session_factory=SL,
        cleanup_orphan_containers=False,
    )

    assert scan_id in summary["healed_non_running"]
    assert not os.path.exists(lease_path)

    manifest = ExecutionManifestStore.load(sdir, scan_id=scan_id)
    assert manifest["active_attempt_id"] is None
    assert manifest["expected_task_id"] is None
    assert "task-stopped-dirty" in manifest["superseded_task_ids"]
    att_rec = manifest["attempts"]["att_3_dirty"]
    assert att_rec["status"] == "cancelled"
    assert att_rec["ended_at"] == hb_iso
    assert att_rec["last_heartbeat_at"] == hb_iso
    assert att_rec["elapsed_seconds"] is not None

    st_after = get_status(scan_id)
    assert st_after["tool_statuses"]["nuclei"] == "stopped"
    assert st_after["tool_statuses"]["subfinder"] == "success"
    assert st_after["resume_eligible"] is True
    assert st_after["execution_finished"] is True

    with SL() as db:
        row = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        assert row.stats_summary["resume_eligible"] is True
        assert row.stats_summary["active_attempt_id"] is None

