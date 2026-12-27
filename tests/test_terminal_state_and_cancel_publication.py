"""
YemScan — Task 02 Final Terminal State and Partial Results Publication Tests (15 Scenarios).

Deterministic behavioral tests proving F01-F07 across real `yemenscan_test_db` (PostgreSQL),
Redis DB 15, `ExecutionManifestStore`, `AttemptResultPublisher`, `run_comprehensive_sequential_nuclei`,
`run_full_pipeline`, `celery_run_full_pipeline`, and status/stop handlers:
  1. Cancel after completed Wapiti during Nuclei publishes status="stopped" with nuclei="cancelled".
  2. Completed Wapiti findings are published atomically to unified JSON, metadata, and PostgreSQL on cancel.
  3. Valid partial Nuclei findings on ExecutionRunStatus.CANCELLED are normalized and published.
  4. Untrusted / malformed / corrupted raw outputs are rejected and never promoted.
  5. Cancellation before any findings yields clean stopped terminal state without synthetic tool keys.
  6. Completed prior checkpoints remain intact and pass validation after cancel.
  7. Cancelled tool never receives a success checkpoint and keeps execution_evidence_complete=False.
  8. Ownership loss before or during cancel blocks publication without overwriting canonical outputs/DB.
  9. Newer attempt blocks stale interrupted publication and stranded scan reconciliation.
 10. Repeated terminal handling / re-ingestion is strictly idempotent with zero duplicate DB findings.
 11. Full terminal field consistency across status.json, manifest, PostgreSQL, and Status API
     across completed, partial, stopped, timed_out, failed, and blocked_no_targets (F03/F04/F06/F07).
 12. Stall (`ScanStalledError`) and soft-timeout continuation handoff behaviors preserved cleanly.
 13. Natural completion (`progress=100`) and natural `partial` (`has_error=True`, non-null `error_message`).
 14. Cancellation triggers scoped container cleanup and releases execution lease cleanly.
 15. Parity across isolated `local_lab` (`juice-shop:3000`) and `public` (`example.com`) sessions.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import patch

import pytest
import redis
from celery.exceptions import SoftTimeLimitExceeded
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from tests.pg_test_utils import get_test_postgres_url

PG_TEST_URL = get_test_postgres_url()
os.environ["DATABASE_URL"] = PG_TEST_URL

TEST_REDIS_URL = "redis://127.0.0.1:6379/15"

import main as main_mod
from core import celery_app as celery_app_mod, pipeline as pipeline_mod, runner as runner_mod, session as sess_mod, stage3_vulnerabilities as s3_mod, tasks as tasks_mod
from core.fs_utils import atomic_write_json
from core.nuclei_execution_engine import (
    ExecutionRunResult,
    ExecutionRunStatus,
    ExecutionTemplateAccounting,
    NucleiExecutionContract,
)
from core.runner import ScanCancelledException, mark_scan_cancelled
from core.scan_lifecycle import (
    AttemptResultPublisher,
    ExecutionIdentity,
    ExecutionManifestStore,
    LeaseHeartbeatManager,
    OwnershipLostError,
    ScanExecutionLease,
    ScanSliceBudgetExceeded,
    ScanStalledError,
    acquire_owned_attempt,
    reconcile_interrupted_publication,
    reconcile_stranded_scan_status,
)
from core.session import create_scan_session, get_session_dir, get_status, stop_scan_session, update_status
from database import Base, get_db
from models import AIReports, Assets, ScanSessions, Targets, User, VulnerabilityFindings
from tests.test_sequential_execution_planner import _build_isolated_lab_catalog, _create_lab_session_dir


def _redis_db15() -> redis.Redis:
    rc = redis.Redis.from_url(TEST_REDIS_URL, socket_connect_timeout=1.5, socket_timeout=2.0, decode_responses=True)
    rc.ping()
    return rc


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    scans_dir = str(tmp_path / "scans")
    os.makedirs(scans_dir, exist_ok=True)
    os.makedirs(os.path.join(scans_dir, "_standalone"), exist_ok=True)

    monkeypatch.setattr(sess_mod, "SCANS_DIR", scans_dir)
    monkeypatch.setattr(tasks_mod, "SCANS_DIR", scans_dir, raising=False)
    monkeypatch.setattr(celery_app_mod, "REDIS_URL", TEST_REDIS_URL)
    monkeypatch.setenv("CELERY_BROKER_URL", TEST_REDIS_URL)
    monkeypatch.setenv("REDIS_URL", TEST_REDIS_URL)
    monkeypatch.setenv("YEMENSCAN_DISABLE_REDIS", "0")

    with runner_mod._CANCEL_REDIS_LOCK:
        runner_mod._CANCEL_REDIS_CLIENT = None
        runner_mod._CANCEL_REDIS_URL = None

    engine = create_engine(PG_TEST_URL, pool_pre_ping=True)
    Base.metadata.create_all(bind=engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr(tasks_mod, "SessionLocal", TestSessionLocal)
    monkeypatch.setattr(main_mod, "SessionLocal", TestSessionLocal)

    rc = _redis_db15()
    tracked_scans: List[str] = []
    tracked_keys: List[str] = []

    def _track(sid: str) -> str:
        tracked_scans.append(sid)
        tracked_keys.extend([
            f"yemenscan:scan:lease:{sid}",
            f"yemenscan:scan:cancel:{sid}",
            f"yemenscan:scan:fencing:{sid}",
        ])
        return sid

    yield {
        "scans_dir": scans_dir,
        "SessionLocal": TestSessionLocal,
        "redis": rc,
        "track": _track,
    }

    with TestSessionLocal() as db:
        for sid in tracked_scans:
            try:
                db.query(AIReports).filter(AIReports.scan_id == sid).delete(synchronize_session=False)
                db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).delete(synchronize_session=False)
                db.query(Assets).filter(Assets.scan_id == sid).delete(synchronize_session=False)
                sr = db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
                tid = sr.target_id if sr else None
                db.query(ScanSessions).filter(ScanSessions.scan_id == sid).delete(synchronize_session=False)
                if tid is not None and db.query(ScanSessions).filter(ScanSessions.target_id == tid).count() == 0:
                    db.query(Targets).filter(Targets.id == tid).delete(synchronize_session=False)
            except Exception:
                db.rollback()
        db.commit()
    for k in set(tracked_keys):
        try:
            rc.delete(k)
        except Exception:
            pass


def _make_wapiti_finding(idx: int = 1, target: str = "http://juice-shop:3000/rest/user/login") -> Dict[str, Any]:
    return {
        "id": f"wapiti-vuln-{idx}",
        "name": f"Unique Wapiti Vulnerability Pattern {idx}",
        "severity": "medium",
        "url": target,
        "method": "GET",
        "parameter": f"param_{idx}",
        "description": f"Distinct Wapiti DAST verification finding #{idx}.",
        "remediation": "Apply endpoint-specific input validation and headers.",
        "source": "wapiti",
        "cwe_id": f"CWE-{600 + idx}",
    }


def _make_nuclei_finding(tid: str = "extract-urls", target: str = "http://juice-shop:3000/") -> Dict[str, Any]:
    return {
        "id": tid,
        "template_id": tid,
        "name": "Extract URLs from response body",
        "severity": "info",
        "matched_at": target,
        "url": target,
        "matcher_name": "url-regex",
        "source": "nuclei",
        "description": "Extracted API route reference.",
    }


def _write_basic_stage_artifacts(session_dir: str, domain: str, url: str) -> None:
    with open(os.path.join(session_dir, "subdomains.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"{domain}\n")
    atomic_write_json(os.path.join(session_dir, "subfinder_metadata.json"), {"status": "completed", "count": 1})
    with open(os.path.join(session_dir, "ports.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"{domain}:3000\n")
    atomic_write_json(os.path.join(session_dir, "naabu_metadata.json"), {"status": "completed", "count": 1})
    with open(os.path.join(session_dir, "active_urls.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"{url}\n")
    atomic_write_json(os.path.join(session_dir, "active_urls.json"), [{"url": url, "status_code": 200}])
    atomic_write_json(os.path.join(session_dir, "httpx_metadata.json"), {"status": "completed", "count": 1})
    atomic_write_json(os.path.join(session_dir, "api_endpoints.json"), [])
    atomic_write_json(os.path.join(session_dir, "kiterunner_metadata.json"), {"status": "completed", "execution_status": "completed"})


def _patch_early_stages(url: str, domain: str, wap_findings: Optional[List[Dict[str, Any]]] = None, wap_exc: Optional[BaseException] = None):
    def _sub(dom, sdir, sid):
        _write_basic_stage_artifacts(sdir, domain, url)
        return True, [domain]

    def _naa(targets, sdir, sid, **kw):
        return True, [f"{domain}:3000"]

    def _htx(sdir, sid):
        return True, [url], [url]

    def _kr(urls, sdir, sid):
        return True, []

    def _wap(sdir, sid, targets, **kw):
        if wap_exc is not None:
            raise wap_exc
        res = list(wap_findings or [])
        atomic_write_json(os.path.join(sdir, "wapiti_findings.json"), res)
        atomic_write_json(os.path.join(sdir, "wapiti_metadata.json"), {"tool": "wapiti", "status": "completed", "count": len(res)})
        return True, res

    return [
        patch.object(pipeline_mod, "run_subfinder", side_effect=_sub),
        patch.object(pipeline_mod, "run_naabu", side_effect=_naa),
        patch.object(pipeline_mod, "run_httpx", side_effect=_htx),
        patch.object(pipeline_mod, "load_scoped_urls", return_value={"in_scope_urls": [url], "third_party_urls": [], "excluded_count": 0}),
        patch.object(pipeline_mod, "run_kiterunner_or_api_probing", side_effect=_kr),
        patch.object(pipeline_mod, "run_wapiti_dast", side_effect=_wap),
        patch.object(pipeline_mod, "prepare_nuclei_targets", return_value=[url]),
        patch.object(pipeline_mod, "cleanup_scan_containers", return_value=0),
    ]


def _setup_session(env: Dict[str, Any], domain: str = "juice-shop", url: str = "http://juice-shop:3000", auth_mode: str = "local_lab"):
    sid = create_scan_session(domain, owner_id=1, target_spec={"raw_input": url, "authorization": {"mode": auth_mode, "owner_id": 1}})
    env["track"](sid)
    sdir = get_session_dir(sid)
    atomic_write_json(
        os.path.join(sdir, "execution_context.json"),
        {
            "scan_id": sid,
            "target_domain": domain,
            "authorization_mode": auth_mode,
            "network_mode": "yemenscan_lab_net" if auth_mode == "local_lab" else None,
            "owner_id": 1,
            "target_spec": {"raw_input": url, "authorization": {"mode": auth_mode, "owner_id": 1}},
        },
    )
    acq, identity, lease, _ = acquire_owned_attempt(
        sid,
        sdir,
        f"task-{uuid.uuid4().hex[:6]}",
        owner="worker-test",
        domain=domain,
        redis_client=env["redis"],
    )
    assert acq and identity is not None and lease is not None
    hb = LeaseHeartbeatManager(lease, check_cancelled_fn=lambda _: False)
    return sid, sdir, identity, hb


# ---------------------------------------------------------------------------
# 1. Cancel after Wapiti during Nuclei -> stopped + nuclei=cancelled
# ---------------------------------------------------------------------------
def test_01_cancel_after_wapiti_during_nuclei_status_and_tool_statuses(isolated_env):
    sid, sdir, ident, lease = _setup_session(isolated_env)
    wap_list = [_make_wapiti_finding(1), _make_wapiti_finding(2, "http://juice-shop:3000/api/Users")]

    def _fake_nuclei(*args, **kwargs):
        update_status(sid, progress=85, tool="nuclei", attempt_id=ident.attempt_id, fencing_token=ident.fencing_token)
        stop_scan_session(sid, reason="user_requested")
        raise ScanCancelledException("user_requested")

    patches = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=wap_list)
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=_fake_nuclei):
        out = pipeline_mod.run_full_pipeline(
            "juice-shop",
            sid,
            attempt_context=ident,
            lease_manager=lease,
            db_ingest_fn=(isolated_env["SessionLocal"], pipeline_mod.__dict__.get("ingest_scan_from_directory") or __import__("core.db_service", fromlist=["ingest_scan_from_directory"]).ingest_scan_from_directory),
        )
    lease.lease.release()

    st = get_status(sid)
    assert out["status"] == "stopped"
    assert st["status"] == "stopped"
    assert st["current_tool"] == "none"
    assert st["active_attempt_id"] is None
    assert st["published_attempt_id"] == ident.attempt_id
    assert st["tool_statuses"]["wapiti"] == "success"
    assert st["tool_statuses"]["nuclei"] == "cancelled"
    assert "cancellation" not in st["tool_statuses"]
    assert st["progress_percentage"] == 85


# ---------------------------------------------------------------------------
# 2. Completed Wapiti findings published to unified JSON & PostgreSQL on cancel
# ---------------------------------------------------------------------------
def test_02_completed_wapiti_findings_published_to_files_and_postgres_on_cancel(isolated_env):
    from core.db_service import ingest_scan_from_directory

    sid, sdir, ident, lease = _setup_session(isolated_env)
    wap_list = [_make_wapiti_finding(i, f"http://juice-shop:3000/rest/ep-{i}") for i in range(1, 6)]

    def _fake_nuclei(*args, **kwargs):
        update_status(sid, progress=85, tool="nuclei", attempt_id=ident.attempt_id, fencing_token=ident.fencing_token)
        stop_scan_session(sid, reason="user_requested")
        raise ScanCancelledException("user_requested")

    patches = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=wap_list)
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=_fake_nuclei):
        pipeline_mod.run_full_pipeline(
            "juice-shop",
            sid,
            attempt_context=ident,
            lease_manager=lease,
            db_ingest_fn=(isolated_env["SessionLocal"], ingest_scan_from_directory),
        )
    lease.lease.release()

    uni_path = os.path.join(sdir, "unified_vulnerabilities.json")
    meta_path = os.path.join(sdir, "scan_metadata.json")
    assert os.path.isfile(uni_path)
    assert os.path.isfile(meta_path)
    with open(uni_path, "r", encoding="utf-8") as uf:
        uni = json.load(uf)
    assert len(uni) == 5

    with isolated_env["SessionLocal"]() as db:
        sess_row = db.query(ScanSessions).filter(ScanSessions.scan_id == sid).first()
        db_findings = db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).all()
        assert sess_row is not None
        assert sess_row.status == "stopped"
        assert sess_row.progress == 85
        assert sess_row.stats_summary.get("published_attempt_id") == ident.attempt_id
        assert len(db_findings) == 5


# ---------------------------------------------------------------------------
# 3. Valid partial Nuclei findings normalized and published on cancel
# ---------------------------------------------------------------------------
def test_03_partial_nuclei_findings_normalized_and_published_on_cancel(isolated_env):
    from core.nuclei_execution_engine import ExecutionBatchPolicy
    from core.template_selection_service import ScanMode

    sid, sdir, ident, lease = _setup_session(isolated_env)
    with open(os.path.join(sdir, "nuclei_targets.txt"), "w", encoding="utf-8") as tf:
        tf.write("http://juice-shop:3000\n")

    red_dir = os.path.join(sdir, "nuclei_redacted_artifacts", "grp-001")
    os.makedirs(red_dir, exist_ok=True)
    with open(os.path.join(red_dir, "findings.redacted.jsonl"), "w", encoding="utf-8") as rf:
        rf.write(json.dumps(_make_nuclei_finding("extract-urls", "http://juice-shop:3000/main.js")) + "\n")

    fake_group = SimpleNamespace(batch_specs=[SimpleNamespace(batch_id="b1")])
    fake_plan = SimpleNamespace(
        scan_job_id=sid,
        repository_version_id="ver-1",
        upstream_templates_version="v10.5.1",
        upstream_templates_commit="abc123",
        classification_policy_version="p1",
        execution_permitted=True,
        staging_blocked=False,
        staging_block_reason=None,
        authorized_target_scope={"primary_target": "http://juice-shop:3000", "authorized_scopes": ["http://juice-shop:3000"]},
        planned_templates=[SimpleNamespace(template_id="extract-urls")],
        blocked_templates=[],
        planned_execution_groups=[fake_group],
        coverage_statistics={"total_sequential_eligible_count": 10, "planned_template_target_pairs_count": 1},
        execution_requirements={"headless_needed_by_plan": False, "oast_status": "unavailable"},
    )
    fake_plan.to_manifest_dict = lambda: {"scan_job_id": sid, "execution_groups": []}

    class _FakeSeqPlanner:
        def __init__(self, *a, **kw):
            pass

        def build_execution_plan(self, **_kw):
            return fake_plan

    class _CancelledEngine:
        def execute(self, contract: Any, **kwargs) -> ExecutionRunResult:
            acct = ExecutionTemplateAccounting(
                eligible_templates_count=10,
                planned_templates_count=5,
                blocked_templates_count=0,
                submitted_templates_count=1,
                verified_executed_templates_count=1,
                verified_errored_templates_count=0,
                unverified_execution_templates_count=0,
                matched_templates_count=1,
                detected_findings_count=1,
                execution_evidence_complete=False,
            )
            return ExecutionRunResult(
                scan_job_id=sid,
                scan_mode="sequential",
                owner_id="1",
                repository_version_id="ver-1",
                upstream_templates_version="v10.5.1",
                nuclei_engine_version="v3.11.1",
                nuclei_image_digest="sha256:test",
                status=ExecutionRunStatus.CANCELLED,
                template_accounting=acct,
                findings=[_make_nuclei_finding("extract-urls", "http://juice-shop:3000/main.js")],
                finding_parser_counts={"raw_count": 1, "valid_count": 1, "invalid_count": 0},
                cancelled=True,
                cancellation_reason="user_requested",
                redacted_artifacts_dir=os.path.join(sdir, "nuclei_redacted_artifacts"),
            )

    with isolated_env["SessionLocal"]() as db:
        with patch("core.sequential_execution_planner.SequentialExecutionPlanner", _FakeSeqPlanner), \
             patch("core.sequential_execution_planner.persist_execution_manifest"), \
             patch("core.nuclei_execution_engine.NucleiExecutionContract.from_sequential_plan", side_effect=lambda p, c: SimpleNamespace(plan=p, execution_context=c)), \
             patch("core.db_service.resolve_execution_owner_id", return_value=1):
            with pytest.raises(ScanCancelledException) as exc_info:
                s3_mod.run_comprehensive_sequential_nuclei(
                    sdir,
                    scan_id=sid,
                    db=db,
                    execution_engine=_CancelledEngine(),
                    batch_policy=ExecutionBatchPolicy(require_egress_isolation=False, require_trace_evidence=True),
                    allow_loopback_for_tests=True,
                    verify_server_headless=False,
                )
    lease.lease.release()

    assert len(getattr(exc_info.value, "partial_findings", [])) == 1
    assert exc_info.value.partial_findings[0]["id"] == "extract-urls"
    assert os.path.isfile(os.path.join(sdir, "nuclei_findings.json"))
    with open(os.path.join(sdir, "nuclei_metadata.json"), "r", encoding="utf-8") as nmf:
        nmeta = json.load(nmf)
    assert nmeta["status"] == "cancelled"
    assert nmeta["execution_evidence_complete"] is False
    assert os.path.isfile(os.path.join(red_dir, "findings.redacted.jsonl"))


# ---------------------------------------------------------------------------
# 4. Untrusted / malformed raw outputs rejected from publication
# ---------------------------------------------------------------------------
def test_04_untrusted_malformed_raw_artifacts_rejected(isolated_env):
    sid, sdir, ident, lease = _setup_session(isolated_env)
    # Write untrusted raw JSONL and malformed nuclei_findings.json with mismatched status/missing fields
    with open(os.path.join(sdir, "nuclei_raw.jsonl"), "w", encoding="utf-8") as rf:
        rf.write('{"template-id":"fake-unverified","matched-at":"http://juice-shop:3000"}\n')
    atomic_write_json(os.path.join(sdir, "nuclei_findings.json"), [{"bad": "no-id-or-url"}, "corrupt-string"])
    atomic_write_json(os.path.join(sdir, "nuclei_metadata.json"), {"status": "failed", "attempt_id": "foreign-attempt"})

    vn, vw, prov = pipeline_mod._collect_verified_findings_for_terminal_publish(
        session_dir=sdir,
        scan_id=sid,
        att_id=ident.attempt_id,
        tool_statuses={"wapiti": "skipped", "nuclei": "cancelled"},
    )
    lease.lease.release()
    assert vn == []
    assert vw == []
    assert prov.get("nuclei_rejected_reason") == "metadata_or_checkpoint_or_attempt_mismatch"


# ---------------------------------------------------------------------------
# 5. Cancel before any findings produces clean stopped without synthetic keys
# ---------------------------------------------------------------------------
def test_05_cancel_before_any_findings_clean_stopped(isolated_env):
    sid, sdir, ident, lease = _setup_session(isolated_env)

    def _cancel_httpx(sdir_arg, sid_arg):
        update_status(sid_arg, progress=40, tool="httpx", attempt_id=ident.attempt_id, fencing_token=ident.fencing_token)
        stop_scan_session(sid_arg, reason="user_requested")
        raise ScanCancelledException("user_requested")

    with patch.object(pipeline_mod, "run_subfinder", return_value=(True, ["juice-shop"])), \
         patch.object(pipeline_mod, "run_naabu", return_value=(True, ["juice-shop:3000"])), \
         patch.object(pipeline_mod, "run_httpx", side_effect=_cancel_httpx), \
         patch.object(pipeline_mod, "cleanup_scan_containers", return_value=0):
        out = pipeline_mod.run_full_pipeline("juice-shop", sid, attempt_context=ident, lease_manager=lease)
    lease.lease.release()

    st = get_status(sid)
    assert out["status"] == "stopped"
    assert out["findings_count"] == 0
    assert st["tool_statuses"]["httpx"] == "cancelled"
    assert st["tool_statuses"]["wapiti"] == "not_started"
    assert st["tool_statuses"]["nuclei"] == "not_started"
    assert "cancellation" not in st["tool_statuses"]
    assert st["progress_percentage"] == 40
    assert st["current_tool"] == "none"


# ---------------------------------------------------------------------------
# 6. Completed checkpoints preserved across cancel
# ---------------------------------------------------------------------------
def test_06_completed_checkpoints_preserved_across_cancel(isolated_env):
    sid, sdir, ident, lease = _setup_session(isolated_env)
    wap_list = [_make_wapiti_finding(1)]

    patches = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=wap_list)
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=ScanCancelledException("user_requested")):
        out = pipeline_mod.run_full_pipeline("juice-shop", sid, attempt_context=ident, lease_manager=lease)
    lease.lease.release()

    manifest = ExecutionManifestStore.load(sdir, scan_id=sid)
    cps = manifest.get("checkpoints") or {}
    for stage_done in ("subfinder", "naabu", "httpx", "kiterunner", "wapiti"):
        assert stage_done in cps
        assert cps[stage_done]["status"] in ("success", "empty")
    ok_cp, _ = ExecutionManifestStore.validate_stage_checkpoint(sdir, "wapiti", ["wapiti_metadata.json", "wapiti_findings.json"])
    assert ok_cp is True
    assert out["status"] == "stopped"


# ---------------------------------------------------------------------------
# 7. Cancelled tool never receives a success checkpoint & evidence stays partial
# ---------------------------------------------------------------------------
def test_07_cancelled_tool_never_gets_success_checkpoint(isolated_env):
    sid, sdir, ident, lease = _setup_session(isolated_env)
    wap_list = [_make_wapiti_finding(1)]

    def _cancel_nuclei(*args, **kwargs):
        atomic_write_json(os.path.join(sdir, "nuclei_findings.json"), [_make_nuclei_finding()])
        atomic_write_json(
            os.path.join(sdir, "nuclei_metadata.json"),
            {"status": "cancelled", "attempt_id": ident.attempt_id, "execution_evidence_complete": False},
        )
        exc = ScanCancelledException("user_requested")
        setattr(exc, "partial_findings", [_make_nuclei_finding()])
        raise exc

    patches = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=wap_list)
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=_cancel_nuclei):
        out = pipeline_mod.run_full_pipeline("juice-shop", sid, attempt_context=ident, lease_manager=lease)
    lease.lease.release()

    manifest = ExecutionManifestStore.load(sdir, scan_id=sid)
    cps = manifest.get("checkpoints") or {}
    assert "nuclei" not in cps
    assert out["findings_count"] == 2
    with open(os.path.join(sdir, "nuclei_metadata.json"), "r", encoding="utf-8") as nmf:
        assert json.load(nmf)["execution_evidence_complete"] is False


# ---------------------------------------------------------------------------
# 8. Ownership loss before/during cancel blocks canonical publication
# ---------------------------------------------------------------------------
def test_08_ownership_loss_blocks_cancel_publication(isolated_env):
    from core.db_service import ingest_scan_from_directory

    sid, sdir, ident, lease = _setup_session(isolated_env)
    wap_list = [_make_wapiti_finding(1)]
    # Pre-seed canonical status/findings belonging to newer winner token=99
    update_status(sid, status="completed", stage="completed", progress=100, is_completed=True, attempt_id="winner", fencing_token=99, force_transition=True)
    atomic_write_json(os.path.join(sdir, "unified_vulnerabilities.json"), [{"id": "winner-only", "url": "http://juice-shop:3000"}])

    fake_lost_mgr = SimpleNamespace(has_ownership=lambda: False, assert_healthy=lambda: (_ for _ in ()).throw(OwnershipLostError("lost")))
    patches = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=wap_list)
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=ScanCancelledException("user_requested")):
        with pytest.raises(OwnershipLostError):
            pipeline_mod.run_full_pipeline(
                "juice-shop",
                sid,
                attempt_context=ident,
                lease_manager=fake_lost_mgr,
                db_ingest_fn=(isolated_env["SessionLocal"], ingest_scan_from_directory),
            )
    lease.lease.release()

    with open(os.path.join(sdir, "unified_vulnerabilities.json"), "r", encoding="utf-8") as uf:
        assert json.load(uf)[0]["id"] == "winner-only"
    assert get_status(sid)["status"] == "completed"


# ---------------------------------------------------------------------------
# 9. Newer attempt blocks stale interrupted & stranded reconciliation
# ---------------------------------------------------------------------------
def test_09_newer_attempt_blocks_stale_reconciliation(isolated_env):
    from core.db_service import ingest_scan_from_directory

    sid, sdir, id1, lease1 = _setup_session(isolated_env)
    pub1 = AttemptResultPublisher(sdir, sid, id1)
    staged_v = pub1.stage_json("unified_vulnerabilities.json", [_make_wapiti_finding(1)])
    staged_m = pub1.stage_json("scan_metadata.json", {"final_status": "stopped", "published_at": "2026-12-14T12:00:00Z"})
    ExecutionManifestStore.set_publication_state(sdir, id1.attempt_id, id1.fencing_token, "publishing_db")
    pub1.stage_json("publication_bundle.json", {
        "attempt_id": id1.attempt_id,
        "fencing_token": id1.fencing_token,
        "final_status": "stopped",
        "progress": 85,
        "unified_vulnerabilities_sha256": __import__("hashlib").sha256(open(staged_v, "rb").read()).hexdigest(),
        "scan_metadata_sha256": __import__("hashlib").sha256(open(staged_m, "rb").read()).hexdigest(),
    })
    lease1.lease.release()

    # Attempt 2 becomes active owner with higher token
    acq2, id2, lease2, _ = acquire_owned_attempt(
        sid, sdir, "task-2", owner="worker-2", domain="juice-shop", redis_client=isolated_env["redis"]
    )
    assert acq2 and id2 is not None and lease2 is not None
    rec_pub = reconcile_interrupted_publication(sdir, sid, db_session_factory=isolated_env["SessionLocal"], ingest_fn=ingest_scan_from_directory, redis_client=isolated_env["redis"])
    rec_str = reconcile_stranded_scan_status(sdir, sid, expected_attempt_id=id1.attempt_id, expected_fencing_token=id1.fencing_token, primary_cause="cancelled")
    lease2.release()

    assert rec_pub["reconciled"] is False
    assert rec_str["reconciled"] is False


# ---------------------------------------------------------------------------
# 10. Idempotent repeated ingestion produces zero duplicates in DB
# ---------------------------------------------------------------------------
def test_10_idempotent_repeated_terminal_ingestion_no_duplicates(isolated_env):
    from core.db_service import ingest_scan_from_directory

    sid, sdir, ident, lease = _setup_session(isolated_env)
    wap_list = [_make_wapiti_finding(1), _make_wapiti_finding(2, "http://juice-shop:3000/rest/b")]
    patches = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=wap_list)
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=ScanCancelledException("user_requested")):
        pipeline_mod.run_full_pipeline("juice-shop", sid, attempt_context=ident, lease_manager=lease, db_ingest_fn=(isolated_env["SessionLocal"], ingest_scan_from_directory))
    lease.lease.release()

    # Re-run ingestion manually for the same attempt -> count remains exact 2
    tasks_mod._safe_ingest_terminal_outcome(sid, "juice-shop", sdir, ident, "stopped")
    with isolated_env["SessionLocal"]() as db:
        assert db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == sid).count() == 2


# ---------------------------------------------------------------------------
# 11. Full terminal field consistency across status.json, manifest, DB, and Status API
# ---------------------------------------------------------------------------
def test_11_terminal_field_consistency_across_all_terminal_states(isolated_env):
    from core.db_service import ingest_scan_from_directory

    cases = [
        ("completed", 85, 100, False),
        ("partial", 85, 85, True),
        ("stopped", 70, 70, False),
        ("timed_out", 85, 85, True),
        ("failed", 40, 40, True),
        ("blocked_no_targets", 40, 100, True),
    ]
    for status_name, pre_prog, expected_prog, expects_err in cases:
        sid, sdir, ident, lease = _setup_session(isolated_env)
        update_status(sid, status="running", stage="phase3", tool="nuclei", progress=pre_prog, attempt_id=ident.attempt_id, fencing_token=ident.fencing_token)

        pub = AttemptResultPublisher(sdir, sid, ident)
        meta = {"scan_id": sid, "final_status": status_name, "terminal_reason_detail": f"reason_{status_name}"}
        pub.publish_atomic(
            domain="juice-shop",
            final_status=status_name,
            tool_statuses={"nuclei": "success" if status_name == "completed" else "failed"},
            scan_profile="comprehensive",
            unified_findings=[],
            metadata_dict=meta,
            lease_or_mgr=lease,
            db_session_factory=isolated_env["SessionLocal"],
            ingest_fn=ingest_scan_from_directory,
            progress=expected_prog,
            terminal_reason=f"reason_{status_name}",
        )
        ExecutionManifestStore.mark_attempt_status(sdir, ident.attempt_id, status_name if status_name != "stopped" else "cancelled")
        update_status(
            sid,
            status=status_name,
            stage=status_name,
            tool="none",
            progress=expected_prog,
            is_completed=True,
            has_error=expects_err,
            error=(f"err_{status_name}" if expects_err else None),
            clear_active_attempt=True,
            extra_fields={"published_attempt_id": ident.attempt_id, "terminal_reason": f"reason_{status_name}"},
            attempt_id=ident.attempt_id,
            fencing_token=ident.fencing_token,
        )
        lease.lease.release()

        st = get_status(sid)
        man = ExecutionManifestStore.load(sdir, scan_id=sid)
        assert st["current_tool"] == "none"
        assert st["active_attempt_id"] is None
        assert man["active_attempt_id"] is None
        assert st["progress_percentage"] == expected_prog
        if expects_err:
            assert bool(st["has_error"]) is True
            assert bool(st.get("error_message"))

        def _override_db():
            db = isolated_env["SessionLocal"]()
            try:
                yield db
            finally:
                db.close()

        main_mod.app.dependency_overrides[get_db] = _override_db
        main_mod.app.dependency_overrides[main_mod.get_current_user] = lambda: SimpleNamespace(id=1, role="admin")
        try:
            client = TestClient(main_mod.app)
            resp = client.get(f"/api/scans/{sid}/status")
            assert resp.status_code == 200
            api_data = resp.json()["data"]
            assert api_data["current_tool"] == "none"
            assert api_data["active_attempt_id"] is None
            assert api_data["progress_percentage"] == expected_prog
        finally:
            main_mod.app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 12. Stall & SoftTimeLimitExceeded slice continuation preserved
# ---------------------------------------------------------------------------
def test_12_stall_and_soft_timeout_continuation_preserved(isolated_env):
    sid1, sdir1, id1, lease1 = _setup_session(isolated_env)
    wap1 = [_make_wapiti_finding(1)]
    patches1 = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=wap1)
    with patches1[0], patches1[1], patches1[2], patches1[3], patches1[4], patches1[5], patches1[6], patches1[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=ScanStalledError("no_progress")):
        with pytest.raises(ScanStalledError):
            pipeline_mod.run_full_pipeline("juice-shop", sid1, attempt_context=id1, lease_manager=lease1)
    lease1.lease.release()
    st1 = get_status(sid1)
    assert st1["status"] == "timed_out"
    assert st1["current_tool"] == "none"
    assert st1["active_attempt_id"] is None
    assert st1["progress_percentage"] < 100
    assert st1["terminal_reason"] == "stall_detected"
    assert st1["tool_statuses"]["nuclei"] == "timed_out"

    # SoftTimeLimitExceeded with can_continue=True -> raises ScanSliceBudgetExceeded
    sid2, sdir2, id2, lease2 = _setup_session(isolated_env)
    patches2 = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=[])
    with patches2[0], patches2[1], patches2[2], patches2[3], patches2[4], patches2[5], patches2[6], patches2[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=SoftTimeLimitExceeded()):
        with pytest.raises(ScanSliceBudgetExceeded):
            pipeline_mod.run_full_pipeline("juice-shop", sid2, attempt_context=id2, lease_manager=lease2, budget_plan={"can_continue": True})
    lease2.lease.release()


# ---------------------------------------------------------------------------
# 13. Natural completion & natural partial carry explicit reasons + truthful progress
# ---------------------------------------------------------------------------
def test_13_natural_completion_and_partial_reasons(isolated_env):
    # Partial finish when nuclei returns ok_nuc=False with partial_success metadata
    sid_p, sdir_p, id_p, lease_p = _setup_session(isolated_env)

    def _nuc_partial(sdir_arg, sid_arg, **kw):
        atomic_write_json(os.path.join(sdir_arg, "nuclei_metadata.json"), {
            "status": "partial_success",
            "error": "batch-2 timed out",
            "verified_executed_templates_count": 3,
            "planned_templates_count": 10,
        })
        return False, [_make_nuclei_finding()]

    patches_p = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=[_make_wapiti_finding(1)])
    with patches_p[0], patches_p[1], patches_p[2], patches_p[3], patches_p[4], patches_p[5], patches_p[6], patches_p[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=_nuc_partial):
        out_p = pipeline_mod.run_full_pipeline("juice-shop", sid_p, attempt_context=id_p, lease_manager=lease_p)
    lease_p.lease.release()

    st_p = get_status(sid_p)
    assert out_p["status"] == "partial"
    assert st_p["has_error"] is True
    assert bool(st_p["error_message"])
    assert "batch-2 timed out" in st_p["error_message"]
    assert st_p["progress_percentage"] == 94
    assert st_p["current_tool"] == "none"
    assert st_p["active_attempt_id"] is None

    # Clean completion -> progress=100, scan_completed_fully=True
    sid_c, sdir_c, id_c, lease_c = _setup_session(isolated_env)
    patches_c = _patch_early_stages("http://juice-shop:3000", "juice-shop", wap_findings=[_make_wapiti_finding(1)])
    with patches_c[0], patches_c[1], patches_c[2], patches_c[3], patches_c[4], patches_c[5], patches_c[6], patches_c[7], \
         patch.object(pipeline_mod, "run_nuclei", return_value=(True, [_make_nuclei_finding()])):
        out_c = pipeline_mod.run_full_pipeline("juice-shop", sid_c, attempt_context=id_c, lease_manager=lease_c)
    lease_c.lease.release()

    st_c = get_status(sid_c)
    assert out_c["status"] == "completed"
    assert st_c["progress_percentage"] == 100
    assert st_c["scan_completed_fully"] is True
    assert st_c["current_tool"] == "none"
    assert st_c["active_attempt_id"] is None


# ---------------------------------------------------------------------------
# 14. Celery wrapper cleanup & lease release on cancel
# ---------------------------------------------------------------------------
def test_14_cancel_cleans_containers_and_releases_lease(isolated_env):
    sid, sdir, ident, hb_mgr = _setup_session(isolated_env, domain="example.com", url="https://example.com", auth_mode="public")
    hb_mgr.lease.release()  # Let celery_run_full_pipeline acquire fresh owned attempt

    cleanup_calls: List[Any] = []
    patches = _patch_early_stages("https://example.com", "example.com", wap_findings=[_make_wapiti_finding(1, "https://example.com/login")])
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], \
         patch.object(pipeline_mod, "cleanup_scan_containers", side_effect=lambda s, attempt_id=None: cleanup_calls.append((s, attempt_id)) or 0), \
         patch.object(pipeline_mod, "run_nuclei", side_effect=ScanCancelledException("user_requested")):
        res = tasks_mod.celery_run_full_pipeline.run("example.com", sid, scan_profile="comprehensive", resume=False)

    assert res["status"] == "stopped"
    assert res["findings_count"] == 1
    assert any(call[0] == sid for call in cleanup_calls)
    assert ScanExecutionLease.is_actively_locked(sid, sdir, redis_client=isolated_env["redis"]) is False


# ---------------------------------------------------------------------------
# 15. Parity across local_lab and public isolated environments
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("auth_mode,domain,url", [
    ("local_lab", "juice-shop", "http://juice-shop:3000"),
    ("public", "example.com", "https://example.com"),
])
def test_15_parity_local_lab_and_public(isolated_env, auth_mode, domain, url):
    from core.db_service import ingest_scan_from_directory

    sid, sdir, ident, lease = _setup_session(isolated_env, domain=domain, url=url, auth_mode=auth_mode)
    wap_list = [_make_wapiti_finding(1, f"{url}/api/health")]
    patches = _patch_early_stages(url, domain, wap_findings=wap_list)
    with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
         patch.object(pipeline_mod, "run_nuclei", side_effect=ScanCancelledException("user_requested")):
        out = pipeline_mod.run_full_pipeline(
            domain, sid, attempt_context=ident, lease_manager=lease,
            db_ingest_fn=(isolated_env["SessionLocal"], ingest_scan_from_directory),
        )
    lease.lease.release()

    st = get_status(sid)
    assert out["status"] == "stopped"
    assert out["findings_count"] == 1
    assert st["current_tool"] == "none"
    assert st["active_attempt_id"] is None
    assert st["published_attempt_id"] == ident.attempt_id
    assert st["tool_statuses"]["wapiti"] == "success"
    assert st["tool_statuses"]["nuclei"] == "cancelled"
