"""Task 04.5 — Targeted synthetic tests for timing integrity, per-attempt metrics, and stall diagnostics."""

from __future__ import annotations

import json
import os
import tempfile
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from tests.test_task04_3_planning_metrics import FakeClock, _build_harness, isolated_database


@pytest.fixture(autouse=True)
def _isolate_database():
    with isolated_database():
        yield

from core.runner import ScanCancelledException, execution_context_scope
from core.scan_lifecycle import ExecutionIdentity, LeaseHeartbeatManager, ScanStalledError
from core.sequential_execution_planner import (
    PLANNING_METRICS_FILENAME,
    SequentialExecutionPlan,
    SequentialExecutionPlanner,
    _PlanningMetrics,
    persist_execution_manifest,
    planning_attempt_metrics_filename,
    record_pipeline_stage_metrics,
)
from core.stage3_vulnerabilities import run_comprehensive_sequential_nuclei

_SECRET = "TASK045_SECRET_VALUE_998877"


class _FakeLease:
    def __init__(self, scan_id: str = "scan-045", attempt_id: str = "att_1_abc") -> None:
        self.scan_id = scan_id
        self.identity = ExecutionIdentity(
            scan_id=scan_id,
            task_id=f"task-{attempt_id}",
            attempt_id=attempt_id,
            fencing_token=1,
            owner="test-worker",
        )
        self.ttl_seconds = 30.0
        self.ownership_lost = False
        self.loss_reason = None
        self.renew_count = 0

    def renew(self) -> bool:
        self.renew_count += 1
        return not self.ownership_lost

    def has_ownership(self, strict: bool = False) -> bool:
        return not self.ownership_lost

    def release(self) -> bool:
        return True


def _load_sidecar(sdir: str) -> dict:
    with open(os.path.join(sdir, PLANNING_METRICS_FILENAME), encoding="utf-8") as fh:
        return json.load(fh)


def _load_attempt(sdir: str, attempt_id: str) -> dict:
    with open(os.path.join(sdir, planning_attempt_metrics_filename(attempt_id)), encoding="utf-8") as fh:
        return json.load(fh)


def _mk_plan(scan_id: str = "scan_045", metrics: dict | None = None) -> SequentialExecutionPlan:
    return SequentialExecutionPlan(
        scan_job_id=scan_id,
        repository_version_id="ver_1",
        upstream_templates_version="v1",
        upstream_templates_commit="c1",
        repository_status="active",
        repository_snapshot_hash="snap1",
        snapshot_verified=False,
        classification_policy_version="v1.2.0",
        nuclei_engine_version="v3.11.1",
        nuclei_image_digest="sha256:x",
        nuclei_docker_image="img",
        authorized_target_scope={"primary_target": "example.com"},
        planned_templates=[],
        compatible_targets_and_inputs={},
        planned_execution_groups=[],
        execution_requirements={},
        blocked_templates=[],
        coverage_statistics={},
        execution_permitted=False,
        staging_blocked=False,
        planning_metrics=metrics,
    ).finalize()


# ---------------------------------------------------------------------------
# 1 & 2. Complete Timing Measurements + Per-Attempt Persistence
# ---------------------------------------------------------------------------


def test_task045_complete_pipeline_phases_are_non_overlapping():
    clock = FakeClock(start=500.0)
    with tempfile.TemporaryDirectory() as snap_dir, tempfile.TemporaryDirectory() as sdir:
        planner, sel_svc, inventory, recs, version = _build_harness(snap_dir, clock)
        pre_phases = {
            "session_context_ms": 25.0,
            "target_prepare_and_cleanup_ms": 75.0,
            "db_owner_resolve_ms": 100.0,
            "invalid_nan_skipped": float("nan"),
        }
        with patch("core.sequential_execution_planner.TemplateSelectionService", return_value=sel_svc), \
             patch("core.sequential_execution_planner.SequentialAssetCollector.from_session_dir", side_effect=lambda **kw: (clock.advance(0.200), inventory)[1]):
            plan = planner.build_execution_plan(
                session_dir=sdir,
                scan_job_id="scan_045",
                verify_snapshot=False,
                metrics_clock=clock,
                attempt_id="att_1_full",
                pre_plan_phases_ms=pre_phases,
                pipeline_started_at=499.2,
            )

        m = plan.planning_metrics
        assert m["attempt_id"] == "att_1_full"
        assert "invalid_nan_skipped" not in m["phases_ms"]
        assert m["phases_ms"]["session_context_ms"] == 25.0
        assert m["phases_ms"]["db_owner_resolve_ms"] == 100.0
        # planning_total_ms spans only build_execution_plan (500.0 -> 1500.0 clock = 700 ms),
        # while total_ms spans the whole measured pipeline from 499.2 -> 500.7 = 1500 ms.
        assert m["planning_total_ms"] == pytest.approx(700.0)
        assert m["total_ms"] == pytest.approx(1500.0)
        assert m["measured_stages_total_ms"] == pytest.approx(sum(m["phases_ms"].values()))
        assert sum(m["phases_ms"].values()) <= m["total_ms"] + 0.01

        # Simulate post-plan manifest persist, execution setup, execution, and result processing.
        clock.advance(0.600)
        m["phases_ms"]["manifest_persist_ms"] = 50.0
        persist_execution_manifest(plan=plan, session_dir=sdir)
        record_pipeline_stage_metrics(
            session_dir=sdir,
            metrics_payload=m,
            additional_phases_ms={
                "execution_setup_ms": 30.0,
                "nuclei_execution_ms": 400.0,
                "result_processing_ms": 120.0,
            },
            status="completed",
            pipeline_started_at=499.2,
            clock=clock,
        )
        final = _load_sidecar(sdir)
        assert final["status"] == "completed"
        assert final["phases_ms"]["manifest_persist_ms"] == 50.0
        assert final["phases_ms"]["nuclei_execution_ms"] == 400.0
        assert final["phases_ms"]["result_processing_ms"] == 120.0
        # Pre-plan (1000ms) + planning (500ms) + post-plan (600ms) = 2100ms.
        assert final["total_ms"] == pytest.approx(2100.0)
        assert sum(final["phases_ms"].values()) <= final["total_ms"] + 0.01
        # Top-level schema compatibility with Task 04.3 readers.
        for key in ("schema_version", "clock", "status", "error_type", "total_ms", "phases_ms", "template_evaluation_nested_ms", "counters"):
            assert key in final


def test_task045_measured_total_not_inflated_by_overlapping_stages():
    clock = FakeClock(start=1000.0)
    m = _PlanningMetrics(clock)
    m._pipeline_t0 = 999.9
    m.add_phase("overlapping_stage_ms", 999.88)
    out = m.to_dict()
    assert out["total_ms"] == 100.0
    assert out["measured_stages_total_ms"] == 120.0
    assert out["total_ms_source"] == "measured"
    assert out["timing_diagnostics"] == {"stages_exceed_total": True, "stages_excess_ms": 20.0}

    with tempfile.TemporaryDirectory() as sdir:
        record_pipeline_stage_metrics(
            sdir,
            {"schema_version": "1.0", "total_ms": 50.0, "phases_ms": {}, "counters": {}},
            additional_phases_ms={"stage_a_ms": 70.0, "stage_b_ms": 50.0},
            status="completed",
            attempt_id="att_contradiction",
            pipeline_started_at=999.9,
            clock=clock,
        )
        saved = _load_attempt(sdir, "att_contradiction")
        assert saved["total_ms"] == 100.0
        assert saved["measured_stages_total_ms"] == 120.0
        assert saved["total_ms_source"] == "measured"
        assert saved["timing_diagnostics"] == {"stages_exceed_total": True, "stages_excess_ms": 20.0}

        broken_clock = MagicMock(side_effect=RuntimeError("clock_broken"))
        record_pipeline_stage_metrics(
            sdir,
            {"schema_version": "1.0", "total_ms": 100.0, "phases_ms": {"stage_a_ms": 120.0}, "counters": {}},
            additional_phases_ms={"stage_b_ms": 10.0},
            status="completed",
            attempt_id="att_estimated",
            clock=broken_clock,
        )
        estimated = _load_attempt(sdir, "att_estimated")
        assert estimated["total_ms"] == 130.0
        assert estimated["total_ms_source"] == "estimated"
        assert estimated["timing_diagnostics"] == {"stages_exceed_total": False, "stages_excess_ms": 0.0}


def test_task045_two_attempts_and_resume_preserve_independent_metrics():
    with tempfile.TemporaryDirectory() as sdir:
        for aid, plan_ms, exec_ms in (("att_1_aaa", 120.0, 240.0), ("att_2_bbb", 340.0, 680.0)):
            with execution_context_scope("scan_045", attempt_id=aid):
                plan = _mk_plan(metrics={
                    "schema_version": "1.0",
                    "clock": "perf_counter",
                    "status": "completed",
                    "error_type": None,
                    "attempt_id": aid,
                    "total_ms": plan_ms,
                    "phases_ms": {"catalog_query_ms": plan_ms},
                    "template_evaluation_nested_ms": {},
                    "counters": {},
                })
                persist_execution_manifest(plan=plan, session_dir=sdir)
                record_pipeline_stage_metrics(
                    sdir,
                    plan.planning_metrics,
                    additional_phases_ms={"nuclei_execution_ms": exec_ms},
                    status="completed",
                )

        a1 = _load_attempt(sdir, "att_1_aaa")
        a2 = _load_attempt(sdir, "att_2_bbb")
        assert a1["planning_total_ms"] == 120.0
        assert a1["total_ms"] == 360.0
        assert a1["phases_ms"]["nuclei_execution_ms"] == 240.0
        assert a2["planning_total_ms"] == 340.0
        assert a2["total_ms"] == 1020.0
        assert a2["phases_ms"]["nuclei_execution_ms"] == 680.0
        for attempt in (a1, a2):
            assert all(v <= attempt["total_ms"] for v in attempt["phases_ms"].values())
            assert sum(attempt["phases_ms"].values()) <= attempt["total_ms"]

        # Cancellation during attempt 3 must not erase attempts 1 or 2.
        record_pipeline_stage_metrics(
            sdir,
            {"schema_version": "1.0", "clock": "perf_counter", "status": "completed", "total_ms": 10.0, "phases_ms": {"catalog_query_ms": 10.0}, "counters": {}},
            additional_phases_ms={"nuclei_execution_ms": 50.0, "result_processing_ms": 5.0},
            status="cancelled",
            error_type="ScanCancelledException",
            attempt_id="att_3_ccc",
        )
        agg = _load_sidecar(sdir)
        assert set(agg["attempts"]) == {"att_1_aaa", "att_2_bbb", "att_3_ccc"}
        assert agg["attempts"]["att_1_aaa"]["phases_ms"]["nuclei_execution_ms"] == 240.0
        assert agg["attempts"]["att_2_bbb"]["phases_ms"]["nuclei_execution_ms"] == 680.0
        assert agg["status"] == "cancelled"
        assert agg["error_type"] == "ScanCancelledException"
        assert agg["total_ms"] == 65.0

        # Legacy sidecar without `attempts` is upgraded without losing its top-level shape or data.
        legacy_path = os.path.join(sdir, "legacy_check")
        os.makedirs(legacy_path)
        legacy_data = {"schema_version": "1.0", "clock": "perf_counter", "status": "failed", "error_type": "RuntimeError", "total_ms": 7.0, "phases_ms": {"catalog_query_ms": 7.0}, "template_evaluation_nested_ms": {}, "counters": {"eligible_loaded_count": 4}}
        with open(os.path.join(legacy_path, PLANNING_METRICS_FILENAME), "w", encoding="utf-8") as fh:
            json.dump(legacy_data, fh)
        record_pipeline_stage_metrics(legacy_path, {"schema_version": "1.0", "total_ms": 9.0, "phases_ms": {"catalog_query_ms": 9.0}}, status="completed", attempt_id="att_legacy")
        upgraded = json.load(open(os.path.join(legacy_path, PLANNING_METRICS_FILENAME), encoding="utf-8"))
        assert upgraded["attempt_id"] == "att_legacy"
        assert "attempts" in upgraded
        assert upgraded["attempts"]["__legacy__"] == legacy_data
        assert upgraded["attempts"]["att_legacy"]["total_ms"] == 9.0


def test_task045_run_comprehensive_sequential_nuclei_end_to_end_phases():
    from core.nuclei_execution_engine import ExecutionRunStatus

    with tempfile.TemporaryDirectory() as sdir:
        acct = SimpleNamespace(
            execution_evidence_complete=True,
            verified_executed_templates_count=1,
            planned_templates_count=1,
            eligible_templates_count=1,
            blocked_templates_count=0,
            submitted_pairs_count=1,
            submitted_templates_count=1,
            verified_errored_templates_count=0,
            unverified_execution_templates_count=0,
            matched_templates_count=0,
            detected_findings_count=0,
            evidence_notes=[],
        )
        run_res = SimpleNamespace(
            status=ExecutionRunStatus.COMPLETED,
            template_accounting=acct,
            findings=[],
            finding_parser_counts={},
            cancellation_reason=None,
            errors=[],
            repository_version_id="ver_1",
            nuclei_engine_version="v3.11.1",
            nuclei_image_digest="sha256:x",
            upstream_templates_version="v1",
            planned_pairs_count=1,
            egress_isolation_mode="lab",
            egress_isolation_enforced=True,
            egress_verification_detail="",
            artifact_classification="safe",
            unencrypted_raw_retention_supported=False,
            redacted_artifacts_dir=None,
            cleanup_completed=True,
            to_summary_dict=lambda: {"status": "completed"},
        )
        fake_plan = _mk_plan(
            scan_id="scan_e2e",
            metrics={"schema_version": "1.0", "clock": "perf_counter", "status": "completed", "error_type": None, "total_ms": 10.0, "phases_ms": {"catalog_query_ms": 0.0}, "template_evaluation_nested_ms": {}, "counters": {}},
        )
        fake_plan.planned_templates = [SimpleNamespace(template_id="t1")]
        fake_plan.planned_execution_groups = [SimpleNamespace(group_id="g1")]
        fake_plan.execution_permitted = True

        def _fake_build_plan(**kwargs):
            fake_plan.planning_metrics["phases_ms"].update(kwargs.get("pre_plan_phases_ms") or {})
            fake_plan.planning_metrics["total_ms"] = 50.0
            fake_plan.planning_metrics["attempt_id"] = kwargs.get("attempt_id")
            return fake_plan

        mock_engine = MagicMock()
        mock_engine.execute.return_value = run_res
        with patch("core.stage3_vulnerabilities.is_scan_cancelled", return_value=False), \
             patch("core.session.get_session_execution_context", return_value={"authorization_mode": "local_lab", "effective_host": "example.com"}), \
             patch("core.stage3_vulnerabilities.prepare_nuclei_targets", return_value=["https://example.com/"]), \
             patch("core.stage3_vulnerabilities.clean_nuclei_session_artifacts"), \
             patch("core.db_service.resolve_execution_owner_id", return_value="owner-1"), \
             patch("core.sequential_execution_planner.SequentialExecutionPlanner.build_execution_plan", side_effect=_fake_build_plan) as mock_build, \
             patch("core.sequential_execution_planner.persist_execution_manifest"), \
             patch("core.auth_vars_readiness.AuthVarsContext.for_sequential_scan", return_value=MagicMock()), \
             patch("core.nuclei_execution_engine.NucleiExecutionContract.from_sequential_plan", return_value=MagicMock()), \
             patch("core.stage3_vulnerabilities._build_comprehensive_nuclei_metadata", return_value={"status": "completed"}), \
             patch("core.stage3_vulnerabilities._write_comprehensive_nuclei_outputs"), \
             execution_context_scope("scan_e2e", attempt_id="att_e2e_1"):
            ok, findings = run_comprehensive_sequential_nuclei(
                session_dir=sdir,
                scan_id="scan_e2e",
                db=MagicMock(),
                execution_engine=mock_engine,
                batch_policy=MagicMock(),
                allow_loopback_for_tests=True,
            )
        assert ok is True and findings == []
        assert mock_build.call_args.kwargs["attempt_id"] == "att_e2e_1"
        assert "db_owner_resolve_ms" in mock_build.call_args.kwargs["pre_plan_phases_ms"]
        saved = _load_attempt(sdir, "att_e2e_1")
        for phase in ("session_context_ms", "target_prepare_and_cleanup_ms", "db_owner_resolve_ms", "catalog_query_ms", "manifest_persist_ms", "execution_setup_ms", "nuclei_execution_ms", "result_processing_ms"):
            assert phase in saved["phases_ms"], phase
        assert saved["status"] == "completed"
        assert sum(saved["phases_ms"].values()) <= saved["total_ms"] + 0.01


def test_task045_secret_hygiene_and_manifest_hash_exclusion():
    clock = FakeClock()
    with tempfile.TemporaryDirectory() as snap_dir, tempfile.TemporaryDirectory() as sdir:
        planner, sel_svc, inventory, recs, version = _build_harness(snap_dir, clock)
        secret_url = f"https://user:{_SECRET}@app.example.com/"
        inventory.web_origins = [secret_url]
        with patch("core.sequential_execution_planner.TemplateSelectionService", return_value=sel_svc), \
             patch("core.sequential_execution_planner.SequentialAssetCollector.from_session_dir", return_value=inventory), \
             patch("core.sequential_execution_planner.evaluate_template_auth_and_vars", side_effect=RuntimeError(f"boom {_SECRET}")), \
             execution_context_scope("scan_045", attempt_id="att_1_../../escape"):
            with pytest.raises(RuntimeError):
                planner.build_execution_plan(
                    session_dir=sdir,
                    scan_job_id="scan_045",
                    metrics_clock=clock,
                )
            agg = _load_sidecar(sdir)
            raw = json.dumps(agg)
            assert _SECRET not in raw
            assert agg["status"] == "failed"
            assert agg["error_type"] == "RuntimeError"
            for fname in os.listdir(sdir):
                assert "/" not in fname and "\\" not in fname
            files = set(os.listdir(sdir))
            assert planning_attempt_metrics_filename("att_1_../../escape") in files

        plan = _mk_plan(metrics={"schema_version": "1.0", "total_ms": 1.0, "phases_ms": {}, "counters": {}})
        h1 = plan.manifest_hash
        plan.planning_metrics = {"total_ms": 999999.0, "phases_ms": {"catalog_query_ms": 500.0}}
        assert plan.manifest_hash == h1


# ---------------------------------------------------------------------------
# 3. Stall Diagnostic Accuracy
# ---------------------------------------------------------------------------


def test_task045_stall_first_detection_preserved_across_liveness_and_reevaluation():
    clock = FakeClock(start=1000.0)
    lease = _FakeLease()
    with patch("core.scan_lifecycle.time.monotonic", side_effect=clock), \
         patch("core.scan_lifecycle._utc_now_iso", side_effect=lambda: f"wall-{clock.t:.1f}"):
        hb = LeaseHeartbeatManager(
            lease=lease,
            stall_timeout_seconds=30.0,
            no_progress_timeout_seconds=5.0,
            silent_process_grace_seconds=60.0,
            check_cancelled_fn=lambda _: False,
        )
        hb._last_progress_mono = clock.t
        hb._last_liveness_mono = clock.t
        hb._last_progress_wall = "wall-1000.0"
        hb._last_liveness_wall = "wall-1000.0"
        clock.advance(5.2)
        hb.record_error_noise()
        clock.advance(0.2)

        # First detection: no_progress_repeated_errors at 5.4s > 5.0s.
        with pytest.raises(ScanStalledError) as exc1:
            hb.assert_healthy()
        assert "no_progress_repeated_errors" in str(exc1.value)
        assert "(5.4s > 5.0s)" in str(exc1.value)
        assert exc1.value.elapsed_seconds == pytest.approx(5.4)
        assert exc1.value.limit_seconds == 5.0
        first_wall = hb.get_snapshot()["stall_detected_at"]
        assert first_wall == "wall-1005.4"

        # Later liveness pulse resets no_live_s, and more time passes before assert_healthy re-check.
        clock.advance(4.0)
        hb.record_liveness(state="running_silent")
        clock.advance(1.0)
        with pytest.raises(ScanStalledError) as exc2:
            hb.assert_healthy()
        # Original measurement must be preserved, not 11.4s > 30.0s or 6.0s > 5.0s.
        assert "no_progress_repeated_errors" in str(exc2.value)
        assert "(5.4s > 5.0s)" in str(exc2.value)
        snap = hb.get_snapshot()
        assert snap["stall_reason"] == "no_progress_repeated_errors"
        assert snap["stall_elapsed_seconds"] == pytest.approx(5.4)
        assert snap["stall_limit_seconds"] == 5.0
        assert snap["stall_detected_at"] == first_wall
        assert snap["primary_abort_kind"] == "stalled"
        assert snap["primary_abort_reason"] == "no_progress_repeated_errors"
        # Liveness is newer than meaningful progress; both timestamps remain distinct.
        assert snap["last_progress_at"] == "wall-1000.0"
        assert snap["last_liveness_at"] == "wall-1009.4"
        assert snap["stall_progress_age_at_detection"] == pytest.approx(5.4)
        assert snap["stall_liveness_age_at_detection"] == pytest.approx(0.2)

        # Now error noise stops and liveness also expires: secondary condition recorded without overwriting primary.
        hb._error_spam_detected = False
        clock.advance(31.0)
        with pytest.raises(ScanStalledError) as exc3:
            hb.assert_healthy()
        assert "(5.4s > 5.0s)" in str(exc3.value)
        snap3 = hb.get_snapshot()
        assert snap3["stall_reason"] == "no_progress_repeated_errors"
        assert [r["reason"] for r in snap3["secondary_stall_reasons"]] == ["stalled"]
        assert snap3["secondary_stall_reasons"][0]["elapsed_seconds"] >= 30.0
        assert exc3.value.secondary_reasons[0]["reason"] == "stalled"


def test_task045_background_loop_records_original_stall_measurement():
    clock = FakeClock(start=2000.0)
    lease = _FakeLease(scan_id="scan-loop")
    hb = LeaseHeartbeatManager(
        lease=lease,
        renew_interval=0.1,
        stall_timeout_seconds=10.0,
        silent_process_grace_seconds=25.0,
        graceful_shutdown_seconds=5.0,
        check_cancelled_fn=lambda _: False,
    )
    waits = iter([False, True])

    def _fake_wait(timeout):
        clock.advance(11.0)
        return next(waits)

    with patch("core.scan_lifecycle.time.monotonic", side_effect=clock), \
         patch("core.scan_lifecycle._utc_now_iso", return_value="wall-loop"):
        hb._last_progress_mono = clock.t
        hb._last_liveness_mono = clock.t
        with patch.object(hb._stop_event, "wait", side_effect=_fake_wait):
            hb._loop()
        assert hb.get_abort_state() == ("stalled", "stalled")
        clock.advance(20.0)
        with pytest.raises(ScanStalledError) as exc:
            hb.assert_healthy()
        assert "(11.0s > 10.0s)" in str(exc.value)
        assert hb.get_snapshot()["stall_elapsed_seconds"] == pytest.approx(11.0)
        assert hb.get_snapshot()["stall_limit_seconds"] == 10.0


def test_task045_silent_grace_manual_flag_uses_matching_limit():
    clock = FakeClock(start=50.0)
    hb = LeaseHeartbeatManager(
        lease=_FakeLease(),
        stall_timeout_seconds=10.0,
        silent_process_grace_seconds=120.0,
        check_cancelled_fn=lambda _: False,
    )
    with patch("core.scan_lifecycle.time.monotonic", side_effect=clock):
        hb._last_progress_mono = clock.t
        hb._last_liveness_mono = clock.t
        for _ in range(24):
            clock.advance(5.0)
            hb.record_liveness(state="running_silent")
        clock.advance(5.0)
        with pytest.raises(ScanStalledError) as exc:
            hb.assert_healthy()
        assert "silent_grace_exceeded" in str(exc.value)
        assert "(125.0s > 120.0s)" in str(exc.value)


def test_task045_metrics_write_failure_never_alters_pipeline_outcome():
    with tempfile.TemporaryDirectory() as sdir:
        plan = _mk_plan(metrics={"schema_version": "1.0", "total_ms": 1.0, "phases_ms": {}, "counters": {}})
        expected_hash = plan.manifest_hash
        with patch("core.sequential_execution_planner.atomic_write_json", side_effect=OSError("disk_full")):
            out = persist_execution_manifest(plan=plan, session_dir=sdir)
            record_pipeline_stage_metrics(sdir, plan.planning_metrics, status="completed", attempt_id="att_x")
        assert out["manifest_hash"] == expected_hash
        assert not os.path.exists(os.path.join(sdir, PLANNING_METRICS_FILENAME))


def _run_pipeline_with_clock(sdir: str, clock: FakeClock, outcome: str):
    from core.nuclei_execution_engine import ExecutionRunStatus

    acct = SimpleNamespace(
        execution_evidence_complete=True,
        verified_executed_templates_count=1,
        planned_templates_count=1,
        eligible_templates_count=1,
        blocked_templates_count=0,
        submitted_pairs_count=1,
        submitted_templates_count=1,
        verified_errored_templates_count=0,
        unverified_execution_templates_count=0,
        matched_templates_count=0,
        detected_findings_count=0,
        evidence_notes=[],
    )
    status = ExecutionRunStatus.CANCELLED if outcome == "cancelled" else ExecutionRunStatus.COMPLETED
    run_res = SimpleNamespace(
        status=status,
        template_accounting=acct,
        findings=[],
        finding_parser_counts={},
        cancellation_reason="user_requested" if outcome == "cancelled" else None,
        errors=[],
        repository_version_id="ver_1",
        nuclei_engine_version="v3.11.1",
        nuclei_image_digest="sha256:x",
        upstream_templates_version="v1",
        planned_pairs_count=1,
        egress_isolation_mode="lab",
        egress_isolation_enforced=True,
        egress_verification_detail="",
        artifact_classification="safe",
        unencrypted_raw_retention_supported=False,
        redacted_artifacts_dir=None,
        cleanup_completed=True,
        to_summary_dict=lambda: {"status": status.value},
    )
    fake_plan = _mk_plan(
        scan_id="scan_timing",
        metrics={"schema_version": "1.0", "clock": "perf_counter", "status": "completed", "error_type": None, "total_ms": 10.0, "phases_ms": {"catalog_query_ms": 10.0}, "template_evaluation_nested_ms": {}, "counters": {}},
    )
    fake_plan.planned_templates = [SimpleNamespace(template_id="t1")]
    fake_plan.planned_execution_groups = [SimpleNamespace(group_id="g1")]
    fake_plan.execution_permitted = True

    def _fake_build_plan(**kwargs):
        fake_plan.planning_metrics["phases_ms"] = {**kwargs.get("pre_plan_phases_ms", {}), "catalog_query_ms": 10.0}
        fake_plan.planning_metrics["total_ms"] = 10.0
        fake_plan.planning_metrics["attempt_id"] = kwargs.get("attempt_id")
        return fake_plan

    stall_exc = ScanStalledError("synthetic stall", stall_reason="stalled", elapsed_seconds=400.0, limit_seconds=30.0)

    def _execute(*a, **kw):
        clock.advance(0.400)
        if outcome == "timed_out":
            raise stall_exc
        return run_res

    def _write_outputs(*a, **kw):
        clock.advance(0.120)

    mock_engine = MagicMock()
    mock_engine.execute.side_effect = _execute
    with patch("core.stage3_vulnerabilities._safe_perf_counter", side_effect=clock), \
         patch("core.stage3_vulnerabilities._safe_monotonic", side_effect=clock), \
         patch("core.stage3_vulnerabilities.update_status"), \
         patch("core.stage3_vulnerabilities.is_scan_cancelled", return_value=False), \
         patch("core.session.get_session_execution_context", return_value={"authorization_mode": "local_lab", "effective_host": "example.com"}), \
         patch("core.stage3_vulnerabilities.prepare_nuclei_targets", return_value=["https://example.com/"]), \
         patch("core.stage3_vulnerabilities.clean_nuclei_session_artifacts"), \
         patch("core.db_service.resolve_execution_owner_id", return_value="owner-1"), \
         patch("core.sequential_execution_planner.SequentialExecutionPlanner.build_execution_plan", side_effect=_fake_build_plan), \
         patch("core.sequential_execution_planner.persist_execution_manifest"), \
         patch("core.auth_vars_readiness.AuthVarsContext.for_sequential_scan", return_value=MagicMock()), \
         patch("core.nuclei_execution_engine.NucleiExecutionContract.from_sequential_plan", return_value=MagicMock()), \
         patch("core.stage3_vulnerabilities._normalize_nuclei_findings_bounded", return_value=[]), \
         patch("core.stage3_vulnerabilities._build_comprehensive_nuclei_metadata", return_value={"status": status.value}), \
         patch("core.stage3_vulnerabilities._write_comprehensive_nuclei_outputs", side_effect=_write_outputs), \
         execution_context_scope("scan_timing", attempt_id=f"att_{outcome}"):
        try:
            result = run_comprehensive_sequential_nuclei(
                session_dir=sdir,
                scan_id="scan_timing",
                db=MagicMock(),
                execution_engine=mock_engine,
                batch_policy=MagicMock(),
                allow_loopback_for_tests=True,
            )
        except (ScanStalledError, ScanCancelledException) as exc:
            return exc, stall_exc
        return result, stall_exc


@pytest.mark.parametrize("outcome", ["completed", "cancelled", "timed_out"])
def test_task045_execution_and_result_processing_do_not_overlap(outcome):
    clock = FakeClock(start=1000.0)
    with tempfile.TemporaryDirectory() as sdir:
        ret = _run_pipeline_with_clock(sdir, clock, outcome)
        if outcome == "completed":
            (ok, findings), _ = ret
            assert ok is True and findings == []
            expected_status = "completed"
        elif outcome == "cancelled":
            exc, _ = ret
            assert isinstance(exc, ScanCancelledException)
            expected_status = "cancelled"
        else:
            exc, original_stall = ret
            assert exc is original_stall
            expected_status = "timed_out"

        saved = _load_attempt(sdir, f"att_{outcome}")
        assert saved["status"] == expected_status
        assert saved["phases_ms"]["nuclei_execution_ms"] == pytest.approx(400.0)
        assert saved["phases_ms"]["result_processing_ms"] == pytest.approx(120.0)
        assert all(v <= saved["total_ms"] for v in saved["phases_ms"].values())
        assert sum(saved["phases_ms"].values()) <= saved["total_ms"] + 0.01


def test_task045_missing_attempt_id_preserves_attempt_history():
    with tempfile.TemporaryDirectory() as sdir:
        for aid in ("att_1_hist", "att_2_hist"):
            record_pipeline_stage_metrics(
                sdir,
                {"schema_version": "1.0", "total_ms": 20.0, "phases_ms": {"catalog_query_ms": 20.0}, "counters": {}},
                status="completed",
                attempt_id=aid,
            )
        plan = _mk_plan(metrics={"schema_version": "1.0", "total_ms": 5.0, "phases_ms": {"catalog_query_ms": 5.0}, "counters": {}})
        plan.planning_metrics["attempt_id"] = None
        with patch("core.sequential_execution_planner._resolve_metrics_attempt_id", return_value=None):
            persist_execution_manifest(plan=plan, session_dir=sdir)
        agg = _load_sidecar(sdir)
        assert set(agg["attempts"]) == {"att_1_hist", "att_2_hist"}
        assert agg["attempts"]["att_1_hist"]["total_ms"] == 20.0
        assert agg["attempts"]["att_2_hist"]["total_ms"] == 20.0


def test_task045_broken_clock_isolated_in_stage_metrics_and_pipeline():
    with tempfile.TemporaryDirectory() as sdir:
        payload = {"schema_version": "1.0", "total_ms": 30.0, "phases_ms": {"catalog_query_ms": 30.0}, "counters": {}}
        record_pipeline_stage_metrics(
            sdir,
            payload,
            additional_phases_ms={"nuclei_execution_ms": 50.0},
            status="completed",
            attempt_id="att_broken_clk",
            clock=MagicMock(side_effect=RuntimeError("clock_broken")),
        )
        saved = _load_attempt(sdir, "att_broken_clk")
        assert saved["status"] == "completed"
        assert saved["phases_ms"]["nuclei_execution_ms"] == 50.0
        assert saved["total_ms"] == 80.0

    clock = FakeClock(start=3000.0)
    with tempfile.TemporaryDirectory() as sdir:
        with patch("core.stage3_vulnerabilities.time.perf_counter", side_effect=RuntimeError("perf_broken")):
            ok, findings = _run_pipeline_with_clock(sdir, clock, "completed")[0]
            assert ok is True and findings == []
            assert _load_attempt(sdir, "att_completed")["status"] == "completed"

    with tempfile.TemporaryDirectory() as sdir:
        with patch("core.stage3_vulnerabilities.time.perf_counter", side_effect=RuntimeError("perf_broken")):
            exc, original_stall = _run_pipeline_with_clock(sdir, clock, "timed_out")
            assert exc is original_stall


def test_task045_broken_wall_clock_does_not_mask_stall_error():
    clock = FakeClock(start=100.0)
    hb = LeaseHeartbeatManager(
        lease=_FakeLease(),
        stall_timeout_seconds=10.0,
        check_cancelled_fn=lambda _: False,
    )
    with patch("core.scan_lifecycle.time.monotonic", side_effect=clock), \
         patch("core.scan_lifecycle._utc_now_iso", side_effect=RuntimeError("wall_broken")):
        hb._last_progress_mono = clock.t
        hb._last_liveness_mono = clock.t
        clock.advance(11.0)
        with pytest.raises(ScanStalledError) as exc:
            hb.assert_healthy()
        assert "(11.0s > 10.0s)" in str(exc.value)
        assert hb.get_snapshot()["stall_detected_at"] is None
