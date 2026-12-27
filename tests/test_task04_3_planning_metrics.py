"""Task 04.3 — Targeted unit tests for sequential planning performance metrics."""

from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
from types import SimpleNamespace
from typing import Iterator
from unittest.mock import MagicMock, patch

import pytest
import sqlalchemy
from sqlalchemy import create_engine as _real_create_engine
from sqlalchemy.orm import sessionmaker


def _ensure_database_loaded_without_postgres() -> None:
    if "database" in sys.modules:
        return
    with patch.dict(os.environ, {"DATABASE_URL": "postgresql://isolated:isolated@127.0.0.1:5432/isolated"}), \
         patch.object(sqlalchemy, "create_engine", side_effect=lambda *a, **kw: _real_create_engine("sqlite:///:memory:")):
        import database  # noqa: F401


_ensure_database_loaded_without_postgres()


@contextlib.contextmanager
def isolated_database() -> Iterator[sqlalchemy.engine.Engine]:
    """Temporarily bind database.py and its consumers to in-memory SQLite, restoring state on exit."""
    import database as _db

    original_engine = _db.engine
    original_session_local = _db.SessionLocal
    original_database_url = _db.DATABASE_URL
    sqlite_engine = _real_create_engine("sqlite:///:memory:")
    sqlite_session_local = sessionmaker(autocommit=False, autoflush=False, bind=sqlite_engine)
    try:
        _db.engine = sqlite_engine
        _db.SessionLocal = sqlite_session_local
        _db.DATABASE_URL = "sqlite:///:memory:"
        for mod in list(sys.modules.values()):
            if mod is None or mod is _db:
                continue
            for attr, original, replacement in (
                ("engine", original_engine, sqlite_engine),
                ("SessionLocal", original_session_local, sqlite_session_local),
            ):
                if getattr(mod, attr, None) is original:
                    setattr(mod, attr, replacement)
        yield sqlite_engine
    finally:
        _db.engine = original_engine
        _db.SessionLocal = original_session_local
        _db.DATABASE_URL = original_database_url
        for mod in list(sys.modules.values()):
            if mod is None or mod is _db:
                continue
            for attr, original, temporary in (
                ("engine", original_engine, sqlite_engine),
                ("SessionLocal", original_session_local, sqlite_session_local),
            ):
                if getattr(mod, attr, None) is temporary:
                    setattr(mod, attr, original)
        sqlite_engine.dispose()


@pytest.fixture(autouse=True)
def _isolate_database():
    with isolated_database():
        yield

from core.dast_readiness import DastInputContext, DastInputRecord
from core.sequential_execution_planner import (
    PLANNING_METRICS_FILENAME,
    PlanIntegrityError,
    SequentialAssetInventory,
    SequentialExecutionPlan,
    SequentialExecutionPlanner,
    _PlanningMetrics,
    persist_execution_manifest,
)
from core.template_selection_service import TemplateRecord, VersionInfo

_SECRET = "SYNTHETIC_SUPER_SECRET_TOKEN_12345"


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += float(seconds)


def _make_record(tid: str, rel: str, protos=("http",), tags=("tech",), dast: bool = False) -> TemplateRecord:
    return TemplateRecord(
        id=f"id-{tid}",
        template_id=tid,
        name=tid,
        description="synthetic",
        severity="info",
        tags=list(tags),
        protocols=list(protos),
        cve_ids=[],
        cwe_ids=[],
        relative_path=rel,
        content_hash=f"hash-{tid}",
        security_status="eligible",
        sequential_eligible=True,
        independent_eligible=True,
        author="synthetic",
        cvss_score=None,
        cvss_vector=None,
        references=[],
        remediation=None,
        eligibility_reasons=[],
        requires_headless=("headless" in protos),
        requires_interactsh=False,
        requires_authentication=False,
        requires_variables=[],
        official_exclusion_matches=[],
        policy_version="v1.2.0",
        engine_validation_status="validated",
    )


def _write_yaml(snap_dir: str, rel: str, text: str) -> None:
    full = os.path.join(snap_dir, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(text)


def _build_harness(snap_dir: str, clock: FakeClock):
    os.makedirs(os.path.join(snap_dir, "http"), exist_ok=True)
    _write_yaml(snap_dir, "http/t1.yaml", "id: t1\ninfo:\n  name: T1\n  severity: info\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/']\n")
    _write_yaml(snap_dir, "dast/t2.yaml", "id: t2\ninfo:\n  name: T2\n  severity: info\n  fuzzing:\n    - part: query\n      type: POST\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/?q=1']\n")
    _write_yaml(snap_dir, "http/t3.yaml", "id: t3\ninfo:\n  name: T3\n  severity: info\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/']\n")

    recs = [
        _make_record("t1", "http/t1.yaml"),
        _make_record("t2", "dast/t2.yaml", tags=("dast", "fuzz")),
        _make_record("t3", "http/t3.yaml"),
    ]
    version = VersionInfo(
        version_id="ver_synth_1",
        upstream_version="v10.5.1",
        upstream_commit="abc1234",
        snapshot_hash="snap_synth",
        status="active",
        policy_version="v1.2.0",
        repository_path=snap_dir,
        is_usable_for_scan=True,
    )
    sel_svc = MagicMock()
    sel_svc.get_version_info.return_value = version
    sel_svc.get_sequential_set.side_effect = lambda **kw: (clock.advance(0.400), recs)[1]

    dast_rec = DastInputRecord(
        url="https://app.example.com/search?q=1",
        method="GET",
        scheme="https",
        host="app.example.com",
        port=443,
        path="/search",
        has_non_root_path=True,
        query_params={"q": ["1"]},
        has_query_params=True,
        headers={},
        has_custom_headers=False,
        body="",
        has_body=False,
        cookies={},
        has_cookies=False,
        source="httpx",
    )
    inventory = SequentialAssetInventory(
        primary_target="app.example.com",
        target_type="domain",
        authorized_scopes=["app.example.com"],
        web_origins=["https://app.example.com"],
        dast_context=DastInputContext(records=[dast_rec], input_source_mode="sequential_discovery"),
    )

    hl_svc = MagicMock()
    hl_svc.check_readiness.side_effect = lambda **kw: (clock.advance(0.100), SimpleNamespace(ready=True, blocking_reasons=[]))[1]

    db = MagicMock()
    db.execute.return_value.fetchone.return_value = ("ver_synth_1",)
    planner = SequentialExecutionPlanner(
        db=db,
        headless_readiness_service=hl_svc,
        dast_readiness_service=None,
        auth_vars_readiness_service=None,
    )
    planner._query_catalog_version_stats = MagicMock(return_value={
        "total_catalog_indexed_count": 10,
        "total_sequential_eligible_count": 3,
        "engine_validation_counts": {"validated": 3},
    })
    return planner, sel_svc, inventory, recs, version


def test_ac01_ac04_timing_accuracy_and_non_overlap():
    clock = FakeClock()
    with tempfile.TemporaryDirectory() as snap_dir, tempfile.TemporaryDirectory() as sdir:
        planner, sel_svc, inventory, recs, version = _build_harness(snap_dir, clock)
        with patch("core.sequential_execution_planner.TemplateSelectionService", return_value=sel_svc), \
             patch("core.sequential_execution_planner.verify_snapshot_integrity", side_effect=lambda *a, **kw: (clock.advance(0.050), (True, {"file_count": 3}))[1]), \
             patch("core.sequential_execution_planner.SequentialAssetCollector.from_session_dir", side_effect=lambda **kw: (clock.advance(0.200), inventory)[1]):
            plan = planner.build_execution_plan(
                session_dir=sdir,
                scan_job_id="scan_metrics_1",
                verify_snapshot=True,
                metrics_clock=clock,
            )

        m = plan.planning_metrics
        assert m is not None and m["status"] == "completed"
        ph = m["phases_ms"]
        nested = m["template_evaluation_nested_ms"]
        assert ph["version_resolve_ms"] == 0.0
        assert ph["snapshot_verify_ms"] == 50.0
        assert ph["catalog_query_ms"] == 400.0
        assert ph["asset_inventory_ms"] == 200.0
        assert ph["headless_readiness_ms"] == 100.0
        assert ph["template_evaluation_ms"] >= 0.0
        assert sum(nested.values()) <= ph["template_evaluation_ms"] + 0.01
        assert sum(ph.values()) <= m["total_ms"] + 0.01
        assert all(v >= 0.0 for v in list(ph.values()) + list(nested.values()))
        assert m["counters"]["eligible_loaded_count"] == 3
        assert m["counters"]["planned_templates_count"] == 2
        assert m["counters"]["blocked_templates_count"] == 1
        assert m["counters"]["auth_inspect_calls"] == 3
        # Cache counters measure net in-memory cache ENTRY GROWTH during evaluation,
        # not YAML file-read operation counts (file reads are not directly observed).
        assert m["counters"]["auth_yaml_cache_entries_added"] == 3
        assert m["counters"]["protocol_yaml_cache_entries_added"] == 0
        assert m["counters"]["dast_inspect_calls"] == 1
        assert m["counters"]["snapshot_files_verified"] == 3

        out = persist_execution_manifest(plan=plan, session_dir=sdir)
        assert out["manifest_hash"] == plan.manifest_hash
        sidecar = json.load(open(os.path.join(sdir, PLANNING_METRICS_FILENAME), encoding="utf-8"))
        assert sidecar["total_ms"] == m["total_ms"]
        manifest_on_disk = json.load(open(os.path.join(sdir, "nuclei_execution_manifest.json"), encoding="utf-8"))
        assert "planning_metrics" not in manifest_on_disk


def test_ac00_module_import_database_isolation():
    import database
    import core.sequential_execution_planner as planner_mod

    assert database.engine.url.get_backend_name() == "sqlite"
    assert database.engine.url.database == ":memory:"
    assert database.SessionLocal.kw["bind"] is database.engine
    assert planner_mod.SessionLocal is database.SessionLocal

    sentinel_engine = object()
    sentinel_sessions = object()
    with patch.object(database, "engine", sentinel_engine), \
         patch.object(database, "SessionLocal", sentinel_sessions), \
         patch.object(planner_mod, "SessionLocal", sentinel_sessions):
        with isolated_database() as scoped_engine:
            assert database.engine is scoped_engine
            assert scoped_engine.url.get_backend_name() == "sqlite"
            assert scoped_engine.url.database == ":memory:"
            assert database.SessionLocal is planner_mod.SessionLocal
        assert database.engine is sentinel_engine
        assert database.SessionLocal is sentinel_sessions
        assert planner_mod.SessionLocal is sentinel_sessions


def test_ac01_negative_clock_skew_clamped():
    vals = iter([10.0, 9.0, 8.0, 7.0])
    m = _PlanningMetrics(clock=lambda: next(vals))
    m.add_phase("phase_a", 9.0)
    m.add_nested("nested_a", 8.0)
    out = m.to_dict()
    assert out["total_ms"] == 0.0
    assert out["phases_ms"]["phase_a"] == 0.0
    assert out["template_evaluation_nested_ms"]["nested_a"] == 0.0


def test_ac05_hash_invariance_and_legacy_manifest_compatibility():
    base = SequentialExecutionPlan(
        scan_job_id="scan_hash_test",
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
        compatible_targets_and_inputs={"dast_input_summary": {"sources_summary": {"httpx": 1}}},
        planned_execution_groups=[],
        execution_requirements={},
        blocked_templates=[],
        coverage_statistics={},
        execution_permitted=False,
        staging_blocked=False,
    ).finalize()
    h1 = base.manifest_hash
    base.planning_metrics = {"total_ms": 999999.0, "phases_ms": {"catalog_query_ms": 500.0}}
    assert base.manifest_hash == h1
    assert base.to_manifest_dict()["manifest_hash"] == h1

    with tempfile.TemporaryDirectory() as sdir:
        p = os.path.join(sdir, "legacy_manifest.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(base.to_manifest_dict(), fh)
        loaded = SequentialExecutionPlan.load_manifest(p)
        assert loaded.manifest_hash == h1
        assert loaded.planning_metrics is None


def test_ac06_ac07_exception_metrics_and_secret_hygiene():
    clock = FakeClock()
    with tempfile.TemporaryDirectory() as snap_dir, tempfile.TemporaryDirectory() as sdir:
        planner, sel_svc, inventory, recs, version = _build_harness(snap_dir, clock)
        secret_url = f"https://user:{_SECRET}@app.example.com/"
        inventory.web_origins = [secret_url]
        with patch("core.sequential_execution_planner.TemplateSelectionService", return_value=sel_svc), \
             patch("core.sequential_execution_planner.SequentialAssetCollector.from_session_dir", return_value=inventory), \
             patch("core.sequential_execution_planner.evaluate_template_auth_and_vars", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError, match="boom"):
                planner.build_execution_plan(
                    session_dir=sdir,
                    scan_job_id="scan_metrics_fail",
                    metrics_clock=clock,
                )
        sidecar_path = os.path.join(sdir, PLANNING_METRICS_FILENAME)
        raw_text = open(sidecar_path, encoding="utf-8").read()
        data = json.loads(raw_text)
        assert data["status"] == "failed"
        assert data["error_type"] == "RuntimeError"
        assert data["counters"]["eligible_loaded_count"] == 3
        assert _SECRET not in raw_text


def test_ac07_broken_clock_and_sidecar_failure_do_not_change_outcome():
    def _broken_clock():
        raise RuntimeError("clock_broken")

    m = _PlanningMetrics(clock=_broken_clock)
    m.add_phase("x", 0.0)
    assert m.to_dict()["total_ms"] == 0.0

    plan = SequentialExecutionPlan(
        scan_job_id="s", repository_version_id="v", upstream_templates_version="v",
        upstream_templates_commit="c", repository_status="active", repository_snapshot_hash="h",
        snapshot_verified=False, classification_policy_version="v1.2.0", nuclei_engine_version="v",
        nuclei_image_digest="d", nuclei_docker_image="i", authorized_target_scope={},
        planned_templates=[], compatible_targets_and_inputs={}, planned_execution_groups=[],
        execution_requirements={}, blocked_templates=[], coverage_statistics={},
        execution_permitted=False, staging_blocked=False,
        planning_metrics={"total_ms": 1.0},
    ).finalize()
    expected_hash = plan.manifest_hash
    with tempfile.TemporaryDirectory() as sdir:
        with patch("core.sequential_execution_planner.atomic_write_json", side_effect=OSError("disk_full")) as mock_write:
            out = persist_execution_manifest(plan=plan, session_dir=sdir)
        # The mocked sidecar writer was actually invoked and its failure isolated.
        assert mock_write.called
        assert out["manifest_hash"] == expected_hash
        assert plan.manifest_hash == expected_hash
        # The metrics sidecar was NOT persisted (write failed), without touching outcome.
        assert not os.path.exists(os.path.join(sdir, PLANNING_METRICS_FILENAME))
        # The original manifest was persisted intact with a matching hash.
        manifest_path = os.path.join(sdir, "nuclei_execution_manifest.json")
        assert os.path.isfile(manifest_path)
        loaded = json.load(open(manifest_path, encoding="utf-8"))
        assert loaded["manifest_hash"] == expected_hash
    # TemporaryDirectory cleans itself up automatically.
    assert not os.path.exists(sdir)


class FlakyClock:
    """Scripted clock: list items are returned in order; Exception instances are raised."""

    def __init__(self, script) -> None:
        self._script = list(script)

    def __call__(self) -> float:
        item = self._script.pop(0)
        if isinstance(item, Exception):
            raise item
        return float(item)


def test_ac02_early_exit_records_redact_timing_once():
    """Blocked templates hit an early `continue`; their redact interval must still be
    measured exactly once (non-zero synthetic clock proves the measurement is real)."""
    clock = FakeClock()
    with tempfile.TemporaryDirectory() as snap_dir, tempfile.TemporaryDirectory() as sdir:
        planner, sel_svc, inventory, recs, version = _build_harness(snap_dir, clock)
        blocked_rec = _make_record("tbad", "http/tbad.yaml")
        blocked_rec.engine_validation_status = "failed"
        _write_yaml(snap_dir, "http/tbad.yaml", "id: tbad\ninfo:\n  name: TBAD\n  severity: info\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/']\n")
        sel_svc.get_sequential_set.side_effect = lambda **kw: (clock.advance(0.400), [blocked_rec])[1]
        redactor = MagicMock()
        redactor.redact_text.side_effect = lambda txt: (clock.advance(0.030), txt)[1]
        with patch("core.sequential_execution_planner.TemplateSelectionService", return_value=sel_svc), \
             patch("core.sequential_execution_planner.SequentialAssetCollector.from_session_dir", return_value=inventory), \
             patch("core.sequential_execution_planner.AuthVarsContext") as auth_ctx_cls:
            auth_ctx_cls.for_sequential_scan.return_value = redactor
            plan = planner.build_execution_plan(
                session_dir=sdir,
                scan_job_id="scan_metrics_early_exit",
                metrics_clock=clock,
            )
    m = plan.planning_metrics
    assert m is not None and m["status"] == "completed"
    assert m["counters"]["blocked_templates_count"] == 1
    assert m["counters"]["planned_templates_count"] == 0
    # Exactly one redact pass of 30 ms was recorded — not zero, and not doubled.
    assert m["template_evaluation_nested_ms"]["reason_redact_and_bucket_ms"] == 30.0
    assert m["phases_ms"]["template_evaluation_ms"] >= 30.0


def test_ac08_end_reading_failure_skips_measurement():
    """Clock fails only at the end-read of an interval: the interval must not be recorded."""
    m = _PlanningMetrics(clock=FlakyClock([5.0, RuntimeError("end_failed")]))
    m.add_phase("phase_a", 5.0)
    m.add_nested("nested_a", 5.0)
    out = m.to_dict()
    assert out["phases_ms"] == {}
    assert out["template_evaluation_nested_ms"] == {}
    assert out["total_ms"] == 0.0


def test_ac08_start_reading_failure_skips_measurement():
    """A start stamp produced while the clock was glitching (NaN) must not yield a duration."""
    m = _PlanningMetrics(clock=FlakyClock([RuntimeError("start_failed"), 7.0]))
    m.add_phase("phase_a", float("nan"))
    out = m.to_dict()
    assert "phase_a" not in out["phases_ms"]
    assert out["total_ms"] == 0.0


def test_ac08_intermittent_clock_failure_recovers_cleanly():
    """A mid-run glitch skips only the affected interval; later valid reads still measure."""
    m = _PlanningMetrics(clock=FlakyClock([1.0, RuntimeError("glitch"), 1.05, 1.10]))
    m.add_phase("phase_a", 1.0)   # end read glitches -> skipped entirely
    m.add_phase("phase_b", 1.0)   # end read valid -> 50 ms
    out = m.to_dict()
    assert "phase_a" not in out["phases_ms"]
    assert out["phases_ms"]["phase_b"] == 50.0
    assert out["total_ms"] == 100.0
    assert all(v >= 0.0 for v in out["phases_ms"].values())


def test_ac09_early_session_open_failure_records_failure_metrics():
    """A session-open exception must surface in the metrics sidecar as a failed status
    (exception type only, never message contents), with the original exception re-raised."""
    clock = FakeClock()
    with tempfile.TemporaryDirectory() as sdir:
        planner = SequentialExecutionPlanner(db=None)
        with patch(
            "core.sequential_execution_planner.SessionLocal",
            side_effect=RuntimeError("connection refused: secret_pw=leak"),
        ) as mock_session_local:
            with pytest.raises(RuntimeError, match="connection refused"):
                planner.build_execution_plan(
                    session_dir=sdir,
                    scan_job_id="scan_early_db_fail",
                    metrics_clock=clock,
                )
        mock_session_local.assert_called_once()
        sidecar_path = os.path.join(sdir, PLANNING_METRICS_FILENAME)
        raw_text = open(sidecar_path, encoding="utf-8").read()
        data = json.loads(raw_text)
        assert data["status"] == "failed"
        assert data["error_type"] == "RuntimeError"
        # Exception message (potentially sensitive) must never be persisted.
        assert "secret_pw" not in raw_text
        assert "connection refused" not in raw_text
